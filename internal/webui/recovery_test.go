package webui

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func recoveryCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type recoveryUIFixture struct {
	st      *sqlite.Store
	box     *secret.Box
	storage *sqlite.RecoveryStorage
	id, dir string
	catalog sqlite.RecoveryCatalog
}

func recoveryFixtureUI(t *testing.T) recoveryUIFixture {
	t.Helper()
	f := recoveryUIFixture{dir: t.TempDir()}
	var err error
	f.st, err = sqlite.Open(filepath.Join(f.dir, "gonetik.db"))
	recoveryCheck(t, err)
	t.Cleanup(func() { f.st.Close() })
	f.box, err = secret.New(bytes.Repeat([]byte{27}, 32))
	recoveryCheck(t, err)
	f.storage, err = f.st.OpenRecoveryStorage(f.box)
	recoveryCheck(t, err)
	ctx, release, err := f.st.AcquireRecovery(context.Background())
	recoveryCheck(t, err)
	defer release()
	f.id, err = f.st.CreateRecoveryOperation(ctx)
	recoveryCheck(t, err)
	device, err := blob.NewID()
	recoveryCheck(t, err)
	f.catalog = sqlite.RecoveryCatalog{Format: 1, Devices: []sqlite.RecoveryDevice{{ID: device, OriginalID: 7, InstanceID: strings.Repeat("a", 32), Name: "Recovered <router>", Address: "192.0.2.7", Board: "CCR-test", OSVersion: "7.test"}}, Sources: []sqlite.RecoverySource{{Kind: "local"}}}
	passwords := map[string][]byte{}
	for _, kind := range []string{"plain", "binary"} {
		payload := []byte("/system identity\nset name=\"<script>alert(1)</script>\"\n")
		if kind == "binary" {
			payload = []byte("synthetic native binary")
		}
		digest := sha256.Sum256(payload)
		file, err := f.storage.Stage(ctx, f.id, 1, bytes.NewReader(payload), int64(len(payload)), hex.EncodeToString(digest[:]))
		recoveryCheck(t, err)
		artifact, err := blob.NewID()
		recoveryCheck(t, err)
		f.catalog.Artifacts = append(f.catalog.Artifacts, sqlite.RecoveryArtifact{ID: artifact, DeviceID: device, OriginalID: 1, Member: "devices/7/" + kind, Kind: kind, BlobID: file.BlobID, Bytes: file.Bytes, SHA256: file.SHA256, CanonSHA256: func() string {
			if kind == "plain" {
				return file.SHA256
			}
			return ""
		}(), TakenAt: "2026-11-07T00:00:00Z"})
		if kind == "binary" {
			passwords[artifact] = []byte("fixture-recovery-password")
		}
	}
	preview, err := f.storage.Prepare(ctx, f.id, 1, sqlite.RecoveryPreparation{ArchiveDigest: strings.Repeat("b", 64), ArchiveBytes: 4096}, f.catalog, passwords)
	recoveryCheck(t, err)
	recoveryCheck(t, f.storage.Commit(ctx, f.id, 2, preview))
	return f
}

func (f recoveryUIFixture) handler(sessions Sessions) http.Handler {
	engine := jobs.New(f.st, nil, nil, slog.New(slog.DiscardHandler), 1)
	engine.Box = f.box
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{Store: f.st, Engine: engine, Sessions: sessions, Logger: slog.New(slog.DiscardHandler)}))
	return root
}

func recoveryGET(h http.Handler, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}

func TestRecoveryPreviewRetainsBoundedPrefix(t *testing.T) {
	var preview previewPrefix
	n, err := io.Copy(&preview, io.LimitReader(strings.NewReader(strings.Repeat("x", 256<<10)), 256<<10))
	recoveryCheck(t, err)
	if n != 256<<10 || preview.buffer.Len() != 128<<10 {
		t.Fatal("unbounded or incomplete preview", n, preview.buffer.Len())
	}
}

func TestRecoveryUIViewsAuthorizationAndVerifiedDownload(t *testing.T) {
	f := recoveryFixtureUI(t)
	h := f.handler(fakeSessions{})
	base := "/ui/recovery/" + f.id
	paths := []string{"/ui/recovery", base, base + "?tab=devices", base + "/devices/" + f.catalog.Devices[0].ID}
	for _, a := range f.catalog.Artifacts {
		paths = append(paths, base+"/artifacts/"+a.ID, base+"/artifacts/"+a.ID+"/download")
	}
	for _, path := range paths {
		w := recoveryGET(h, path)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(path, w.Code, w.Body.String())
		}
		if !strings.HasSuffix(path, "/download") && (strings.Contains(w.Body.String(), "fixture-recovery-password") || strings.Contains(w.Body.String(), "<script>alert(1)</script>")) {
			t.Fatal("unescaped content or password in HTML")
		}
		for _, sessions := range []Sessions{readSessions{}, noSessions{}} {
			denied := recoveryGET(f.handler(sessions), path)
			if denied.Code == 200 || strings.Contains(denied.Body.String(), "Recovered &lt;router&gt;") {
				t.Fatal("unauthorized recovery access", path, denied.Code)
			}
		}
	}
	a := f.catalog.Artifacts[1]
	w := recoveryGET(h, base+"/artifacts/"+a.ID+"/download")
	reader := tar.NewReader(bytes.NewReader(w.Body.Bytes()))
	entries := map[string][]byte{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		recoveryCheck(t, err)
		data, err := io.ReadAll(reader)
		recoveryCheck(t, err)
		entries[header.Name] = data
	}
	if string(entries["payload.backup"]) != "synthetic native binary" || string(entries["password.txt"]) != "fixture-recovery-password" {
		t.Fatal("download binding mismatch")
	}
	path := filepath.Join(f.dir, "recovery", "blobs", a.BlobID[:2], a.BlobID+".age")
	raw, err := os.ReadFile(path)
	recoveryCheck(t, err)
	raw[len(raw)-1] ^= 1
	recoveryCheck(t, os.WriteFile(path, raw, 0600))
	w = recoveryGET(h, base+"/artifacts/"+a.ID+"/download")
	if w.Code != 500 || strings.Contains(w.Body.String(), "fixture-recovery-password") || strings.Contains(w.Body.String(), "synthetic native binary") {
		t.Fatal("published failed verification", w.Code)
	}
}

func TestRecoveryUIProtectionAndStaleConfirmations(t *testing.T) {
	f := recoveryFixtureUI(t)
	h := f.handler(fakeSessions{})
	base := "/ui/recovery/" + f.id
	form := url.Values{"csrf": {"csrf-test"}, "revision": {"3"}, "page": {"2"}, "list_page": {"3"}, "tab": {"devices"}}
	if denied := postAction(h, base+"/unprotect", url.Values{"revision": {"3"}}); denied.Code != 403 {
		t.Fatal("mutation accepted without CSRF", denied.Code)
	}
	w := postAction(h, base+"/unprotect", form)
	intent := retentionIntent(t, w)
	op, err := f.st.RecoveryOperation(context.Background(), f.id)
	recoveryCheck(t, err)
	if !op.Protected {
		t.Fatal("changed before confirmation")
	}
	w = postAction(h, base+"/unprotect", url.Values{"csrf": {"csrf-test"}, "intent": {intent}})
	if w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "page=2&list_page=3&tab=devices") {
		t.Fatal("lost action context", w.Code, w.Header())
	}
	w = postAction(h, base+"/protect", form)
	stale := retentionIntent(t, w)
	w = postAction(h, base+"/protect", url.Values{"csrf": {"csrf-test"}, "intent": {stale}})
	if w.Code != 409 {
		t.Fatal("accepted stale revision", w.Code)
	}
	form.Set("revision", "4")
	w = postAction(h, base+"/delete", form)
	intent = retentionIntent(t, w)
	w = postAction(h, base+"/delete", url.Values{"csrf": {"csrf-test"}, "intent": {intent}, "confirm_text": {"wrong"}})
	if w.Code != 200 {
		t.Fatal("typing retry", w.Code)
	}
	intent = retentionIntent(t, w)
	w = postAction(h, base+"/delete", url.Values{"csrf": {"csrf-test"}, "intent": {intent}, "confirm_text": {"delete " + f.id}})
	if w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "/ui/recovery?page=3") {
		t.Fatal("deletion context", w.Code, w.Body.String())
	}
	op, err = f.st.RecoveryOperation(context.Background(), f.id)
	recoveryCheck(t, err)
	if op.State != "deleted" {
		t.Fatal(op.State)
	}
	if w = recoveryGET(h, base); w.Code != 404 {
		t.Fatal("deleted data remains visible")
	}
}

func TestRecoveryUIAssociationTargetIncarnation(t *testing.T) {
	f := recoveryFixtureUI(t)
	h := f.handler(fakeSessions{})
	ctx := context.Background()
	for i := 0; i < 30; i++ {
		_, err := f.st.CreateDevice(ctx, domain.Device{Name: fmt.Sprintf("target-%02d", i), Address: fmt.Sprintf("192.0.2.%d", i+1)})
		recoveryCheck(t, err)
	}
	path := "/ui/recovery/" + f.id + "/devices/" + f.catalog.Devices[0].ID
	w := recoveryGET(h, path+"?q=target&page=2")
	if w.Code != 200 || strings.Count(w.Body.String(), ">Link device</button>") != 5 {
		t.Fatal("unbounded target page", w.Code, w.Body.String())
	}
	form := url.Values{"csrf": {"csrf-test"}, "revision": {"3"}, "target": {"26"}, "acknowledge": {"yes"}, "page": {"2"}, "q": {"target"}, "collection_page": {"1"}, "list_page": {"2"}}
	w = postAction(h, path, form)
	intent := retentionIntent(t, w)
	recoveryCheck(t, f.st.DeleteDevice(ctx, 26))
	w = postAction(h, path, url.Values{"csrf": {"csrf-test"}, "intent": {intent}})
	if w.Code != 409 {
		t.Fatal("accepted deleted target", w.Code)
	}
	form.Set("target", "27")
	w = postAction(h, path, form)
	intent = retentionIntent(t, w)
	w = postAction(h, path, url.Values{"csrf": {"csrf-test"}, "intent": {intent}, "target": {"28"}})
	if w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "page=2") || !strings.Contains(w.Header().Get("Location"), "q=target") {
		t.Fatal("association context", w.Code, w.Body.String())
	}
	collection, err := f.storage.Collection(ctx, f.id)
	recoveryCheck(t, err)
	if len(collection.Links) != 1 || collection.Links[0].DeviceID != 27 {
		t.Fatal("confirmation was retargeted", collection.Links)
	}
	form.Set("revision", "4")
	form.Set("target", "0")
	form.Del("acknowledge")
	w = postAction(h, path, form)
	intent = retentionIntent(t, w)
	w = postAction(h, path, url.Values{"csrf": {"csrf-test"}, "intent": {intent}})
	if w.Code != 303 {
		t.Fatal("unlink failed", w.Code, w.Body.String())
	}
	collection, err = f.storage.Collection(ctx, f.id)
	recoveryCheck(t, err)
	if len(collection.Links) != 1 || collection.Links[0].DeviceID != 0 || collection.Catalog.Devices[0].InstanceID != f.catalog.Devices[0].InstanceID {
		t.Fatal("unlink lost original provenance")
	}
	for _, action := range []string{"protect", "unprotect", "delete"} {
		if denied := postAction(f.handler(readSessions{}), "/ui/recovery/"+f.id+"/"+action, form); denied.Code != 403 {
			t.Fatal("unauthorized mutation")
		}
	}
}
