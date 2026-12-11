package webui

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

type recoveryPageData struct {
	Mode, Back, Text, Search string
	Truncated                bool
	Rows                     []sqlite.RecoverySummary
	Collection               sqlite.RecoveryCollection
	Artifacts                []sqlite.RecoveryArtifact
	Devices                  []sqlite.RecoveryDevice
	DeviceNames              map[string]string
	Links                    map[string]sqlite.RecoveryLink
	Artifact                 sqlite.RecoveryArtifact
	Device                   sqlite.RecoveryDevice
	Link                     sqlite.RecoveryLink
	Targets                  []domain.Device
	Pager                    pager
	ListPage, CollectionPage int
}

func recoveryPageNumber(raw string) int {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 1000000 {
		return 1
	}
	return n
}

func recoveryLocation(id string, page, listPage int) string {
	return fmt.Sprintf("/ui/recovery/%s?page=%d&list_page=%d", id, page, listPage)
}

func (u *ui) recoveryStorage(w http.ResponseWriter, r *http.Request) (*sqlite.RecoveryStorage, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
		return nil, false
	}
	if u.Engine.Box == nil {
		u.fail(w, r, 503, "Recovery encryption is unavailable.")
		return nil, false
	}
	storage, err := u.Store.OpenRecoveryStorage(u.Engine.Box)
	if err != nil {
		u.recoveryFail(w, r, err)
		return nil, false
	}
	return storage, true
}

func (u *ui) recoveryFail(w http.ResponseWriter, r *http.Request, err error) {
	status, message := 500, "Recovery storage is unavailable. Inspect local recovery status before retrying."
	switch {
	case errors.Is(err, sqlite.ErrRecoveryNotFound):
		status, message = 404, "Recovered collection or artifact is unavailable."
	case errors.Is(err, sqlite.ErrRecoveryConflict):
		status, message = 409, "Recovery state or device identity changed. Reload and review before confirming. Protected collections must be unprotected before deletion."
	case errors.Is(err, sqlite.ErrRecoveryIntegrity), errors.Is(err, sqlite.ErrRecoveryKey):
		message = "Recovery integrity verification failed. Inspect the local recovery storage."
	case errors.Is(err, sqlite.ErrRecoveryCleanup):
		message = "Local cleanup is incomplete. Use the recovery CLI to inspect status and resume cleanup."
	}
	u.fail(w, r, status, message)
}

func (u *ui) recoveryList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !u.needAdmin(w, r) {
		return
	}
	page := recoveryPageNumber(r.URL.Query().Get("page"))
	rows, total, err := u.Store.RecoveryPage(r.Context(), 25, (page-1)*25)
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	d := recoveryPageData{Mode: "list", Rows: rows, ListPage: page, Pager: newPager(r, page, 25, total)}
	u.render(w, r, "recovery", u.newPage(r, "Recovery", d))
}

func (u *ui) recoveryDetail(w http.ResponseWriter, r *http.Request) {
	storage, ok := u.recoveryStorage(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "operation")
	collection, err := storage.Collection(r.Context(), id)
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	page, listPage := recoveryPageNumber(r.URL.Query().Get("page")), recoveryPageNumber(r.URL.Query().Get("list_page"))
	start := min((page-1)*25, len(collection.Catalog.Artifacts))
	d := recoveryPageData{Mode: "detail", Collection: collection, Artifacts: collection.Catalog.Artifacts[start:min(start+25, len(collection.Catalog.Artifacts))], ListPage: listPage, CollectionPage: page, Back: fmt.Sprintf("/ui/recovery?page=%d", listPage), Pager: newPager(r, page, 25, len(collection.Catalog.Artifacts))}
	d.DeviceNames = map[string]string{}
	for _, device := range collection.Catalog.Devices {
		d.DeviceNames[device.ID] = device.Name
	}
	if r.URL.Query().Get("tab") == "devices" {
		d.Mode = "devices"
		start = min((page-1)*25, len(collection.Catalog.Devices))
		d.Devices = collection.Catalog.Devices[start:min(start+25, len(collection.Catalog.Devices))]
		d.Links = map[string]sqlite.RecoveryLink{}
		for _, link := range collection.Links {
			d.Links[link.RecoveryDeviceID] = link
		}
		d.Pager = newPager(r, page, 25, len(collection.Catalog.Devices))
	}
	u.render(w, r, "recovery", u.newPage(r, "Recovered collection", d))
}

// previewPrefix consumes the complete authenticated stream but retains only a
// small text prefix for the browser. No plaintext is returned before Read succeeds.
type previewPrefix struct{ buffer bytes.Buffer }

func (p *previewPrefix) Write(b []byte) (int, error) {
	n := min(len(b), 128<<10-p.buffer.Len())
	if n > 0 {
		_, _ = p.buffer.Write(b[:n])
	}
	return len(b), nil
}

func (u *ui) recoveryArtifact(w http.ResponseWriter, r *http.Request) {
	storage, ok := u.recoveryStorage(w, r)
	if !ok {
		return
	}
	id, artifactID := chi.URLParam(r, "operation"), chi.URLParam(r, "artifact")
	collection, err := storage.Collection(r.Context(), id)
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	var artifact sqlite.RecoveryArtifact
	for _, a := range collection.Catalog.Artifacts {
		if a.ID == artifactID {
			artifact = a
			break
		}
	}
	if artifact.ID == "" {
		u.recoveryFail(w, r, sqlite.ErrRecoveryNotFound)
		return
	}
	page, listPage := recoveryPageNumber(r.URL.Query().Get("page")), recoveryPageNumber(r.URL.Query().Get("list_page"))
	d := recoveryPageData{Mode: "artifact", Collection: collection, Artifact: artifact, ListPage: listPage, CollectionPage: page, Back: recoveryLocation(id, page, listPage)}
	for _, device := range collection.Catalog.Devices {
		if device.ID == artifact.DeviceID {
			d.Device = device
			break
		}
	}
	if artifact.Kind == "plain" || artifact.Kind == "sensitive" {
		var text previewPrefix
		if err = storage.Read(r.Context(), id, artifactID, &text, nil); err != nil {
			u.recoveryFail(w, r, err)
			return
		}
		d.Text, d.Truncated = strings.ToValidUTF8(text.buffer.String(), "�"), artifact.Bytes > int64(text.buffer.Len())
	}
	u.render(w, r, "recovery", u.newPage(r, "Recovered artifact", d))
}

func (u *ui) recoveryDownload(w http.ResponseWriter, r *http.Request) {
	storage, ok := u.recoveryStorage(w, r)
	if !ok {
		return
	}
	id, artifact := chi.URLParam(r, "operation"), chi.URLParam(r, "artifact")
	work, err := os.MkdirTemp("", "gonetik-recovery-download-")
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	defer os.Remove(work)
	if err = fsperm.RestrictToOwner(work); err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	output := filepath.Join(work, "recovery.tar")
	defer os.Remove(output)
	if err = recoveryexport.ExportArtifact(r.Context(), u.Store, storage, id, artifact, output); err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	f, err := os.Open(output)
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", `attachment; filename="gonetik-recovery.tar"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "gonetik-recovery.tar", time.Time{}, f)
}

func (u *ui) recoveryAction(w http.ResponseWriter, r *http.Request) {
	storage, ok := u.recoveryStorage(w, r)
	if !ok {
		return
	}
	id, action := chi.URLParam(r, "operation"), chi.URLParam(r, "action")
	if action != "protect" && action != "unprotect" && action != "delete" {
		u.fail(w, r, 400, "Unknown recovery action.")
		return
	}
	collection, err := storage.Collection(r.Context(), id)
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	warning := "Protection prevents manual deletion. Recovery collections are excluded from automatic retention."
	phrase := ""
	if action == "unprotect" {
		warning = "This allows a later confirmed deletion of the complete recovered collection and its passwords."
	}
	if action == "delete" {
		warning = "This permanently removes the collection's local recovered artifacts and passwords. Its ownership tombstone is retained. Remote storage retention is managed separately."
		phrase = "delete " + id
	}
	summary := fmt.Sprintf("%s recovered collection %s with %d devices and %d artifacts?", strings.ToUpper(action[:1])+action[1:], id, len(collection.Catalog.Devices), len(collection.Catalog.Artifacts))
	form, ok := u.confirmedTyping(w, r, "recovery-"+action, summary, warning, phrase)
	if !ok {
		return
	}
	revision, _ := strconv.ParseInt(form.Get("revision"), 10, 64)
	ctx, release, err := u.Store.AcquireRecovery(r.Context())
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	defer release()
	if action == "delete" {
		err = u.Store.StartRecoveryCleanup(ctx, id, revision, "deleted")
		if err == nil {
			err = storage.Cleanup(ctx, id, revision+1)
		}
	} else {
		err = u.Store.SetRecoveryProtection(ctx, id, revision, action == "protect")
	}
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	u.audit(r, "recovery."+action, 0, "operation="+id)
	back := recoveryLocation(id, recoveryPageNumber(form.Get("page")), recoveryPageNumber(form.Get("list_page")))
	if form.Get("tab") == "devices" {
		back += "&tab=devices"
	}
	if action == "delete" {
		back = fmt.Sprintf("/ui/recovery?page=%d", recoveryPageNumber(form.Get("list_page")))
	}
	u.flashRedirect(w, r, back, "Recovery action completed.")
}

func recoveryContextQuery(r *http.Request) url.Values {
	return url.Values{"page": {strconv.Itoa(recoveryPageNumber(r.FormValue("page")))}, "collection_page": {strconv.Itoa(recoveryPageNumber(r.FormValue("collection_page")))}, "list_page": {strconv.Itoa(recoveryPageNumber(r.FormValue("list_page")))}, "q": {r.FormValue("q")}}
}
