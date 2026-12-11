package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type releaseFixture struct {
	dir, state string
	public     ed25519.PublicKey
	private    ed25519.PrivateKey
	manifest   Manifest
	payload    []byte
}

func fixture(t *testing.T) *releaseFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("synthetic executable bytes; never execute")
	sum := sha256.Sum256(payload)
	r := &releaseFixture{dir: t.TempDir(), state: t.TempDir(), public: public, private: private, payload: payload,
		manifest: Manifest{Schema: 1, Product: "gonetik", Edition: "full", Version: "v0.9.0", Commit: strings.Repeat("a", 40), Notes: "Synthetic fixture.", Artifacts: []Artifact{{Name: "gonetik-linux-" + runtime.GOARCH, OS: "linux", Arch: runtime.GOARCH, Bytes: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}}}}
	r.publish(t)
	return r
}

func writeFixture(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func (r *releaseFixture) publish(t *testing.T) {
	t.Helper()
	data, err := json.Marshal(r.manifest)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignManifest(data, r.private)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(r.dir, manifestName), data)
	writeFixture(t, filepath.Join(r.dir, signatureName), sig)
	writeFixture(t, filepath.Join(r.dir, r.manifest.Artifacts[0].Name), r.payload)
}

func TestVerifyOfflineAndOnline(t *testing.T) {
	for _, mode := range []string{"offline", "online"} {
		t.Run(mode, func(t *testing.T) {
			r := fixture(t)
			var candidate Candidate
			var err error
			if mode == "online" {
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					if req.Header.Get("Authorization") != "Bearer test-private-token" {
						http.Error(w, "unauthorized", 401)
						return
					}
					http.FileServer(http.Dir(r.dir)).ServeHTTP(w, req)
				}))
				defer server.Close()
				client := server.Client()
				client.CheckRedirect = updateClient().CheckRedirect
				candidate, err = verify(context.Background(), r.state, Source{ReleaseURL: server.URL, Token: "test-private-token"}, "", "v0.9.0", "v0.8.1", r.public, client)
			} else {
				candidate, err = Verify(context.Background(), r.state, Source{}, r.dir, "v0.9.0", "v0.8.1", r.public)
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(candidate.File)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(r.payload) || candidate.Release.Version != "v0.9.0" {
				t.Fatalf("bad candidate: %+v", candidate)
			}
		})
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	for _, kind := range []string{"manifest", "signature", "binary", "wrong key", "missing key", "truncated binary", "missing signature"} {
		t.Run(kind, func(t *testing.T) {
			r := fixture(t)
			switch kind {
			case "manifest":
				data, err := os.ReadFile(filepath.Join(r.dir, manifestName))
				if err != nil {
					t.Fatal(err)
				}
				writeFixture(t, filepath.Join(r.dir, manifestName), append(data, ' '))
			case "signature":
				writeFixture(t, filepath.Join(r.dir, signatureName), []byte("invalid"))
			case "binary":
				payload := append([]byte{}, r.payload...)
				payload[0] ^= 1
				writeFixture(t, filepath.Join(r.dir, r.manifest.Artifacts[0].Name), payload)
			case "truncated binary":
				writeFixture(t, filepath.Join(r.dir, r.manifest.Artifacts[0].Name), r.payload[:3])
			case "wrong key":
				r.public = fixture(t).public
			case "missing key":
				r.public = nil
			case "missing signature":
				if err := os.Remove(filepath.Join(r.dir, signatureName)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Verify(context.Background(), r.state, Source{}, r.dir, "", "v0.8.1", r.public); err == nil {
				t.Fatal("accepted tampered release")
			}
			if _, err := os.Stat(filepath.Join(r.state, "staging")); !os.IsNotExist(err) {
				t.Fatal("invalid release reached staging")
			}
		})
	}
}

func TestVerifyRejectsWrongVersionAndPlatform(t *testing.T) {
	for _, test := range []struct{ name, requested, installed, arch string }{{"replay", "", "v0.9.0", runtime.GOARCH}, {"downgrade", "", "v1.0.0", runtime.GOARCH}, {"wrong requested release", "v0.10.0", "v0.8.1", runtime.GOARCH}, {"unknown installed version", "", "dev", runtime.GOARCH}, {"wrong platform", "", "v0.8.1", "other"}} {
		t.Run(test.name, func(t *testing.T) {
			r := fixture(t)
			r.manifest.Artifacts[0].Arch = test.arch
			r.publish(t)
			if _, err := Verify(context.Background(), r.state, Source{}, r.dir, test.requested, test.installed, r.public); err == nil {
				t.Fatal("accepted incompatible release")
			}
		})
	}
}

func TestManifestRejectsInvalidFields(t *testing.T) {
	for _, kind := range []string{"product", "edition", "schema", "path", "size", "hash", "duplicate", "version", "trailing"} {
		t.Run(kind, func(t *testing.T) {
			r := fixture(t)
			m := r.manifest
			switch kind {
			case "product":
				m.Product = "other"
			case "edition":
				m.Edition = "other"
			case "schema":
				m.Schema = 2
			case "path":
				m.Artifacts[0].Name = "../binary"
			case "size":
				m.Artifacts[0].Bytes = maxArtifactBytes + 1
			case "hash":
				m.Artifacts[0].SHA256 = "invalid"
			case "duplicate":
				m.Artifacts = append(m.Artifacts, m.Artifacts[0])
			case "version":
				m.Version = "v01.2.3"
			}
			data, _ := json.Marshal(m)
			if kind == "trailing" {
				data = append(data, []byte(" {}")...)
			}
			if _, err := SignManifest(data, r.private); err == nil {
				t.Fatal("signed unsupported manifest")
			}
		})
	}
}

func TestEmbeddedKeyRotationContract(t *testing.T) {
	old := fixture(t)
	next := fixture(t)
	// A transitional binary signed by the old key can embed the new key. Its
	// successor verifies with that new key, not with any key from the repository.
	if _, err := Verify(context.Background(), old.state, Source{}, old.dir, "", "v0.8.1", old.public); err != nil {
		t.Fatal(err)
	}
	next.manifest.Version = "v0.10.0"
	next.publish(t)
	if _, err := Verify(context.Background(), next.state, Source{}, next.dir, "", "v0.9.0", old.public); err == nil {
		t.Fatal("old key accepted new signer")
	}
	if _, err := Verify(context.Background(), next.state, Source{}, next.dir, "", "v0.9.0", next.public); err != nil {
		t.Fatal(err)
	}
}

func TestFetcherRejectsRedirectAndBounds(t *testing.T) {
	var leaked bool
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer destination.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, destination.URL, 302)
			return
		}
		w.Write([]byte("12345"))
	}))
	defer server.Close()
	source := Source{ReleaseURL: server.URL, Token: "secret"}
	base, err := source.validate()
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.CheckRedirect = updateClient().CheckRedirect
	f := boundedFetcher{ctx: context.Background(), source: source, base: base, client: client}
	for _, test := range []struct {
		name  string
		limit int64
	}{{"redirect", 10}, {"large", 4}, {"../escape", 100}} {
		if _, err = f.read(test.name, test.limit); err == nil {
			t.Fatal("accepted invalid response")
		}
	}
	if leaked {
		t.Fatal("followed redirect")
	}
}

func TestOfflineBundleCannotEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires Windows privilege")
	}
	r := fixture(t)
	file := filepath.Join(r.dir, r.manifest.Artifacts[0].Name)
	outside := filepath.Join(t.TempDir(), "binary")
	writeFixture(t, outside, r.payload)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, file); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(context.Background(), r.state, Source{}, r.dir, "", "v0.8.1", r.public); err == nil {
		t.Fatal("followed symlink outside bundle")
	}
}
