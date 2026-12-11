package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

func certificateValidationFixture(t *testing.T, kind string) ([]byte, *age.X25519Identity, map[string][]byte, []string, ArchiveResult) {
	t.Helper()
	f := seedCertificates(t)
	s := CertificateSelection{OperationIDs: []string{publicOperation}}
	if kind != "public" {
		s.OperationIDs = []string{privateOperation}
	}
	if kind == "mixed" || kind == "detached" {
		s.OperationIDs = []string{privateOperation, publicOperation}
		s.Ordinary = &Selection{DeviceIDs: []int64{2}, Kinds: []Kind{Plain, Binary}}
	}
	if kind == "detached" {
		mutate(t, f.dir, `PRAGMA foreign_keys=ON; DELETE FROM devices WHERE id=1; INSERT INTO devices(id,name,address,created_at,updated_at) VALUES(1,'replacement','192.0.2.99','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z'); UPDATE config_snapshots SET device_id=1 WHERE device_id=2`)
		s.Ordinary = &Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain}}
	}
	r := open(t, f, DefaultLimits())
	id := archiveIdentity(t)
	o := archiveOptions(t, id)
	written, err := r.WriteCertificateArchive(context.Background(), s, certcontainer.MaxBytes, o)
	require(t, err)
	require(t, r.Close())
	members, order := unpackArchive(t, o.OutputPath, id)
	cipher, err := os.ReadFile(o.OutputPath)
	require(t, err)
	require(t, os.RemoveAll(f.dir))
	return cipher, id, members, order, written
}

func TestValidateCertificateArchiveSourceFree(t *testing.T) {
	for _, kind := range []string{"public", "private", "mixed", "detached"} {
		t.Run(kind, func(t *testing.T) {
			cipher, id, _, _, written := certificateValidationFixture(t, kind)
			got, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, DefaultValidationLimits())
			require(t, err)
			if got.Devices != written.DeviceCount || got.Artifacts != written.ArtifactCount || got.SHA256 != written.SHA256 || got.CiphertextBytes != written.CiphertextBytes {
				t.Fatal("source-free v2 summary mismatch")
			}
		})
	}
}

func TestValidateCertificateArchiveRejects(t *testing.T) {
	_, id, members, order, _ := certificateValidationFixture(t, "mixed")
	for name, mutate := range map[string]func(map[string]any, map[string]any){
		"positive control": func(m, s map[string]any) {},
		"unknown version":  func(m, s map[string]any) { m["version"] = 3 },
		"wrong operation": func(m, s map[string]any) {
			m["certificates"].([]any)[0].(map[string]any)["operation_id"] = strings.Repeat("a", 32)
		},
		"wrong selection": func(m, s map[string]any) {
			m["selection"].(map[string]any)["certificate_ids"] = []string{strings.Repeat("b", 32)}
		},
		"wrong binding": func(m, s map[string]any) {
			last := s["entries"].([]any)
			last[len(last)-1].(map[string]any)["device_instance_id"] = strings.Repeat("a", 32)
		},
		"wrong password": func(m, s map[string]any) {
			last := s["entries"].([]any)
			last[len(last)-1].(map[string]any)["value"] = strings.Repeat("0", 64)
		},
		"wrong type": func(m, s map[string]any) {
			s["entries"].([]any)[0].(map[string]any)["kind"] = "certificate_pkcs12_password"
		},
		"extra secret field":  func(m, s map[string]any) { s["entries"].([]any)[0].(map[string]any)["extra"] = true },
		"missing secret":      func(m, s map[string]any) { s["entries"] = s["entries"].([]any)[:1] },
		"duplicate secret":    func(m, s map[string]any) { a := s["entries"].([]any); s["entries"] = append(a, a[0]) },
		"extra public secret": func(m, s map[string]any) { a := s["entries"].([]any); s["entries"] = append(a, a[len(a)-1]) },
		"unknown authority": func(m, s map[string]any) {
			m["certificates"].([]any)[0].(map[string]any)["source"].(map[string]any)["authority"] = "maybe"
		},
		"null services": func(m, s map[string]any) {
			m["certificates"].([]any)[0].(map[string]any)["requirements"].(map[string]any)["services"] = nil
		},
		"invalid attempt": func(m, s map[string]any) {
			m["certificates"].([]any)[0].(map[string]any)["attempt"] = map[string]any{"id": strings.Repeat("a", 32), "state": "unknown", "position": 0, "selection_count": 1}
		},
		"identity mismatch": func(m, s map[string]any) {
			m["certificates"].([]any)[0].(map[string]any)["selected"].(map[string]any)["sha256"] = strings.Repeat("a", 64)
		},
		"report mismatch": func(m, s map[string]any) {
			m["certificates"].([]any)[0].(map[string]any)["selected"].(map[string]any)["spki_sha256"] = strings.Repeat("a", 64)
		},
		"key flag mismatch": func(m, s map[string]any) {
			c := m["certificates"].([]any)[0].(map[string]any)
			c["has_private_key"] = !c["has_private_key"].(bool)
		},
		"unknown mode": func(m, s map[string]any) { m["certificates"].([]any)[0].(map[string]any)["mode"] = "unknown" },
	} {
		t.Run(name, func(t *testing.T) {
			var m, s map[string]any
			require(t, json.Unmarshal(members["manifest.json"], &m))
			require(t, json.Unmarshal(members["secrets.json"], &s))
			mutate(m, s)
			copyMembers := map[string][]byte{}
			for k, v := range members {
				copyMembers[k] = v
			}
			copyMembers["manifest.json"], _ = json.Marshal(m)
			copyMembers["secrets.json"], _ = json.Marshal(s)
			r, err := ValidateArchive(context.Background(), bytes.NewReader(encryptValidation(t, testTar(t, copyMembers, order), id)), id, DefaultValidationLimits())
			if name == "positive control" {
				require(t, err)
				if r.Devices == 0 || r.Artifacts == 0 {
					t.Fatal("empty positive control")
				}
				return
			}
			if err == nil || r != (ValidationResult{}) {
				t.Fatal("bad v2 accepted")
			}
		})
	}
	// The container verifier, not just the outer digest, must reject a bad body.
	var m validationManifestV2
	require(t, json.Unmarshal(members["manifest.json"], &m))
	path := m.Certificates[0].Path
	members[path] = []byte("not a certificate")
	h := sha256.Sum256(members[path])
	m.Certificates[0].SHA256 = hex.EncodeToString(h[:])
	m.Certificates[0].SizeBytes = len(members[path])
	members["manifest.json"], _ = json.Marshal(m)
	if _, err := ValidateArchive(context.Background(), bytes.NewReader(encryptValidation(t, testTar(t, members, order), id)), id, DefaultValidationLimits()); err == nil {
		t.Fatal("bad container accepted")
	}
}

func TestValidateCertificateBudgets(t *testing.T) {
	cipher, id, members, _, _ := certificateValidationFixture(t, "mixed")
	var total, largest int64
	for path, body := range members {
		if validCertificatePath(path) {
			total += int64(len(body))
			largest = max(largest, int64(len(body)))
		}
	}
	for _, which := range []string{"item", "total", "raised"} {
		l := DefaultValidationLimits()
		switch which {
		case "item":
			l.CertificateBytes = largest - 1
		case "total":
			l.CertificateTotalBytes = total - 1
		case "raised":
			l.CertificateTotalBytes++
		}
		if _, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, l); err == nil {
			t.Fatal("certificate budget ignored", which)
		}
	}
	l := DefaultValidationLimits()
	l.CertificateBytes = largest
	l.CertificateTotalBytes = total
	_, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, l)
	require(t, err)
}

func TestValidateArchiveCompatibilityFollowups(t *testing.T) {
	f := seed(t)
	r := open(t, f, DefaultLimits())
	id := archiveIdentity(t)
	o := archiveOptions(t, id)
	_, err := r.WriteArchive(context.Background(), Selection{AllDevices: true, Kinds: []Kind{Plain}}, o)
	require(t, err)
	require(t, r.Close())
	require(t, os.RemoveAll(f.dir))
	members, order := unpackArchive(t, o.OutputPath, id)
	cipher, err := os.ReadFile(o.OutputPath)
	require(t, err)
	got, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, DefaultValidationLimits())
	require(t, err)
	if got.Devices != 2 || got.Artifacts != 2 {
		t.Fatal("all-devices selection lost")
	}
	for _, badOrder := range [][]string{{"manifest.json", order[0], order[1]}, {"passwords.json", order[0], order[1], "manifest.json"}, {order[0], order[1], "manifest.json", "passwords.json"}} {
		members["passwords.json"] = []byte(`{"version":1,"backups":[]}`)
		if _, err := ValidateArchive(context.Background(), bytes.NewReader(encryptValidation(t, testTar(t, members, badOrder), id)), id, DefaultValidationLimits()); err == nil {
			t.Fatal("ordering or extra index accepted")
		}
	}
	var manifest validationManifest
	require(t, json.Unmarshal(members["manifest.json"], &manifest))
	manifest.Devices = []manifestDevice{}
	manifest.Artifacts = []manifestArtifact{}
	members["manifest.json"], _ = json.Marshal(manifest)
	if _, err := ValidateArchive(context.Background(), bytes.NewReader(encryptValidation(t, testTar(t, members, []string{"manifest.json"}), id)), id, DefaultValidationLimits()); err == nil {
		t.Fatal("empty all-devices archive accepted")
	}
}
