package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

func exactKeys(t *testing.T, raw json.RawMessage, keys ...string) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	require(t, json.Unmarshal(raw, &m))
	got := []string{}
	for k := range m {
		got = append(got, k)
	}
	slices.Sort(got)
	slices.Sort(keys)
	if !slices.Equal(got, keys) {
		t.Fatalf("index keys mismatch: got %v want %v", got, keys)
	}
	return m
}

func TestCertificateArchiveRoundTrip(t *testing.T) {
	base := seedCertificates(t)
	id := archiveIdentity(t)
	for _, name := range []string{"public", "private", "mixed", "detached-mixed"} {
		t.Run(name, func(t *testing.T) {
			f := clone(t, base)
			s := CertificateSelection{OperationIDs: []string{publicOperation}}
			if name != "public" {
				s.OperationIDs = []string{privateOperation}
			}
			if strings.Contains(name, "mixed") {
				s.OperationIDs = []string{privateOperation, publicOperation}
				s.Ordinary = &Selection{DeviceIDs: []int64{2}, Kinds: []Kind{Plain, Binary}}
			}
			if name == "detached-mixed" {
				mutate(t, f.dir, `PRAGMA foreign_keys=ON; DELETE FROM devices WHERE id=1; INSERT INTO devices(id,name,address,instance_id,created_at,updated_at) VALUES(1,'replacement','192.0.2.99','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','2026-10-01T00:00:00Z','2026-10-01T00:00:00Z'); UPDATE config_snapshots SET device_id=1 WHERE device_id=2`)
				s.Ordinary.DeviceIDs = []int64{1}
				s.Ordinary.Kinds = []Kind{Plain}
			}
			before := hashes(t, f.dir)
			r := open(t, f, DefaultLimits())
			o := archiveOptions(t, id)
			result, e := r.WriteCertificateArchive(context.Background(), s, certcontainer.MaxBytes, o)
			require(t, e)
			members, order := unpackArchive(t, o.OutputPath, id)
			if _, ok := members["passwords.json"]; ok {
				t.Fatal("version-1 password namespace leaked into v2")
			}
			root := exactKeys(t, members["manifest.json"], "version", "created_at", "producer_version", "selection", "devices", "artifacts", "certificates")
			if string(root["version"]) != "2" {
				t.Fatal("wrong format")
			}
			selection := exactKeys(t, root["selection"], "ordinary", "certificate_ids")
			var ids []string
			require(t, json.Unmarshal(selection["certificate_ids"], &ids))
			if !slices.IsSorted(ids) || len(ids) != len(s.OperationIDs) {
				t.Fatal("certificate selection changed")
			}
			var certs []json.RawMessage
			require(t, json.Unmarshal(root["certificates"], &certs))
			var metadata []manifestCertificate
			require(t, json.Unmarshal(root["certificates"], &metadata))
			var artifacts []manifestArtifact
			require(t, json.Unmarshal(root["artifacts"], &artifacts))
			if s.Ordinary == nil && (string(selection["ordinary"]) != "null" || string(root["devices"]) != "[]" || string(root["artifacts"]) != "[]") {
				t.Fatal("certificate-only inventory broadened")
			}
			if s.Ordinary != nil {
				exactKeys(t, selection["ordinary"], "all_devices", "device_ids", "kinds")
			}
			var secrets struct {
				Version int               `json:"version"`
				Entries []json.RawMessage `json:"entries"`
			}
			if name == "public" {
				if _, ok := members["secrets.json"]; ok {
					t.Fatal("public archive has secrets")
				}
			} else {
				exactKeys(t, members["secrets.json"], "version", "entries")
				require(t, json.Unmarshal(members["secrets.json"], &secrets))
				if secrets.Version != 2 {
					t.Fatal("wrong secret version")
				}
			}
			var recovered []recoverySecret
			for _, raw := range secrets.Entries {
				var kind struct {
					Kind string `json:"kind"`
				}
				require(t, json.Unmarshal(raw, &kind))
				if kind.Kind == binarySecretKind {
					exactKeys(t, raw, "kind", "device_id", "backup_id", "path", "value")
					var p binaryRecoverySecret
					require(t, json.Unmarshal(raw, &p))
					recovered = append(recovered, p)
				} else {
					exactKeys(t, raw, "kind", "device_id", "device_instance_id", "operation_id", "path", "value")
					var p certificateRecoverySecret
					require(t, json.Unmarshal(raw, &p))
					recovered = append(recovered, p)
				}
			}
			if !validSecretMappings(artifacts, metadata, recovered) {
				t.Fatal("secret mapping mismatch")
			}
			for i, raw := range certs {
				m := exactKeys(t, raw, "operation_id", "device_id", "device_instance_id", "detached", "path", "mode", "allow_private_ca", "created_at", "verified_at", "published_at", "size_bytes", "sha256", "selected", "others", "has_private_key", "has_mac", "source", "requirements", "attempt")
				exactKeys(t, m["selected"], "sha256", "spki_sha256", "basic_constraints_known", "is_ca", "key_cert_sign")
				source := exactKeys(t, m["source"], "os_version", "certificate_id", "name", "pinned_host_key", "authority", "private_key", "smart_card_key", "trusted", "trust_store")
				if string(source["authority"]) != `"no"` || string(source["private_key"]) != "null" || string(source["trust_store"]) != "[]" || string(m["others"]) == "null" {
					t.Fatal("source uncertainty or empty arrays changed")
				}
				q := exactKeys(t, m["requirements"], "chain_known", "chain_sha256", "services_known", "services")
				if string(q["chain_known"]) != "true" || string(q["services_known"]) != "false" || string(q["services"]) != "[]" {
					t.Fatal("requirement uncertainty changed")
				}
				c := metadata[i]
				data := members[c.Path]
				h := sha256.Sum256(data)
				if len(data) != c.SizeBytes || hex.EncodeToString(h[:]) != c.SHA256 || c.OperationID != ids[i] || c.Detached != (name == "detached-mixed") {
					t.Fatal("certificate membership/provenance mismatch")
				}
				pass := ""
				mode := certcontainer.PublicOnly
				if c.Mode == "private_key_required" {
					pass = capturePassword
					mode = certcontainer.PrivateKeyRequired
					exactKeys(t, m["attempt"], "id", "state", "position", "selection_count")
				} else if string(m["attempt"]) != "null" {
					t.Fatal("unlinked history changed")
				}
				der, e := hex.DecodeString(c.Selected.SHA256)
				require(t, e)
				var expected [32]byte
				copy(expected[:], der)
				report, e := certcontainer.Verify(data, pass, expected, mode)
				require(t, e)
				if hex.EncodeToString(report.Selected.SPKISHA256[:]) != c.Selected.SPKISHA256 {
					t.Fatal("key identity mismatch")
				}
				if len(report.Others) != len(c.Others) {
					t.Fatal("additional identities lost")
				}
				for j, other := range report.Others {
					if hex.EncodeToString(other.SHA256[:]) != c.Others[j].SHA256 || hex.EncodeToString(other.SPKISHA256[:]) != c.Others[j].SPKISHA256 {
						t.Fatal("additional identity mismatch")
					}
				}
			}
			wantArtifacts := len(certs) + len(artifacts)
			wantDevices := 1
			if s.Ordinary != nil {
				wantDevices = 2
			}
			if result.ArtifactCount != wantArtifacts || result.DeviceCount != wantDevices || order[len(order)-1] != (map[bool]string{true: "manifest.json", false: "secrets.json"}[name == "public"]) {
				t.Fatal("summary or ordering mismatch")
			}
			require(t, r.Close())
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("archive changed source")
			}
			cipher, e := os.ReadFile(o.OutputPath)
			require(t, e)
			if bytes.Contains(cipher, []byte(capturePassword)) {
				t.Fatal("plaintext password on disk")
			}
			wrong := archiveIdentity(t)
			if _, e = age.Decrypt(bytes.NewReader(cipher), wrong); e == nil {
				t.Fatal("wrong recipient accepted")
			}
		})
	}
}

func TestCertificateSecretMappingsRejectConfusion(t *testing.T) {
	a := []manifestArtifact{{DeviceID: 1, ArtifactID: 1, Kind: Binary, Path: "devices/1/binary-1.backup"}}
	c := []manifestCertificate{{DeviceID: 1, DeviceInstanceID: publicOperation, OperationID: privateOperation, Path: "certificates/1.p12", Mode: "private_key_required"}}
	b := binaryRecoverySecret{binarySecretKind, 1, 1, a[0].Path, capturePassword}
	p := certificateRecoverySecret{certificateSecretKind, 1, publicOperation, privateOperation, c[0].Path, capturePassword}
	if !validSecretMappings(a, c, []recoverySecret{b, p}) {
		t.Fatal("valid typed mapping refused")
	}
	badInstance := p
	badInstance.DeviceInstanceID = privateOperation
	badOperation := p
	badOperation.OperationID = publicOperation
	badPath := p
	badPath.Path = a[0].Path
	badKind := p
	badKind.Kind = binarySecretKind
	for _, entries := range [][]recoverySecret{nil, {b}, {p, b}, {b, p, p}, {b, b}, {b, badInstance}, {b, badOperation}, {b, badPath}, {b, badKind}} {
		if validSecretMappings(a, c, entries) {
			t.Fatal("malformed or cross-namespace mapping accepted")
		}
	}
	c[0].Mode = "public_only"
	if validSecretMappings(a, c, []recoverySecret{b, p}) {
		t.Fatal("public-only password accepted")
	}
}

func TestCertificateArchiveFailuresDoNotPublish(t *testing.T) {
	base := seedCertificates(t)
	id := archiveIdentity(t)
	for _, name := range []string{"missing", "index-limit", "cipher-limit", "total-limit", "certificate-limit", "write", "sync", "close", "link", "cancel-after-sync", "existing-output"} {
		t.Run(name, func(t *testing.T) {
			f := clone(t, base)
			o := archiveOptions(t, id)
			limits := DefaultLimits()
			maxBytes := int64(certcontainer.MaxBytes)
			s := CertificateSelection{OperationIDs: []string{publicOperation, privateOperation}}
			ops := defaultArchiveOps()
			ff := &faultArchiveFile{}
			ops.create = func(path string) (archiveFile, error) {
				file, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				ff.File = file
				return ff, e
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "missing":
				s.OperationIDs = append(s.OperationIDs, strings.Repeat("f", 32))
			case "index-limit":
				o.Limits.IndexBytes = 2048
			case "cipher-limit":
				o.Limits.CiphertextBytes = 400
			case "total-limit":
				limits.TotalBytes = 1
			case "certificate-limit":
				maxBytes = 1
			case "write":
				ff.failWrite = true
			case "sync":
				ff.failSync = true
			case "close":
				ff.failClose = true
			case "link":
				ops.link = func(string, string) error { return errors.New(hidden) }
			case "cancel-after-sync":
				ff.onSync = cancel
			case "existing-output":
				require(t, os.WriteFile(o.OutputPath, []byte("keep"), 0600))
			}
			before := hashes(t, f.dir)
			r := open(t, f, limits)
			result, e := r.writeCertificateArchive(ctx, s, maxBytes, o, ops)
			if e == nil || !reflect.DeepEqual(result, ArchiveResult{}) || strings.Contains(e.Error(), hidden) || strings.Contains(e.Error(), capturePassword) {
				t.Fatal("failure published or leaked")
			}
			files, e := os.ReadDir(filepath.Dir(o.OutputPath))
			require(t, e)
			if name == "existing-output" {
				b, e := os.ReadFile(o.OutputPath)
				require(t, e)
				if string(b) != "keep" || len(files) != 1 {
					t.Fatal("existing output replaced")
				}
			} else if len(files) != 0 {
				t.Fatal("failed output remained")
			}
			require(t, r.Close())
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("failure changed source")
			}
		})
	}
}
