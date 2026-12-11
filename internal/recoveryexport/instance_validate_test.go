package recoveryexport

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"filippo.io/age"
)

func instanceFixture(t *testing.T) (InstanceManifest, map[string][]byte, ed25519.PrivateKey, *age.X25519Identity) {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	require(t, err)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	payload := map[string][]byte{"deployment/config.json": []byte(`{"synthetic":true}`), "software/gonetik": []byte("synthetic executable"), "state/database": []byte("synthetic database"), "state/master-key": bytes.Repeat([]byte{9}, 32)}
	m := InstanceManifest{Format: "gonetik-instance", Version: 1, SnapshotID: strings.Repeat("a", 32), ServiceNamespace: strings.Repeat("b", 32), CaptureStarted: "2026-11-08T00:00:00Z", CaptureFinished: "2026-11-08T00:00:01Z", SchemaVersion: "0041_instance_signing_key", Producer: InstanceProducer{Version: "fixture", Commit: strings.Repeat("c", 40), OS: "linux", Arch: "amd64", Executable: "software/gonetik"}, Roots: []InstanceRoot{{"deployment", "/etc/gonetik"}, {"software", "/usr/local/bin"}, {"state", "/var/lib/gonetik"}}, Dependencies: []string{}, Absences: []string{}}
	instanceFixtureFiles(&m, payload)
	return m, payload, key, identity
}

func instanceFixtureFiles(m *InstanceManifest, payload map[string][]byte) {
	m.Files = nil
	for path, content := range payload {
		sum := sha256.Sum256(content)
		m.Files = append(m.Files, InstanceFile{path, int64(len(content)), hex.EncodeToString(sum[:])})
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	sum := sha256.Sum256(payload[m.Producer.Executable])
	m.Producer.SHA256 = hex.EncodeToString(sum[:])
}

func instancePlain(t *testing.T, raw []byte, files []InstanceFile, payload map[string][]byte, key ed25519.PrivateKey) []byte {
	t.Helper()
	members := map[string][]byte{"manifest.json": raw, "manifest.sig": ed25519.Sign(key, append([]byte(InstanceSignatureDomain), raw...))}
	order := []string{"manifest.json", "manifest.sig"}
	for index, file := range files {
		name := fmt.Sprintf("payload/%06d", index)
		members[name] = payload[file.Path]
		order = append(order, name)
	}
	return testTar(t, members, order)
}

func TestInstanceArchiveValidAndBounded(t *testing.T) {
	m, payload, key, identity := instanceFixture(t)
	longPath := "state/blobs/" + strings.Repeat("segment/", 100) + "file"
	payload[longPath] = []byte("long logical name with short physical tar member")
	instanceFixtureFiles(&m, payload)
	raw, err := json.Marshal(m)
	require(t, err)
	cipher := encryptValidation(t, instancePlain(t, raw, m.Files, payload, key), identity)
	limits := DefaultInstanceValidationLimits()
	limits.CiphertextBytes = int64(len(cipher))
	result, err := ValidateInstanceArchive(context.Background(), bytes.NewReader(cipher), identity, key.Public().(ed25519.PublicKey), limits)
	require(t, err)
	sum := sha256.Sum256(cipher)
	if result.Files != len(payload) || result.SnapshotID != m.SnapshotID || result.CiphertextBytes != int64(len(cipher)) || result.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("incorrect safe summary", result)
	}
	// How old the state is comes from the signed manifest, not from the storage.
	if result.CaptureStarted != "2026-11-08T00:00:00Z" || result.CaptureFinished != "2026-11-08T00:00:01Z" || result.SchemaVersion != m.SchemaVersion || m.SchemaVersion == "" {
		t.Fatal("capture times or schema version not reported", result)
	}
	encoded, err := json.Marshal(result)
	require(t, err)
	if bytes.Contains(encoded, []byte("synthetic")) || bytes.Contains(encoded, []byte("master-key")) {
		t.Fatal("payload metadata exposed")
	}
	indented, err := json.MarshalIndent(m, "", "  ")
	require(t, err)
	otherEncoding := encryptValidation(t, instancePlain(t, indented, m.Files, payload, key), identity)
	if _, err = ValidateInstanceArchive(context.Background(), bytes.NewReader(otherEncoding), identity, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); err != nil {
		t.Fatal("signature must cover exact bytes while JSON whitespace stays valid", err)
	}
	for _, change := range []func(*InstanceValidationLimits){func(l *InstanceValidationLimits) { l.CiphertextBytes-- }, func(l *InstanceValidationLimits) { l.ManifestBytes = 1 }, func(l *InstanceValidationLimits) { l.PayloadBytes = 1 }, func(l *InstanceValidationLimits) { l.Files = 4 }, func(l *InstanceValidationLimits) { l.PayloadBytes = 9 << 30 }, func(l *InstanceValidationLimits) { l.Files = 0 }} {
		lowered := limits
		change(&lowered)
		if got, err := ValidateInstanceArchive(context.Background(), bytes.NewReader(cipher), identity, key.Public().(ed25519.PublicKey), lowered); err == nil || got != (InstanceValidationResult{}) {
			t.Fatal("budget violation accepted")
		}
	}
}

func TestInstanceArchiveRejectsManifestAmbiguity(t *testing.T) {
	cases := map[string]func(*InstanceManifest){
		"version":                        func(m *InstanceManifest) { m.Version = 2 },
		"format":                         func(m *InstanceManifest) { m.Format = "portable" },
		"missing roots":                  func(m *InstanceManifest) { m.Roots = nil },
		"missing dependency declaration": func(m *InstanceManifest) { m.Dependencies = nil },
		"wrong executable hash":          func(m *InstanceManifest) { m.Producer.SHA256 = strings.Repeat("0", 64) },
		"missing file":                   func(m *InstanceManifest) { m.Files = m.Files[:3] },
		"invalid capture interval":       func(m *InstanceManifest) { m.CaptureFinished = "2020-01-01T00:00:00Z" },
		"schema":                         func(m *InstanceManifest) { m.SchemaVersion = "unknown" },
		"absence collision":              func(m *InstanceManifest) { m.Absences = []string{"state"} },
		"noncanonical hash":              func(m *InstanceManifest) { m.Files[0].SHA256 = strings.Repeat("A", 64) },
		"negative size":                  func(m *InstanceManifest) { m.Files[0].Size = -1 },
		"master key size":                func(m *InstanceManifest) { m.Files[3].Size = 31 },
		"order":                          func(m *InstanceManifest) { m.Files[0], m.Files[1] = m.Files[1], m.Files[0] },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			m, payload, key, identity := instanceFixture(t)
			change(&m)
			raw, err := json.Marshal(m)
			require(t, err)
			cipher := encryptValidation(t, instancePlain(t, raw, m.Files, payload, key), identity)
			if _, err = ValidateInstanceArchive(context.Background(), bytes.NewReader(cipher), identity, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); err == nil {
				t.Fatal("invalid manifest accepted")
			}
		})
	}
	m, payload, key, identity := instanceFixture(t)
	raw, err := json.Marshal(m)
	require(t, err)
	for name, invalid := range map[string][]byte{
		"duplicate":     append([]byte(`{"version":1,`), raw[1:]...),
		"unknown":       append([]byte(`{"secret":"hidden",`), raw[1:]...),
		"case alias":    bytes.Replace(raw, []byte(`"version"`), []byte(`"VERSION"`), 1),
		"missing size":  bytes.Replace(raw, []byte(`"size_bytes":18,`), nil, 1),
		"trailing JSON": append(append([]byte{}, raw...), []byte(` {}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(invalid, raw) {
				t.Fatal("fixture mutation did not change input")
			}
			cipher := encryptValidation(t, instancePlain(t, invalid, m.Files, payload, key), identity)
			if _, err = ValidateInstanceArchive(context.Background(), bytes.NewReader(cipher), identity, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); err == nil {
				t.Fatal("ambiguous JSON accepted")
			}
		})
	}
}

func TestInstanceArchiveLogicalPathConflicts(t *testing.T) {
	for _, paths := range [][]string{
		{"../escape"}, {"state/../escape"}, {"state/CON"}, {"state/a."}, {"state/a "}, {"state/a\\b"}, {"state/C:file"}, {"state//file"}, {"state/é"}, {"state/" + strings.Repeat("x", 256)},
		{"state/Data", "state/data"}, {"state/a", "state/a/child"}, {"state/external-copies/archive"}, {"state/External-Copies/archive"},
	} {
		t.Run(strings.Join(paths, "+"), func(t *testing.T) {
			m, payload, key, identity := instanceFixture(t)
			for _, name := range paths {
				payload[name] = []byte("optional fixture")
			}
			instanceFixtureFiles(&m, payload)
			raw, err := json.Marshal(m)
			require(t, err)
			cipher := encryptValidation(t, instancePlain(t, raw, m.Files, payload, key), identity)
			if _, err = ValidateInstanceArchive(context.Background(), bytes.NewReader(cipher), identity, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); err == nil {
				t.Fatal("unsafe logical inventory accepted")
			}
		})
	}
}

type instanceReaderFunc func([]byte) (int, error)

func (f instanceReaderFunc) Read(p []byte) (int, error) { return f(p) }

func TestInstanceArchiveCancellationAndSafeErrors(t *testing.T) {
	m, payload, key, identity := instanceFixture(t)
	raw, err := json.Marshal(m)
	require(t, err)
	cipher := encryptValidation(t, instancePlain(t, raw, m.Files, payload, key), identity)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	input := bytes.NewReader(cipher)
	reader := instanceReaderFunc(func(p []byte) (int, error) { n, err := input.Read(p[:min(len(p), 20)]); cancel(); return n, err })
	if _, err = ValidateInstanceArchive(ctx, reader, identity, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); !errors.Is(err, context.Canceled) {
		t.Fatal("mid-read cancellation lost", err)
	}
	leak := instanceReaderFunc(func([]byte) (int, error) { return 0, errors.New("sensitive fixture input failure") })
	if result, err := ValidateInstanceArchive(context.Background(), leak, identity, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); err == nil || strings.Contains(err.Error(), "sensitive") || result != (InstanceValidationResult{}) {
		t.Fatal("unsafe parser error")
	}
	tooMany := []byte("[" + strings.Repeat("0,", 1_000_000) + "0]")
	if instanceJSONBudget(context.Background(), tooMany) {
		t.Fatal("JSON token budget exceeded")
	}
}

func TestInstanceArchiveRejectsCorruptStreams(t *testing.T) {
	m, payload, key, identity := instanceFixture(t)
	raw, err := json.Marshal(m)
	require(t, err)
	plain := instancePlain(t, raw, m.Files, payload, key)
	cipher := encryptValidation(t, plain, identity)
	badHash := append([]byte{}, plain...)
	at := bytes.Index(badHash, []byte("synthetic executable"))
	if at < 0 {
		t.Fatal("payload missing")
	}
	badHash[at] ^= 1
	padding := append([]byte{}, plain...)
	padding[512+len(raw)] = 1
	for name, input := range map[string][]byte{
		"hash":                 encryptValidation(t, badHash, identity),
		"padding":              encryptValidation(t, padding, identity),
		"missing tar end":      encryptValidation(t, plain[:len(plain)-512], identity),
		"appended tar":         encryptValidation(t, append(append([]byte{}, plain...), plain...), identity),
		"extra plaintext":      encryptValidation(t, append(append([]byte{}, plain...), 0), identity),
		"truncated ciphertext": cipher[:len(cipher)-1],
		"appended ciphertext":  append(append([]byte{}, cipher...), cipher...),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := ValidateInstanceArchive(context.Background(), bytes.NewReader(input), identity, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); err == nil || got != (InstanceValidationResult{}) {
				t.Fatal("corruption accepted")
			}
		})
	}
	other, err := age.GenerateX25519Identity()
	require(t, err)
	if _, err = ValidateInstanceArchive(context.Background(), bytes.NewReader(cipher), other, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); err == nil {
		t.Fatal("wrong identity accepted")
	}
	wrong := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)).Public().(ed25519.PublicKey)
	if _, err = ValidateInstanceArchive(context.Background(), bytes.NewReader(cipher), identity, wrong, DefaultInstanceValidationLimits()); err == nil {
		t.Fatal("wrong signer accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = ValidateInstanceArchive(ctx, bytes.NewReader(cipher), identity, key.Public().(ed25519.PublicKey), DefaultInstanceValidationLimits()); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	for _, header := range []*tar.Header{{Name: "payload/000000", Typeflag: tar.TypeSymlink, Linkname: "escape", Mode: 0600, Format: tar.FormatUSTAR}, {Name: "payload/000000", Typeflag: tar.TypeReg, Mode: 0600, Format: tar.FormatGNU}, {Name: "payload/000001", Typeflag: tar.TypeReg, Mode: 0600, Format: tar.FormatUSTAR}} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		require(t, w.WriteHeader(header))
		require(t, w.Close())
		if _, err := instanceHeader(bytes.NewReader(b.Bytes()), "payload/000000", 0); err == nil {
			t.Fatal("unsupported header accepted")
		}
	}
}

func TestInstanceSigningPublicDocument(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	raw := []byte(fmt.Sprintf(`{"format":"gonetik-instance-signing-key","version":1,"algorithm":"Ed25519","public_key":%q}`, base64.StdEncoding.EncodeToString(key)))
	got, err := ParseInstanceSigningPublicKey(raw)
	require(t, err)
	if !bytes.Equal(got, key) {
		t.Fatal("wrong public key")
	}
	for _, bad := range [][]byte{append([]byte(`{"version":1,`), raw[1:]...), bytes.Replace(raw, []byte("Ed25519"), []byte("RSA"), 1), append(raw, []byte(` {}`)...), bytes.Repeat([]byte(" "), 4097)} {
		if _, err := ParseInstanceSigningPublicKey(bad); err == nil {
			t.Fatal("invalid public document accepted")
		}
	}
	if instanceJSONBudget(context.Background(), []byte(strings.Repeat("[", 33)+strings.Repeat("]", 33))) {
		t.Fatal("unbounded JSON depth accepted")
	}
}
