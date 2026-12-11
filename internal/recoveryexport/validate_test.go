package recoveryexport

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func validationFixture(t *testing.T) ([]byte, *age.X25519Identity, map[string][]byte, []string) {
	t.Helper()
	f := seed(t)
	r := open(t, f, DefaultLimits())
	id := archiveIdentity(t)
	o := archiveOptions(t, id)
	_, err := r.WriteArchive(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{Plain, Sensitive, Binary}}, o)
	require(t, err)
	require(t, r.Close())
	members, order := unpackArchive(t, o.OutputPath, id)
	cipher, err := os.ReadFile(o.OutputPath)
	require(t, err)
	// This is an isolated test fixture owned by this test, not a service tree.
	require(t, os.RemoveAll(f.dir))
	return cipher, id, members, order
}

func testTar(t *testing.T, members map[string][]byte, order []string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, name := range order {
		require(t, writeTarMember(w, name, members[name]))
	}
	require(t, w.Close())
	return b.Bytes()
}

func encryptValidation(t *testing.T, plain []byte, id *age.X25519Identity) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := age.Encrypt(&b, id.Recipient())
	require(t, err)
	_, err = w.Write(plain)
	require(t, err)
	require(t, w.Close())
	return b.Bytes()
}

func TestValidateArchiveSourceFree(t *testing.T) {
	cipher, id, _, _ := validationFixture(t)
	r, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, DefaultValidationLimits())
	require(t, err)
	h := sha256.Sum256(cipher)
	if r.Devices != 1 || r.Artifacts != 3 || r.CiphertextBytes != int64(len(cipher)) || r.SHA256 != hex.EncodeToString(h[:]) {
		t.Fatal("wrong safe summary", r)
	}
}

func TestValidateArchivePlainAndBinarySelections(t *testing.T) {
	for _, kind := range []Kind{Plain, Sensitive, Binary} {
		t.Run(string(kind), func(t *testing.T) {
			f := seed(t)
			r := open(t, f, DefaultLimits())
			id := archiveIdentity(t)
			o := archiveOptions(t, id)
			_, err := r.WriteArchive(context.Background(), Selection{DeviceIDs: []int64{1}, Kinds: []Kind{kind}}, o)
			require(t, err)
			require(t, r.Close())
			require(t, os.RemoveAll(f.dir))
			cipher, err := os.ReadFile(o.OutputPath)
			require(t, err)
			result, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, DefaultValidationLimits())
			require(t, err)
			if result.Devices != 1 || result.Artifacts != 1 {
				t.Fatal("selection counts", result)
			}
		})
	}
}

func TestValidateArchiveRejects(t *testing.T) {
	cipher, id, members, order := validationFixture(t)
	mutateIndex := func(name string, fn func(map[string]any)) []byte {
		copyMembers := map[string][]byte{}
		for k, v := range members {
			copyMembers[k] = v
		}
		var data map[string]any
		require(t, json.Unmarshal(copyMembers[name], &data))
		fn(data)
		copyMembers[name], _ = json.Marshal(data)
		return encryptValidation(t, testTar(t, copyMembers, order), id)
	}
	cases := map[string][]byte{
		"truncated final tag":  cipher[:len(cipher)-1],
		"ciphertext suffix":    append(append([]byte{}, cipher...), 0),
		"v2":                   mutateIndex("manifest.json", func(m map[string]any) { m["version"] = 2 }),
		"unknown field":        mutateIndex("manifest.json", func(m map[string]any) { m["secret"] = hidden }),
		"null version":         mutateIndex("manifest.json", func(m map[string]any) { m["version"] = nil }),
		"missing selection":    mutateIndex("manifest.json", func(m map[string]any) { delete(m, "selection") }),
		"wrong digest":         mutateIndex("manifest.json", func(m map[string]any) { m["artifacts"].([]any)[0].(map[string]any)["sha256"] = strings.Repeat("0", 64) }),
		"wrong size":           mutateIndex("manifest.json", func(m map[string]any) { m["artifacts"].([]any)[0].(map[string]any)["size_bytes"] = 999 }),
		"unknown device":       mutateIndex("manifest.json", func(m map[string]any) { m["artifacts"].([]any)[0].(map[string]any)["device_id"] = 99 }),
		"wrong secret binding": mutateIndex("passwords.json", func(m map[string]any) { m["backups"].([]any)[0].(map[string]any)["device_id"] = 99 }),
		"empty password":       mutateIndex("passwords.json", func(m map[string]any) { m["backups"].([]any)[0].(map[string]any)["password"] = "" }),
		"duplicate stream":     mutateIndex("manifest.json", func(m map[string]any) { a := m["artifacts"].([]any); a[1] = a[0] }),
		"bad timestamp":        mutateIndex("manifest.json", func(m map[string]any) { m["created_at"] = "not-a-time" }),
	}
	plain := testTar(t, members, order)
	cases["nonzero trailer"] = encryptValidation(t, append(append([]byte{}, plain...), 1), id)
	cases["second tar"] = encryptValidation(t, append(append([]byte{}, plain...), plain...), id)
	cases["excess padding"] = encryptValidation(t, append(append([]byte{}, plain...), make([]byte, 1025)...), id)
	cases["missing end blocks"] = encryptValidation(t, plain[:len(plain)-1024], id)
	cases["duplicate member"] = encryptValidation(t, testTar(t, members, append(append([]string{}, order...), order[0])), id)
	cases["missing payload"] = encryptValidation(t, testTar(t, members, order[1:]), id)
	cases["missing password"] = encryptValidation(t, testTar(t, members, order[:len(order)-1]), id)
	for name, raw := range map[string][]byte{
		"duplicate JSON": append([]byte(`{"version":1,`), members["manifest.json"][1:]...),
		"invalid UTF8":   append([]byte{0xff}, members["manifest.json"]...),
		"deep JSON":      []byte(strings.Repeat("[", 40) + strings.Repeat("]", 40)),
	} {
		copyMembers := map[string][]byte{}
		for k, v := range members {
			copyMembers[k] = v
		}
		copyMembers["manifest.json"] = raw
		cases[name] = encryptValidation(t, testTar(t, copyMembers, order), id)
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := ValidateArchive(context.Background(), bytes.NewReader(data), id, DefaultValidationLimits())
			if err == nil || r != (ValidationResult{}) || strings.Contains(err.Error(), hidden) {
				t.Fatalf("invalid archive accepted or leaked: result=%+v err=%v", r, err)
			}
		})
	}
	wrong := archiveIdentity(t)
	if _, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), wrong, DefaultValidationLimits()); err == nil {
		t.Fatal("wrong identity accepted")
	}
}

func TestValidateArchiveTarSafety(t *testing.T) {
	_, id, _, _ := validationFixture(t)
	for _, h := range []*tar.Header{
		{Name: "../escape", Typeflag: tar.TypeReg},
		{Name: "/absolute", Typeflag: tar.TypeReg},
		{Name: "devices/01/plain-1.rsc", Typeflag: tar.TypeReg},
		{Name: "devices/1/plain-1.rsc", Typeflag: tar.TypeSymlink, Linkname: "target"},
		{Name: "devices/1/plain-1.rsc", Typeflag: tar.TypeLink, Linkname: "target"},
		{Name: "devices/1/plain-1.rsc", Typeflag: tar.TypeFifo},
	} {
		h.Mode = 0600
		h.ModTime = time.Unix(0, 0)
		h.Format = tar.FormatUSTAR
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		require(t, w.WriteHeader(h))
		require(t, w.Close())
		if _, err := ValidateArchive(context.Background(), bytes.NewReader(encryptValidation(t, b.Bytes(), id)), id, DefaultValidationLimits()); err == nil {
			t.Fatal("unsafe member accepted")
		}
	}
}

func TestValidateArchiveLateAuthentication(t *testing.T) {
	_, id, members, order := validationFixture(t)
	// Several complete age chunks must be consumed before the damaged final tag.
	var m validationManifest
	require(t, json.Unmarshal(members["manifest.json"], &m))
	for i := range m.Artifacts {
		a := &m.Artifacts[i]
		if a.Kind != Binary {
			continue
		}
		body := bytes.Repeat([]byte{42}, 192<<10)
		h := sha256.Sum256(body)
		a.SizeBytes, a.SHA256 = int64(len(body)), hex.EncodeToString(h[:])
		members[a.Path] = body
	}
	members["manifest.json"], _ = json.Marshal(m)
	cipher := encryptValidation(t, testTar(t, members, order), id)
	_, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, DefaultValidationLimits())
	require(t, err)
	cipher[len(cipher)-1] ^= 1
	r, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, DefaultValidationLimits())
	if err == nil || r != (ValidationResult{}) {
		t.Fatal("late authentication published a result")
	}
}

func TestValidateArchiveBudgetsAndCancellation(t *testing.T) {
	cipher, id, members, _ := validationFixture(t)
	base := DefaultValidationLimits()
	for name, change := range map[string]func(*ValidationLimits){
		"cipher":  func(l *ValidationLimits) { l.CiphertextBytes = int64(len(cipher) - 1) },
		"index":   func(l *ValidationLimits) { l.IndexBytes = int64(len(members["manifest.json"]) - 1) },
		"text":    func(l *ValidationLimits) { l.TextBytes = 1 },
		"binary":  func(l *ValidationLimits) { l.BinaryBytes = 1 },
		"total":   func(l *ValidationLimits) { l.TotalBytes = 1 },
		"members": func(l *ValidationLimits) { l.Members = 4 },
		"zero":    func(l *ValidationLimits) { l.Members = 0 },
		"raised":  func(l *ValidationLimits) { l.IndexBytes++ },
	} {
		t.Run(name, func(t *testing.T) {
			l := base
			change(&l)
			if _, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, l); err == nil {
				t.Fatal("budget ignored")
			}
		})
	}
	l := base
	l.CiphertextBytes = int64(len(cipher))
	l.IndexBytes = int64(len(members["manifest.json"]))
	l.Members = 5
	_, err := ValidateArchive(context.Background(), bytes.NewReader(cipher), id, l)
	require(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ValidateArchive(ctx, bytes.NewReader(cipher), id, base); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost")
	}
	// An enormous unterminated age header must be stopped before full allocation.
	r := &countedValidationInput{r: io.MultiReader(strings.NewReader("age-encryption.org/v1\n-> X25519 "), io.LimitReader(zeroValidationInput{}, 1<<30))}
	if _, err := ValidateArchive(context.Background(), r, id, base); err == nil || r.n > 65537 {
		t.Fatal("unbounded age header", r.n)
	}
}

type zeroValidationInput struct{}

func (zeroValidationInput) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type countedValidationInput struct {
	r io.Reader
	n int
}

func (r *countedValidationInput) Read(p []byte) (int, error) {
	n, e := r.r.Read(p)
	r.n += n
	return n, e
}
