package blob

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/secret"
)

// legacyWorkFactor is what every version before WriteWorkFactor wrote. It is a
// fact about blobs already on disk, so the tests state it as a number: a reader
// whose ceiling is moved away from it, in either direction, must fail them.
const legacyWorkFactor = 18

func headerFactor(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	factor, err := WorkFactor(f)
	if err != nil {
		t.Fatal(err)
	}
	return factor
}

// A blob written before the work factor was lowered stays readable, a blob
// written now carries the low factor, and rotation rewrites an old blob at it.
func TestBlobWorkFactorCompatibility(t *testing.T) {
	s, _, owner, _ := ownedFixture(t)
	legacy := *s
	old := *s.rcpt
	legacy.rcpt = &old
	legacy.rcpt.SetWorkFactor(legacyWorkFactor)
	oldID, newID := strings.Repeat("c", 32), strings.Repeat("d", 32)
	plain := bytes.Repeat([]byte("synthetic binary backup\x00"), 4000)
	if _, err := legacy.Put(oldID, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(newID, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	if got := headerFactor(t, s.path(oldID)); got != legacyWorkFactor {
		t.Fatalf("legacy fixture has factor %d", got)
	}
	if got := headerFactor(t, s.path(newID)); got != WriteWorkFactor {
		t.Fatalf("a new blob has factor %d, want %d", got, WriteWorkFactor)
	}
	for _, id := range []string{oldID, newID} {
		var out bytes.Buffer
		if err := s.Get(id, &out); err != nil || !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("blob %s does not read back: %v", id[:1], err)
		}
	}
	// A blob still being written beside a running service is not a blob yet.
	if err := os.WriteFile(s.path(newID)+".tmp", []byte("half a header"), 0600); err != nil {
		t.Fatal(err)
	}
	counts, err := WorkFactors(context.Background(), s.dir)
	// ownedFixture stores one blob of its own.
	if err != nil || counts[legacyWorkFactor] != 1 || counts[WriteWorkFactor] != 2 || len(counts) != 2 {
		t.Fatalf("census %v: %v", counts, err)
	}

	box, err := secret.New(bytes.Repeat([]byte{0x92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewOwned(s.dir, box, owner.BlobWork)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ReencryptTo(oldID, rotated); err != nil {
		t.Fatal(err)
	}
	if got := headerFactor(t, s.path(oldID)); got != WriteWorkFactor {
		t.Fatalf("rotation left factor %d", got)
	}
	var out bytes.Buffer
	if err = rotated.Get(oldID, &out); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Fatal("rotated blob does not read back", err)
	}
}

func TestWorkFactorHeader(t *testing.T) {
	for _, header := range []string{
		"", "age-encryption.org/v1\n", "age-encryption.org/v1\n-> X25519 abc\nbody\n", "age-encryption.org/v1\n-> scrypt salt 0\nbody\n",
		"age-encryption.org/v1\n-> scrypt salt 31\nbody\n", "age-encryption.org/v1\n-> scrypt salt ten\nbody\n", "age-encryption.org/v2\n-> scrypt salt 10\nbody\n",
		"age-encryption.org/v1\n-> scrypt salt 10 extra\nbody\n",
	} {
		if factor, err := WorkFactor(strings.NewReader(header)); err == nil {
			t.Fatalf("%q accepted as factor %d", header, factor)
		}
	}
	if factor, err := WorkFactor(strings.NewReader("age-encryption.org/v1\n-> scrypt c2FsdA 18\nbody\n")); err != nil || factor != 18 {
		t.Fatal(factor, err)
	}
	dir := t.TempDir()
	if counts, err := WorkFactors(context.Background(), filepath.Join(dir, "absent")); err != nil || len(counts) != 0 {
		t.Fatal("an absent directory is not empty", counts, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "damaged.age"), []byte("not a blob"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WorkFactors(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "damaged.age") {
		t.Fatal("a damaged blob was counted or not named", err)
	}
	// A header no reader here would unlock is refused by name, not counted.
	beyond := t.TempDir()
	if err := os.WriteFile(filepath.Join(beyond, "beyond.age"), []byte("age-encryption.org/v1\n-> scrypt c2FsdA 19\nbody\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WorkFactors(context.Background(), beyond); err == nil || !strings.Contains(err.Error(), "beyond.age") {
		t.Fatal("a blob above the reader's ceiling was counted or not named", err)
	}
}

func TestDerivationCost(t *testing.T) {
	cheap, err := DerivationCost(context.Background(), WriteWorkFactor, nil)
	if err != nil || cheap <= 0 {
		t.Fatal(cheap, err)
	}
	_, _, owner, _ := ownedFixture(t)
	dear, err := DerivationCost(context.Background(), MaxWorkFactor, owner.BlobWork)
	if err != nil || dear < 8*cheap {
		t.Fatalf("factor %d took %v against %v at factor %d: %v", MaxWorkFactor, dear, cheap, WriteWorkFactor, err)
	}
	if _, err = DerivationCost(context.Background(), MaxWorkFactor+1, nil); err == nil {
		t.Fatal("an unreadable work factor was timed")
	}
	// The probe waits its turn: it does not derive while another holds the permit.
	guard, err := owner.BlobWork(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err = DerivationCost(ctx, MaxWorkFactor, owner.BlobWork); err == nil {
		t.Fatal("the probe ran without admission")
	}
	if err = guard.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = DerivationCost(context.Background(), MaxWorkFactor, owner.BlobWork); err != nil {
		t.Fatal("the probe did not run once the permit was free", err)
	}
}
