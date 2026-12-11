package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
)

func runInstanceCLIContext(ctx context.Context, args ...string) (string, error) {
	cmd := rootCmd()
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	cmd.SetArgs(args)
	if err := cmd.ExecuteContext(ctx); err != nil {
		return err.Error(), err
	}
	return output.String(), nil
}

func runInstanceCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return runInstanceCLIContext(t.Context(), args...)
}

// The report is arithmetic over a census and a cost per unlock: each class costs
// its count times one unlock, a step costs their sum, and it fits when that
// leaves at least half of the deadline.
func TestEstimateRecoveryArithmetic(t *testing.T) {
	cost := func(factor int) (time.Duration, error) {
		return map[int]time.Duration{10: 2 * time.Millisecond, 18: 500 * time.Millisecond}[factor], nil
	}
	counts := map[int]int64{18: 3, 10: 2000}
	// 2000 x 2 ms + 3 x 500 ms = 5.5 s of unlocking per step.
	got, err := estimateRecovery(counts, 11*time.Second, cost)
	if err != nil || got.Blobs != 2003 || len(got.ByWorkFactor) != 2 || got.StepSeconds != 5.5 || !got.Fits {
		t.Fatalf("at exactly half the deadline: %+v %v", got, err)
	}
	cheap, dear := got.ByWorkFactor[0], got.ByWorkFactor[1]
	if cheap != (recoveryEstimateClass{WorkFactor: 10, Blobs: 2000, SecondsEach: 0.002, Seconds: 4}) || dear != (recoveryEstimateClass{WorkFactor: 18, Blobs: 3, SecondsEach: 0.5, Seconds: 1.5}) {
		t.Fatalf("classes: %+v", got.ByWorkFactor)
	}
	if tight, err := estimateRecovery(counts, 10999*time.Millisecond, cost); err != nil || tight.Fits {
		t.Fatalf("unlocking takes more than half of the deadline and fits: %+v %v", tight, err)
	}
	if empty, err := estimateRecovery(nil, time.Hour, cost); err != nil || empty.Blobs != 0 || empty.ByWorkFactor == nil || len(empty.ByWorkFactor) != 0 || !empty.Fits || empty.DeadlineSeconds != 3600 {
		t.Fatalf("no blobs: %+v %v", empty, err)
	}
	failed := errors.New("no admission")
	if _, err := estimateRecovery(counts, time.Hour, func(int) (time.Duration, error) { return 0, failed }); !errors.Is(err, failed) {
		t.Fatal("a probe that could not run produced an estimate", err)
	}
}

// The estimate reports on an installation beside its running owner: it counts
// both blob trees by the cost in each header, waits its turn for the expensive
// probe, opens no database and writes nothing an installation stores.
func TestInstanceRecoveryEstimate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", dir)
	estimate := func(args ...string) recoveryEstimate {
		t.Helper()
		output, err := runInstanceCLI(t, append([]string{"instance", "recovery", "estimate"}, args...)...)
		if err != nil {
			t.Fatal(output)
		}
		var result recoveryEstimate
		if err = json.Unmarshal([]byte(output), &result); err != nil {
			t.Fatal(err, output)
		}
		return result
	}
	// It does not create an installation where none exists, and says where it looked.
	if output, err := runInstanceCLI(t, "instance", "recovery", "estimate"); err == nil || !strings.Contains(output, dir) {
		t.Fatal("an absent installation was estimated or the directory is not named", output)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("the estimate created state", entries, err)
	}
	// The store stays open below, as the running service holds it.
	_, st, _, err := open("")
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			st.Close()
		}
	}()
	if empty := estimate(); empty.Blobs != 0 || !empty.Fits {
		t.Fatalf("an installation without blobs: %+v", empty)
	}

	box, err := secret.LoadOrCreate(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tree := range []string{"blobs", filepath.Join("recovery", "blobs")} {
		store, e := blob.New(filepath.Join(dir, tree), box)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = store.Put(strings.Repeat("a", 32), strings.NewReader("synthetic")); e != nil {
			t.Fatal(e)
		}
	}
	// A blob as every version before the lower work factor wrote it. Only its
	// header is read, so the passphrase does not matter.
	legacy, err := age.NewScryptRecipient("synthetic")
	if err != nil {
		t.Fatal(err)
	}
	legacy.SetWorkFactor(18)
	var sealed bytes.Buffer
	w, err := age.Encrypt(&sealed, legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(w, "synthetic"); err != nil || w.Close() != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(dir, "blobs", "aa", strings.Repeat("b", 32)+".age")
	if err = os.WriteFile(legacyPath, sealed.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}

	got := estimate()
	if got.Blobs != 3 || len(got.ByWorkFactor) != 2 || !got.Fits {
		t.Fatalf("unexpected estimate: %+v", got)
	}
	cheap, dear := got.ByWorkFactor[0], got.ByWorkFactor[1]
	if cheap.WorkFactor != blob.WriteWorkFactor || cheap.Blobs != 2 || dear.WorkFactor != 18 || dear.Blobs != 1 {
		t.Fatalf("unexpected classes: %+v", got.ByWorkFactor)
	}
	if dear.SecondsEach < 8*cheap.SecondsEach || cheap.Seconds != cheap.SecondsEach*2 || got.StepSeconds != cheap.Seconds+dear.Seconds {
		t.Fatalf("unexpected timing: %+v", got)
	}
	// One legacy unlock cannot leave half of a millisecond for the data.
	if tight := estimate("--deadline", "1ms"); tight.Fits || tight.DeadlineSeconds != 0.001 {
		t.Fatalf("a deadline shorter than one unlock fits: %+v", tight)
	}
	for deadline, accepted := range map[string]bool{"24h": true, "24h1s": false, "25h": false, "0s": false} {
		output, err := runInstanceCLI(t, "instance", "recovery", "estimate", "--deadline", deadline)
		if accepted != (err == nil) || !accepted && !strings.Contains(output, "at most 24h") {
			t.Fatalf("deadline %s: %v %s", deadline, err, output)
		}
	}

	// While the service derives a key the probe waits; it does not derive beside it.
	permit, err := st.BlobWork(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	waiting, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	output, err := runInstanceCLIContext(waiting, "instance", "recovery", "estimate")
	cancel()
	if err == nil {
		t.Fatal("the estimate probed while blob work was admitted elsewhere", output)
	}
	if err = permit.Close(); err != nil {
		t.Fatal(err)
	}

	// With a database that is not one, the estimate still works and leaves every
	// stored file as it was: it never opens it.
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	garbage := []byte("not a database")
	if err = os.WriteFile(filepath.Join(dir, "gonetik.db"), garbage, 0600); err != nil {
		t.Fatal(err)
	}
	before := storedFiles(t, dir)
	if again := estimate(); again.Blobs != 3 {
		t.Fatalf("without a readable database: %+v", again)
	}
	if after := storedFiles(t, dir); !equalFiles(before, after) {
		t.Fatalf("the estimate changed stored files:\n%v\n%v", before, after)
	}
}

// storedFiles maps every file an installation stores to its content. The
// coordination lock files are the service's own bookkeeping and may appear.
func storedFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(d.Name(), ".lock") {
			return err
		}
		raw, e := os.ReadFile(path)
		files[path] = string(raw)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func equalFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for path, content := range a {
		if other, ok := b[path]; !ok || other != content {
			return false
		}
	}
	return true
}

// The steps that unlock every backup take a deadline of up to a day when it is
// given on purpose, and not a second more.
func TestInstanceRecoveryDeadlineCanBeRaised(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for _, step := range [][]string{{"validate"}, {"publish", "--confirm"}, {"activate", "--confirm", "--source-fenced"}} {
		args := append([]string{"instance", "recovery"}, step...)
		args = append(args, "--operation-dir", missing, "--identity-file", missing, "--kit", missing, "--deadline")
		for _, refused := range []string{"24h1s", "25h"} {
			if output, err := runInstanceCLI(t, append(args, refused)...); err == nil || !strings.Contains(output, "at most 24h") {
				t.Fatalf("%s accepted %s: %s", step[0], refused, output)
			}
		}
		// With an accepted deadline the command goes on to its inputs and fails there.
		for _, accepted := range []string{"2h", "24h"} {
			if output, err := runInstanceCLI(t, append(args, accepted)...); err == nil || strings.Contains(output, "deadline") {
				t.Fatalf("%s did not accept %s: %s", step[0], accepted, output)
			}
		}
	}
}

// A step stopped by its deadline says so instead of reporting whatever read it
// interrupted; any other failure is passed on unchanged.
func TestInstallationDeadlineError(t *testing.T) {
	cause := errors.New("device 1 binary artifact 2: blob decryption or byte limit failed")
	expired, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-expired.Done()
	err := installationDeadlineError(expired, 2*time.Hour, cause)
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "--deadline of 2h0m0s") || !strings.Contains(err.Error(), "at most 24h") {
		t.Fatal("an expired deadline is not named", err)
	}
	if got := installationDeadlineError(context.Background(), time.Hour, cause); got != cause {
		t.Fatal("a failure within the deadline was rewritten", got)
	}
	interrupted, stop := context.WithCancel(context.Background())
	stop()
	if got := installationDeadlineError(interrupted, time.Hour, cause); got != cause {
		t.Fatal("an interrupt was reported as an expired deadline", got)
	}
	if installationDeadlineError(expired, time.Hour, nil) != nil {
		t.Fatal("success after the deadline became an error")
	}
}
