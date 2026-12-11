package recoveryexport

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

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func preparationTarget(t *testing.T) (*sqlite.Store, *secret.Box, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := sqlite.Open(filepath.Join(dir, "gonetik.db"))
	require(t, err)
	t.Cleanup(func() { s.Close() })
	box, err := secret.New(bytes.Repeat([]byte{0x45}, 32))
	require(t, err)
	return s, box, dir
}

func preparationInput(t *testing.T, data []byte) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "archive.age")
	require(t, os.WriteFile(path, data, 0600))
	file, err := os.Open(path)
	require(t, err)
	t.Cleanup(func() { file.Close() })
	return file
}

func TestPrepareArchiveSourceFree(t *testing.T) {
	for _, kind := range []string{"v1", "public", "private", "mixed", "detached"} {
		t.Run(kind, func(t *testing.T) {
			cipher, identity, members, _ := validationFixture(t)
			if kind != "v1" {
				cipher, identity, members, _, _ = certificateValidationFixture(t, kind)
			}
			s, box, _ := preparationTarget(t)
			result, err := PrepareArchive(context.Background(), s, box, preparationInput(t, cipher), identity, DefaultPreparationOptions())
			require(t, err)
			op, err := s.RecoveryOperation(context.Background(), result.OperationID)
			require(t, err)
			if op.State != "prepared" || op.Revision != 2 {
				t.Fatal("preparation became visible", op)
			}
			visible, err := s.RecoveryCommittedIDs(context.Background(), "", 100)
			require(t, err)
			if len(visible) != 0 {
				t.Fatal("prepared operation visible")
			}
			r, err := s.OpenRecoveryStorage(box)
			require(t, err)
			preview, err := r.PreparedPreview(context.Background(), result.OperationID)
			require(t, err)
			if preview.Operation.PreviewDigest != result.PreviewDigest || len(preview.Catalog.Artifacts) != result.Artifacts {
				t.Fatal("persisted preview differs from preparation")
			}
			require(t, r.Commit(context.Background(), result.OperationID, result.Revision, result.PreviewDigest))
			collection, err := r.Collection(context.Background(), result.OperationID)
			require(t, err)
			if collection.Catalog.Preparation == nil || collection.Catalog.Preparation.EncryptedBytes != result.EncryptedBytes || collection.Catalog.Preparation.CreatedAt == "" {
				t.Fatal("preview lost measurement or provenance")
			}
			for _, a := range collection.Catalog.Artifacts {
				var output bytes.Buffer
				require(t, r.Read(context.Background(), result.OperationID, a.ID, &output, func(password []byte) error {
					if a.Kind == "binary" || (a.Certificate != nil && a.Certificate.Report.HasPrivateKey) {
						if len(password) == 0 {
							t.Fatal("required password absent")
						}
					}
					return nil
				}))
				if !bytes.Equal(output.Bytes(), members[a.Member]) {
					t.Fatal("recovered payload changed")
				}
			}
			devices, err := s.ListDevices(context.Background())
			require(t, err)
			if len(devices) != 0 {
				t.Fatal("preparation changed live inventory")
			}
		})
	}
}

func assertPreparationCleaned(t *testing.T, s *sqlite.Store, result PreparationResult) {
	t.Helper()
	if result.OperationID == "" {
		t.Fatal("no durable operation recorded")
	}
	op, err := s.RecoveryOperation(context.Background(), result.OperationID)
	require(t, err)
	if op.State != "failed" {
		t.Fatal("failed preparation not cleaned", op)
	}
	ctx, release, err := s.AcquireRecovery(context.Background())
	require(t, err)
	defer release()
	files, err := s.RecoveryFiles(ctx, result.OperationID, "", 100)
	require(t, err)
	for _, f := range files {
		if f.State != "removed" {
			t.Fatal("reservation remains", f.State)
		}
	}
	var payloads int
	require(t, filepath.WalkDir(s.RecoveryBlobDir(), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			payloads++
		}
		return nil
	}))
	if payloads != 0 {
		t.Fatal("failed preparation retained payloads")
	}
}

func TestPrepareArchiveSelectionAndLateFailure(t *testing.T) {
	cipher, identity, members, order := validationFixture(t)
	selected := order[0]
	options := DefaultPreparationOptions()
	options.AllMembers = false
	options.Members = []string{selected}
	s, box, _ := preparationTarget(t)
	result, err := PrepareArchive(context.Background(), s, box, preparationInput(t, cipher), identity, options)
	require(t, err)
	if result.Artifacts != 1 || result.Omitted != 2 {
		t.Fatal("selection counts", result)
	}
	// Change an unselected payload without changing its validated manifest.
	copyMembers := map[string][]byte{}
	for k, v := range members {
		copyMembers[k] = append([]byte{}, v...)
	}
	copyMembers[order[1]][0] ^= 1
	bad := encryptValidation(t, testTar(t, copyMembers, order), identity)
	s2, box2, _ := preparationTarget(t)
	failed, err := PrepareArchive(context.Background(), s2, box2, preparationInput(t, bad), identity, options)
	if err == nil {
		t.Fatal("unselected corrupt member accepted")
	}
	assertPreparationCleaned(t, s2, failed)
	// The final index changes only after selected payloads have been staged.
	var manifest map[string]any
	require(t, json.Unmarshal(members["manifest.json"], &manifest))
	manifest["artifacts"].([]any)[0].(map[string]any)["sha256"] = strings.Repeat("0", 64)
	copyMembers[order[1]] = members[order[1]]
	copyMembers["manifest.json"], _ = json.Marshal(manifest)
	bad = encryptValidation(t, testTar(t, copyMembers, order), identity)
	s3, box3, _ := preparationTarget(t)
	failed, err = PrepareArchive(context.Background(), s3, box3, preparationInput(t, bad), identity, options)
	if err == nil {
		t.Fatal("invalid final manifest accepted")
	}
	assertPreparationCleaned(t, s3, failed)
}

func TestPrepareArchiveBudgetCancellationAndAuthentication(t *testing.T) {
	cipher, identity, _, _ := validationFixture(t)
	for _, kind := range []string{"ciphertext budget", "authentication", "cancelled", "deadline"} {
		t.Run(kind, func(t *testing.T) {
			s, box, _ := preparationTarget(t)
			options := DefaultPreparationOptions()
			data := cipher
			ctx := context.Background()
			switch kind {
			case "ciphertext budget":
				options.EncryptedBytes = 1
			case "authentication":
				data = cipher[:len(cipher)-1]
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "deadline":
				options.Deadline = time.Nanosecond
			}
			result, err := PrepareArchive(ctx, s, box, preparationInput(t, data), identity, options)
			if err == nil {
				t.Fatal("failure accepted")
			}
			if kind == "ciphertext budget" && !errors.Is(err, blob.ErrCiphertextBudget) {
				t.Fatal("budget category lost", err)
			}
			if result.OperationID != "" {
				assertPreparationCleaned(t, s, result)
			}
		})
	}
}

func TestPrepareArchiveReconcilesAbandonedStaging(t *testing.T) {
	cipher, identity, _, _ := validationFixture(t)
	s, box, dir := preparationTarget(t)
	r, err := s.OpenRecoveryStorage(box)
	require(t, err)
	ctx, release, err := s.AcquireRecovery(context.Background())
	require(t, err)
	id, err := s.CreateRecoveryOperation(ctx)
	require(t, err)
	_, _, err = r.StageMeasured(ctx, id, 1, strings.NewReader("abandoned"), 9, 4096)
	require(t, err)
	release()
	require(t, s.Close())
	s, err = sqlite.Open(filepath.Join(dir, "gonetik.db"))
	require(t, err)
	defer s.Close()
	result, err := PrepareArchive(context.Background(), s, box, preparationInput(t, cipher), identity, DefaultPreparationOptions())
	require(t, err)
	op, err := s.RecoveryOperation(context.Background(), id)
	require(t, err)
	if op.State != "failed" {
		t.Fatal("orphan not reconciled")
	}
	r, err = s.OpenRecoveryStorage(box)
	require(t, err)
	require(t, r.Commit(context.Background(), result.OperationID, 2, result.PreviewDigest))
	collection, err := r.Collection(context.Background(), result.OperationID)
	require(t, err)
	for _, a := range collection.Catalog.Artifacts {
		require(t, r.Read(context.Background(), result.OperationID, a.ID, io.Discard, nil))
	}
}

type cancelledPreparationFile struct {
	*os.File
	cancel context.CancelFunc
	read   int64
}

func (f *cancelledPreparationFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	f.read += int64(n)
	if f.read > 128<<10 {
		f.cancel()
	}
	return n, err
}

func TestPrepareArchiveLateAuthenticationAndMidstreamCancellation(t *testing.T) {
	for _, kind := range []string{"authentication", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			path, identity, _ := largePreparationArchive(t, 4<<20)
			if kind == "authentication" {
				info, err := os.Stat(path)
				require(t, err)
				require(t, os.Truncate(path, info.Size()-1))
			}
			input, err := os.Open(path)
			require(t, err)
			defer input.Close()
			s, box, _ := preparationTarget(t)
			var result PreparationResult
			if kind == "cancelled" {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				result, err = prepareArchive(ctx, s, box, &cancelledPreparationFile{File: input, cancel: cancel}, identity, DefaultPreparationOptions())
				if !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation category lost", err)
				}
			} else {
				result, err = PrepareArchive(context.Background(), s, box, input, identity, DefaultPreparationOptions())
			}
			if err == nil {
				t.Fatal("late failure accepted")
			}
			assertPreparationCleaned(t, s, result)
			ctx, release, err := s.AcquireRecovery(context.Background())
			require(t, err)
			defer release()
			files, err := s.RecoveryFiles(ctx, result.OperationID, "", 100)
			require(t, err)
			if len(files) != 1 {
				t.Fatal("failure did not exercise provisional payload ownership")
			}
		})
	}
}
