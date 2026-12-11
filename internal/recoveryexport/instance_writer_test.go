package recoveryexport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func instanceWriterFixture(t *testing.T) (InstanceArchiveOptions, *age.X25519Identity, instancePublicationOps) {
	t.Helper()
	m, payload, _, identity := instanceFixture(t)
	database := filepath.Join(t.TempDir(), "gonetik.db")
	st, err := sqlite.Open(database)
	require(t, err)
	box, err := secret.New(payload["state/master-key"])
	require(t, err)
	key, err := st.InitializeInstanceSigningKey(context.Background(), box)
	require(t, err)
	loaded, err := st.InstanceSigningKey(context.Background(), box)
	require(t, err)
	if !bytes.Equal(key, loaded) {
		t.Fatal("persisted signing identity differs")
	}
	clear(loaded)
	require(t, st.Close())
	payload["state/database"], err = os.ReadFile(database)
	require(t, err)
	instanceFixtureFiles(&m, payload)
	stage, output := t.TempDir(), t.TempDir()
	require(t, fsperm.RestrictToOwner(stage))
	require(t, fsperm.RestrictToOwner(output))
	for name, data := range payload {
		path := filepath.Join(stage, filepath.FromSlash(name))
		require(t, os.MkdirAll(filepath.Dir(path), 0700))
		require(t, os.WriteFile(path, data, 0600))
	}
	raw, err := json.Marshal(m)
	require(t, err)
	limits := InstanceValidationLimits{CiphertextBytes: 4 << 20, ManifestBytes: 1 << 20, PayloadBytes: 2 << 20, Files: 100}
	o := InstanceArchiveOptions{StagingDirectory: stage, OutputDirectory: output, Manifest: raw, Signer: key, Recipient: identity.Recipient().String(), Limits: limits, Timeout: time.Minute}
	ops := defaultInstancePublicationOps()
	if runtime.GOOS != "linux" {
		// Exercise format and restart semantics locally. Linux CI separately
		// exercises the public entry point and real storage profile.
		ops.space = func(string, int64) error { return nil }
		ops.syncDir = func(string) error { return nil }
	}
	return o, identity, ops
}

func TestInstanceWriterRoundTripAndRetry(t *testing.T) {
	o, identity, ops := instanceWriterFixture(t)
	result, err := writeInstanceArchive(context.Background(), o, ops)
	require(t, err)
	input, err := os.Open(result.Path)
	require(t, err)
	verified, err := ValidateInstanceArchive(context.Background(), input, identity, o.Signer.Public().(ed25519.PublicKey), o.Limits)
	input.Close()
	require(t, err)
	if verified.SHA256 != result.SHA256 || verified.CiphertextBytes != result.CiphertextBytes || verified.SnapshotID != result.SnapshotID || verified.Files != result.Files {
		t.Fatal("publication receipt differs from verified archive", result, verified)
	}
	// Once publication is committed, retries depend on the durable ciphertext
	// and receipt. They do not regenerate randomized ciphertext from the source.
	require(t, os.RemoveAll(o.StagingDirectory))
	again, err := writeInstanceArchive(context.Background(), o, ops)
	require(t, err)
	if again != result {
		t.Fatal("retry changed publication", result, again)
	}
	entries, err := os.ReadDir(o.OutputDirectory)
	require(t, err)
	if len(entries) != 3 {
		t.Fatal("owned partials survived successful publication", entries)
	}
}

func TestInstanceWriterLinuxEntryPoint(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("production durability profile is Linux")
	}
	o, identity, _ := instanceWriterFixture(t)
	result, err := WriteInstanceArchive(context.Background(), o)
	require(t, err)
	f, err := os.Open(result.Path)
	require(t, err)
	defer f.Close()
	_, err = ValidateInstanceArchive(context.Background(), f, identity, o.Signer.Public().(ed25519.PublicKey), o.Limits)
	require(t, err)
}

func TestInstanceWriterRejectsStagingChanges(t *testing.T) {
	for _, change := range []string{"missing", "extra", "empty-directory", "digest", "mode", "hard-link", "overlap", "limit"} {
		t.Run(change, func(t *testing.T) {
			o, _, ops := instanceWriterFixture(t)
			path := filepath.Join(o.StagingDirectory, "software", "gonetik")
			switch change {
			case "missing":
				require(t, os.Remove(path))
			case "extra":
				require(t, os.WriteFile(filepath.Join(o.StagingDirectory, "unknown"), []byte("unexpected"), 0600))
			case "empty-directory":
				require(t, os.Mkdir(filepath.Join(o.StagingDirectory, "unknown"), 0700))
			case "digest":
				require(t, os.WriteFile(path, bytes.Repeat([]byte{'x'}, len("synthetic executable")), 0600))
			case "mode":
				if runtime.GOOS == "windows" {
					t.Skip("POSIX mode mutation")
				}
				require(t, os.Chmod(path, 0644))
			case "hard-link":
				if runtime.GOOS != "linux" {
					t.Skip("Linux link-count profile")
				}
				require(t, os.Link(path, filepath.Join(t.TempDir(), "alias")))
			case "overlap":
				o.OutputDirectory = o.StagingDirectory
			case "limit":
				o.Limits.CiphertextBytes = 128
			}
			result, err := writeInstanceArchive(context.Background(), o, ops)
			if err == nil || result.Path != "" {
				t.Fatal("invalid source published", result, err)
			}
			if _, err = os.Stat(filepath.Join(o.OutputDirectory, "archive.tar.age")); !os.IsNotExist(err) {
				t.Fatal("invalid source left a final archive", err)
			}
		})
	}
}

func TestInstanceWriterInterruptedPublicationReusesCiphertext(t *testing.T) {
	for _, fault := range []string{"before-final-link", "lost-final-link-reply", "directory-sync"} {
		t.Run(fault, func(t *testing.T) {
			o, _, ops := instanceWriterFixture(t)
			normal := ops
			linked := false
			ops.archive.link = func(old, target string) error {
				if filepath.Base(target) != "archive.tar.age" {
					return os.Link(old, target)
				}
				if fault == "before-final-link" {
					return errors.New("interrupted before final link")
				}
				if err := os.Link(old, target); err != nil {
					return err
				}
				linked = true
				if fault == "lost-final-link-reply" {
					return errors.New("lost final link acknowledgement")
				}
				return nil
			}
			ops.syncDir = func(dir string) error {
				if linked && fault == "directory-sync" {
					return errors.New("directory sync unavailable")
				}
				return normal.syncDir(dir)
			}
			first, err := writeInstanceArchive(context.Background(), o, ops)
			if err == nil || fault == "directory-sync" && first.Path == "" {
				t.Fatal("publication uncertainty hidden", first, err)
			}
			receiptBefore, err := os.ReadFile(filepath.Join(o.OutputDirectory, "receipt.json"))
			require(t, err)
			result, err := writeInstanceArchive(context.Background(), o, normal)
			require(t, err)
			receiptAfter, err := os.ReadFile(filepath.Join(o.OutputDirectory, "receipt.json"))
			require(t, err)
			if !bytes.Equal(receiptBefore, receiptAfter) || result.Path == "" {
				t.Fatal("retry replaced prepared ciphertext or receipt")
			}
		})
	}
}

func TestInstanceWriterPublicationFaultsAndCancellation(t *testing.T) {
	for _, fault := range []string{"space", "cipher-write", "cipher-sync", "receipt-write", "receipt-sync", "cancel-cipher", "cancel-receipt"} {
		t.Run(fault, func(t *testing.T) {
			o, _, ops := instanceWriterFixture(t)
			normal := ops
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "space" {
				ops.space = func(string, int64) error { return errors.New("insufficient free space") }
			}
			ops.archive.create = func(path string) (archiveFile, error) {
				f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if err != nil {
					return nil, err
				}
				file := &faultArchiveFile{File: f}
				cipher := filepath.Base(path) == "ciphertext.writing"
				file.failWrite = cipher && fault == "cipher-write" || !cipher && fault == "receipt-write"
				file.failSync = cipher && fault == "cipher-sync" || !cipher && fault == "receipt-sync"
				if cipher && fault == "cancel-cipher" || !cipher && fault == "cancel-receipt" {
					file.onSync = cancel
				}
				return file, nil
			}
			result, err := writeInstanceArchive(ctx, o, ops)
			if err == nil || result.Path != "" {
				t.Fatal("failure published an archive", result, err)
			}
			if _, err = os.Stat(filepath.Join(o.OutputDirectory, "archive.tar.age")); !os.IsNotExist(err) {
				t.Fatal("failure left a final archive", err)
			}
			if fault != "cancel-receipt" {
				entries, err := os.ReadDir(o.OutputDirectory)
				require(t, err)
				if len(entries) != 1 {
					t.Fatal("uncheckpointed partials survived", entries)
				}
			}
			_, err = writeInstanceArchive(context.Background(), o, normal)
			require(t, err)
		})
	}
}

func TestInstanceWriterRefusesOverwriteAndChangedReceipt(t *testing.T) {
	for _, change := range []string{"foreign-final", "recipient", "manifest", "receipt", "ciphertext"} {
		t.Run(change, func(t *testing.T) {
			o, _, ops := instanceWriterFixture(t)
			final := filepath.Join(o.OutputDirectory, "archive.tar.age")
			if change == "foreign-final" {
				require(t, os.WriteFile(final, []byte("operator file"), 0600))
			} else {
				_, err := writeInstanceArchive(context.Background(), o, ops)
				require(t, err)
			}
			original, err := os.ReadFile(final)
			require(t, err)
			switch change {
			case "recipient":
				key, err := age.GenerateX25519Identity()
				require(t, err)
				o.Recipient = key.Recipient().String()
			case "manifest":
				o.Manifest = append([]byte(" "), o.Manifest...)
			case "receipt":
				require(t, os.WriteFile(filepath.Join(o.OutputDirectory, "receipt.json"), []byte(`{}`), 0600))
			case "ciphertext":
				original[len(original)-1] ^= 1
				require(t, os.WriteFile(final, original, 0600))
			}
			result, err := writeInstanceArchive(context.Background(), o, ops)
			if err == nil || result.Path != "" {
				t.Fatal("unrelated or corrupt publication accepted", result, err)
			}
			after, err := os.ReadFile(final)
			require(t, err)
			if !bytes.Equal(original, after) {
				t.Fatal("existing final archive was changed")
			}
		})
	}
}

func TestInstanceWriterConcurrentPublication(t *testing.T) {
	o, _, ops := instanceWriterFixture(t)
	type outcome struct {
		result InstanceArchiveResult
		err    error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			result, err := writeInstanceArchive(context.Background(), o, ops)
			results <- outcome{result, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil && second.err != nil {
		t.Fatal("no concurrent publication completed", first.err, second.err)
	}
	retried, err := writeInstanceArchive(context.Background(), o, ops)
	require(t, err)
	for _, call := range []outcome{first, second} {
		if call.err != nil {
			if !errors.Is(call.err, context.DeadlineExceeded) {
				t.Fatal("unexpected concurrent outcome", call.err)
			}
			continue
		}
		if call.result != retried {
			t.Fatal("concurrent assembly did not reuse one publication")
		}
	}
}

func TestInstanceWriterDetectsChangesAfterInventory(t *testing.T) {
	for _, extra := range []bool{false, true} {
		o, _, ops := instanceWriterFixture(t)
		create := ops.archive.create
		ops.archive.create = func(path string) (archiveFile, error) {
			if filepath.Base(path) == "ciphertext.writing" {
				name := filepath.Join(o.StagingDirectory, "software", "gonetik")
				if extra {
					name = filepath.Join(o.StagingDirectory, "unexpected")
				}
				if err := os.WriteFile(name, bytes.Repeat([]byte{'x'}, len("synthetic executable")), 0600); err != nil {
					return nil, err
				}
			}
			return create(path)
		}
		if result, err := writeInstanceArchive(context.Background(), o, ops); err == nil || result.Path != "" {
			t.Fatal("source change after preflight was published", result, err)
		}
	}
}

func TestInstanceWriterRejectsUnownedOutputBeforeMutation(t *testing.T) {
	o, _, ops := instanceWriterFixture(t)
	file := filepath.Join(o.OutputDirectory, "operator-file")
	require(t, os.WriteFile(file, []byte("preserve"), 0600))
	if runtime.GOOS == "linux" {
		require(t, os.Chmod(o.OutputDirectory, 0755))
	}
	before, err := os.Stat(o.OutputDirectory)
	require(t, err)
	if _, err = writeInstanceArchive(context.Background(), o, ops); err == nil {
		t.Fatal("unowned output accepted")
	}
	after, err := os.Stat(o.OutputDirectory)
	require(t, err)
	if before.Mode() != after.Mode() {
		t.Fatal("unowned directory permissions changed")
	}
	contents, err := os.ReadFile(file)
	require(t, err)
	if string(contents) != "preserve" {
		t.Fatal("unowned file changed")
	}
}
