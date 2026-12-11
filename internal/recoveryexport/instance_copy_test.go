package recoveryexport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/storageformat"
)

func TestInstanceCopyPublicationBoundary(t *testing.T) {
	options, identity, ops := instanceWriterFixture(t)
	receipt, err := writeInstanceArchive(t.Context(), options, ops)
	require(t, err)
	kit, err := NewInstanceRecoveryKit(storageformat.Destination{Endpoint: "https://storage.example.test", Region: "local", Bucket: "backups"}, identity.Recipient().String(), options.Signer.Public().(ed25519.PublicKey))
	require(t, err)
	journal := filepath.Join(t.TempDir(), "transfer.sqlite")
	deliveryError := errors.New("synthetic transfer failure")
	calls := 0
	err = WithInstanceCopyPublication(t.Context(), options.OutputDirectory, journal, kit, func(publication InstanceCopyPublication) error {
		calls++
		if publication.Archive != receipt.Path || publication.Journal != journal || publication.SHA256 != receipt.SHA256 {
			t.Fatal("consumer received a different publication", publication)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		owner, err := stateaccess.Open(ctx, options.OutputDirectory, true)
		if err == nil {
			owner.Close()
			t.Fatal("publication was not held exclusively during transfer")
		}
		return deliveryError
	})
	if !errors.Is(err, deliveryError) || calls != 1 {
		t.Fatal("consumer result lost", calls, err)
	}
	// A failed transfer releases ownership but preserves the publication for
	// retry. No transport implementation is needed for this qualification.
	owner, err := stateaccess.Open(t.Context(), options.OutputDirectory, true)
	require(t, err)
	require(t, owner.Close())
	data, err := os.ReadFile(receipt.Path)
	require(t, err)
	if int64(len(data)) != receipt.CiphertextBytes {
		t.Fatal("publication changed after consumer failure")
	}
	for name, change := range map[string]func(){
		"wrong signer":      func() { kit.SigningKey.PublicKey = "invalid" },
		"nested journal":    func() { journal = filepath.Join(options.OutputDirectory, "transfer.sqlite") },
		"truncated archive": func() { require(t, os.WriteFile(receipt.Path, data[:len(data)-1], 0600)) },
	} {
		t.Run(name, func(t *testing.T) {
			savedKit, savedJournal := kit, journal
			change()
			err := WithInstanceCopyPublication(t.Context(), options.OutputDirectory, journal, kit, func(InstanceCopyPublication) error {
				calls++
				return nil
			})
			if err == nil || calls != 1 {
				t.Fatal("invalid publication reached the consumer", err)
			}
			kit, journal = savedKit, savedJournal
			require(t, os.WriteFile(receipt.Path, data, 0600))
		})
	}
}
