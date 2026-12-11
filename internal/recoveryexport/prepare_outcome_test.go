package recoveryexport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestPreparationUncertainPreparedOutcomeSurvives(t *testing.T) {
	cipher, identity, _, _ := validationFixture(t)
	s, box, _ := preparationTarget(t)
	result, err := PrepareArchive(context.Background(), s, box, preparationInput(t, cipher), identity, DefaultPreparationOptions())
	require(t, err)
	r, err := s.OpenRecoveryStorage(box)
	require(t, err)
	ctx, release, err := s.AcquireRecovery(context.Background())
	require(t, err)
	defer release()
	err = cleanupFailedPreparation(ctx, s, r, result.OperationID, ErrPreparation)
	if !errors.Is(err, ErrPreparationCleanup) {
		t.Fatal("uncertain outcome not reported", err)
	}
	preview, err := r.PreparedPreview(ctx, result.OperationID)
	require(t, err)
	if preview.Operation.State != "prepared" || preview.Operation.PreviewDigest != result.PreviewDigest {
		t.Fatal("prepared outcome changed")
	}
	require(t, r.Commit(ctx, result.OperationID, 2, result.PreviewDigest))
	for _, a := range preview.Catalog.Artifacts {
		require(t, r.Read(ctx, result.OperationID, a.ID, io.Discard, func(password []byte) error {
			if a.Kind == "binary" && string(password) != hidden {
				t.Fatal("password lost")
			}
			return nil
		}))
	}
}

func TestPreparationOversizedProducerCleansStaging(t *testing.T) {
	_, identity, members, order := validationFixture(t)
	var manifest map[string]any
	require(t, json.Unmarshal(members["manifest.json"], &manifest))
	manifest["producer_version"] = strings.Repeat("x", 4097)
	members["manifest.json"], _ = json.Marshal(manifest)
	cipher := encryptValidation(t, testTar(t, members, order), identity)
	s, box, _ := preparationTarget(t)
	result, err := PrepareArchive(context.Background(), s, box, preparationInput(t, cipher), identity, DefaultPreparationOptions())
	if err == nil {
		t.Fatal("oversized preparation metadata accepted")
	}
	assertPreparationCleaned(t, s, result)
}
