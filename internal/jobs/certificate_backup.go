package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/BlackVS/gonetik/internal/certcapture"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver/routeros"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

var ErrCertificateBackup = errors.New("certificate backup did not complete")

type certificateCapturer interface {
	CaptureCertificate(context.Context, domain.Device, routeros.CertificateCaptureRequest, certcapture.Journal) (routeros.CertificateCaptureResult, error)
}

type certificateAttemptJournal struct {
	*sqlite.CertificateJournal
	attemptID string
	position  int
	prepared  *certcapture.Intent
}

func (j *certificateAttemptJournal) Prepare(ctx context.Context, i *certcapture.Intent, source certcapture.Source) error {
	if err := j.PrepareCertificateAttemptItem(ctx, j.attemptID, j.position, i, source); err != nil {
		return err
	}
	j.prepared = i
	return nil
}

// BackupCertificates is an explicit internal operation, with no scheduled or
// product entry point. Offline reconciliation and master-key rotation require
// all writers, including this operation, stopped. A device lease does not fence
// either offline operation. Captured is collection evidence, not recovery proof.
// On failure the returned attempt, when available, preserves partial progress.
func (e *Engine) BackupCertificates(ctx context.Context, deviceID int64, selections []sqlite.CertificateAttemptSelection) (sqlite.CertificateAttempt, error) {
	var empty sqlite.CertificateAttempt
	if e == nil || e.Store == nil || e.Box == nil || e.Blob == nil || deviceID < 1 {
		return empty, ErrCertificateBackup
	}
	capturer, ok := e.Dialer.(certificateCapturer)
	if !ok {
		return empty, ErrCertificateBackup
	}
	// Bound the entire sequential set, including lease acquisition. Each driver
	// operation also bounds its commands and cancellation-independent cleanup.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	ctx, release, err := e.claimDeviceForOp(ctx, deviceID)
	if err != nil {
		return empty, ErrCertificateBackup
	}
	defer release()
	dev, err := e.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return empty, ErrCertificateBackup
	}
	pin, err := e.Store.KnownHostKey(ctx, deviceID)
	if err != nil {
		return empty, ErrCertificateBackup
	}
	binding := certcapture.Binding{DeviceID: dev.ID, InstanceID: dev.InstanceID}
	journal, err := e.Store.NewCertificateJournal(binding, e.ownerID, pin, e.Box, sqlite.CertificateRequirements{})
	if err != nil {
		return empty, ErrCertificateBackup
	}
	id, err := journal.BeginCertificateAttempt(ctx, selections)
	if err != nil {
		return empty, ErrCertificateBackup
	}
	// Execute the persisted manifest, not caller-owned slices.
	attempt, err := e.Store.GetCertificateAttempt(ctx, id)
	failed := err != nil
	for position, item := range attempt.Items {
		if journal.CheckLease(ctx, binding) != nil {
			failed = true
			break
		}
		j, err := e.Store.NewCertificateJournal(binding, e.ownerID, pin, e.Box, item.Requirements)
		if err != nil {
			failed = true
			break
		}
		linked := &certificateAttemptJournal{CertificateJournal: j, attemptID: id, position: position}
		result, err := capturer.CaptureCertificate(ctx, dev, routeros.CertificateCaptureRequest{Binding: binding, Selection: item.Selection, PinnedHostKey: pin}, linked)
		stage := "capture"
		if err == nil && linked.prepared != nil && result.Artifact != nil && result.Artifact.Metadata() == linked.prepared.Metadata() {
			stage = "publication"
			_, err = j.PublishCertificate(ctx, result.Artifact, e.Blob.WithContext(ctx))
		} else {
			err = ErrCertificateBackup
		}
		if err != nil {
			failed = true
			if linked.prepared != nil {
				cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				// A publication commit may have succeeded despite an error. The
				// journal refuses to demote published rows; never unwind blobs here.
				_ = j.RecordFailure(cleanup, linked.prepared.Metadata().OperationID, stage)
				stop()
			}
		}
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	attempt, err = journal.FinishCertificateAttempt(finish, id)
	if err != nil {
		// Lease/instance loss can leave a running attempt for offline recovery.
		attempt, _ = e.Store.GetCertificateAttempt(finish, id)
		if attempt.ID == "" {
			attempt.ID = id
		}
		return attempt, ErrCertificateBackup
	}
	if failed || attempt.State != "captured" {
		return attempt, ErrCertificateBackup
	}
	return attempt, nil
}
