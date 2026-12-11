package recoveryexport

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path"
	"path/filepath"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/storageformat"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type TransferCustodyReport struct {
	Operations                    int64 `json:"operations"`
	OpenOperations                int64 `json:"open_operations"`
	Reservations                  int64 `json:"reserved_bytes"`
	Journals                      int64 `json:"journals"`
	VerifiedLocalArchives         int64 `json:"verified_local_archives"`
	UnverifiedLocalFiles          int64 `json:"unverified_local_files"`
	HistoricalRemoteVerifications int64 `json:"historical_remote_verifications"`
	UncertainRemoteOutcomes       int64 `json:"uncertain_remote_outcomes"`
	StoredBytes                   int64 `json:"stored_bytes"`
}

type offlineCaptureReceipt struct {
	Output          string            `json:"output"`
	Devices         int               `json:"devices"`
	Artifacts       int               `json:"artifacts"`
	CiphertextBytes int64             `json:"ciphertext_bytes"`
	SHA256          string            `json:"sha256"`
	Selection       []ArtifactReceipt `json:"selection"`
	CleanupRequired bool              `json:"cleanup_required"`
}

// VerifyTransferCustody checks the derived installation's local external-copy
// tree. target is the recorded future installation path, not an I/O destination.
func (r *Reader) VerifyTransferCustody(ctx context.Context, target string, records, storedBytes int64) (report TransferCustodyReport, err error) {
	defer func() {
		if err != nil {
			report = TransferCustodyReport{}
			err = errors.Join(errors.New("cannot validate external-copy custody"), ctx.Err())
		}
	}()
	if records <= 0 || storedBytes <= 0 || !recoveryLinuxPath(target) {
		return report, errors.New("invalid transfer limits")
	}
	if err = checkSidecars(r.dir); err != nil {
		return report, err
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return report, err
	}
	defer tx.Rollback()
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return report, err
	}
	var count int64
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM external_copies`).Scan(&count) != nil || count > records {
		return report, errors.New("transfer record limit")
	}
	for after := int64(0); ; {
		var run, device, reservation, attempts int64
		var id, phase, intentRaw, captureRaw, transferRaw string
		var remote, closed, cancel int
		e := tx.QueryRowContext(ctx, `SELECT run_id,device_id,operation_id,phase,intent,capture_receipt,transfer_receipt,reservation,attempts,remote_started,closed,cancel_requested FROM external_copies WHERE run_id>? AND length(CAST(operation_id AS BLOB))=32 AND length(CAST(phase AS BLOB))<=32 AND length(CAST(intent AS BLOB))<=65536 AND length(CAST(capture_receipt AS BLOB))<=65536 AND length(CAST(transfer_receipt AS BLOB))<=1048576 ORDER BY run_id LIMIT 1`, after).Scan(&run, &device, &id, &phase, &intentRaw, &captureRaw, &transferRaw, &reservation, &attempts, &remote, &closed, &cancel)
		if errors.Is(e, sql.ErrNoRows) {
			break
		}
		if e != nil || run <= 0 || !instanceHex(id, 32) || reservation < 0 || reservation > sqlite.CopyStagingBudget || attempts < 0 || remote < 0 || remote > 1 || closed < 0 || closed > 1 || cancel < 0 || cancel > 1 || closed == 1 && reservation != 0 {
			return report, errors.New("invalid transfer checkpoint")
		}
		after = run
		switch phase {
		case "awaiting_capture", "capturing", "sealed", "transferring", "verified", "reconciliation_required", "cancelled", "abandoned":
		default:
			return report, errors.New("unknown transfer phase")
		}
		if closed == 1 && phase != "verified" && phase != "cancelled" && phase != "abandoned" {
			return report, errors.New("invalid closed transfer")
		}
		if phase == "verified" && (remote != 1 || transferRaw == "") {
			return report, errors.New("missing verified transfer evidence")
		}
		var intent sqlite.ExternalCopyIntent
		if !decodeCertificateJSON([]byte(intentRaw), &intent) || intent.Format != 1 || intent.Device.ID != device || device <= 0 || !instanceHex(intent.Device.InstanceID, 32) || intent.MinimumDays < 1 || intent.MinimumDays > 36500 {
			return report, errors.New("invalid transfer intent")
		}
		d, e := storageformat.ValidateDestination(intent.Destination)
		if e != nil {
			return report, errors.New("invalid transfer destination")
		}
		if _, e = age.ParseX25519Recipient(intent.Recipient); e != nil {
			return report, errors.New("invalid transfer recipient")
		}
		var captureLimits CaptureLimits
		if json.Unmarshal(intent.Limits, &captureLimits) != nil || captureLimits != DefaultCaptureLimits() {
			return report, errors.New("unsupported retained capture budget")
		}
		kinds := map[string]bool{}
		for _, kind := range intent.Kinds {
			if (kind != "plain" && kind != "sensitive" && kind != "binary") || kinds[kind] {
				return report, errors.New("invalid retained capture selection")
			}
			kinds[kind] = true
		}
		if len(kinds) == 0 {
			return report, errors.New("empty retained capture selection")
		}
		var receipt offlineCaptureReceipt
		if captureRaw != "" {
			if !decodeCertificateJSON([]byte(captureRaw), &receipt) || receipt.Output != path.Join(target, "data-external-copies", id, "archive.tar.age") || receipt.CiphertextBytes <= 0 || receipt.CiphertextBytes > storageformat.MaxArchiveBytes || !instanceHex(receipt.SHA256, 64) || receipt.Devices != 1 || receipt.Artifacts < 1 {
				return report, errors.New("invalid retained capture receipt")
			}
			if receipt.Artifacts != len(kinds) || len(receipt.Selection) != len(kinds) {
				return report, errors.New("capture receipt selection differs")
			}
			seen := map[string]bool{}
			for _, item := range receipt.Selection {
				kind := string(item.Kind)
				if !kinds[kind] || seen[kind] || item.DeviceID != device || item.ArtifactID <= 0 || item.TakenAt.IsZero() {
					return report, errors.New("capture receipt artifact binding differs")
				}
				seen[kind] = true
			}
		} else if phase == "sealed" || phase == "transferring" || phase == "verified" || remote == 1 {
			return report, errors.New("missing capture receipt")
		}
		dir := filepath.Join(r.dir+"-external-copies", id)
		var primary *storageformat.Record
		for _, name := range []string{"transfer.sqlite", "transfer.sqlite.multipart"} {
			journal := filepath.Join(dir, name)
			if _, e = os.Lstat(journal); os.IsNotExist(e) {
				if name == "transfer.sqlite" && remote == 1 && closed == 0 {
					return report, errors.New("missing started transfer journal")
				}
				continue
			} else if e != nil {
				return report, e
			}
			if name == "transfer.sqlite.multipart" && primary == nil {
				return report, errors.New("orphan multipart journal")
			}
			saved, e := readOfflineTransferJournal(ctx, journal, primary)
			if e != nil {
				return report, e
			}
			if captureRaw == "" || saved.Destination != d || saved.MinimumDays != intent.MinimumDays || saved.Bytes != receipt.CiphertextBytes || saved.SHA256 != receipt.SHA256 || saved.ArchiveFamily != storageformat.PortableArchive && saved.ArchiveFamily != "" {
				return report, errors.New("transfer journal binding mismatch")
			}
			if name == "transfer.sqlite" {
				primary = &saved
			}
			report.Journals++
		}
		if transferRaw != "" {
			var saved storageformat.Record
			if json.Unmarshal([]byte(transferRaw), &saved) != nil || storageformat.ValidateOfflineRecord(saved) != nil || saved.Destination != d || saved.MinimumDays != intent.MinimumDays || saved.Bytes != receipt.CiphertextBytes || saved.SHA256 != receipt.SHA256 || primary != nil && saved.Key != primary.Key || (saved.ArchiveFamily != "" && saved.ArchiveFamily != storageformat.PortableArchive) || phase == "verified" && saved.VerifiedAt.IsZero() {
				return report, errors.New("invalid transfer receipt binding")
			}
			if !saved.VerifiedAt.IsZero() {
				report.HistoricalRemoteVerifications++
			} else {
				report.UncertainRemoteOutcomes++
			}
		} else if remote == 1 {
			report.UncertainRemoteOutcomes++
		}
		for _, name := range []string{"archive.tar.age", "archive.tar.age.partial"} {
			file := filepath.Join(dir, name)
			info, e := os.Lstat(file)
			if os.IsNotExist(e) {
				if name == "archive.tar.age" && (phase == "sealed" || phase == "transferring") {
					return report, errors.New("missing sealed archive")
				}
				continue
			}
			if e != nil || checkPath(file, false) != nil || info.Size() > storedBytes-report.StoredBytes {
				return report, errors.New("invalid retained archive or byte limit")
			}
			report.StoredBytes += info.Size()
			if name == "archive.tar.age" && captureRaw != "" {
				got, e := hashInstanceCaptureFile(ctx, file, name, receipt.CiphertextBytes)
				if e != nil || got.Size != receipt.CiphertextBytes || got.SHA256 != receipt.SHA256 {
					return report, errors.New("retained archive checksum differs")
				}
				report.VerifiedLocalArchives++
			} else {
				report.UnverifiedLocalFiles++
			}
		}
		if closed == 0 {
			report.OpenOperations++
		}
		report.Reservations += reservation
		report.Operations++
	}
	if report.Operations != count {
		return report, errors.New("unenumerated transfer records")
	}
	err = tx.Commit()
	return report, err
}

func readOfflineTransferJournal(ctx context.Context, file string, parent *storageformat.Record) (storageformat.Record, error) {
	if checkPath(file, false) != nil {
		return storageformat.Record{}, errors.New("invalid transfer journal file")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(file + suffix); !os.IsNotExist(e) {
			return storageformat.Record{}, errors.New("transfer journal sidecar present")
		}
	}
	db, err := sql.Open("sqlite", coldURI(file))
	if err != nil {
		return storageformat.Record{}, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	return storageformat.ReadOfflineJournal(ctx, db, parent)
}
