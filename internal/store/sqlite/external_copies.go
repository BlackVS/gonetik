package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/storageformat"
)

// ExternalCopyIntent is immutable after admission. Credentials are resolved
// from the saved destination on every attempt and are never copied here.
type ExternalCopyIntent struct {
	Scheduled         bool                      `json:"scheduled,omitempty"`
	DefinitionVersion string                    `json:"definition_version,omitempty"`
	Destination       storageformat.Destination `json:"destination"`
	Recipient         string                    `json:"recipient"`
	Kinds             []string                  `json:"kinds"`
	MinimumDays       int                       `json:"minimum_days"`
	Format            int                       `json:"format"`
	Limits            json.RawMessage           `json:"limits"`
	Device            CopyDeviceIdentity        `json:"device"`
}

type CopyDeviceIdentity struct {
	ID         int64  `json:"id"`
	InstanceID string `json:"instance_id"`
	Name       string `json:"name"`
	Address    string `json:"address"`
	Board      string `json:"board"`
	Serial     string `json:"serial"`
}

type ExternalCopy struct {
	RunID, DeviceID, DefinitionID, DestinationID int64
	OperationID                                  string
	Intent                                       ExternalCopyIntent
	Phase                                        string
	Attempts                                     int
	Fence                                        string
	CancelRequested                              bool
	RemoteStarted                                bool
	Reservation                                  int64
	CaptureReceipt, TransferReceipt, Failure     string
	Closed                                       bool
}

var ErrCopyFence = errors.New("external copy ownership changed")
var ErrCopyBudget = errors.New("external copy staging budget exhausted")

const CopyStagingBudget int64 = 512 << 20
const CopyCaptureReservation int64 = 256 << 20

// Copy checkpoints precede external writes and local deletion. Hold the sole
// connection while changing synchronous mode so their commits survive a host
// crash without changing the durability policy of unrelated store operations.
func (s *Store) copyConnection(ctx context.Context) (*sql.Conn, func(), error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, nil, err
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA synchronous=FULL"); err != nil {
		conn.Close()
		return nil, nil, err
	}
	close := func() {
		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(restore, "PRAGMA synchronous=NORMAL")
		conn.Close()
	}
	return conn, close, nil
}

func (s *Store) copyExec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	conn, close, err := s.copyConnection(ctx)
	if err != nil {
		return nil, err
	}
	defer close()
	return conn.ExecContext(ctx, query, args...)
}

func (s *Store) copyTransaction(ctx context.Context) (*sql.Tx, func(), error) {
	conn, close, err := s.copyConnection(ctx)
	if err != nil {
		return nil, nil, err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		close()
		return nil, nil, err
	}
	return tx, close, nil
}

func (s *Store) DeferExternalCopy(ctx context.Context, id int64, owner string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE job_runs SET state='queued',started_at=NULL,attempt=MAX(attempt-1,0),next_attempt_at=?,error='waiting for external copy ownership' WHERE id=? AND kind='external_copy' AND state='running' AND EXISTS(SELECT 1 FROM device_locks l WHERE l.device_id=job_runs.device_id AND l.owner=? AND l.expires_at>?)`, time.Now().Add(2*time.Second).UTC().Format(time.RFC3339), id, owner, now())
	return err
}

// Admission is atomic with the runnable queue row. The revision protects the
// decrypted settings snapshot from concurrent edits. Only trusted validated
// engine requests call this method.
func (s *Store) EnqueueExternalCopy(ctx context.Context, deviceID, definitionID, destinationID, revision int64, intent ExternalCopyIntent) (int64, bool, error) {
	body, err := json.Marshal(intent)
	if err != nil {
		return 0, false, err
	}
	if len(body) > 64<<10 || deviceID <= 0 || destinationID <= 0 || intent.Recipient == "" || intent.Format != 1 {
		return 0, false, errors.New("invalid external copy intent")
	}
	tx, close, err := s.copyTransaction(ctx)
	if err != nil {
		return 0, false, err
	}
	defer close()
	defer tx.Rollback()
	// Write first to serialize independent connections before checking admission.
	res, err := tx.ExecContext(ctx, `UPDATE s3_destinations SET revision=revision WHERE id=? AND revision=?`, destinationID, revision)
	if err != nil {
		return 0, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	if n != 1 {
		return 0, false, ErrS3DestinationConflict
	}
	if intent.DefinitionVersion != "" {
		def, err := scanJobDef(tx.QueryRowContext(ctx, `SELECT `+jobDefCols+` FROM job_definitions WHERE id=?`, definitionID))
		if err != nil || def.Kind != domain.JobExternalCopy || JobDefinitionVersion(def) != intent.DefinitionVersion || (intent.Scheduled && !def.Enabled) {
			return 0, false, ErrJobEditConflict
		}
	}
	var existing int64
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(c.run_id),0) FROM external_copies c JOIN job_runs r ON r.id=c.run_id WHERE c.device_id=? AND r.state IN ('queued','running') AND ((? > 0 AND c.definition_id=?) OR (?=0 AND c.definition_id=0 AND c.destination_id=? AND c.intent=?))`, deviceID, definitionID, definitionID, definitionID, destinationID, string(body)).Scan(&existing)
	if err != nil {
		return 0, false, err
	}
	if existing > 0 {
		var pendingIntent string
		var pendingDestination int64
		if err = tx.QueryRowContext(ctx, `SELECT intent,destination_id FROM external_copies WHERE run_id=?`, existing).Scan(&pendingIntent, &pendingDestination); err != nil {
			return 0, false, err
		}
		if pendingIntent != string(body) || pendingDestination != destinationID {
			return 0, false, errors.New("definition already has a pending copy with different intent")
		}
		return existing, false, tx.Commit()
	}
	operation := make([]byte, 16)
	if _, err = rand.Read(operation); err != nil {
		return 0, false, err
	}
	res, err = tx.ExecContext(ctx, `INSERT INTO job_runs(definition_id,kind,device_id,state,queued_at) VALUES(?,'external_copy',?,'queued',?)`, nullID(definitionID), deviceID, now())
	if err != nil {
		return 0, false, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO external_copies(run_id,device_id,definition_id,destination_id,operation_id,intent) VALUES(?,?,?,?,?,?)`, id, deviceID, definitionID, destinationID, hex.EncodeToString(operation), string(body))
	if err != nil {
		return 0, false, err
	}
	return id, true, tx.Commit()
}

func (s *Store) ExternalCopy(ctx context.Context, id int64) (c ExternalCopy, err error) {
	var intent string
	err = s.db.QueryRowContext(ctx, `SELECT run_id,device_id,definition_id,destination_id,operation_id,intent,phase,attempts,fence,cancel_requested,remote_started,reservation,capture_receipt,transfer_receipt,failure,closed FROM external_copies WHERE run_id=?`, id).Scan(&c.RunID, &c.DeviceID, &c.DefinitionID, &c.DestinationID, &c.OperationID, &intent, &c.Phase, &c.Attempts, &c.Fence, &c.CancelRequested, &c.RemoteStarted, &c.Reservation, &c.CaptureReceipt, &c.TransferReceipt, &c.Failure, &c.Closed)
	if err == nil {
		err = json.Unmarshal([]byte(intent), &c.Intent)
	}
	return
}

// BeginExternalCopy consumes a crash-persistent attempt before any work. The
// separate counter is deliberately unaffected by the generic queue's refunds.
func (s *Store) BeginExternalCopy(ctx context.Context, id int64, owner string) (ExternalCopy, error) {
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return ExternalCopy{}, err
	}
	res, err := s.copyExec(ctx, `UPDATE external_copies SET attempts=MIN(attempts+1,3),fence=? WHERE run_id=? AND EXISTS(SELECT 1 FROM job_runs r JOIN device_locks l ON l.device_id=r.device_id WHERE r.id=run_id AND r.state='running' AND l.owner=? AND l.expires_at>?)`, hex.EncodeToString(token), id, owner, now())
	if err != nil {
		return ExternalCopy{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ExternalCopy{}, err
	}
	if n != 1 {
		return ExternalCopy{}, ErrCopyFence
	}
	return s.ExternalCopy(ctx, id)
}

// SaveExternalCopy fences every durable transition against both the attempt
// token and the still-live device lease. Never overwrite cancellation requests.
func (s *Store) SaveExternalCopy(ctx context.Context, c ExternalCopy, owner string) error {
	res, err := s.copyExec(ctx, `UPDATE external_copies SET phase=?,reservation=?,capture_receipt=?,transfer_receipt=?,failure=?,closed=?,remote_started=MAX(remote_started,?) WHERE run_id=? AND fence=? AND EXISTS(SELECT 1 FROM job_runs r JOIN device_locks l ON l.device_id=r.device_id WHERE r.id=run_id AND r.state='running' AND l.owner=? AND l.expires_at>?)`, c.Phase, c.Reservation, c.CaptureReceipt, c.TransferReceipt, c.Failure, c.Closed, c.RemoteStarted, c.RunID, c.Fence, owner, now())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return ErrCopyFence
	}
	return err
}

func (s *Store) ReserveExternalCopy(ctx context.Context, c ExternalCopy, owner string) error {
	res, err := s.copyExec(ctx, `UPDATE external_copies SET reservation=? WHERE run_id=? AND fence=? AND closed=0 AND (SELECT COALESCE(SUM(reservation),0) FROM external_copies WHERE reservation>0 AND run_id<>?)<=? AND EXISTS(SELECT 1 FROM device_locks WHERE device_id=? AND owner=? AND expires_at>?)`, CopyCaptureReservation, c.RunID, c.Fence, c.RunID, CopyStagingBudget-CopyCaptureReservation, c.DeviceID, owner, now())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return ErrCopyBudget
	}
	return err
}

func (s *Store) ExternalCopyOwned(ctx context.Context, c ExternalCopy, owner string) (bool, bool, error) {
	var valid, cancel bool
	err := s.db.QueryRowContext(ctx, `SELECT cancel_requested, fence=? AND EXISTS(SELECT 1 FROM job_runs r JOIN device_locks l ON l.device_id=r.device_id WHERE r.id=run_id AND r.state='running' AND l.owner=? AND l.expires_at>?) FROM external_copies WHERE run_id=?`, c.Fence, owner, now(), c.RunID).Scan(&cancel, &valid)
	return valid, cancel, err
}

func (s *Store) RequestExternalCopyCancel(ctx context.Context, id int64) error {
	res, err := s.copyExec(ctx, `UPDATE external_copies SET cancel_requested=1 WHERE run_id=? AND closed=0`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return errors.New("copy is already closed or missing")
	}
	return err
}

// ClaimStoppedExternalCopy requires the external operation lock and a freshly
// acquired device lease. Together they exclude a live worker, even if a fenced
// worker left its queue row running when its old lease was lost.
func (s *Store) ClaimStoppedExternalCopy(ctx context.Context, id int64, owner string) (ExternalCopy, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE job_runs SET state='running',started_at=? WHERE id=? AND state IN ('failed','cancelled','queued','running') AND EXISTS(SELECT 1 FROM external_copies c JOIN device_locks l ON l.device_id=c.device_id WHERE c.run_id=job_runs.id AND c.closed=0 AND l.owner=? AND l.expires_at>?)`, now(), id, owner, now())
	if err != nil {
		return ExternalCopy{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ExternalCopy{}, err
	}
	if n != 1 {
		return ExternalCopy{}, ErrCopyFence
	}
	return s.BeginExternalCopy(ctx, id, owner)
}

// CancelUnstartedExternalCopy requires the operation permit, device lease and
// proof that the operation directory does not exist. Recheck the database state
// in the transaction so cancellation never discards an attempted operation.
func (s *Store) CancelUnstartedExternalCopy(ctx context.Context, id int64, owner string) (bool, error) {
	tx, close, err := s.copyTransaction(ctx)
	if err != nil {
		return false, err
	}
	defer close()
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE external_copies SET phase='cancelled',closed=1,failure='cancelled before capture' WHERE run_id=? AND cancel_requested=1 AND closed=0 AND attempts=0 AND phase='awaiting_capture' AND reservation=0 AND remote_started=0 AND capture_receipt='' AND transfer_receipt='' AND EXISTS(SELECT 1 FROM job_runs r JOIN device_locks l ON l.device_id=r.device_id WHERE r.id=run_id AND r.state='running' AND l.owner=? AND l.expires_at>?)`, id, owner, now())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE job_runs SET state='cancelled',finished_at=?,next_attempt_at=NULL,error='cancelled before capture',output='external copy cancelled before capture' WHERE id=?`, now(), id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (s *Store) ExternalCopyReservation(ctx context.Context, operation string) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT reservation FROM external_copies WHERE operation_id=?`, operation).Scan(&n)
	return n, err
}

func (s *Store) ExternalCopyReservedBytes(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(reservation),0) FROM external_copies WHERE reservation>0`).Scan(&n)
	return n, err
}

// Completion and retry use the same fence as phase writes. A stale worker
// cannot finish a run that another process has reclaimed.
func (s *Store) FinishExternalCopy(ctx context.Context, c ExternalCopy, owner string, state domain.JobState, next time.Time) error {
	tx, close, err := s.copyTransaction(ctx)
	if err != nil {
		return err
	}
	defer close()
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE external_copies SET failure=? WHERE run_id=? AND fence=? AND EXISTS(SELECT 1 FROM job_runs r JOIN device_locks l ON l.device_id=r.device_id WHERE r.id=run_id AND r.state='running' AND l.owner=? AND l.expires_at>?)`, c.Failure, c.RunID, c.Fence, owner, now())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrCopyFence
	}
	var finished, again any
	if state == domain.JobQueued {
		again = next.UTC().Format(time.RFC3339)
	} else {
		finished = now()
	}
	_, err = tx.ExecContext(ctx, `UPDATE job_runs SET state=?,finished_at=?,next_attempt_at=?,error=?,output=? WHERE id=?`, state, finished, again, c.Failure, fmt.Sprintf("external copy %s; phase %s", c.OperationID, c.Phase), c.RunID)
	if err != nil {
		return err
	}
	if err = recordExternalCopyOutcome(ctx, tx, c, state); err != nil {
		return err
	}
	return tx.Commit()
}
