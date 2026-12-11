package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/retention"
)

var ErrRetentionSelectionConflict = errors.New("retention selection changed; reload before selecting")

// RetentionSelection is independent of the editable draft. Revision zero means
// implicit legacy mode. Scheduler and GUI integration are not wired yet.
type RetentionSelection struct {
	Revision      int64            `json:"revision"`
	Mode          string           `json:"mode"`
	DraftRevision int64            `json:"draft_revision"`
	Policy        retention.Policy `json:"policy"`
	UpdatedAt     time.Time        `json:"updated_at"`
	UpdatedBy     string           `json:"updated_by"`
}

func (s *Store) GetRetentionSelection(ctx context.Context) (RetentionSelection, error) {
	return readRetentionSelection(ctx, s.db)
}

type retentionSelectionReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readRetentionSelection(ctx context.Context, q retentionSelectionReader) (RetentionSelection, error) {
	var r RetentionSelection
	var at string
	err := q.QueryRowContext(ctx, `SELECT revision, mode, draft_revision, keep_last, weekly, monthly, yearly, timezone, updated_at, updated_by FROM retention_selection WHERE id = 1`).Scan(
		&r.Revision, &r.Mode, &r.DraftRevision, &r.Policy.KeepLast, &r.Policy.Weekly, &r.Policy.Monthly, &r.Policy.Yearly, &r.Policy.Timezone, &at, &r.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return RetentionSelection{Mode: "legacy"}, nil
	}
	if err != nil {
		return RetentionSelection{}, err
	}
	r.UpdatedAt, err = time.Parse(time.RFC3339, at)
	if err != nil {
		return RetentionSelection{}, fmt.Errorf("retention selection timestamp: %w", err)
	}
	if r.Revision <= 0 || strings.TrimSpace(r.UpdatedBy) == "" ||
		(r.Mode != "legacy" && r.Mode != "calendar") ||
		(r.Mode == "calendar" && r.DraftRevision <= 0) ||
		(r.Mode == "legacy" && (r.DraftRevision != 0 || r.Policy != (retention.Policy{Timezone: "UTC"}))) {
		return RetentionSelection{}, fmt.Errorf("invalid retention selection metadata")
	}
	if _, err := retention.Preview(r.Policy, nil); err != nil {
		return RetentionSelection{}, err
	}
	return r, nil
}

// SelectRetentionDraft copies an existing draft at exactly expectedDraftRevision.
// Both revision checks, the policy copy and audit entry are atomic. Callers must
// authorize the operation and provide a trusted actor; this method is storage only.
func (s *Store) SelectRetentionDraft(ctx context.Context, expectedDraftRevision, expectedSelectionRevision int64, actor string) (int64, error) {
	if expectedDraftRevision <= 0 {
		return 0, fmt.Errorf("a saved retention draft is required")
	}
	return s.selectRetention(ctx, expectedDraftRevision, expectedSelectionRevision, actor)
}

// SelectLegacyRetention explicitly selects the unchanged YAML/environment rules.
// It neither edits the draft nor converts legacy age limits into calendar counts.
func (s *Store) SelectLegacyRetention(ctx context.Context, expectedSelectionRevision int64, actor string) (int64, error) {
	return s.selectRetention(ctx, 0, expectedSelectionRevision, actor)
}

func (s *Store) selectRetention(ctx context.Context, draftRevision, expectedRevision int64, actor string) (int64, error) {
	if expectedRevision < 0 || expectedRevision == math.MaxInt64 || strings.TrimSpace(actor) == "" {
		return 0, fmt.Errorf("invalid retention selection revision or actor")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// Acquire the SQLite writer boundary before reading either revision, even when
	// the singleton is absent. This also serializes against concurrent draft saves.
	if _, err := tx.ExecContext(ctx, `UPDATE retention_selection SET revision = revision WHERE id = 1`); err != nil {
		return 0, err
	}
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM retention_selection WHERE id = 1`).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if current != expectedRevision {
		return 0, ErrRetentionSelectionConflict
	}
	r := RetentionSelection{Revision: current + 1, Mode: "legacy", Policy: retention.Policy{Timezone: "UTC"}, UpdatedBy: actor}
	if draftRevision != 0 {
		err = tx.QueryRowContext(ctx, `SELECT keep_last, weekly, monthly, yearly, timezone FROM retention_draft WHERE id = 1 AND revision = ?`, draftRevision).Scan(
			&r.Policy.KeepLast, &r.Policy.Weekly, &r.Policy.Monthly, &r.Policy.Yearly, &r.Policy.Timezone)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrRetentionDraftConflict
		}
		if err != nil {
			return 0, err
		}
		if _, err := retention.Preview(r.Policy, nil); err != nil {
			return 0, err
		}
		r.Mode, r.DraftRevision = "calendar", draftRevision
	}
	at := now()
	r.UpdatedAt, err = time.Parse(time.RFC3339, at)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO retention_selection (id, revision, mode, draft_revision, keep_last, weekly, monthly, yearly, timezone, updated_at, updated_by)
 VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
 ON CONFLICT(id) DO UPDATE SET revision=excluded.revision, mode=excluded.mode, draft_revision=excluded.draft_revision,
 keep_last=excluded.keep_last, weekly=excluded.weekly, monthly=excluded.monthly, yearly=excluded.yearly,
 timezone=excluded.timezone, updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		r.Revision, r.Mode, r.DraftRevision, r.Policy.KeepLast, r.Policy.Weekly, r.Policy.Monthly, r.Policy.Yearly, r.Policy.Timezone, at, actor)
	if err != nil {
		return 0, err
	}
	detail, err := json.Marshal(r)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_log (at, actor, action, detail, mutating) VALUES (?, ?, 'retention.selected', ?, 1)`, at, actor, string(detail)); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return r.Revision, nil
}

// ErrCalendarRetentionSelected means legacy pruning is not applicable.
var ErrCalendarRetentionSelected = errors.New("calendar retention is selected; legacy pruning stopped")

// requireLegacyRetention must be the first statement in a pruning transaction.
// The writer boundary prevents selection changes until its deletion commits.
func requireLegacyRetention(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE retention_selection SET revision=revision WHERE id=1`); err != nil {
		return err
	}
	selected, err := readRetentionSelection(ctx, tx)
	if err != nil {
		return err
	}
	if selected.Mode != "legacy" {
		return ErrCalendarRetentionSelected
	}
	return nil
}
