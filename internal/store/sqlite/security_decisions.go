package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/BlackVS/gonetik/internal/securityfeed"
)

var ErrSecurityDecisionChanged = errors.New("security evidence, inventory or decision changed; reload before deciding")

type SecurityDecision struct {
	Scope          string `json:"scope"`
	ID             int64  `json:"id"`
	DeviceID       int64  `json:"device_id"`
	CVE            string `json:"cve"`
	Version        string `json:"version"`
	VersionEpoch   int64  `json:"version_epoch"`
	EvidenceDigest string `json:"evidence_digest"`
	Verdict        string `json:"verdict"`
	Rationale      string `json:"rationale"`
	Actor          string `json:"actor"`
	CreatedAt      string `json:"created_at"`
	EndedAt        string `json:"ended_at,omitempty"`
	EndedBy        string `json:"ended_by,omitempty"`
	EndReason      string `json:"end_reason,omitempty"`
}

type SecurityDecisionState struct {
	DeviceID   int64
	InstanceID string
	Version    string
	Epoch      int64
	Latest     map[string]SecurityDecision
	Revisions  map[string]int64
}

// Token includes history and the shared CVE/version revision, including changes
// to legacy decisions on other routers, so a stale form cannot replace them.
func (s SecurityDecisionState) Token(cve string, evidence []securityfeed.Record) string {
	b, _ := json.Marshal([]any{s.DeviceID, s.InstanceID, s.Version, s.Epoch, cve, securityfeed.ReviewDigest(evidence), s.Latest[cve], s.Revisions[cve]})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s SecurityDecisionState) Active(cve string, evidence []securityfeed.Record) *SecurityDecision {
	d, ok := s.Latest[cve]
	if !ok || d.EndedAt != "" || d.Version != s.Version || (d.DeviceID != 0 && d.VersionEpoch != s.Epoch) || d.EvidenceDigest != securityfeed.DecisionDigest(evidence) {
		return nil
	}
	return &d
}

const decisionColumns = `id,coalesce(device_id,0),cve,version,version_epoch,evidence_digest,verdict,rationale,actor,created_at,ended_at,ended_by,end_reason`

type decisionQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func scanDecision(row interface{ Scan(...any) error }) (SecurityDecision, error) {
	var d SecurityDecision
	err := row.Scan(&d.ID, &d.DeviceID, &d.CVE, &d.Version, &d.VersionEpoch, &d.EvidenceDigest, &d.Verdict, &d.Rationale, &d.Actor, &d.CreatedAt, &d.EndedAt, &d.EndedBy, &d.EndReason)
	d.Scope = "routeros_version"
	if d.DeviceID != 0 {
		d.Scope = "device"
	}
	return d, err
}

func (s *Store) SecurityDecision(ctx context.Context, deviceID, decisionID int64) (SecurityDecision, error) {
	return scanDecision(s.db.QueryRowContext(ctx, `SELECT `+decisionColumns+` FROM security_decisions WHERE id=? AND (device_id=? OR device_id IS NULL)`, decisionID, deviceID))
}

func decisionState(ctx context.Context, q decisionQuery, id int64) (SecurityDecisionState, error) {
	s := SecurityDecisionState{DeviceID: id, Latest: map[string]SecurityDecision{}, Revisions: map[string]int64{}}
	if err := q.QueryRowContext(ctx, `SELECT os_version,security_version_epoch,instance_id FROM devices WHERE id=?`, id).Scan(&s.Version, &s.Epoch, &s.InstanceID); err != nil {
		return s, err
	}
	revisions, err := q.QueryContext(ctx, `SELECT cve,revision FROM security_decision_revisions WHERE version=?`, s.Version)
	if err != nil {
		return s, err
	}
	for revisions.Next() {
		var cve string
		var revision int64
		if err = revisions.Scan(&cve, &revision); err != nil {
			revisions.Close()
			return s, err
		}
		s.Revisions[cve] = revision
	}
	err = revisions.Err()
	revisions.Close()
	if err != nil {
		return s, err
	}
	rows, err := q.QueryContext(ctx, `SELECT `+decisionColumns+` FROM security_decisions WHERE id IN (SELECT max(id) FROM security_decisions WHERE (device_id=? OR device_id IS NULL) AND version=? GROUP BY cve)`, id, s.Version)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return s, err
		}
		s.Latest[d.CVE] = d
	}
	return s, rows.Err()
}

func (s *Store) SecurityDecisionState(ctx context.Context, id int64) (SecurityDecisionState, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SecurityDecisionState{}, err
	}
	defer tx.Rollback()
	result, err := decisionState(ctx, tx, id)
	return result, err
}

func decisionEvidence(ctx context.Context, q decisionQuery) (map[string][]securityfeed.Record, error) {
	out := map[string][]securityfeed.Record{}
	rows, err := q.QueryContext(ctx, `SELECT source,snapshot FROM security_feed_state WHERE source IN ('nvd','cve-program') AND length(snapshot)>0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var source string
		var body []byte
		if err = rows.Scan(&source, &body); err != nil {
			return nil, err
		}
		var snap securityfeed.Snapshot
		if json.Unmarshal(body, &snap) != nil || snap.Format != 1 || snap.Source != source {
			return nil, errors.New("unreadable security evidence")
		}
		for _, r := range snap.Records {
			if r.Source != source {
				return nil, errors.New("inconsistent security evidence")
			}
			out[r.ID] = append(out[r.ID], r)
		}
	}
	return out, rows.Err()
}

// SaveSecurityDecision re-reads authoritative inputs inside the same transaction
// as the history and audit writes. The web handler supplies an authenticated actor.
func (s *Store) SaveSecurityDecision(ctx context.Context, id int64, cve, token, verdict, rationale, actor string) error {
	rationale = strings.TrimSpace(rationale)
	if id <= 0 || !strings.HasPrefix(cve, "CVE-") || len(cve) > 64 || len(token) != 64 || len(actor) == 0 || len(actor) > 256 || len(rationale) > 2048 || (verdict != "applicable" && verdict != "not_applicable") {
		return errors.New("invalid security decision")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	state, err := decisionState(ctx, tx, id)
	if err != nil {
		return err
	}
	groups, err := decisionEvidence(ctx, tx)
	if err != nil {
		return err
	}
	evidence := groups[cve]
	if state.Token(cve, evidence) != token || !securityfeed.DecisionEligible(state.Version, evidence) {
		return ErrSecurityDecisionChanged
	}
	proof, err := json.Marshal(evidence)
	if err != nil || len(proof) > 1048576 {
		return errors.New("reviewed evidence exceeds the decision limit")
	}
	at := now()
	if _, err = tx.ExecContext(ctx, `UPDATE security_decisions SET ended_at=?,ended_by=?,end_reason='Replaced by a new decision' WHERE version=? AND cve=? AND ended_at=''`, at, actor, state.Version, cve); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO security_decisions(device_id,cve,version,version_epoch,evidence_digest,evidence_json,verdict,rationale,actor,created_at) VALUES(NULL,?,?,0,?,?,?,?,?,?)`, cve, state.Version, securityfeed.DecisionDigest(evidence), proof, verdict, rationale, actor, at)
	if err != nil {
		return err
	}
	decisionID, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,device_id,detail,mutating) VALUES(?,?,'security.decision',?,?,1)`, at, actor, id, fmt.Sprintf("decision=%d cve=%s version=%s scope=version verdict=%s", decisionID, cve, state.Version, verdict)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SecurityDecisionEvidence(ctx context.Context, deviceID, decisionID int64) ([]byte, error) {
	var body []byte
	err := s.db.QueryRowContext(ctx, `SELECT evidence_json FROM security_decisions WHERE (device_id=? OR device_id IS NULL) AND id=?`, deviceID, decisionID).Scan(&body)
	return body, err
}

func (s *Store) RevokeSecurityDecision(ctx context.Context, deviceID, decisionID int64, actor string) error {
	if actor == "" || len(actor) > 256 {
		return errors.New("invalid actor")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	at := now()
	res, err := tx.ExecContext(ctx, `UPDATE security_decisions SET ended_at=?,ended_by=?,end_reason='Revoked by operator' WHERE id=? AND (device_id=? OR device_id IS NULL) AND ended_at=''`, at, actor, decisionID, deviceID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrSecurityDecisionChanged
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,device_id,detail,mutating) VALUES(?,?,'security.decision_revoked',?,?,1)`, at, actor, deviceID, fmt.Sprintf("decision=%d", decisionID)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SecurityDecisionHistory(ctx context.Context, id int64, limit, offset int) ([]SecurityDecision, int, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, 0, errors.New("invalid decision history page")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM security_decisions WHERE (device_id=? OR device_id IS NULL)`, id).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+decisionColumns+` FROM security_decisions WHERE (device_id=? OR device_id IS NULL) ORDER BY id DESC LIMIT ? OFFSET ?`, id, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []SecurityDecision
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

// SecurityDecisionCounts is a current operator-decision summary, independent
// of the scheduled automatic assessment and its timestamp.
func (s *Store) SecurityDecisionCounts(ctx context.Context, id int64) (applicable, notApplicable int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT coalesce(sum(d.verdict='applicable'),0),coalesce(sum(d.verdict='not_applicable'),0) FROM devices v JOIN security_decisions d ON d.version=v.os_version AND (d.device_id=v.id OR d.device_id IS NULL) WHERE v.id=? AND d.ended_at='' AND (d.device_id IS NULL OR d.version_epoch=v.security_version_epoch)`, id).Scan(&applicable, &notApplicable)
	return
}

// Expiration is recorded in the source-update transaction. Even if a publisher
// later restores the old conditions, an expired decision never becomes active again.
func expireSecurityDecisions(ctx context.Context, tx *sql.Tx) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM security_decisions WHERE ended_at='')`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	evidence, err := decisionEvidence(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT cve,evidence_digest FROM security_decisions WHERE ended_at=''`)
	if err != nil {
		return err
	}
	type key struct{ cve, digest string }
	var expired []key
	for rows.Next() {
		var k key
		if err = rows.Scan(&k.cve, &k.digest); err != nil {
			rows.Close()
			return err
		}
		if securityfeed.DecisionDigest(evidence[k.cve]) != k.digest {
			expired = append(expired, k)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, k := range expired {
		if _, err = tx.ExecContext(ctx, `UPDATE security_decisions SET ended_at=?,ended_by='system',end_reason='Applicability evidence changed' WHERE cve=? AND evidence_digest=? AND ended_at=''`, now(), k.cve, k.digest); err != nil {
			return err
		}
	}
	return nil
}
