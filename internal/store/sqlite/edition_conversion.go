package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/BlackVS/gonetik/internal/stateaccess"
)

func checkInstallationEdition(ctx context.Context, db *sql.DB, target string) error {
	switch target {
	case "community", "home", "pro", "full":
	default:
		return errors.New("unknown installation edition")
	}
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='installation_edition'`).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return nil
	}
	var saved string
	err := db.QueryRowContext(ctx, `SELECT edition FROM installation_edition WHERE id=1`).Scan(&saved)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if saved != target {
		return fmt.Errorf("state belongs to the %s edition; use a confirmed edition upgrade before starting %s", saved, target)
	}
	return nil
}

type EditionSchedule struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Cron    string `json:"cron"`
	Params  string `json:"-"`
	Targets string `json:"-"`
}

// EditionPlan exposes consequences, never credentials or recipient addresses.
type EditionPlan struct {
	From            string            `json:"from"`
	To              string            `json:"to"`
	Schedules       []EditionSchedule `json:"schedules"`
	StorageMonitors int64             `json:"storage_monitors"`
	PendingStorage  int64             `json:"pending_storage"`
	PendingWebhook  int64             `json:"pending_webhook"`
	Digest          string            `json:"digest"`
}

func InspectEditionState(ctx context.Context, db *sql.DB, from, to, schemaMin, schemaMax string, require2FA bool) (EditionPlan, error) {
	if err := checkKnownSchema(ctx, db); err != nil {
		return EditionPlan{}, err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return EditionPlan{}, err
	}
	defer tx.Rollback()
	return inspectEditionTx(ctx, tx, from, to, schemaMin, schemaMax, require2FA)
}

// Preview and apply must suspend exactly the same active definitions.
const proOnlySchedules = "enabled=1 AND kind IN ('report','external_copy','dns_forwarders')"

func inspectEditionTx(ctx context.Context, tx *sql.Tx, from, to, lo, hi string, require2FA bool) (EditionPlan, error) {
	out := EditionPlan{From: from, To: to, Schedules: []EditionSchedule{}}
	var schema string
	if err := tx.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&schema); err != nil {
		return out, err
	}
	if schema < lo || schema > hi {
		return out, errors.New("installed database is outside the signed target schema range")
	}
	var current string
	if err := tx.QueryRowContext(ctx, `SELECT edition FROM installation_edition WHERE id=1`).Scan(&current); err != nil {
		return out, err
	}
	if current != from {
		return out, errors.New("installation edition changed; prepare another preview")
	}
	// Home and Pro have identical login factors. Community-to-paid upgrades
	// preserve every Community factor; no conversion weakens the login policy.
	var admins int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users u WHERE disabled=0 AND role='admin' AND password_hash LIKE '$argon2id$%' AND (?=0 OR (totp_confirmed=1 AND length(totp_seed_sealed)>0) OR EXISTS(SELECT 1 FROM webauthn_credentials w WHERE w.user_id=u.id AND length(w.public_key)>0))`, require2FA).Scan(&admins); err != nil {
		return out, err
	}
	if admins == 0 {
		return out, errors.New("a working administrator login satisfying the current second-factor policy is required")
	}
	if from == "pro" && to == "home" {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM s3_monitoring WHERE enabled=1`).Scan(&out.StorageMonitors); err != nil {
			return out, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM s3_alerts WHERE delivery_state IN ('pending','sending')`).Scan(&out.PendingStorage); err != nil {
			return out, err
		}
		var custody int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM external_copies WHERE closed=0 OR reservation<>0`).Scan(&custody); err != nil {
			return out, err
		}
		if custody != 0 {
			return out, errors.New("unfinished external-copy custody blocks Home conversion; reconcile it using Pro first")
		}
		rows, err := tx.QueryContext(ctx, `SELECT id,name,kind,coalesce(cron_expr,''),params,target_selector FROM job_definitions WHERE `+proOnlySchedules+` ORDER BY id`)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			if len(out.Schedules) >= 1000 {
				rows.Close()
				return out, errors.New("too many active Pro schedules for one conversion; disable schedules and check again")
			}
			var s EditionSchedule
			if err := rows.Scan(&s.ID, &s.Name, &s.Kind, &s.Cron, &s.Params, &s.Targets); err != nil {
				rows.Close()
				return out, err
			}
			out.Schedules = append(out.Schedules, s)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return out, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM backup_alert_deliveries WHERE (destination='webhook' OR destination LIKE 'webhook:%') AND delivery_state IN ('pending','sending'))+(SELECT count(*) FROM s3_alerts WHERE recipient LIKE 'webhook:%' AND delivery_state IN ('pending','sending'))`).Scan(&out.PendingWebhook); err != nil {
			return out, err
		}
	}
	// Freeze the affected identities, not only their counts. A replacement
	// delivery or destination must not inherit an older confirmation.
	inventory := sha256.New()
	if from == "pro" && to == "home" {
		for _, query := range []string{
			`SELECT json_array(m.destination_id,m.generation,d.revision) FROM s3_monitoring m JOIN s3_destinations d ON d.id=m.destination_id WHERE m.enabled=1 ORDER BY m.destination_id`,
			`SELECT json_array(id,destination_id,revision,generation,recipient) FROM s3_alerts WHERE delivery_state IN ('pending','sending') ORDER BY id`,
			`SELECT json_array(alert_id,destination) FROM backup_alert_deliveries WHERE (destination='webhook' OR destination LIKE 'webhook:%') AND delivery_state IN ('pending','sending') ORDER BY alert_id,destination`,
		} {
			rows, err := tx.QueryContext(ctx, query)
			if err != nil {
				return out, err
			}
			for rows.Next() {
				var row string
				if err := rows.Scan(&row); err != nil {
					rows.Close()
					return out, err
				}
				fmt.Fprintln(inventory, row)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return out, err
			}
			fmt.Fprintln(inventory, "end")
		}
	}
	// Include schedule parameters in confirmation identity, but never expose them.
	private := struct {
		Plan            EditionPlan
		Params, Targets []string
		Inventory       string
	}{Plan: out, Inventory: hex.EncodeToString(inventory.Sum(nil))}
	for _, s := range out.Schedules {
		private.Params = append(private.Params, s.Params)
		private.Targets = append(private.Targets, s.Targets)
	}
	raw, err := json.Marshal(private)
	if err != nil {
		return out, err
	}
	digest := sha256.Sum256(raw)
	out.Digest = hex.EncodeToString(digest[:])
	return out, nil
}

// ApplyEditionState requires the updater's existing exclusive owner and a
// complete verified rollback. It does not open a second state owner or migrate.
// On failure, unchanged is true only before a transaction starts or after
// an explicit successful rollback. Commit errors are always uncertain.
func ApplyEditionState(ctx context.Context, db *sql.DB, owner *stateaccess.Owner, plan EditionPlan, lo, hi string, require2FA bool) (unchanged bool, err error) {
	if owner == nil || !owner.Exclusive() {
		return true, errors.New("edition conversion requires exclusive stopped-state ownership")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return true, err
	}
	defer tx.Rollback()
	if err = applyEditionTx(ctx, tx, plan, lo, hi, require2FA); err != nil {
		rollbackErr := tx.Rollback()
		return rollbackErr == nil, errors.Join(err, rollbackErr)
	}
	return false, tx.Commit()
}

func applyEditionTx(ctx context.Context, tx *sql.Tx, plan EditionPlan, lo, hi string, require2FA bool) error {
	observed, err := inspectEditionTx(ctx, tx, plan.From, plan.To, lo, hi, require2FA)
	if err != nil {
		return err
	}
	if observed.Digest != plan.Digest {
		return errors.New("edition conversion preview is stale; prepare another preview")
	}
	if plan.From == "pro" && plan.To == "home" {
		if _, err = tx.ExecContext(ctx, `UPDATE s3_monitoring SET enabled=0,generation=generation+1,lease_token='',lease_until=0 WHERE enabled=1`); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE s3_alerts SET delivery_state='suspended',detail='Suspended by Home conversion; retained for history.',lease_owner='',lease_until=0 WHERE delivery_state IN ('pending','sending')`); err != nil {
			return err
		}
		// Home may never run deadline monitoring. Invalidate the previous
		// generation now, including successful copies without a watch:
		// a new watch would otherwise start at their last success.
		if _, err = tx.ExecContext(ctx, `INSERT INTO backup_schedule_watch(device_id,definition_id,fingerprint,anchor_at)
			SELECT DISTINCT r.device_id,d.id,'','' FROM job_definitions d
			JOIN job_runs r ON r.definition_id=d.id JOIN devices v ON v.id=r.device_id
			WHERE d.enabled=1 AND d.kind='external_copy' AND r.kind='external_copy' AND r.state='succeeded'
			ON CONFLICT(device_id,definition_id) DO NOTHING`); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE backup_schedule_watch SET fingerprint='' WHERE definition_id IN
			(SELECT id FROM job_definitions WHERE enabled=1 AND kind='external_copy')`); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE job_definitions SET enabled=0 WHERE `+proOnlySchedules); err != nil {
			return err
		}
		if err = setNotificationChannelSuspended(ctx, tx, "webhook", true, "updater"); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE installation_edition SET edition=? WHERE id=1`, plan.To); err != nil {
		return err
	}
	detail := fmt.Sprintf("%s to %s; suspended schedules=%d; pending webhook deliveries=%d; retained history and secrets", plan.From, plan.To, len(plan.Schedules), plan.PendingWebhook)
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_log(at,actor,action,detail,mutating) VALUES(?,'updater','edition.transition',?,1)`, now(), detail); err != nil {
		return err
	}
	return nil
}
