package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	s3copy "github.com/BlackVS/gonetik/internal/storageformat"
)

const testS3Recipient = "telegram:v1:test"

func TestS3AlertMigrationPreservesCertificate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE schema_migrations(version TEXT PRIMARY KEY,applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	files, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Name() >= "0036_s3_alerts.sql" {
			continue
		}
		body, err := migrations.ReadFile("migrations/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(body)); err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(`INSERT INTO schema_migrations VALUES(?,?)`, strings.TrimSuffix(f.Name(), ".sql"), now()); err != nil {
			t.Fatal(err)
		}
	}
	expiry := time.Now().UTC().Truncate(time.Second).Add(40 * 24 * time.Hour)
	body, err := json.Marshal(s3copy.Inspection{CertificateExpiresAt: &expiry})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO s3_destinations(id,name,revision,sealed) VALUES(1,'fixture',1,X'01')`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO s3_monitoring(destination_id,enabled,latest,last_success) VALUES(1,1,?,?)`, []byte(`{"failure":"connection"}`), body); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m, err := s.S3Monitoring(context.Background(), 1)
	if err != nil || m.Alerts || !m.Enabled || m.CertificateExpiresAt == nil || !m.CertificateExpiresAt.Equal(expiry) {
		t.Fatal(m, err)
	}
}

func TestS3IncidentTransitionsAndRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "alerts.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	seal := func(int64) ([]byte, error) { return []byte("fixture"), nil }
	id, err := s.SaveS3Destination(ctx, 0, 0, "fixture", "admin", seal)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	if err = s.SetS3Monitoring(ctx, id, 1, 0, true, "admin", at); err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Alerts(ctx, id, 1, 1, true, "admin", at); err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Alerts(ctx, id, 1, 1, false, "admin", at); !errors.Is(err, ErrS3DestinationConflict) {
		t.Fatal("stale confirmation", err)
	}
	step := func(r s3copy.Inspection, recipients ...string) {
		t.Helper()
		c, e := s.ClaimS3Monitor(ctx, "worker", at)
		if e != nil {
			t.Fatal(e)
		}
		r.StartedAt = at
		r.FinishedAt = at
		ok, e := s.CompleteS3MonitorWithAlerts(ctx, c, r, 3, at, recipients, 0)
		if e != nil || !ok {
			t.Fatal(ok, e)
		}
		at = at.Add(time.Hour)
	}
	history := func(want int) []S3Alert {
		t.Helper()
		a, e := s.S3AlertHistory(ctx, id)
		if e != nil || len(a) != want {
			t.Fatalf("history %d want %d: %+v %v", len(a), want, a, e)
		}
		return a
	}
	step(s3copy.Inspection{Complete: true, Capacity: "ok"}, testS3Recipient)
	history(0)
	expires := at.Add(20 * 24 * time.Hour)
	step(s3copy.Inspection{Complete: true, Capacity: "alert", CertificateExpiresAt: &expires}, testS3Recipient)
	history(2)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	step(s3copy.Inspection{Complete: true, Capacity: "alert", CertificateExpiresAt: &expires}, testS3Recipient)
	history(2)
	// An incomplete scan must not turn a partial low count into recovery.
	step(s3copy.Inspection{Failure: "authorization", Capacity: "ok"}, testS3Recipient)
	history(3)
	step(s3copy.Inspection{Failure: "tls", Capacity: "ok"}, testS3Recipient)
	history(3)
	// A new recipient gets current failures, never the old recipient's recovery.
	step(s3copy.Inspection{Complete: true, Capacity: "warning"}, testS3Recipient, "email:v1:new")
	history(7)
	renewed := at.Add(90 * 24 * time.Hour)
	step(s3copy.Inspection{Complete: true, Capacity: "ok", CertificateExpiresAt: &renewed}, testS3Recipient, "email:v1:new")
	history(11)
	step(s3copy.Inspection{Complete: true, Capacity: "ok", CertificateExpiresAt: &renewed}, testS3Recipient, "email:v1:new")
	history(11)
	// A credential/settings edit cancels old deliveries and begins a fresh baseline.
	if _, err = s.SaveS3Destination(ctx, id, 1, "edited", "admin", seal); err != nil {
		t.Fatal(err)
	}
	for _, a := range history(11) {
		if a.DeliveryState != "cancelled" {
			t.Fatal(a)
		}
	}
	if _, err = s.ClaimS3Alert(ctx, testS3Recipient, "sender", at); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	step(s3copy.Inspection{Complete: true, Capacity: "ok"}, testS3Recipient)
	history(11)
	m, _ := s.S3Monitoring(ctx, id)
	if err = s.SetS3Monitoring(ctx, id, 2, m.Generation, false, "admin", at); err != nil {
		t.Fatal(err)
	}
	m, _ = s.S3Monitoring(ctx, id)
	if err = s.SetS3Alerts(ctx, id, 2, m.Generation, true, "admin", at); !errors.Is(err, ErrS3DestinationConflict) {
		t.Fatal("enabled without checks", err)
	}
}

func TestS3AlertDeliveryFencingAndOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result BackupDeliveryResult
		delay  time.Duration
		state  string
	}{
		{"sent", BackupDeliverySent, 0, "sent"}, {"rejected", BackupDeliveryRejected, 0, "failed"}, {"rate_unknown", BackupDeliveryRateUnknown, 0, "failed"}, {"retry", BackupDeliveryRetry, 0, "pending"}, {"uncertain", BackupDeliveryAcceptanceUnknown, 0, "pending"}, {"rate_limited", BackupDeliveryRateLimited, 5 * time.Minute, "pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "alerts.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx := context.Background()
			at := time.Now().UTC().Truncate(time.Second)
			id, err := s.SaveS3Destination(ctx, 0, 0, "fixture", "admin", func(int64) ([]byte, error) { return []byte("fixture"), nil })
			if err != nil {
				t.Fatal(err)
			}
			if err = s.SetS3Monitoring(ctx, id, 1, 0, true, "admin", at); err != nil {
				t.Fatal(err)
			}
			if err = s.SetS3Alerts(ctx, id, 1, 1, true, "admin", at); err != nil {
				t.Fatal(err)
			}
			c, err := s.ClaimS3Monitor(ctx, "inspect", at)
			if err != nil {
				t.Fatal(err)
			}
			ok, err := s.CompleteS3MonitorWithAlerts(ctx, c, s3copy.Inspection{StartedAt: at, FinishedAt: at, Failure: "connection"}, 3, at, []string{testS3Recipient}, 0)
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			a, err := s.ClaimS3Alert(ctx, testS3Recipient, "first", at)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.ClaimS3Alert(ctx, testS3Recipient, "second", at); !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("duplicate claim", err)
			}
			replacement, err := s.ClaimS3Alert(ctx, testS3Recipient, "second", at.Add(time.Minute))
			if err != nil || replacement.Attempts != 2 {
				t.Fatal(replacement, err)
			}
			if err = s.CompleteS3Alert(ctx, a, "first", BackupDeliverySent, 0, at.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			history, _ := s.S3AlertHistory(ctx, id)
			if history[0].DeliveryState != "sending" {
				t.Fatal("late sender won", history)
			}
			if err = s.CompleteS3Alert(ctx, replacement, "second", tc.result, tc.delay, at.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			history, _ = s.S3AlertHistory(ctx, id)
			if history[0].DeliveryState != tc.state {
				t.Fatal(history)
			}
			if tc.state == "pending" {
				if _, err = s.ClaimS3Alert(ctx, testS3Recipient, "too-soon", at.Add(2*time.Minute)); !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("backoff", err)
				}
				final, err := s.ClaimS3Alert(ctx, testS3Recipient, "third", at.Add(10*time.Minute))
				if err != nil || final.Attempts != 3 {
					t.Fatal(final, err)
				}
				if _, err = s.ClaimS3Alert(ctx, testS3Recipient, "fourth", at.Add(12*time.Minute)); !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("attempt budget", err)
				}
				history, _ = s.S3AlertHistory(ctx, id)
				if history[0].DeliveryState != "failed" {
					t.Fatal(history)
				}
			}
		})
	}
}

func TestS3AlertRevisionAndDisable(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	id, err := s.SaveS3Destination(ctx, 0, 0, "fixture", "admin", func(int64) ([]byte, error) { return []byte("fixture"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Monitoring(ctx, id, 1, 0, true, "admin", at); err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Alerts(ctx, id, 1, 1, true, "admin", at); err != nil {
		t.Fatal(err)
	}
	c, err := s.ClaimS3Monitor(ctx, "inspect", at)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SaveNotificationSettings(ctx, 0, []byte("fixture"), "admin"); err != nil {
		t.Fatal(err)
	}
	result := s3copy.Inspection{StartedAt: at, FinishedAt: at, Failure: "tls"}
	if ok, err := s.CompleteS3MonitorWithAlerts(ctx, c, result, 1, at, []string{testS3Recipient}, 0); err != nil || !ok {
		t.Fatal(ok, err)
	}
	a, _ := s.S3AlertHistory(ctx, id)
	if len(a) != 0 {
		t.Fatal("stale recipients", a)
	}
	c, err = s.ClaimS3Monitor(ctx, "next", at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Alerts(ctx, id, 1, 2, false, "admin", at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.CompleteS3MonitorWithAlerts(ctx, c, result, 1, at.Add(time.Hour), []string{testS3Recipient}, 1); err != nil || ok {
		t.Fatal("late result", ok, err)
	}
	if _, err = s.ClaimS3Alert(ctx, testS3Recipient, "sender", at.Add(time.Hour)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
}

func TestS3CertificateAgingAndRecoveryOrder(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	id, err := s.SaveS3Destination(ctx, 0, 0, "fixture", "admin", func(int64) ([]byte, error) { return []byte("fixture"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Monitoring(ctx, id, 1, 0, true, "admin", at); err != nil {
		t.Fatal(err)
	}
	if err = s.SetS3Alerts(ctx, id, 1, 1, true, "admin", at); err != nil {
		t.Fatal(err)
	}
	step := func(when time.Time, r s3copy.Inspection) {
		t.Helper()
		c, err := s.ClaimS3Monitor(ctx, "worker", when)
		if err != nil {
			t.Fatal(err)
		}
		r.StartedAt = when
		r.FinishedAt = when
		if ok, err := s.CompleteS3MonitorWithAlerts(ctx, c, r, 1, when, []string{testS3Recipient}, 0); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	expiry := at.Add(31 * 24 * time.Hour)
	step(at, s3copy.Inspection{Complete: true, Capacity: "ok", CertificateExpiresAt: &expiry})
	step(at.Add(2*24*time.Hour), s3copy.Inspection{Failure: "tls"})
	step(at.Add(25*24*time.Hour), s3copy.Inspection{Failure: "tls"})
	step(at.Add(32*24*time.Hour), s3copy.Inspection{Failure: "tls"})
	rows, _ := s.S3AlertHistory(ctx, id)
	if len(rows) != 4 || rows[0].State != "expired" || rows[1].State != "urgent" || rows[2].State != "warning" {
		t.Fatal(rows)
	}
	renewed := at.Add(100 * 24 * time.Hour)
	step(at.Add(33*24*time.Hour), s3copy.Inspection{Failure: "response", CertificateExpiresAt: &renewed})
	step(at.Add(34*24*time.Hour), s3copy.Inspection{Failure: "connection"})
	rows, _ = s.S3AlertHistory(ctx, id)
	if len(rows) != 5 || rows[0].Category != "certificate" || rows[0].State != "ok" {
		t.Fatal("forgot certificate from partial scan", rows)
	}
	m, err := s.S3Monitoring(ctx, id)
	if err != nil || m.CertificateExpiresAt == nil || !m.CertificateExpiresAt.Equal(renewed) {
		t.Fatal(m, err)
	}
	step(at.Add(35*24*time.Hour), s3copy.Inspection{Complete: true, Capacity: "ok", CertificateExpiresAt: &renewed})
	rows, _ = s.S3AlertHistory(ctx, id)
	if len(rows) != 6 {
		t.Fatal(rows)
	}
	// Access recovery cannot overtake its earlier undelivered incident.
	first, err := s.ClaimS3Alert(ctx, testS3Recipient, "sender", at.Add(36*24*time.Hour))
	if err != nil || first.Category != "access" || first.State != "failed" {
		t.Fatal(first, err)
	}
	second, err := s.ClaimS3Alert(ctx, testS3Recipient, "other", at.Add(36*24*time.Hour))
	if err != nil || second.Category != "certificate" || second.State != "warning" {
		t.Fatal(second, err)
	}
	if err = s.CompleteS3Alert(ctx, first, "sender", BackupDeliverySent, 0, at.Add(36*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	recovered, err := s.ClaimS3Alert(ctx, testS3Recipient, "sender", at.Add(36*24*time.Hour))
	if err != nil || recovered.Category != "access" || recovered.State != "ok" {
		t.Fatal(recovered, err)
	}
}
