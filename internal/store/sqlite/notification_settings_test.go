package sqlite

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestNotificationSettingsAtomicSave(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.SaveNotificationSettings(ctx, 0, []byte("sealed"), "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNotificationSettings(ctx, 0, []byte("stale"), "admin"); !errors.Is(err, ErrNotificationConflict) {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER reject_notification_audit BEFORE INSERT ON audit_log WHEN NEW.action='notifications.saved' BEGIN SELECT RAISE(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNotificationSettings(ctx, 1, []byte("changed"), "admin"); err == nil {
		t.Fatal("audit failure committed")
	}
	revision, sealed, err := s.NotificationSettings(ctx)
	if err != nil || revision != 1 || !bytes.Equal(sealed, []byte("sealed")) {
		t.Fatalf("partial save %d %v", revision, err)
	}
}
