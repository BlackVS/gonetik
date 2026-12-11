package recoveryexport

import (
	"encoding/json"
	"testing"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/secret"
)

func TestPreparedHoldRejectsEnabledControls(t *testing.T) {
	for _, query := range []string{
		`UPDATE maintenance_hold SET held=0`,
		`UPDATE job_definitions SET enabled=1`,
		`UPDATE job_runs SET state='queued' WHERE id=2`,
		`UPDATE update_campaigns SET state='rolling' WHERE id=1`,
		`UPDATE external_copies SET fence='active'`,
		`UPDATE s3_monitoring SET enabled=1`,
		`UPDATE api_tokens SET expires_at=NULL`,
	} {
		t.Run(query, func(t *testing.T) {
			db, box, _ := normalizationFixture(t)
			report, err := NormalizeInstanceDatabase(t.Context(), db, box, normalizationOperation, normalizationSnapshot)
			require(t, err)
			r := &Reader{db: db, box: box}
			require(t, r.verifyPreparedHold(t.Context(), report))
			normalizationSQL(t, db, query)
			if r.verifyPreparedHold(t.Context(), report) == nil {
				t.Fatal("enabled control accepted")
			}
		})
	}
}

func TestPreparedHoldRejectsNotificationReenable(t *testing.T) {
	db, box, _ := normalizationFixture(t)
	report, err := NormalizeInstanceDatabase(t.Context(), db, box, normalizationOperation, normalizationSnapshot)
	require(t, err)
	var settings config.Notifications
	settings.Telegram.Enabled = true
	raw, err := json.Marshal(settings)
	require(t, err)
	sealed, err := box.Seal(raw, secret.NotificationSettingsAAD())
	require(t, err)
	normalizationSQL(t, db, `UPDATE notification_settings SET sealed=?`, sealed)
	if (&Reader{db: db, box: box}).verifyPreparedHold(t.Context(), report) == nil {
		t.Fatal("enabled notification accepted")
	}
}
