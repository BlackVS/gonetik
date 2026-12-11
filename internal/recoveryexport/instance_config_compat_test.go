package recoveryexport

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
)

// Recovery accepts a captured configuration only when re-encoding it gives the
// same document. An archive taken before the instance_backup keys existed has
// no such object and must still decode; one taken with them keeps their values.
func TestRecoveryConfigurationAcrossInstanceBackupKeys(t *testing.T) {
	var cfg config.Config
	cfg.DataDir = "/var/lib/gonetik"
	cfg.Jobs.Workers = 8
	cfg.InstanceBackup.StateDir = "/var/lib/gonetik-instance-backup"
	cfg.InstanceBackup.MaxAge = 192 * time.Hour
	current, err := config.CaptureJSON(cfg)
	require(t, err)
	decoded, err := decodeRecoveryConfiguration(current)
	if err != nil || decoded.InstanceBackup != cfg.InstanceBackup {
		t.Fatalf("a capture with the keys: %+v %v", decoded.InstanceBackup, err)
	}

	var document map[string]json.RawMessage
	require(t, json.Unmarshal(current, &document))
	if _, ok := document["instance_backup"]; !ok {
		t.Fatal("the capture does not carry the configured keys")
	}
	delete(document, "instance_backup")
	earlier, err := json.Marshal(document)
	require(t, err)
	decoded, err = decodeRecoveryConfiguration(earlier)
	if err != nil || decoded.DataDir != cfg.DataDir || decoded.InstanceBackup.StateDir != "" || decoded.InstanceBackup.MaxAge != 0 {
		t.Fatalf("a capture from before the keys existed: %+v %v", decoded.InstanceBackup, err)
	}
}
