// Package config loads Gonetik server configuration: defaults, overridden by
// an optional YAML file, overridden by GONETIK_* environment variables
// ("__" is the nesting delimiter: GONETIK_API__LISTEN -> api.listen,
// GONETIK_DATA_DIR -> data_dir).
package config

import (
	"fmt"
	"github.com/BlackVS/gonetik/internal/notify"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

// Config is the full server configuration.
type Config struct {
	DataDir         string   `koanf:"data_dir"`
	DoHPrivateHosts []string `koanf:"doh_private_hosts,omitempty"`

	API struct {
		Listen  string `koanf:"listen"`
		TLSCert string `koanf:"tls_cert"` // empty -> self-signed under DataDir/tls
		TLSKey  string `koanf:"tls_key"`
		// ExternalURL is the https URL operators browse to; its hostname is
		// the WebAuthn rpID and it is the allowed passkey origin. Empty means
		// https://localhost:<listen port> (works with the self-signed cert).
		ExternalURL string `koanf:"external_url"`
	} `koanf:"api"`

	Auth struct {
		// Require2FA blocks web login for covered users until they enroll a
		// second factor: off | admins | all. API tokens are unaffected.
		Require2FA string `koanf:"require_2fa"`
	} `koanf:"auth"`

	Log struct {
		Level  string `koanf:"level"`  // debug|info|warn|error
		Format string `koanf:"format"` // text|json
	} `koanf:"log"`

	Jobs struct {
		Workers int `koanf:"workers"`
	} `koanf:"jobs"`

	Notify Notifications `koanf:"notify"`

	Retention struct {
		ChangedDays   int `koanf:"changed_days"`
		UnchangedDays int `koanf:"unchanged_days"`
		// BinaryDays ages out binary backups (their encrypted blobs included);
		// BinaryKeepLast newest per device always survive, and backups a change
		// plan still references for rollback are never pruned.
		BinaryDays     int `koanf:"binary_days"`
		BinaryKeepLast int `koanf:"binary_keep_last"`
		// AuditDays ages out audit-log entries.
		AuditDays int `koanf:"audit_days"`
	} `koanf:"retention"`

	// InstanceBackup lets the daemon show the scheduled whole-service backup's
	// status. The daemon only reads the coordinator's state file. omitzero keeps
	// a configuration captured before these keys existed decodable on recovery.
	InstanceBackup struct {
		// StateDir is the coordinator's state directory; empty shows no status.
		StateDir string `koanf:"state_dir"`
		// MaxAge is how old the last successful backup may be before it is overdue.
		MaxAge time.Duration `koanf:"max_age"`
	} `koanf:"instance_backup,omitzero"`
}

// DefaultInstanceBackupMaxAge allows a weekly whole-service backup one day of slack.
const DefaultInstanceBackupMaxAge = 8 * 24 * time.Hour

// DBPath is the SQLite database location.
func (c Config) DBPath() string { return filepath.Join(c.DataDir, "gonetik.db") }

// MasterKeyPath is the secret-box master key location.
func (c Config) MasterKeyPath() string { return filepath.Join(c.DataDir, "master.key") }

// TLSDir is where self-signed certificates are generated.
func (c Config) TLSDir() string { return filepath.Join(c.DataDir, "tls") }

// BlobDir is where age-encrypted binary backups are stored.
func (c Config) BlobDir() string { return filepath.Join(c.DataDir, "blobs") }

// AdvisoryFeedPath is where `update advisories` looks for the locally
// mirrored security feed by default.
//
// It lives with the data rather than in the working directory: a default of
// "./advisories.yaml" would silently check a different file — or none —
// depending on where the command was run from, which for a security check is
// a way to be told nothing while appearing to work.
func (c Config) AdvisoryFeedPath() string { return filepath.Join(c.DataDir, "advisories.yaml") }

// Load reads configuration. path is the YAML file to load; empty means
// defaults + environment only, a missing named file is an error. It decodes
// retained notification settings without constructing or validating adapters.
func Load(path string) (*Config, error) {
	return load(path, nil, true)
}

// LoadForBackupAlertStatus reads configuration for inspecting persisted alerts.
// Native destination preflight is skipped: the caller does not send messages
// and may not have the service's secrets. Other validation is unchanged.
// Sender paths must use LoadWithNotifications or the composed registry.
func LoadForBackupAlertStatus(path string) (*Config, error) {
	return load(path, nil, true)
}

// LoadForReportSuspension reads offline state configuration without requiring
// sender secrets or a destination supplied only by the service environment.
// It must not be used to construct a sender. Other validation is unchanged.
func LoadForReportSuspension(path string) (*Config, error) {
	return load(path, nil, false)
}

// LoadWithNotifications validates only adapters present in this composition.
func LoadWithNotifications(path string, registry notify.Registry) (*Config, error) {
	return load(path, &registry, true)
}

func load(path string, registry *notify.Registry, requireDestination bool) (*Config, error) {
	k := koanf.New(".")

	defaults := map[string]any{
		"data_dir":                   defaultDataDir(),
		"api.listen":                 "127.0.0.1:9443",
		"auth.require_2fa":           "off",
		"log.level":                  "info",
		"log.format":                 "text",
		"jobs.workers":               8,
		"retention.changed_days":     365,
		"retention.unchanged_days":   30,
		"retention.binary_days":      180,
		"retention.binary_keep_last": 3,
		"retention.audit_days":       365,
		"instance_backup.max_age":    DefaultInstanceBackupMaxAge.String(),
	}
	if err := k.Load(confmap.Provider(defaults, "."), nil); err != nil {
		return nil, err
	}

	if path != "" {
		if err := k.Load(file.Provider(path), yaml.Parser()); err != nil {
			return nil, fmt.Errorf("config file %s: %w", path, err)
		}
	}

	if err := k.Load(env.Provider("GONETIK_", ".", func(s string) string {
		return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(s, "GONETIK_")), "__", ".")
	}), nil); err != nil {
		return nil, err
	}

	var cfg Config
	if err := k.Unmarshal("", &cfg); err != nil {
		return nil, err
	}
	if cfg.Jobs.Workers < 1 {
		return nil, fmt.Errorf("jobs.workers must be >= 1")
	}
	if cfg.Notify.BackupOverdue && !cfg.Notify.BackupAlerts {
		return nil, fmt.Errorf("notify.backup_overdue requires notify.backup_alerts")
	}
	if registry != nil {
		if _, err := registry.Destinations(cfg.Notify); err != nil {
			return nil, err
		}
	}
	if requireDestination && cfg.Notify.BackupAlerts && cfg.Notify.WebhookURL == "" && !cfg.Notify.Telegram.Enabled && !cfg.Notify.Email.Enabled {
		return nil, fmt.Errorf("notify.backup_alerts requires a webhook or an enabled native destination")
	}
	switch cfg.Auth.Require2FA {
	case "off", "admins", "all":
	default:
		return nil, fmt.Errorf("auth.require_2fa must be off, admins, or all (got %q)", cfg.Auth.Require2FA)
	}
	if dir := cfg.InstanceBackup.StateDir; dir != "" && !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("instance_backup.state_dir must be an absolute path")
	}
	// A bare number is nanoseconds; an hour as the floor catches a missing unit.
	if cfg.InstanceBackup.MaxAge < time.Hour {
		return nil, fmt.Errorf("instance_backup.max_age must be a duration of at least 1h, such as 192h (got %s)", cfg.InstanceBackup.MaxAge)
	}
	if cfg.API.ExternalURL != "" {
		u, err := url.Parse(cfg.API.ExternalURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, fmt.Errorf("api.external_url must be an https URL (got %q)", cfg.API.ExternalURL)
		}
		if u.Path != "" && u.Path != "/" {
			return nil, fmt.Errorf("api.external_url must not have a path (got %q)", cfg.API.ExternalURL)
		}
	}
	return &cfg, nil
}

// defaultDataDir picks a per-user data directory so a plain `gonetik serve`
// works without configuration.
func defaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "gonetik")
	}
	return "gonetik-data"
}
