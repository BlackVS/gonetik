package recoveryexport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/config"
)

func layoutFixture(t *testing.T, tls bool) (InstanceManifest, map[string][]byte) {
	t.Helper()
	m, payload, _, _ := instanceFixture(t)
	m.Roots = append(m.Roots, InstanceRoot{"state/external-copies", "/var/lib/gonetik-external-copies"})
	id := strings.Repeat("d", 32)
	payload["state/external-copies/"+id+"/archive.tar.age"] = []byte("ciphertext")
	payload["state/external-copies/"+id+"/transfer.sqlite"] = []byte("journal")
	if tls {
		payload["deployment/tls/cert.pem"] = []byte("certificate")
		payload["deployment/tls/key.pem"] = []byte("private key")
	}
	instanceFixtureFiles(&m, payload)
	return m, payload
}

func layoutPlan(t *testing.T, m InstanceManifest) InstanceRecoveryLayout {
	t.Helper()
	raw, err := json.Marshal(m)
	require(t, err)
	p, err := PlanInstanceRecoveryLayout(t.Context(), raw, "/replacement/installation")
	require(t, err)
	return p
}

func TestInstanceLayoutRelocationAndReplay(t *testing.T) {
	m, _ := layoutFixture(t, true)
	p := layoutPlan(t, m)
	want := map[string]string{
		"state/database":         "data/gonetik.db",
		"state/master-key":       "data/master.key",
		"deployment/config.json": "deployment/config.json",
		"software/gonetik":       "software/gonetik",
		"deployment/tls/key.pem": "deployment/tls/key.pem",
		"state/external-copies/" + strings.Repeat("d", 32) + "/transfer.sqlite": "data-external-copies/" + strings.Repeat("d", 32) + "/transfer.sqlite",
	}
	for _, file := range p.Report().Files {
		if target, ok := want[file.Logical]; ok {
			if file.Relative != target {
				t.Fatal(file)
			}
			delete(want, file.Logical)
		}
	}
	if len(want) != 0 {
		t.Fatal(want)
	}
	if !reflect.DeepEqual(p.Report(), layoutPlan(t, m).Report()) {
		t.Fatal("plan changed on replay")
	}
	r := p.Report()
	r.Files[0].Relative = "changed"
	if p.Report().Files[0].Relative == "changed" {
		t.Fatal("report aliases internal plan")
	}

	var cfg config.Config
	cfg.DataDir = "/var/lib/gonetik"
	cfg.API.TLSCert = "/etc/certs/server.crt"
	cfg.API.TLSKey = "/etc/certs/server.key"
	cfg.API.Listen = "127.0.0.1:9443"
	cfg.API.ExternalURL = "https://example.invalid"
	cfg.Auth.Require2FA = "all"
	cfg.Jobs.Workers = 3
	cfg.Retention.AuditDays = 365
	cfg.Notify.BackupAlerts = true
	cfg.Notify.BackupOverdue = true
	cfg.Notify.Email.Enabled = true
	cfg.Notify.Email.Password = "secret-with-/var/lib/gonetik-inside"
	cfg.Notify.Telegram.Enabled = true
	cfg.Notify.Telegram.BotToken = "private-token"
	cfg.Notify.WebhookURL = "https://example.invalid/var/lib/gonetik"
	original := cfg
	got, err := p.RebaseConfiguration(cfg)
	require(t, err)
	wantCfg := cfg
	wantCfg.DataDir = "/replacement/installation/data"
	wantCfg.API.TLSCert = "/replacement/installation/deployment/tls/cert.pem"
	wantCfg.API.TLSKey = "/replacement/installation/deployment/tls/key.pem"
	wantCfg.Notify.BackupAlerts = false
	wantCfg.Notify.BackupOverdue = false
	wantCfg.Notify.Email.Enabled = false
	wantCfg.Notify.Telegram.Enabled = false
	wantCfg.Notify.WebhookURL = ""
	if !reflect.DeepEqual(got, wantCfg) || !reflect.DeepEqual(cfg, original) {
		t.Fatal("configuration fields changed unexpectedly")
	}
	if cfg.Notify.WebhookURL == "" || got.Notify.WebhookURL != "" {
		t.Fatal("webhook must remain only in the original configuration")
	}
	again, err := p.RebaseConfiguration(got)
	require(t, err)
	if !reflect.DeepEqual(again, got) {
		t.Fatal("configuration replay changed values")
	}
	report, _ := json.Marshal(p.Report())
	if bytes.Contains(report, []byte("private-token")) || bytes.Contains(report, []byte("secret-with")) {
		t.Fatal("report contains secrets")
	}
}

func TestInstanceLayoutReceipt(t *testing.T) {
	m, _ := layoutFixture(t, false)
	p := layoutPlan(t, m)
	id := strings.Repeat("e", 32) // A closed operation need not still have a file.
	old := "/var/lib/gonetik-external-copies/" + id + "/archive.tar.age"
	raw, _ := json.Marshal(map[string]any{"output": old, "ciphertext_bytes": 9007199254740993, "other": map[string]any{"path-like-text": old}, "sha256": "unchanged"})
	original := append([]byte(nil), raw...)
	got, err := p.RebaseCaptureReceipt(id, raw)
	require(t, err)
	var fields map[string]json.RawMessage
	require(t, json.Unmarshal(got, &fields))
	var output string
	require(t, json.Unmarshal(fields["output"], &output))
	if output != "/replacement/installation/data-external-copies/"+id+"/archive.tar.age" {
		t.Fatal(output)
	}
	var before map[string]json.RawMessage
	require(t, json.Unmarshal(raw, &before))
	delete(fields, "output")
	delete(before, "output")
	if !reflect.DeepEqual(fields, before) || !bytes.Equal(raw, original) {
		t.Fatal("receipt metadata or input changed")
	}
	again, err := p.RebaseCaptureReceipt(id, got)
	require(t, err)
	if !bytes.Equal(got, again) {
		t.Fatal("receipt replay changed bytes")
	}
	for _, bad := range []string{"null", `{}`, `{"output":null}`, `{"output":42}`, `{"output":"/other"}`, `{"output":"x","output":"y"}`, `{"output":"x"} {}`, strings.Repeat(" ", 65537)} {
		if _, err = p.RebaseCaptureReceipt(id, []byte(bad)); err == nil {
			t.Fatalf("accepted bad receipt: %.40s", bad)
		}
	}
	if _, err = p.RebaseCaptureReceipt("../bad", raw); err == nil {
		t.Fatal("invalid operation accepted")
	}
}

func TestInstanceLayoutRejectsUnsafeInputs(t *testing.T) {
	for _, which := range []string{"platform", "traversal", "alias", "ancestor", "reserved", "tls", "missing", "roots", "overlap", "relative", "dotdot", "root", "cancel"} {
		t.Run(which, func(t *testing.T) {
			m, payload := layoutFixture(t, false)
			target := "/replacement/installation"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch which {
			case "platform":
				m.Producer.OS = "windows"
			case "traversal":
				payload["state/../outside"] = []byte("x")
			case "alias":
				payload["state/GONETIK.DB"] = []byte("x")
			case "ancestor":
				payload["state/gonetik.db/child"] = []byte("x")
			case "reserved":
				payload["deployment/.gonetik-recovery-pending"] = []byte("x")
			case "tls":
				payload["deployment/tls/cert.pem"] = []byte("x")
			case "missing":
				delete(payload, "state/database")
			case "roots":
				m.Roots[3].OriginalPath = "/other"
			case "overlap":
				target = "/var/lib/gonetik/restore"
			case "relative":
				target = "relative"
			case "dotdot":
				target = "/new/../other"
			case "root":
				target = "/"
			case "cancel":
				cancel()
			}
			instanceFixtureFiles(&m, payload)
			raw, _ := json.Marshal(m)
			_, err := PlanInstanceRecoveryLayout(ctx, raw, target)
			if err == nil {
				t.Fatal("unsafe layout accepted")
			}
			if which == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func TestInstanceLayoutOptionalTLSAndZeroPlan(t *testing.T) {
	m, _ := layoutFixture(t, false)
	p := layoutPlan(t, m)
	var cfg config.Config
	cfg.DataDir = "/var/lib/gonetik"
	got, err := p.RebaseConfiguration(cfg)
	require(t, err)
	if got.API.TLSCert != "" || got.API.TLSKey != "" {
		t.Fatal("absent TLS invented")
	}
	cfg.API.TLSCert = "/missing"
	if _, err = p.RebaseConfiguration(cfg); err == nil {
		t.Fatal("missing TLS accepted")
	}
	cfg.API.TLSCert = ""
	cfg.DataDir = "/other"
	if _, err = p.RebaseConfiguration(cfg); err == nil {
		t.Fatal("wrong data root accepted")
	}
	var zero InstanceRecoveryLayout
	if _, err = zero.RebaseConfiguration(cfg); err == nil {
		t.Fatal("zero plan accepted")
	}
	if _, err = zero.RebaseCaptureReceipt(strings.Repeat("a", 32), []byte(`{}`)); err == nil {
		t.Fatal("zero receipt plan accepted")
	}
}
