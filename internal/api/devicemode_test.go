package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"
	"github.com/BlackVS/gonetik/internal/jobs"
)

// modeDialer serves one canned Facts, so a check can be driven end to end
// through the real handler without a device.
type modeDialer struct{ facts driver.Facts }

func (d modeDialer) Dial(context.Context, domain.Device) (driver.Session, error) {
	return modeSession{d.facts}, nil
}

type modeSession struct{ facts driver.Facts }

func (s modeSession) Close() error { return nil }
func (s modeSession) Run(context.Context, string) (string, error) {
	return "", nil
}
func (s modeSession) Facts(context.Context) (driver.Facts, error) { return s.facts, nil }

// device-mode is in no config export, so a check is the only way it reaches an
// API client — and a FLAGGED router is the one thing a caller must not have to
// run the CLI to discover. A read that failed is reported by ABSENCE, never by
// a flagged:false nobody read.
func TestDeviceCheckReportsDeviceMode(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode driver.DeviceMode
		want map[string]any
	}{{
		name: "flagged",
		mode: driver.DeviceMode{Known: true, Mode: "advanced", Flagged: true, FlaggingEnabled: true},
		want: map[string]any{"mode": "advanced", "flagged": true, "flagging_enabled": true},
	}, {
		name: "healthy",
		mode: driver.DeviceMode{Known: true, Mode: "home", FlaggingEnabled: true},
		want: map[string]any{"mode": "home", "flagged": false, "flagging_enabled": true},
	}, {
		name: "could not be read",
		mode: driver.DeviceMode{},
		want: nil,
	}} {
		t.Run(tc.name, func(t *testing.T) {
			s, st := newTestServer(t)
			s.Engine = jobs.New(st, modeDialer{driver.Facts{
				Identity: "r1", OSVersion: "7.24.2", Mode: tc.mode,
			}}, nil, slog.New(slog.DiscardHandler), 1)
			s.Engine.Box = newBox(t)
			srv := httptest.NewServer(s.Handler())
			defer srv.Close()
			admin := restClient{t, srv.URL, mintToken(t, st, []string{"admin"})}

			resp := admin.expect("POST", "/api/v1/devices",
				`{"name":"r1","address":"10.0.0.1","username":"gonetik","password":"pw"}`, http.StatusCreated)
			var created struct {
				ID int64 `json:"id"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()

			resp = admin.expect("POST",
				"/api/v1/devices/"+strconv.FormatInt(created.ID, 10)+"/check", "", http.StatusOK)
			var body map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()

			got, present := body["device_mode"]
			if tc.want == nil {
				if present {
					t.Fatalf("device-mode was never read; reporting it at all invents a verdict: %v", got)
				}
				return
			}
			if !present {
				t.Fatalf("the check must carry device-mode when it was read: %v", body)
			}
			m, ok := got.(map[string]any)
			if !ok {
				t.Fatalf("device_mode is not an object: %T %v", got, got)
			}
			for k, want := range tc.want {
				if m[k] != want {
					t.Errorf("device_mode[%q] = %v, want %v", k, m[k], want)
				}
			}
		})
	}
}
