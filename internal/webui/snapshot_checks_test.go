package webui

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func snapshotChecksUI(t *testing.T, checked string) http.Handler {
	t.Helper()
	path := filepath.Join(t.TempDir(), "checks.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	for _, name := range []string{"fixture-router", "empty-router"} {
		if _, err := st.CreateDevice(ctx, domain.Device{Name: name, Address: "127.0.0.1"}); err != nil {
			t.Fatal(err)
		}
	}
	body := snapshot.Compress("/system identity\nset name=fixture-router\n")
	if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: 1, SHA256: "fixture", Reason: domain.ReasonManual}, body, body); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE config_snapshots SET taken_at = '2026-01-01T10:00:00Z', checked_at = ?`, checked); err != nil {
		t.Fatal(err)
	}
	root := chi.NewRouter()
	root.Mount("/ui", Handler(Config{Store: st, Sessions: fakeSessions{}, Logger: slog.New(slog.DiscardHandler)}))
	return root
}

func TestSnapshotCheckTimesRender(t *testing.T) {
	for _, checked := range []string{"2026-01-01T10:00:00Z", "2026-01-08T12:30:00Z"} {
		t.Run(checked, func(t *testing.T) {
			h := snapshotChecksUI(t, checked)
			takenTime, _ := time.Parse(time.RFC3339, "2026-01-01T10:00:00Z")
			checkedTime, _ := time.Parse(time.RFC3339, checked)
			takenText := takenTime.Local().Format("2006-01-02 15:04")
			checkedText := checkedTime.Local().Format("2006-01-02 15:04")
			for _, path := range []string{"/ui/devices/1", "/ui/devices/1/snapshots-fragment", "/ui/snapshots/1"} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
				body := strings.ReplaceAll(w.Body.String(), "\r\n", "\n")
				if w.Code != http.StatusOK {
					t.Fatalf("%s: %d %s", path, w.Code, body)
				}
				if !strings.Contains(body, "Last checked") || !strings.Contains(body, checkedText) || !strings.Contains(body, takenText) {
					t.Fatalf("%s missing separate times: %s", path, body)
				}
				if strings.Contains(path, "snapshots/1") {
					if !strings.Contains(body, fmt.Sprintf("<td>Last checked</td><td>%s", checkedText)) {
						t.Fatal("snapshot check time is mislabeled")
					}
				} else if !strings.Contains(body, fmt.Sprintf("<td class=\"muted\">%s</td>\n\t\t\t<td class=\"muted\">%s</td>", takenText, checkedText)) {
					t.Fatal("capture and check columns do not contain their respective timestamps")
				}
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/ui/devices/2", nil))
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `colspan="6" class="muted">No snapshots yet.`) {
				t.Fatal("empty snapshot table is misaligned")
			}
		})
	}
}
