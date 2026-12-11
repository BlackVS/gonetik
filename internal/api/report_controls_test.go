package api

import (
	"context"
	"fmt"
	"github.com/BlackVS/gonetik/internal/edition"
	"github.com/BlackVS/gonetik/internal/jobs"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestReportGenericRESTControlsRefused(t *testing.T) {
	s, st := newTestServer(t)
	s.Engine = jobs.New(st, nil, nil, s.Logger, 1)
	edition.Current().Configure(s.Engine)
	want, message := http.StatusBadRequest, "confirmed report controls"
	if !edition.Current().Capabilities.Has("reports.schedule") {
		want, message = http.StatusForbidden, "capability_unavailable"
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	admin := restClient{t, srv.URL, mintToken(t, st, []string{"admin"})}
	for _, enabled := range []bool{false, true} {
		id, err := st.CreateJobDef(context.Background(), domain.JobDefinition{Name: fmt.Sprint("report-", enabled), Kind: domain.JobReport, CronExpr: "CRON_TZ=UTC 0 5 * * 1", Enabled: enabled, Params: map[string]string{"sections": "storage", "recipients": "operator@example.test"}})
		if err != nil {
			t.Fatal(err)
		}
		resp := admin.expect("PATCH", fmt.Sprintf("/api/v1/jobs/%d", id), fmt.Sprintf(`{"enabled":%t}`, !enabled), want)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(body), message) {
			t.Fatalf("missing guidance: %s", body)
		}
		d, err := st.JobDefByID(context.Background(), id)
		if err != nil || d.Enabled != enabled {
			t.Fatalf("mutated report: %+v %v", d, err)
		}
	}
}
