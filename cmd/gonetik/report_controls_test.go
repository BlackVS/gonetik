package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
)

func TestReportGenericCLIControlsRefused(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("data_dir: %q\n", filepath.ToSlash(filepath.Join(dir, "state")))), 0600); err != nil {
				t.Fatal(err)
			}
			_, st, _, err := open(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			id, err := st.CreateJobDef(context.Background(), domain.JobDefinition{Name: "report", Kind: domain.JobReport, CronExpr: "CRON_TZ=UTC 0 5 * * 1", Enabled: enabled, Params: map[string]string{"sections": "storage", "recipients": "operator@example.test"}})
			st.Close()
			if err != nil {
				t.Fatal(err)
			}
			verb := "enable"
			if enabled {
				verb = "disable"
			}
			root := rootCmd()
			root.SetArgs([]string{"--config", cfgPath, "job", verb, "report"})
			root.SetOut(io.Discard)
			root.SetErr(io.Discard)
			if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "confirmed report controls") {
				t.Fatalf("CLI result: %v", err)
			}
			_, st, _, err = open(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			d, err := st.JobDefByID(context.Background(), id)
			if err != nil || d.Enabled != enabled {
				t.Fatalf("mutated report: %+v %v", d, err)
			}
		})
	}
}
