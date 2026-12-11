package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/configaudit"
	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestAuditCLIIncompleteAssessment(t *testing.T) {
	for _, tc := range []struct {
		name, version, body string
		category            configaudit.Category
		incomplete, failed  bool
	}{
		{"clean", "7.24.2", "/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset ssh disabled=yes\nset reverse-proxy disabled=yes\n/ip ssh\nset strong-crypto=yes\n/ip firewall filter\nadd chain=input action=drop\n", configaudit.CatSecurity, false, false},
		{"zero major", "0.0", "/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset ssh disabled=yes\n/ip ssh\nset strong-crypto=yes\n/ip firewall filter\nadd chain=input action=drop\n", configaudit.CatSecurity, true, false},
		{"malformed suffix", "7.25beta!", "/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset ssh disabled=yes\nset reverse-proxy disabled=yes\n/ip ssh\nset strong-crypto=yes\n/ip firewall filter\nadd chain=input action=drop\n", configaudit.CatSecurity, true, false},
		{"zero findings but incomplete", "", "/ip service\nset telnet disabled=yes\nset ftp disabled=yes\nset www disabled=yes\nset api disabled=yes\nset ssh disabled=yes\nset reverse-proxy disabled=yes\n/ip ssh\nset strong-crypto=yes\n/ip firewall filter\nadd chain=input action=drop\n", configaudit.CatSecurity, true, false},
		{"missing version", "", "/ip service\nset telnet disabled=no\n", configaudit.CatSecurity, true, false},
		{"unknown switch", "7.24.2", "/interface ethernet switch vlan\nadd ports=ether2 switch=switch1 vlan-id=20\n", configaudit.CatLegacy, true, false},
		{"no snapshot", "7.24.2", "", configaudit.CatSecurity, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			if err := os.WriteFile(path, []byte(fmt.Sprintf("data_dir: %q\n", filepath.ToSlash(dir))), 0600); err != nil {
				t.Fatal(err)
			}
			st, err := sqlite.Open(filepath.Join(dir, "gonetik.db"))
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			id, err := st.CreateDevice(ctx, domain.Device{Name: "fixture", Address: "unreachable"})
			if err != nil {
				t.Fatal(err)
			}
			if err = st.UpdateDeviceFacts(ctx, id, domain.Device{OSVersion: tc.version}); err != nil {
				t.Fatal(err)
			}
			if tc.body != "" {
				_, err = st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, SHA256: "fixture", OSVersion: tc.version, Reason: domain.ReasonManual}, snapshot.Compress(tc.body), snapshot.Compress(tc.body))
				if err != nil {
					t.Fatal(err)
				}
			}
			st.Close()
			cmd := auditRunCmd(&path, "config", "test", tc.category)
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"fixture"})
			err = cmd.Execute()
			if (err != nil) != (tc.incomplete || tc.failed) {
				t.Fatalf("error=%v output=%s", err, out.String())
			}
			if strings.Contains(out.String(), "INCOMPLETE") != tc.incomplete {
				t.Fatalf("output=%s", out.String())
			}
			if tc.name == "missing version" && !strings.Contains(out.String(), "telnet") {
				t.Fatalf("known finding lost: %s", out.String())
			}
		})
	}
}
