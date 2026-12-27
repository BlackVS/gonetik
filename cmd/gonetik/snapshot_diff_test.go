package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

func TestSnapshotDiffModes(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("data_dir: %q\n", filepath.Join(dir, "data"))), 0600); err != nil {
		t.Fatal(err)
	}
	_, st, _, err := open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	id, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		cmd := snapshotCmd(&cfg)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetArgs(append([]string{"diff", "r1"}, args...))
		err := cmd.Execute()
		return out.String(), err
	}
	if _, err := run(); err == nil {
		t.Fatal("expected empty history error")
	}
	var ids []string
	for i, name := range []string{"alpha", "bravo", "charlie", "delta"} {
		z := snapshot.Compress("/ip pool\nadd name=" + name + "\n")
		sid, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: id, Reason: domain.ReasonManual, Sensitive: i%2 == 1}, z, z)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, fmt.Sprint(sid))
		if i == 1 {
			if out, err := run(); err == nil || out != "" {
				t.Fatal("expected no matching previous capture")
			}
		}
	}
	for _, tc := range []struct {
		args     []string
		old, new string
	}{
		{nil, "bravo", "delta"},
		{[]string{"--new", ids[0]}, "bravo", "delta"},
		{[]string{"--old", ids[0], "--new", ids[1]}, "alpha", "bravo"},
	} {
		out, err := run(tc.args...)
		if err != nil || !strings.Contains(out, tc.old) || !strings.Contains(out, tc.new) {
			t.Errorf("want %s and %s, error %v", tc.old, tc.new, err)
		}
	}
}
