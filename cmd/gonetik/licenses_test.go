package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/legalnotices"
)

func TestLicensesWithoutConfiguration(t *testing.T) {
	cmd := rootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--config", filepath.Join(t.TempDir(), "missing-config.yaml"), "licenses"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if out.String() != legalnotices.Text || !bytes.Contains(out.Bytes(), []byte("Bigelow & Holmes")) {
		t.Fatal("notice bundle was not printed")
	}
}

type brokenNoticeWriter struct{}

func (brokenNoticeWriter) Write([]byte) (int, error) { return 0, errors.New("destination closed") }
func TestLicensesReportsWriteFailure(t *testing.T) {
	cmd := rootCmd()
	cmd.SetOut(brokenNoticeWriter{})
	cmd.SetArgs([]string{"licenses"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("write failure hidden")
	}
}
