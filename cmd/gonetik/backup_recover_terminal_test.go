//go:build linux

package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryCLIGuidedTerminal(t *testing.T) {
	binary := os.Getenv("GONETIK_RECOVERY_CLI_BINARY")
	if binary == "" {
		t.Skip("compiled CLI required for terminal drill")
	}
	script, err := exec.LookPath("script")
	if err != nil {
		t.Skip("util-linux script is required for terminal drill")
	}
	f := seedRecoveryCLI(t)
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	args := []string{binary, "backup", "recover", "--archive", f.archive, "--identity-file", f.identity, "--output-dir", filepath.Join(f.root, "terminal-collection")}
	for i := range args {
		args[i] = quote(args[i])
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, script, "-q", "-e", "-c", strings.Join(args, " "), "/dev/null")
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	command.Stdin = reader
	var transcript bytes.Buffer
	answered := false
	command.Stdout = callbackWriter{write: func(p []byte) (int, error) {
		n, e := transcript.Write(p)
		if !answered && strings.Contains(transcript.String(), "Type recover to continue:") {
			answered = true
			go func() { _, _ = io.WriteString(writer, "recover\n"); _ = writer.Close() }()
		}
		return n, e
	}}
	command.Stderr = command.Stdout
	err = command.Run()
	output := transcript.Bytes()
	if err != nil {
		t.Fatalf("terminal drill: %v: %s", err, output)
	}
	for _, want := range []string{"source-router", "Type recover", "\"state\": \"committed\"", "\"cleanup\": \"retained\""} {
		if !bytes.Contains(output, []byte(want)) {
			t.Fatalf("missing %q: %s", want, output)
		}
	}
	if bytes.Contains(output, []byte("synthetic-password")) {
		t.Fatal("password leaked")
	}
}
