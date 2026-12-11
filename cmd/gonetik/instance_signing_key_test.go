package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
)

func TestInstanceSigningKeyCommands(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", dir)
	master := filepath.Join(dir, "master.key")
	if _, err := secret.LoadOrCreate(master); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		t.Helper()
		cmd := rootCmd()
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetArgs(append([]string{"instance", "signing-key"}, args...))
		err := cmd.Execute()
		return output.String(), err
	}
	if output, err := run("show"); err == nil || output != "" {
		t.Fatal("show created an identity")
	}
	if output, err := run("init"); err == nil || output != "" {
		t.Fatal("unconfirmed initialization succeeded")
	}
	initial, err := run("init", "--confirm")
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err = json.Unmarshal([]byte(initial), &value); err != nil {
		t.Fatal(err)
	}
	if len(value) != 4 || value["format"] != "gonetik-instance-signing-key" || value["version"] != float64(1) || value["algorithm"] != "Ed25519" {
		t.Fatalf("unexpected public document: %s", initial)
	}
	key, err := base64.StdEncoding.DecodeString(value["public_key"].(string))
	if err != nil || len(key) != 32 {
		t.Fatal("invalid public key")
	}
	for _, args := range [][]string{{"init", "--confirm"}, {"show"}} {
		output, err := run(args...)
		if err != nil || output != initial {
			t.Fatalf("identity changed: %v", err)
		}
	}
	if err = os.Remove(master); err != nil {
		t.Fatal(err)
	}
	if output, err := run("init", "--confirm"); err == nil || output != "" {
		t.Fatal("missing master key accepted")
	}
	if _, err = os.Stat(master); !os.IsNotExist(err) {
		t.Fatal("missing master key silently replaced")
	}
}
