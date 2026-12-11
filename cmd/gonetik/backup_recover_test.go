package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func TestRecoveryCLIGuidedLocal(t *testing.T) {
	f := seedRecoveryCLI(t)
	for _, verify := range []bool{true, false} {
		name := "published"
		if verify {
			name = "verify"
		}
		t.Run(name, func(t *testing.T) {
			output := filepath.Join(f.root, name)
			args := []string{"backup", "recover", "--headless", "--archive", f.archive, "--identity-file", f.identity, "--output-dir", output}
			if verify {
				args = append(args, "--verify-only")
			} else {
				args = append(args, "--confirm")
			}
			data, err := f.run(t, args...)
			recoveryMust(t, err)
			var result recoverResult
			recoveryMust(t, json.Unmarshal(data, &result))
			if result.Preview == nil || len(result.Preview.Catalog.Devices) != 1 || len(result.Preview.Catalog.Artifacts) != 2 {
				t.Fatalf("missing preview: %s", data)
			}
			if verify {
				if result.State != "verified" || result.Cleanup != "removed" {
					t.Fatalf("verification result: %s", data)
				}
				if _, err := os.Stat(output); !os.IsNotExist(err) {
					t.Fatal("verification left state")
				}
			} else {
				if result.State != "committed" || result.Cleanup != "retained" || !result.Preview.Operation.Protected {
					t.Fatalf("publication result: %s", data)
				}
				st, _, storage, err := openRecovery(context.Background(), result.Config, false)
				recoveryMust(t, err)
				defer st.Close()
				collection, err := storage.Collection(context.Background(), result.Preview.Operation.ID)
				recoveryMust(t, err)
				if len(collection.Catalog.Artifacts) != 2 || len(collection.Links) != 0 {
					t.Fatal("collection is missing artifacts or has live router associations")
				}
			}
		})
	}
}

func TestRecoveryGuidedInterruptAtPreview(t *testing.T) {
	f := seedRecoveryCLI(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	output := filepath.Join(f.root, "interrupted")
	// Cancellation at the confirmation prompt must clean the already prepared
	// collection even while terminal input is blocked.
	var preview bytes.Buffer
	result, err := runRecover(ctx, reader, callbackWriter{write: func(p []byte) (int, error) {
		n, e := preview.Write(p)
		if strings.Contains(string(p), "Type recover") {
			cancel()
		}
		return n, e
	}}, f.cfg, recoverOptions{Archive: f.archive, Identity: f.identity, Output: output})
	if err == nil || result.Cleanup != "removed" {
		t.Fatalf("interrupt: %+v, %v", result, err)
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("interrupted state remains")
	}
}

type callbackWriter struct{ write func([]byte) (int, error) }

func (w callbackWriter) Write(p []byte) (int, error) { return w.write(p) }

func TestRecoveryGuidedIgnoresApplicationStateOverride(t *testing.T) {
	f := seedRecoveryCLI(t)
	t.Setenv("GONETIK_DATA_DIR", filepath.Join(f.root, "must-not-create"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := runRecover(ctx, strings.NewReader(""), io.Discard, f.cfg, recoverOptions{Archive: f.archive, Identity: f.identity, Output: filepath.Join(f.root, "isolated"), Headless: true, Confirm: true})
	recoveryMust(t, err)
	if r.State != "committed" {
		t.Fatal(r.State)
	}
	if _, err = os.Stat(os.Getenv("GONETIK_DATA_DIR")); !os.IsNotExist(err) {
		t.Fatal("environment redirected recovery")
	}
}

func TestRecoveryGuidedFailureCleanup(t *testing.T) {
	f := seedRecoveryCLI(t)
	wrong, err := age.GenerateX25519Identity()
	recoveryMust(t, err)
	wrongPath := filepath.Join(f.root, "wrong.txt")
	recoveryMust(t, os.WriteFile(wrongPath, []byte(wrong.String()), 0600))
	corrupt := filepath.Join(f.root, "corrupt.age")
	raw, err := os.ReadFile(f.archive)
	recoveryMust(t, err)
	raw[len(raw)-1] ^= 1
	recoveryMust(t, os.WriteFile(corrupt, raw, 0600))
	for _, name := range []string{"wrong-key", "corrupt", "existing", "cancelled-context", "no-confirm"} {
		t.Run(name, func(t *testing.T) {
			o := recoverOptions{Archive: f.archive, Identity: f.identity, Output: filepath.Join(f.root, name), Headless: true, Confirm: true}
			ctx := context.Background()
			switch name {
			case "wrong-key":
				o.Identity = wrongPath
			case "corrupt":
				o.Archive = corrupt
			case "existing":
				recoveryMust(t, os.Mkdir(o.Output, 0700))
				recoveryMust(t, os.WriteFile(filepath.Join(o.Output, "keep"), []byte("keep"), 0600))
			case "cancelled-context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "no-confirm":
				o.Confirm = false
			}
			r, e := runRecover(ctx, strings.NewReader(""), &bytes.Buffer{}, f.cfg, o)
			if e == nil {
				t.Fatal("expected refusal")
			}
			if name == "existing" {
				if _, e = os.Stat(filepath.Join(o.Output, "keep")); e != nil {
					t.Fatal("existing files changed")
				}
			} else if _, e = os.Stat(o.Output); !os.IsNotExist(e) {
				t.Fatalf("temporary state left: %+v", r)
			}
		})
	}
}

func TestRecoveryGuidedWizardConfirmation(t *testing.T) {
	f := seedRecoveryCLI(t)
	for _, answer := range []string{"no\n", "recover\n", ""} {
		name := "declined"
		if answer == "recover\n" {
			name = "accepted"
		}
		if answer == "" {
			name = "eof"
		}
		t.Run(name, func(t *testing.T) {
			var preview bytes.Buffer
			o := recoverOptions{Archive: f.archive, Identity: f.identity, Output: filepath.Join(f.root, name)}
			r, e := runRecover(context.Background(), strings.NewReader(answer), &preview, f.cfg, o)
			if answer != "" {
				recoveryMust(t, e)
			} else if e == nil {
				t.Fatal("EOF must not authorize recovery")
			}
			if !strings.Contains(preview.String(), "source-router") || !strings.Contains(preview.String(), "binary") || !strings.Contains(preview.String(), "Type recover") {
				t.Fatal("missing operator preview")
			}
			if strings.Contains(preview.String(), "synthetic-password") {
				t.Fatal("password leaked")
			}
			if name == "accepted" {
				if r.State != "committed" {
					t.Fatal(r.State)
				}
			} else if r.Cleanup != "removed" {
				t.Fatal("declined preparation retained", r.Cleanup)
			}
		})
	}
}
