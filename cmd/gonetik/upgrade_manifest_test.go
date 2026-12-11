package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/selfupdate"
)

func TestReleaseManifestCompiledIdentity(t *testing.T) {
	oldVersion, oldCommit, oldTree := version, commit, sourceTree
	t.Cleanup(func() { version, commit, sourceTree = oldVersion, oldCommit, oldTree })
	version, commit, sourceTree = "v0.16.0", strings.Repeat("a", 40), strings.Repeat("b", 40)
	for _, mode := range []string{"edition", "bridge", "wrong-version", "wrong-commit"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"gonetik-linux-amd64", "gonetik-windows-amd64.exe", "notes"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("synthetic artifact"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			output := filepath.Join(dir, "manifest.json")
			release, source := version, commit
			if mode == "wrong-version" {
				release = "v0.17.0"
			}
			if mode == "wrong-commit" {
				source = strings.Repeat("c", 40)
			}
			args := []string{"--directory", dir, "--release-version", release, "--source-commit", source, "--notes", filepath.Join(dir, "notes"), "--output", output}
			if mode == "bridge" {
				args = append(args, "--legacy-bridge")
			}
			cmd := releaseManifestCmd()
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs(args)
			err := cmd.Execute()
			isBridge := compiledUpgradeIdentity().Edition == "full"
			allowed := mode == "edition" && !isBridge || mode == "bridge" && isBridge
			if (err == nil) != allowed {
				t.Fatalf("allowed=%v: %v", allowed, err)
			}
			if !allowed {
				if _, statErr := os.Stat(output); !os.IsNotExist(statErr) {
					t.Fatal("refused request wrote a manifest")
				}
				return
			}
			raw, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var manifest selfupdate.Manifest
			if err = json.Unmarshal(raw, &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.Version != version || manifest.Commit != commit || len(manifest.Artifacts) != 2 {
				t.Fatal("manifest does not describe qualified artifacts")
			}
			if isBridge {
				if manifest.Schema != 1 || manifest.Edition != "full" {
					t.Fatal("bridge is not legacy compatible")
				}
			} else if manifest.Schema != 2 || manifest.Edition != compiledUpgradeIdentity().Edition || manifest.SourceTree != sourceTree || manifest.CapabilityDigest != compiledUpgradeIdentity().CapabilityDigest {
				t.Fatal("lost compiled identity")
			}
		})
	}
}
