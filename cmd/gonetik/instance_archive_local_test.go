//go:build !gonetik_pro

package main

import (
	"bytes"
	"crypto/ed25519"
	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"testing"
)

func qualifyInstanceArchiveS3(t *testing.T, dir, data, private, public string, identity *age.X25519Identity, key ed25519.PrivateKey, manifest recoveryexport.InstanceManifest, raw []byte, ciphertext *bytes.Buffer, args *[]string, run func(...string) ([]byte, error)) {
}
