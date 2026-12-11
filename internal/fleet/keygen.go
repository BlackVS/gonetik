package fleet

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"

	"golang.org/x/crypto/ssh"
)

// GenerateSSHKey returns a new private key for storage through CredentialSpec.
// Callers must never include it in responses or audit details.
func GenerateSSHKey() (string, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(key, "gonetik")
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(block)), nil
}
