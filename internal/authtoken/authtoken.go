// Package authtoken mints and hashes gonetik API-token secrets. It is a leaf
// package so every surface (CLI, REST, web UI) shares one token format
// without importing each other.
package authtoken

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

// Mint generates a bearer-token secret in the canonical gntk_ format.
func Mint() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // crypto/rand.Read never returns an error
	return "gntk_" + hex.EncodeToString(raw)
}

// Hash is the canonical token -> stored-hash transform (sha256 hex).
func Hash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
