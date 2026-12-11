package recoveryexport

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/storageformat"
)

func TestInstanceRecoveryKit(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32)).Public().(ed25519.PublicKey)
	kit, err := NewInstanceRecoveryKit(storageformat.Destination{Endpoint: "https://storage.example.test/", Region: "local", Bucket: "backups"}, identity.Recipient().String(), key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(kit)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseInstanceRecoveryKit(raw)
	if err != nil {
		t.Fatal(err)
	}
	public, err := parsed.PublicSigningKey()
	if err != nil || !bytes.Equal(public, key) || parsed.CheckIdentity(identity) != nil || parsed.Destination.Endpoint != "https://storage.example.test" {
		t.Fatal("kit round trip failed")
	}
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if parsed.CheckIdentity(other) == nil || parsed.CheckIdentity(nil) == nil {
		t.Fatal("wrong identity accepted")
	}
	for name, invalid := range map[string]string{
		"unknown":   strings.Replace(string(raw), `"version":1`, `"extra":1,"version":1`, 1),
		"duplicate": strings.Replace(string(raw), `"version":1`, `"version":1,"version":1`, 1),
		"missing":   strings.Replace(string(raw), `"version":1,`, "", 1),
		"future":    strings.Replace(string(raw), `"version":1`, `"version":2`, 1),
		"null":      strings.Replace(string(raw), `"version":1`, `"version":null`, 1),
		"private":   strings.Replace(string(raw), identity.Recipient().String(), identity.String(), 1),
		"http":      strings.Replace(string(raw), "https://", "http://", 1),
		"userinfo":  strings.Replace(string(raw), "https://", "https://secret@", 1),
		"prefix":    strings.Replace(string(raw), InstanceObjectPrefix, "gonetik/archives/", 1),
		"signer":    strings.Replace(string(raw), kit.SigningKey.PublicKey, "bad", 1),
		"checklist": strings.Replace(string(raw), instanceKitMaterial[0], "other", 1),
		"trailing":  string(raw) + "{}",
		"huge":      strings.Repeat(" ", InstanceKitMaxBytes) + string(raw),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseInstanceRecoveryKit([]byte(invalid)); err == nil {
				t.Fatal("invalid kit accepted")
			}
		})
	}
}
