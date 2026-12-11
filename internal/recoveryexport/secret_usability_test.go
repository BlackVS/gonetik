package recoveryexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"
)

func TestServiceSecretUsability(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require(t, err)
	raw, err := json.Marshal(map[string]string{"key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	require(t, err)
	for _, item := range []struct {
		family string
		body   []byte
		valid  bool
	}{
		{"credentials", []byte(`{"password":"fixture"}`), true},
		{"credentials", raw, true},
		{"credentials", []byte(`{"key_pem":"not a key"}`), false},
		{"credentials", []byte(`{}`), false},
		{"users", bytes.Repeat([]byte{1}, 20), true},
		{"users", []byte("not a seed"), false},
		{"wg_peers", []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))), true},
		{"wg_peers", []byte("bad key"), false},
		{"s3_destinations", []byte(`{"Destination":{"endpoint":"https://storage.example","region":"local","bucket":"backups"},"Credentials":{"AccessKey":"test","SecretKey":"test","SessionToken":""},"Recipient":"","AllocationBytes":1000000,"ExcludeKeys":null,"IncludeMultipart":true}`), true},
		{"s3_destinations", []byte(`{}`), false},
	} {
		if usableServiceSecret(item.family, item.body) != item.valid {
			t.Fatalf("unexpected validity for %s", item.family)
		}
	}
}
