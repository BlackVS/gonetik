package recoveryexport

import (
	"encoding/base64"
	"encoding/json"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/storageformat"
	"golang.org/x/crypto/ssh"
)

// Recovery validates credential wire shapes and public compatibility records.
// It never imports the services that activate those credentials.
func usableServiceSecret(family string, plain []byte) bool {
	switch family {
	case "credentials":
		var v struct {
			Password string `json:"password,omitempty"`
			KeyPEM   string `json:"key_pem,omitempty"`
			KeyPass  string `json:"key_pass,omitempty"`
		}
		if !decodeCertificateJSON(plain, &v) || v.Password == "" && v.KeyPEM == "" {
			return false
		}
		if v.KeyPEM != "" {
			var err error
			if v.KeyPass != "" {
				_, err = ssh.ParsePrivateKeyWithPassphrase([]byte(v.KeyPEM), []byte(v.KeyPass))
			} else {
				_, err = ssh.ParsePrivateKey([]byte(v.KeyPEM))
			}
			return err == nil
		}
		return true
	case "users":
		// Enrollment stores raw 20-byte SHA-1 TOTP seeds, not their base32 URI form.
		return len(plain) == 20
	case "wg_peers":
		key, err := base64.StdEncoding.DecodeString(string(plain))
		defer clear(key)
		return err == nil && len(key) == 32
	case "notification_settings":
		var v config.Notifications
		return decodeCertificateJSON(plain, &v)
	case "s3_destinations":
		var v storageformat.Settings
		return json.Unmarshal(plain, &v) == nil && v.Validate() == nil
	case "instance_signing_key":
		return len(plain) == 32
	}
	return false
}
