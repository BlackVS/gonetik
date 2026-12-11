package storageformat

import (
	"errors"
	"filippo.io/age"
	"fmt"
	"strings"
)

// Settings is the historical sealed S3 destination record. Pure validation
// describes its compatibility format and never constructs a storage client.
type Settings struct {
	Destination      Destination
	Credentials      Credentials
	Recipient        string
	AllocationBytes  int64
	ExcludeKeys      []string
	IncludeMultipart bool
}

func SettingsAAD(id int64) []byte { return []byte(fmt.Sprintf("s3-destination:%d", id)) }

func (s Settings) Validate() error {
	if len(s.Destination.Endpoint) > 2048 || len(s.Destination.Region) > 100 || len(s.Credentials.AccessKey) > 1024 || len(s.Credentials.SecretKey) > 4096 || len(s.Credentials.SessionToken) > 16384 {
		return errors.New("S3 settings exceed size limits")
	}
	if _, err := ValidateDestination(s.Destination); err != nil {
		return err
	}
	if s.Credentials.AccessKey == "" || s.Credentials.SecretKey == "" {
		return errors.New("S3 access key and secret key are required")
	}
	// Connection settings can be saved before archive encryption is configured.
	// Archive creation independently requires a valid recipient.
	if s.Recipient != "" {
		if _, err := age.ParseX25519Recipient(s.Recipient); err != nil {
			return errors.New("enter a valid age X25519 backup encryption public key, or leave it empty for connection testing; never enter the private key")
		}
	}
	if s.AllocationBytes <= 0 {
		return errors.New("planning allocation must be positive")
	}
	if len(s.ExcludeKeys) > 100 {
		return errors.New("at most 100 exact exclusion keys are allowed")
	}
	for _, key := range s.ExcludeKeys {
		if key == "" || len(key) > 1024 || strings.ContainsAny(key, "\r\n") {
			return errors.New("invalid exact exclusion key")
		}
	}
	return nil
}
