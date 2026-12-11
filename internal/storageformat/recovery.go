// Package storageformat owns portable evidence shapes without network access.
package storageformat

import "time"

type DownloadOptions struct {
	Key, Version, Output, SHA256 string
	MaxBytes                     int64
	Timeout                      time.Duration
}

type RecoveryDownload struct {
	Destination           Destination `json:"destination"`
	Key                   string      `json:"key"`
	Version               string      `json:"version"`
	Path                  string      `json:"path"`
	Bytes                 int64       `json:"bytes"`
	SHA256                string      `json:"sha256"`
	ExpectedDigestMatched bool        `json:"expected_digest_matched"`
}
