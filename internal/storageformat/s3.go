// Package storageformat owns persisted external-storage metadata and offline
// validation. It contains no client, request signing or remote operations.
package storageformat

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// These bounds are part of the existing journal compatibility contract.
const MaxArchiveBytes int64 = 10 << 30
const PartBytes int64 = 16 << 20
const MaxParts = int(MaxArchiveBytes / PartBytes)

type Destination struct {
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	Bucket   string `json:"bucket"`
}

type Credentials struct{ AccessKey, SecretKey, SessionToken string }

// Record contains ciphertext metadata only. A journal describes exactly one copy.
type Record struct {
	ArchiveFamily      ArchiveFamily `json:"archive_family,omitempty"`
	Destination        Destination   `json:"destination"`
	Key                string        `json:"key"`
	SHA256             string        `json:"sha256"`
	Bytes              int64         `json:"bytes"`
	MinimumDays        int           `json:"minimum_days"`
	Multipart          bool          `json:"multipart,omitempty"`
	MultipartInitiated time.Time     `json:"multipart_initiated,omitempty"`
	Transfer           *Transfer     `json:"transfer,omitempty"`
	Versions           []string      `json:"versions"`
	RetainUntil        time.Time     `json:"retain_until"`
	VerifiedAt         time.Time     `json:"verified_at"`
	StoppedUnconfirmed bool          `json:"stopped_unconfirmed,omitempty"`
}

// Inspection contains observed logical object bytes, not physical storage usage.
// Incomplete counts are partial and must not replace a last success.
type Inspection struct {
	StartedAt            time.Time  `json:"started_at"`
	FinishedAt           time.Time  `json:"finished_at"`
	Complete             bool       `json:"complete"`
	Failure              string     `json:"failure,omitempty"`
	CertificateExpiresAt *time.Time `json:"certificate_expires_at,omitempty"`
	Versions             int64      `json:"versions"`
	Bytes                int64      `json:"bytes"`
	ExcludedVersions     int64      `json:"excluded_versions"`
	Pages                int        `json:"pages"`
	AllocationBytes      int64      `json:"allocation_bytes"`
	Capacity             string     `json:"capacity"`
	MultipartMeasured    bool       `json:"multipart_measured"`
	MultipartUploads     int64      `json:"multipart_uploads"`
	MultipartParts       int64      `json:"multipart_parts"`
	MultipartBytes       int64      `json:"multipart_bytes"`
	ExcludedUploads      int64      `json:"excluded_uploads"`
	TotalBytes           int64      `json:"total_bytes"`
}

type Part struct {
	Number int    `xml:"PartNumber" json:"number"`
	ETag   string `xml:"ETag" json:"etag"`
	Size   int64  `xml:"-" json:"size"`
	SHA256 string `xml:"-" json:"sha256"`
}

type Transfer struct {
	Initiated time.Time `json:"initiated"`
	Started   bool      `json:"started"`
	UploadID  string    `json:"upload_id"`
	Parts     []Part    `json:"parts"`
	Aborted   bool      `json:"aborted"`
}

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ValidateDestination validates and normalizes public S3 connection metadata.
func ValidateDestination(destination Destination) (Destination, error) {
	u, err := url.Parse(destination.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return Destination{}, errors.New("S3 endpoint must be an HTTPS origin without credentials, path, query or fragment")
	}
	if !namePattern.MatchString(destination.Bucket) || strings.Contains(destination.Bucket, "..") || destination.Region == "" || strings.ContainsAny(destination.Region, " /\r\n\t") {
		return Destination{}, errors.New("invalid S3 bucket or region")
	}
	destination.Endpoint = strings.TrimSuffix(destination.Endpoint, "/")
	return destination, nil
}
