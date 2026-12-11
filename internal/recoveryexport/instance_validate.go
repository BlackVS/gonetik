package recoveryexport

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"filippo.io/age"
)

type InstanceValidationLimits struct {
	CiphertextBytes int64
	ManifestBytes   int64
	PayloadBytes    int64
	Files           int
}

func DefaultInstanceValidationLimits() InstanceValidationLimits {
	return InstanceValidationLimits{CiphertextBytes: 10 << 30, ManifestBytes: 32 << 20, PayloadBytes: 8 << 30, Files: 100_000}
}

// InstanceValidationResult summarizes an archive whose signature and complete
// content were checked. The capture times and schema version come from the
// signed manifest: they say how old the recovered state is.
type InstanceValidationResult struct {
	SnapshotID      string `json:"snapshot_id"`
	CaptureStarted  string `json:"capture_started"`
	CaptureFinished string `json:"capture_finished"`
	SchemaVersion   string `json:"schema_version"`
	Files           int    `json:"files"`
	PayloadBytes    int64  `json:"payload_bytes"`
	CiphertextBytes int64  `json:"ciphertext_bytes"`
	SHA256          string `json:"sha256"`
}

// A sink receives provisional content. Only successful authenticated EOF commits
// validation; callers must never use partial output as an installation.
type instanceValidationSink struct {
	manifest func(InstanceManifest, []byte, []byte) error
	payload  func(InstanceFile, io.Reader) error
}

var errInvalidInstanceArchive = errors.New("invalid, untrusted or unsupported whole-service archive")

// ValidateInstanceArchive checks the complete encrypted stream and signed file
// inventory. It never opens a payload as a database or executes archived software.
// The caller owns I/O deadlines. Cancellation is checked between underlying reads.
func ValidateInstanceArchive(ctx context.Context, input io.Reader, identity *age.X25519Identity, signer ed25519.PublicKey, limits InstanceValidationLimits) (InstanceValidationResult, error) {
	result, err := validateInstanceArchive(ctx, input, identity, signer, limits, nil)
	if ctx.Err() != nil {
		return InstanceValidationResult{}, ctx.Err()
	}
	if err != nil {
		return InstanceValidationResult{}, errInvalidInstanceArchive
	}
	return result, nil
}

func validateInstanceArchive(ctx context.Context, input io.Reader, identity *age.X25519Identity, signer ed25519.PublicKey, l InstanceValidationLimits, sink *instanceValidationSink) (InstanceValidationResult, error) {
	if input == nil || identity == nil || len(signer) != ed25519.PublicKeySize || !validInstanceLimits(l) {
		return InstanceValidationResult{}, errInvalidInstanceArchive
	}
	cipher := &validationReader{ctx: ctx, r: input, limit: min(l.CiphertextBytes, 64<<10), digest: sha256.New()}
	plain, err := age.Decrypt(cipher, identity)
	if err != nil {
		return InstanceValidationResult{}, err
	}
	cipher.limit = l.CiphertextBytes
	stream := &validationReader{ctx: ctx, r: plain, limit: l.PayloadBytes + l.ManifestBytes + 64 + int64(l.Files+2)*1024 + 1024}
	manifestHeader, err := instanceHeader(stream, "manifest.json", l.ManifestBytes)
	if err != nil {
		return InstanceValidationResult{}, err
	}
	raw := make([]byte, int(manifestHeader.Size))
	if _, err = io.ReadFull(stream, raw); err != nil {
		return InstanceValidationResult{}, err
	}
	if err = instancePadding(stream, manifestHeader.Size); err != nil {
		return InstanceValidationResult{}, err
	}
	signatureHeader, err := instanceHeader(stream, "manifest.sig", ed25519.SignatureSize)
	if err != nil || signatureHeader.Size != ed25519.SignatureSize {
		return InstanceValidationResult{}, errInvalidInstanceArchive
	}
	signature := make([]byte, ed25519.SignatureSize)
	if _, err = io.ReadFull(stream, signature); err != nil {
		return InstanceValidationResult{}, err
	}
	if err = instancePadding(stream, signatureHeader.Size); err != nil {
		return InstanceValidationResult{}, err
	}
	message := append([]byte(InstanceSignatureDomain), raw...)
	if !ed25519.Verify(signer, message, signature) {
		return InstanceValidationResult{}, errInvalidInstanceArchive
	}
	m, err := validateInstanceManifest(ctx, raw, l)
	if err != nil {
		return InstanceValidationResult{}, err
	}
	if sink != nil && sink.manifest != nil {
		if err = sink.manifest(m, raw, signature); err != nil {
			return InstanceValidationResult{}, err
		}
	}
	var total int64
	buffer := make([]byte, 64<<10)
	for index, file := range m.Files {
		header, err := instanceHeader(stream, fmt.Sprintf("payload/%06d", index), file.Size)
		if err != nil || header.Size != file.Size {
			return InstanceValidationResult{}, errInvalidInstanceArchive
		}
		digest := sha256.New()
		limited := &io.LimitedReader{R: stream, N: file.Size}
		reader := io.TeeReader(limited, digest)
		if sink != nil && sink.payload != nil {
			err = sink.payload(file, reader)
		} else {
			_, err = io.CopyBuffer(io.Discard, reader, buffer)
		}
		count := file.Size - limited.N
		if err != nil || count != file.Size || hex.EncodeToString(digest.Sum(nil)) != file.SHA256 {
			return InstanceValidationResult{}, errInvalidInstanceArchive
		}
		if err = instancePadding(stream, file.Size); err != nil {
			return InstanceValidationResult{}, err
		}
		total += count
	}
	var end [1024]byte
	if _, err = io.ReadFull(stream, end[:]); err != nil || !allZero(end[:]) {
		return InstanceValidationResult{}, errInvalidInstanceArchive
	}
	var extra [1]byte
	if n, err := stream.Read(extra[:]); n != 0 || err != io.EOF {
		return InstanceValidationResult{}, errInvalidInstanceArchive
	}
	return InstanceValidationResult{SnapshotID: m.SnapshotID, CaptureStarted: m.CaptureStarted, CaptureFinished: m.CaptureFinished, SchemaVersion: m.SchemaVersion, Files: len(m.Files), PayloadBytes: total, CiphertextBytes: cipher.read, SHA256: hex.EncodeToString(cipher.digest.Sum(nil))}, nil
}

func validInstanceLimits(l InstanceValidationLimits) bool {
	d := DefaultInstanceValidationLimits()
	if l.Files < 4 || l.Files > d.Files {
		return false
	}
	for _, pair := range [][2]int64{{l.CiphertextBytes, d.CiphertextBytes}, {l.ManifestBytes, d.ManifestBytes}, {l.PayloadBytes, d.PayloadBytes}} {
		if pair[0] <= 0 || pair[0] > pair[1] {
			return false
		}
	}
	return true
}

func instanceHeader(input io.Reader, name string, maximum int64) (*tar.Header, error) {
	var block [512]byte
	if _, err := io.ReadFull(input, block[:]); err != nil {
		return nil, err
	}
	header, err := tar.NewReader(bytes.NewReader(block[:])).Next()
	if err != nil {
		return nil, err
	}
	if header.Name != name || header.Format != tar.FormatUSTAR || header.Typeflag != tar.TypeReg || header.Mode != 0600 || header.Linkname != "" || header.Size < 0 || header.Size > maximum || header.Uid != 0 || header.Gid != 0 || header.Uname != "" || header.Gname != "" || header.Devmajor != 0 || header.Devminor != 0 {
		return nil, errInvalidInstanceArchive
	}
	return header, nil
}

func instancePadding(input io.Reader, size int64) error {
	var padding [512]byte
	part := padding[:(512-size%512)%512]
	if _, err := io.ReadFull(input, part); err != nil {
		return err
	}
	if !allZero(part) {
		return errInvalidInstanceArchive
	}
	return nil
}
