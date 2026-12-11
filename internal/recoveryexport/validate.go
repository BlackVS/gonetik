package recoveryexport

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"strings"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/certcontainer"
)

// ValidationLimits may only lower the default budgets. Members includes indexes.
type ValidationLimits struct {
	CiphertextBytes, IndexBytes, TextBytes, BinaryBytes, TotalBytes int64
	CertificateBytes, CertificateTotalBytes                         int64
	Members                                                         int
}

func DefaultValidationLimits() ValidationLimits {
	return ValidationLimits{9 << 30, 16 << 20, 32 << 20, 256 << 20, 8 << 30, certcontainer.MaxBytes, 16 << 20, 4096}
}

// ValidationResult deliberately contains no payload, password or inventory text.
// SHA256 is measured ciphertext integrity, not proof of the sender's identity.
type ValidationResult struct {
	Devices, Artifacts int
	CiphertextBytes    int64
	SHA256             string
}

var errInvalidArchive = errors.New("invalid or unsupported recovery archive")

// ValidateArchive authenticates and checks a version-1 or version-2 archive without extracting
// or publishing anything. It consumes the input through authenticated EOF before
// returning success. The caller owns reader deadlines; cancellation is checked
// between reads and cannot interrupt an underlying blocked Read.
func ValidateArchive(ctx context.Context, input io.Reader, identity *age.X25519Identity, limits ValidationLimits) (ValidationResult, error) {
	result, err := validateArchive(ctx, input, identity, limits)
	if err != nil {
		if ctx.Err() != nil {
			return ValidationResult{}, ctx.Err()
		}
		// Neither parser errors nor errors supplied by the input may expose secrets.
		return ValidationResult{}, errInvalidArchive
	}
	if err := ctx.Err(); err != nil {
		return ValidationResult{}, err
	}
	return result, nil
}

func validateArchive(ctx context.Context, input io.Reader, identity *age.X25519Identity, l ValidationLimits) (ValidationResult, error) {
	return validateArchiveWithSink(ctx, input, identity, l, nil, nil)
}

type archiveStagingSink func(string, int64, io.Reader) error
type validatedIndexes struct{ manifest, passwords, secrets []byte }

func validateArchiveWithSink(ctx context.Context, input io.Reader, identity *age.X25519Identity, l ValidationLimits, sink archiveStagingSink, indexes *validatedIndexes) (ValidationResult, error) {
	d := DefaultValidationLimits()
	if input == nil || identity == nil || l.Members < 1 || l.Members > d.Members {
		return ValidationResult{}, errInvalidArchive
	}
	for _, pair := range [][2]int64{{l.CiphertextBytes, d.CiphertextBytes}, {l.IndexBytes, d.IndexBytes}, {l.TextBytes, d.TextBytes}, {l.BinaryBytes, d.BinaryBytes}, {l.TotalBytes, d.TotalBytes}, {l.CertificateBytes, d.CertificateBytes}, {l.CertificateTotalBytes, d.CertificateTotalBytes}} {
		if pair[0] <= 0 || pair[0] > pair[1] {
			return ValidationResult{}, errInvalidArchive
		}
	}
	// age's header parser reads lines. Bound its allocation before it sees a
	// hostile unterminated line; the single-recipient writer needs much less.
	cipher := &validationReader{ctx: ctx, r: input, limit: min(l.CiphertextBytes, 64<<10), digest: sha256.New()}
	plain, err := age.Decrypt(cipher, identity)
	if err != nil {
		return ValidationResult{}, err
	}
	cipher.limit = l.CiphertextBytes
	// Include two indexes, member headers/padding and a bounded zero trailer.
	p := &validationReader{ctx: ctx, r: plain, limit: l.TotalBytes + 2*l.IndexBytes + int64(l.Members)*1024 + 2048}
	members := map[string]validatedMember{}
	var manifest, passwords []byte
	var secrets []byte
	certificates := map[string][]byte{}
	var certificateTotal int64
	var total int64
	for {
		block := make([]byte, 512)
		if _, err = io.ReadFull(p, block); err != nil {
			return ValidationResult{}, err
		}
		if allZero(block) {
			if _, err = io.ReadFull(p, block); err != nil || !allZero(block) {
				return ValidationResult{}, errInvalidArchive
			}
			// Force age's final chunk check and reject appended tar streams.
			tail, e := io.ReadAll(io.LimitReader(p, 1025))
			if e != nil || len(tail) > 1024 || !allZero(tail) {
				return ValidationResult{}, errInvalidArchive
			}
			break
		}
		if len(members) >= l.Members {
			return ValidationResult{}, errInvalidArchive
		}
		// Parse just one header: extension headers cannot consume hidden members.
		h, e := tar.NewReader(bytes.NewReader(block)).Next()
		if e != nil || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Mode != 0600 || h.Linkname != "" || h.Size < 0 {
			return ValidationResult{}, errInvalidArchive
		}
		if _, exists := members[h.Name]; exists {
			return ValidationResult{}, errInvalidArchive
		}
		index := h.Name == "manifest.json" || h.Name == "passwords.json" || h.Name == "secrets.json"
		certificate := validCertificatePath(h.Name)
		if (!index && manifest != nil) || ((h.Name == "passwords.json" || h.Name == "secrets.json") && manifest == nil) {
			return ValidationResult{}, errInvalidArchive
		}
		limit := l.TextBytes
		if strings.HasSuffix(h.Name, ".backup") {
			limit = l.BinaryBytes
		}
		if index {
			limit = l.IndexBytes
		} else if (!validPayloadPath(h.Name) && !certificate) || h.Size > l.TotalBytes-total {
			return ValidationResult{}, errInvalidArchive
		}
		if certificate {
			limit = l.CertificateBytes
			if len(certificates) >= 64 || h.Size > l.CertificateTotalBytes-certificateTotal {
				return ValidationResult{}, errInvalidArchive
			}
		}
		if h.Size > limit {
			return ValidationResult{}, errInvalidArchive
		}
		digest := sha256.New()
		if index || certificate {
			data := make([]byte, int(h.Size))
			if _, err = io.ReadFull(p, data); err != nil {
				return ValidationResult{}, err
			}
			if certificate {
				certificates[h.Name] = data
				certificateTotal += h.Size
				total += h.Size
				_, _ = digest.Write(data)
				if sink != nil {
					if err = sink(h.Name, h.Size, bytes.NewReader(data)); err != nil {
						return ValidationResult{}, err
					}
				}
			} else if h.Name == "manifest.json" {
				manifest = data
			} else if h.Name == "passwords.json" {
				passwords = data
			} else {
				secrets = data
			}
		} else {
			member := &io.LimitedReader{R: io.TeeReader(p, digest), N: h.Size}
			if sink != nil {
				err = sink(h.Name, h.Size, member)
			} else {
				_, err = io.Copy(io.Discard, member)
			}
			if err != nil || member.N != 0 {
				if err == nil {
					err = errInvalidArchive
				}
				return ValidationResult{}, err
			}
			total += h.Size
		}
		members[h.Name] = validatedMember{h.Size, hex.EncodeToString(digest.Sum(nil))}
		padding := make([]byte, (512-h.Size%512)%512)
		if _, err = io.ReadFull(p, padding); err != nil || !allZero(padding) {
			return ValidationResult{}, errInvalidArchive
		}
	}
	devices, artifacts, err := validateArchiveIndexes(ctx, manifest, passwords, secrets, members, certificates, l)
	if err != nil {
		return ValidationResult{}, err
	}
	if indexes != nil {
		*indexes = validatedIndexes{manifest, passwords, secrets}
	}
	return ValidationResult{devices, artifacts, cipher.read, hex.EncodeToString(cipher.digest.Sum(nil))}, nil
}

type validatedMember struct {
	size int64
	hash string
}

type validationReader struct {
	ctx         context.Context
	r           io.Reader
	limit, read int64
	digest      hash.Hash
}

func (r *validationReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	remaining := r.limit - r.read
	if remaining == 0 {
		var probe [1]byte
		n, e := r.r.Read(probe[:])
		if n > 0 {
			return 0, errInvalidArchive
		}
		return 0, e
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := r.r.Read(p)
	r.read += int64(n)
	if r.digest != nil {
		_, _ = r.digest.Write(p[:n])
	}
	return n, err
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
