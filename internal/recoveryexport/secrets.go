package recoveryexport

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// SecretLimits bounds envelope authentication independently of backup payloads.
// RecordBytes includes the sealed envelope; TotalBytes counts decrypted bytes.
type SecretLimits struct {
	Records, RecordBytes, TotalBytes int64
}

// SecretReport establishes local decryption only, not credential usability or
// installation integrity. No decrypted value or record name is returned.
type SecretReport struct {
	Credentials          int64 `json:"credentials"`
	LegacyCredentials    int64 `json:"legacy_credentials"`
	TOTPSeeds            int64 `json:"totp_seeds"`
	WireGuardKeys        int64 `json:"wireguard_keys"`
	NotificationSettings int64 `json:"notification_settings"`
	S3Destinations       int64 `json:"s3_destinations"`
	SigningKeys          int64 `json:"signing_keys"`
	DecodedBytes         int64 `json:"decoded_bytes"`
}

// VerifySecrets authenticates retained service envelopes without migrations or
// resealing legacy credentials. The caller must keep the cold copy fenced for
// the reader's lifetime. Artifact secrets are checked by their custody readers.
func (r *Reader) VerifySecrets(ctx context.Context, limits SecretLimits) (report SecretReport, err error) {
	return r.verifySecrets(ctx, limits, false)
}

func (r *Reader) verifySecrets(ctx context.Context, limits SecretLimits, usable bool) (report SecretReport, err error) {
	defer func() {
		if err != nil {
			report = SecretReport{}
			err = errors.Join(err, ctx.Err())
		}
	}()
	if limits.Records <= 0 || limits.RecordBytes <= 0 || limits.RecordBytes > 16<<20 || limits.TotalBytes <= 0 {
		return report, errors.New("positive secret limits and a record limit of at most 16 MiB are required")
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = checkSidecars(r.dir); err != nil {
		return report, err
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return report, errors.New("cannot begin service secret validation")
	}
	defer tx.Rollback()
	if err = sqlite.CheckRecoverySchema(ctx, tx); err != nil {
		return report, err
	}
	remainingRecords, remainingBytes := limits.Records, limits.TotalBytes
	// SQL identifiers and predicates below are constants, never caller input.
	for _, family := range []struct {
		table, column, name, predicate string
		count                          *int64
	}{
		{"instance_signing_key", "sealed_seed", "''", "1", &report.SigningKeys},
		{"credentials", "secret_ciphertext", "name", "1", &report.Credentials},
		{"users", "totp_seed_sealed", "''", "totp_seed_sealed IS NOT NULL", &report.TOTPSeeds},
		{"wg_peers", "private_key_ciphertext", "name", "private_key_ciphertext IS NOT NULL", &report.WireGuardKeys},
		{"notification_settings", "sealed", "''", "1", &report.NotificationSettings},
		{"s3_destinations", "sealed", "''", "1", &report.S3Destinations},
	} {
		var expected int64
		query := "SELECT count(*) FROM " + family.table + " WHERE " + family.predicate
		if tx.QueryRowContext(ctx, query).Scan(&expected) != nil || expected > remainingRecords {
			return report, errors.New("service secret record limit exceeded or unreadable")
		}
		if family.table == "instance_signing_key" && expected != 1 {
			return report, errors.New("instance signing key is required")
		}
		remainingRecords -= expected
		for after := int64(0); ; {
			if err = ctx.Err(); err != nil {
				return report, err
			}
			var id int64
			var name string
			var sealed []byte
			query = "SELECT id,CASE WHEN length(CAST(" + family.name + " AS BLOB))<=4096 THEN " + family.name + " ELSE NULL END," +
				"CASE WHEN length(CAST(" + family.column + " AS BLOB))>0 AND length(CAST(" + family.column + " AS BLOB))<=? THEN " + family.column + " ELSE NULL END" +
				" FROM " + family.table + " WHERE (" + family.predicate + ") AND id>? ORDER BY id LIMIT 1"
			err = tx.QueryRowContext(ctx, query, limits.RecordBytes, after).Scan(&id, &name, &sealed)
			if errors.Is(err, sql.ErrNoRows) {
				err = nil
				break
			}
			if err != nil || len(sealed) == 0 {
				return report, fmt.Errorf("invalid %s secret metadata or byte limit", family.table)
			}
			plain, legacy, openErr := r.openServiceSecret(family.table, id, name, sealed)
			size := int64(len(plain))
			if openErr == nil && usable && !usableServiceSecret(family.table, plain) {
				openErr = errors.New("unusable secret payload")
			}
			clear(plain)
			if openErr != nil || size == 0 || size > remainingBytes {
				return report, fmt.Errorf("cannot authenticate %s secret within byte limits", family.table)
			}
			remainingBytes -= size
			*family.count++
			if legacy {
				report.LegacyCredentials++
			}
			after = id
		}
		if *family.count != expected {
			return report, errors.New("service secrets contain unenumerated identities")
		}
	}
	if err = ctx.Err(); err != nil {
		return report, err
	}
	if err = tx.Commit(); err != nil {
		return report, errors.New("cannot finish service secret validation")
	}
	report.DecodedBytes = limits.TotalBytes - remainingBytes
	return report, nil
}

func (r *Reader) openServiceSecret(table string, id int64, name string, sealed []byte) ([]byte, bool, error) {
	var aad []byte
	switch table {
	case "credentials":
		plain, err := r.box.Open(sealed, secret.CredentialAAD(id))
		if err == nil {
			return plain, false, nil
		}
		plain, err = r.box.Open(sealed, secret.LegacyCredentialAAD(name))
		return plain, true, err
	case "users":
		aad = secret.UserTOTPAAD(id)
	case "wg_peers":
		aad = secret.WGPeerKeyAAD("gonetik:wg-client:" + name)
	case "notification_settings":
		if id != 1 {
			return nil, false, errors.New("invalid notification identity")
		}
		aad = secret.NotificationSettingsAAD()
	case "s3_destinations":
		aad = []byte("s3-destination:" + strconv.FormatInt(id, 10))
	case "instance_signing_key":
		if id != 1 {
			return nil, false, errors.New("invalid signing identity")
		}
		plain, err := r.box.Open(sealed, secret.InstanceSigningKeyAAD())
		if err != nil || len(plain) != ed25519.SeedSize {
			clear(plain)
			return nil, false, errors.New("invalid signing seed")
		}
		return plain, false, nil
	default:
		return nil, false, errors.New("unknown service secret")
	}
	plain, err := r.box.Open(sealed, aad)
	return plain, false, err
}
