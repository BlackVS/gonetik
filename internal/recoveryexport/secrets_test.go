package recoveryexport

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
)

func seedServiceSecrets(t *testing.T) fixture {
	t.Helper()
	f := seed(t)
	key, err := os.ReadFile(filepath.Join(f.dir, "master.key"))
	require(t, err)
	box, err := secret.New(key)
	require(t, err)
	seal := func(body string, aad []byte) []byte {
		sealed, err := box.Seal([]byte(body), aad)
		require(t, err)
		return sealed
	}
	mutate(t, f.dir, `INSERT INTO instance_signing_key VALUES(1,?,'now')`, seal(strings.Repeat("s", 32), secret.InstanceSigningKeyAAD()))
	mutate(t, f.dir, `INSERT INTO credentials(id,name,username,secret_ciphertext,created_at,updated_at) VALUES(1,'current','user',?,'now','now'),(2,'legacy','user',?,'now','now')`, seal(hidden, secret.CredentialAAD(1)), seal(hidden, secret.LegacyCredentialAAD("legacy")))
	mutate(t, f.dir, `INSERT INTO users(id,username,password_hash,created_at,updated_at,totp_seed_sealed) VALUES(1,'operator','hash','now','now',?)`, seal(hidden, secret.UserTOTPAAD(1)))
	mutate(t, f.dir, `INSERT INTO wg_profiles(id,device_id,iface_name) VALUES(1,1,'wg'); INSERT INTO wg_peers(id,profile_id,name,public_key,private_key_ciphertext,allowed_ips,client_address,created_at) VALUES(1,1,'peer','public',?,'','', 'now'),(2,1,'unretained','public',NULL,'','','now')`, seal(hidden, secret.WGPeerKeyAAD("gonetik:wg-client:peer")))
	mutate(t, f.dir, `INSERT INTO notification_settings VALUES(1,1,?)`, seal(hidden, secret.NotificationSettingsAAD()))
	mutate(t, f.dir, `INSERT INTO s3_destinations VALUES(1,'destination',1,?)`, seal(hidden, []byte("s3-destination:1")))
	return f
}

func TestServiceSecretsCompleteAndUnchanged(t *testing.T) {
	f := seedServiceSecrets(t)
	before := hashes(t, f.dir)
	r := open(t, f, DefaultLimits())
	limits := SecretLimits{Records: 7, RecordBytes: 4096, TotalBytes: 4096}
	report, err := r.VerifySecrets(t.Context(), limits)
	require(t, err)
	want := SecretReport{Credentials: 2, LegacyCredentials: 1, TOTPSeeds: 1, WireGuardKeys: 1, NotificationSettings: 1, S3Destinations: 1, SigningKeys: 1, DecodedBytes: 32 + 6*int64(len(hidden))}
	if report != want {
		t.Fatalf("incomplete report: %+v", report)
	}
	limits.TotalBytes = report.DecodedBytes
	again, err := r.VerifySecrets(t.Context(), limits)
	require(t, err)
	if again != report {
		t.Fatal("exact byte limit or repeated validation differs")
	}
	raw, err := json.Marshal(report)
	require(t, err)
	for _, value := range []string{hidden, "operator", "destination", "peer"} {
		if strings.Contains(string(raw), `"`+value+`"`) {
			t.Fatal("secret report leaks content")
		}
	}
	require(t, r.Close())
	if !reflect.DeepEqual(before, hashes(t, f.dir)) {
		t.Fatal("validation changed files or modes")
	}
}

func TestServiceSecretsCorruptionAndReplay(t *testing.T) {
	base := seedServiceSecrets(t)
	for _, query := range []string{
		`UPDATE credentials SET secret_ciphertext=X'01' WHERE id=1`,
		`UPDATE credentials SET secret_ciphertext=(SELECT secret_ciphertext FROM credentials WHERE id=1) WHERE id=2`,
		`UPDATE credentials SET name='renamed' WHERE id=2`,
		`UPDATE credentials SET id=-1 WHERE id=1`,
		`UPDATE credentials SET name=zeroblob(4097) WHERE id=1`,
		`UPDATE credentials SET secret_ciphertext=zeroblob(4097) WHERE id=1`,
		`UPDATE users SET id=3 WHERE id=1`,
		`UPDATE users SET totp_seed_sealed=X'01'`,
		`UPDATE wg_peers SET name='renamed' WHERE id=1`,
		`UPDATE wg_peers SET private_key_ciphertext=X'01' WHERE id=1`,
		`UPDATE notification_settings SET sealed=X'01'`,
		`UPDATE s3_destinations SET id=3`,
		`UPDATE s3_destinations SET sealed=X'01'`,
		`UPDATE instance_signing_key SET sealed_seed=X'01'`,
		`DELETE FROM instance_signing_key`,
		`DELETE FROM schema_migrations WHERE version=(SELECT max(version) FROM schema_migrations)`,
	} {
		t.Run(query, func(t *testing.T) {
			f := clone(t, base)
			mutate(t, f.dir, query)
			before := hashes(t, f.dir)
			r := open(t, f, DefaultLimits())
			report, err := r.VerifySecrets(t.Context(), SecretLimits{100, 4096, 4096})
			if err == nil || report != (SecretReport{}) || strings.Contains(err.Error(), hidden) {
				t.Fatal("invalid secret accepted or partial report returned", report, err)
			}
			require(t, r.Close())
			if !reflect.DeepEqual(before, hashes(t, f.dir)) {
				t.Fatal("failed validation changed source")
			}
		})
	}
}

func TestServiceSecretsLimitsCancellationAndRequiredSigner(t *testing.T) {
	f := seedServiceSecrets(t)
	r := open(t, f, DefaultLimits())
	for _, limits := range []SecretLimits{{}, {6, 4096, 4096}, {7, 1, 4096}, {7, 4096, 32}, {7, 16<<20 + 1, 4096}} {
		if got, err := r.VerifySecrets(t.Context(), limits); err == nil || got != (SecretReport{}) {
			t.Fatal("limits not enforced", limits)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := r.VerifySecrets(ctx, SecretLimits{7, 4096, 4096}); !errors.Is(err, context.Canceled) || got != (SecretReport{}) {
		t.Fatal("cancellation not preserved", err)
	}
	require(t, r.Close())
	mutate(t, f.dir, `DELETE FROM credentials; UPDATE users SET totp_seed_sealed=NULL; DELETE FROM wg_peers; DELETE FROM notification_settings; DELETE FROM s3_destinations`)
	r = open(t, f, DefaultLimits())
	got, err := r.VerifySecrets(t.Context(), SecretLimits{1, 4096, 32})
	require(t, err)
	if got != (SecretReport{SigningKeys: 1, DecodedBytes: 32}) {
		t.Fatal("empty optional families failed", got)
	}
	require(t, r.Close())
	key, err := os.ReadFile(filepath.Join(f.dir, "master.key"))
	require(t, err)
	box, err := secret.New(key)
	require(t, err)
	short, err := box.Seal([]byte("short"), secret.InstanceSigningKeyAAD())
	require(t, err)
	mutate(t, f.dir, `UPDATE instance_signing_key SET sealed_seed=?`, short)
	r = open(t, f, DefaultLimits())
	if got, err = r.VerifySecrets(t.Context(), SecretLimits{1, 4096, 32}); err == nil || got != (SecretReport{}) {
		t.Fatal("authenticated invalid signing seed accepted")
	}
	require(t, r.Close())
	wrong := clone(t, seedServiceSecrets(t))
	require(t, os.WriteFile(filepath.Join(wrong.dir, "master.key"), []byte(strings.Repeat("w", 32)), 0600))
	r = open(t, wrong, DefaultLimits())
	if got, err = r.VerifySecrets(t.Context(), SecretLimits{7, 4096, 4096}); err == nil || got != (SecretReport{}) {
		t.Fatal("wrong master key accepted")
	}
}
