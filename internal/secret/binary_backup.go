package secret

import "fmt"

const (
	BinaryBackupPasswordLabel       = "binary-backup-password-v2"
	LegacyBinaryBackupPasswordLabel = "binary-backup-password-v1"
	LegacyBinaryBackupPasswordRef   = "derived:" + LegacyBinaryBackupPasswordLabel
	SealedBinaryBackupPasswordRef   = "sealed:v1"
)

// BinaryBackupPasswordLabelFor preserves the historical per-device HKDF label.
func BinaryBackupPasswordLabelFor(deviceID int64) string {
	return fmt.Sprintf("%s:%d", BinaryBackupPasswordLabel, deviceID)
}

func BinaryBackupPasswordRefFor(deviceID int64) string {
	return "derived:" + BinaryBackupPasswordLabelFor(deviceID)
}

// ResolveBinaryBackupPassword preserves restore's sealed-first behavior. Legacy
// derivation requires the matching old key, or migration by the supported key
// rotation procedure; a manually replaced key can derive a plausible wrong value.
func ResolveBinaryBackupPassword(box *Box, backupID, deviceID int64, ref string, sealed []byte) (string, error) {
	if sealed != nil {
		plain, err := box.Open(sealed, BinaryBackupPasswordAAD(backupID))
		if err != nil {
			return "", fmt.Errorf("backup %d: could not open sealed password: %w", backupID, err)
		}
		return string(plain), nil
	}
	switch ref {
	case BinaryBackupPasswordRefFor(deviceID):
		return box.DeriveHex(BinaryBackupPasswordLabelFor(deviceID), 24)
	case LegacyBinaryBackupPasswordRef:
		return box.DeriveHex(LegacyBinaryBackupPasswordLabel, 24)
	}
	return "", fmt.Errorf("backup %d used an unknown password ref %q; cannot restore", backupID, ref)
}
