package storageformat

import (
	"encoding/hex"
	"errors"
	"strings"
)

type ArchiveFamily string

const (
	PortableArchive ArchiveFamily = "portable"
	InstanceArchive ArchiveFamily = "instance"
)

// Empty is the original portable journal representation and caller default.
func NormalizeFamily(family ArchiveFamily) (ArchiveFamily, error) {
	switch family {
	case "", PortableArchive:
		return PortableArchive, nil
	case InstanceArchive:
		return InstanceArchive, nil
	default:
		return "", errors.New("unsupported S3 archive family")
	}
}

func FamilyPrefix(family ArchiveFamily) (string, error) {
	family, err := NormalizeFamily(family)
	if err != nil {
		return "", err
	}
	if family == InstanceArchive {
		return "gonetik/instances/", nil
	}
	return "gonetik/copies/", nil
}

func SameFamily(a, b ArchiveFamily) bool {
	left, leftErr := NormalizeFamily(a)
	right, rightErr := NormalizeFamily(b)
	return leftErr == nil && rightErr == nil && left == right
}

func ValidKey(key string, family ArchiveFamily) bool {
	prefix, err := FamilyPrefix(family)
	if err != nil || !strings.HasPrefix(key, prefix) || !strings.HasSuffix(key, ".tar.age") {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(key, prefix), ".tar.age")
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 16
}
