package storageformat

import (
	"errors"
	"path/filepath"
)

func CopyStagingRoot(data string) (string, error) {
	data, err := filepath.Abs(data)
	if err != nil {
		return "", err
	}
	actual, err := filepath.EvalSymlinks(data)
	if err != nil {
		return "", err
	}
	if actual != data {
		return "", errors.New("external copy data path must be canonical")
	}
	return data + "-external-copies", nil
}
