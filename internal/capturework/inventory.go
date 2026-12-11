package capturework

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// InspectTransient validates the disposable namespace without cleanup. A caller
// inventorying stopped state holds exclusive state ownership throughout.
// visit is called for every directory and file so the caller can enforce a
// shared enumeration budget. File paths are relative to the data directory.
func InspectTransient(ctx context.Context, data string, visit func(string, os.FileInfo) error) error {
	root := filepath.Join(data, rootName)
	if regularPath(root, true) != nil {
		return errors.New("invalid transient capture root")
	}
	return inspectTransientDirectory(ctx, root, func(name string, info os.FileInfo) error {
		if !strings.HasPrefix(name, "capture-") || !validID(strings.TrimPrefix(name, "capture-")) || !info.IsDir() {
			return errors.New("unknown transient capture workspace")
		}
		relative := filepath.Join(rootName, name)
		if err := visit(relative, info); err != nil {
			return err
		}
		return inspectTransientDirectory(ctx, filepath.Join(root, name), func(file string, entry os.FileInfo) error {
			if !entry.Mode().IsRegular() || (file != "archive.age" && !entryName(file, "text-") && !entryName(file, "blob-")) {
				return errors.New("unknown transient capture entry")
			}
			return visit(filepath.Join(relative, file), entry)
		})
	})
}

func inspectTransientDirectory(ctx context.Context, dir string, visit func(string, os.FileInfo) error) error {
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	for {
		entries, readErr := directory.ReadDir(32)
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		for _, entry := range entries {
			if err = ctx.Err(); err != nil {
				return err
			}
			info, statErr := entry.Info()
			if statErr != nil || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("invalid transient capture entry")
			}
			if err = visit(entry.Name(), info); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			return nil
		}
	}
}
