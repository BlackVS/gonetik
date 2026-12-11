package blob

import (
	"errors"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// A read-only directory handle cannot be flushed. Require write access and
// propagate unsupported-filesystem or access failures; never acknowledge those.
func checkpointRemovalDirectory(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(longPath(abs))
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	return errors.Join(windows.FlushFileBuffers(h), windows.CloseHandle(h))
}
