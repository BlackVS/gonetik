package jobs

import (
	"context"

	"io"

	"sync"
)

// fakeChangeSession adds SafeApply and the minimal BinaryBackuper surface on
// top of fakeSession (defined in engine_test.go), so ApplyChange's full
// pipeline (pre-change backup, safe-mode apply, post-change backup + diff)
// can be exercised end-to-end. SafeApply simulates the change actually
// taking effect by swapping the session's reported export.
type fakeChangeSession struct {
	*fakeSession
	appliedExport string

	// savedPasswords/loadedPasswords capture what SaveBackup/LoadBackup were
	// called with, so a test can confirm a restore uses the exact same
	// password a backup was taken with.
	savedPasswords []string
	loadedPassword string

	// applies counts SafeApply calls (guarded: concurrent-apply tests race
	// several ApplyChange calls at one plan).
	mu      sync.Mutex
	applies int
}

func (f *fakeChangeSession) SafeApply(_ context.Context, _ []string) error {
	f.mu.Lock()
	f.applies++
	f.mu.Unlock()
	f.export = f.appliedExport
	return nil
}

func (f *fakeChangeSession) SaveBackup(_ context.Context, _ string, password string) error {
	f.savedPasswords = append(f.savedPasswords, password)
	return nil
}

func (f *fakeChangeSession) PullFile(_ context.Context, _ string, w io.Writer) error {
	_, err := w.Write([]byte("fake-backup-bytes"))
	return err
}

func (f *fakeChangeSession) PushFile(context.Context, io.Reader, string) error { return nil }

func (f *fakeChangeSession) RemoveFile(context.Context, string) error { return nil }

func (f *fakeChangeSession) LoadBackup(_ context.Context, _ string, password string) error {
	f.loadedPassword = password
	return nil
}
