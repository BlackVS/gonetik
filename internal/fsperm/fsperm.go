// Package fsperm restricts a directory (and everything later created under
// it) to the current user, on platforms where the POSIX mode bits used
// elsewhere in gonetik (0600/0700) don't actually enforce that on their own.
package fsperm

// RestrictToOwner best-effort hardens dir so only the account gonetik is
// running as can access it. On POSIX this is a no-op: os.MkdirAll's mode
// bits already do the job. On Windows, file mode bits aren't translated into
// a real NTFS ACL restriction, so this resets the directory's ACL to grant
// only the current account, with inheritance enabled — so files and
// subdirectories created under it later (the database, master key, blob
// store, TLS cert) automatically pick up the same restriction without
// needing to be hardened individually.
//
// Call this once, on the data directory root, on every startup (not just
// first creation) so an existing install that predates this hardening gets
// it applied too.
func RestrictToOwner(dir string) error { return restrictToOwner(dir) }
