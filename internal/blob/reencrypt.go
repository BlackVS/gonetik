package blob

import (
	"errors"
	"io"
	"os"
)

// ErrReencryptSource distinguishes unreadable source ciphertext from a failed
// destination write/checkpoint. Only the former permits trying another key.
var ErrReencryptSource = errors.New("cannot read rotation source")

// ReencryptTo streams authenticated plaintext into the destination's temporary
// encrypted file. Callers must exclude other writers and retain both keys until
// all replacements are durably complete. The source and destination may share
// a path; the source handle closes before replacement, including on Windows.
func (s *Store) ReencryptTo(id string, destination *Store) (int64, error) {
	return s.reencryptTo(id, destination, commitBlob)
}

func (s *Store) reencryptTo(id string, destination *Store, commit func(string, string) error) (n int64, err error) {
	if err = s.ctx.Err(); err != nil {
		return 0, err
	}
	f, err := os.Open(s.path(id))
	if err != nil {
		return 0, errors.Join(ErrReencryptSource, err)
	}
	source := &rotationReader{closer: f}
	defer func() { err = errors.Join(err, source.close()) }()
	r, err := s.decrypt(f)
	if err != nil {
		return 0, errors.Join(ErrReencryptSource, err)
	}
	// decrypt has released KDF admission before put acquires it for encryption.
	source.reader = contextReader{s.ctx, r}
	return destination.put(id, source, commit)
}

type rotationReader struct {
	reader io.Reader
	closer io.Closer
	closed bool
	err    error
}

func (r *rotationReader) close() error {
	if !r.closed {
		r.closed = true
		r.err = r.closer.Close()
	}
	return r.err
}

func (r *rotationReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if err == nil {
		return n, nil
	}
	closeErr := r.close()
	if err == io.EOF && closeErr == nil {
		return n, io.EOF
	}
	return n, errors.Join(ErrReencryptSource, err, closeErr)
}
