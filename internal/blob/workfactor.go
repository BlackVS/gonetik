package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
)

// WorkFactor reports the scrypt work factor recorded in a blob's header. It
// needs no key and derives nothing.
func WorkFactor(r io.Reader) (int, error) {
	head := make([]byte, 256)
	n, err := io.ReadFull(r, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return 0, errors.New("unreadable blob header")
	}
	lines := strings.SplitN(string(head[:n]), "\n", 3)
	if len(lines) == 3 && lines[0] == "age-encryption.org/v1" {
		if fields := strings.Split(lines[1], " "); len(fields) == 4 && fields[0] == "->" && fields[1] == "scrypt" {
			if factor, e := strconv.Atoi(fields[3]); e == nil && factor >= 1 && factor <= 30 {
				return factor, nil
			}
		}
	}
	return 0, errors.New("not a blob header")
}

// WorkFactors counts the blobs under dir by the work factor in their headers.
// It reads headers only. A directory that does not exist holds no blobs, a blob
// removed while the count runs is not counted, and a blob still being written
// (its temporary name) is not one yet. A blob no reader here could unlock is an
// error that names it.
func WorkFactors(ctx context.Context, dir string) (map[int]int64, error) {
	counts := map[int]int64{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		if d.IsDir() || filepath.Ext(path) != ".age" {
			return nil
		}
		f, e := os.Open(path)
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		factor, e := WorkFactor(f)
		f.Close()
		if e != nil {
			return fmt.Errorf("%s: %w", filepath.Base(path), e)
		}
		if factor > MaxWorkFactor {
			return fmt.Errorf("%s: work factor %d is above the %d this version reads", filepath.Base(path), factor, MaxWorkFactor)
		}
		counts[factor]++
		return nil
	})
	return counts, err
}

// DerivationCost times one key derivation at the given work factor on this
// host, with a throwaway passphrase. At MaxWorkFactor one derivation holds
// about 256 MiB, so a live caller passes its admission and waits its turn like
// any other blob work. Cheap factors are repeated to get a steady figure.
func DerivationCost(ctx context.Context, factor int, admit Admission) (cost time.Duration, err error) {
	if factor < 1 || factor > MaxWorkFactor {
		return 0, errors.New("unsupported work factor")
	}
	rcpt, err := age.NewScryptRecipient("derivation cost probe")
	if err != nil {
		return 0, err
	}
	rcpt.SetWorkFactor(factor)
	if admit != nil {
		g, e := admit(ctx)
		if e != nil {
			return 0, e
		}
		defer func() { err = errors.Join(err, g.Close()) }()
	}
	started := time.Now()
	runs := 0
	for elapsed := time.Duration(0); elapsed < 50*time.Millisecond; elapsed = time.Since(started) {
		if err = ctx.Err(); err != nil {
			return 0, err
		}
		// Writing the header wraps the file key, which is the derivation.
		w, e := age.Encrypt(io.Discard, rcpt)
		if e != nil {
			return 0, e
		}
		if e = w.Close(); e != nil {
			return 0, e
		}
		runs++
	}
	return time.Since(started) / time.Duration(runs), nil
}
