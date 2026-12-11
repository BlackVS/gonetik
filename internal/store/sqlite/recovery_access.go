package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
)

var ErrRecoveryStorage = errors.New("recovery ledger operation failed")
var ErrRecoveryConflict = errors.New("recovery state or confirmation changed")
var ErrRecoveryDuplicate = errors.New("recovery intent already exists; inspect its recorded outcome")
var ErrRecoveryNotFound = errors.New("recovery record not found")
var ErrRecoveryIntegrity = errors.New("recovery artifact integrity check failed")
var ErrRecoveryCleanup = errors.New("recovery file removal or checkpoint failed")
var ErrRecoveryKey = errors.New("recovery ciphertext does not match the receiving key")

// RecoveryDuplicate identifies the durable outcome a retry must inspect.
type RecoveryDuplicate struct {
	OperationID, State string
}

func (e *RecoveryDuplicate) Error() string { return ErrRecoveryDuplicate.Error() }
func (e *RecoveryDuplicate) Unwrap() error { return ErrRecoveryDuplicate }

type recoveryAccessKey struct{}
type recoveryAccess struct {
	store  *Store
	active atomic.Bool
}

// AcquireRecovery precedes artifact guards and transactions. The returned
// context carries live ownership; it cannot be used after release or by a peer.
func (s *Store) AcquireRecovery(ctx context.Context) (context.Context, func(), error) {
	if held, ok := ctx.Value(recoveryAccessKey{}).(*recoveryAccess); ok && held.store == s {
		if !held.active.Load() {
			return ctx, nil, ErrRecoveryConflict
		}
		return ctx, func() {}, nil
	}
	if s.owner == nil {
		return ctx, nil, ErrRecoveryStorage
	}
	g, err := s.owner.Recovery(ctx)
	if err != nil {
		return ctx, nil, err
	}
	held := &recoveryAccess{store: s}
	held.active.Store(true)
	return context.WithValue(ctx, recoveryAccessKey{}, held), func() { held.active.Store(false); _ = g.Close() }, nil
}

func (s *Store) requireRecovery(ctx context.Context) error {
	h, ok := ctx.Value(recoveryAccessKey{}).(*recoveryAccess)
	if !ok || h.store != s || !h.active.Load() {
		return ErrRecoveryConflict
	}
	return nil
}

// Like certificateTx, retain FULL on the checked-out connection. Restoring a
// weaker mode after an uncertain commit offers no correctness benefit.
func (s *Store) recoveryTx(ctx context.Context, f func(*sql.Tx) error) error {
	if e := s.requireRecovery(ctx); e != nil {
		return e
	}
	c, e := s.db.Conn(ctx)
	if e != nil {
		return ErrRecoveryStorage
	}
	defer c.Close()
	if _, e = c.ExecContext(ctx, "PRAGMA synchronous=FULL"); e != nil {
		return ErrRecoveryStorage
	}
	tx, e := c.BeginTx(ctx, nil)
	if e != nil {
		return ErrRecoveryStorage
	}
	defer tx.Rollback()
	if e = f(tx); e != nil {
		return e
	}
	if tx.Commit() != nil {
		return ErrRecoveryStorage
	}
	return nil
}

func recoveryCAS(result sql.Result, e error) error {
	if e != nil {
		return ErrRecoveryStorage
	}
	n, e := result.RowsAffected()
	if e != nil {
		return ErrRecoveryStorage
	}
	if n != 1 {
		return ErrRecoveryConflict
	}
	return nil
}
