package sqlite

import (
	"context"
	"errors"
	"sync/atomic"
)

type artifactAccessKey struct{}
type artifactAccess struct {
	store     *Store
	exclusive bool
	active    atomic.Bool
}

// AcquireArtifacts must precede any database transaction. The returned context
// explicitly carries ownership into nested helpers; it must not escape release.
func (s *Store) AcquireArtifacts(ctx context.Context, exclusive bool) (context.Context, func(), error) {
	if held, ok := ctx.Value(artifactAccessKey{}).(*artifactAccess); ok && held.store == s {
		if !held.active.Load() {
			return ctx, nil, errors.New("artifact ownership has been released")
		}
		if exclusive && !held.exclusive {
			return ctx, nil, errors.New("artifact lock upgrade is forbidden")
		}
		return ctx, func() {}, nil
	}
	if s.owner == nil {
		return ctx, nil, errors.New("state ownership is required")
	}
	g, err := s.owner.Artifacts(ctx, exclusive)
	if err != nil {
		return ctx, nil, err
	}
	held := &artifactAccess{store: s, exclusive: exclusive}
	held.active.Store(true)
	return context.WithValue(ctx, artifactAccessKey{}, held), func() { held.active.Store(false); _ = g.Close() }, nil
}

func (s *Store) RequireRotationOwnership() error {
	if s.owner == nil || !s.owner.Exclusive() {
		return errors.New("key rotation requires exclusive state ownership; stop the daemon and other commands first")
	}
	return nil
}

func (s *Store) requireArtifactWriter(ctx context.Context) error {
	held, ok := ctx.Value(artifactAccessKey{}).(*artifactAccess)
	if !ok || held.store != s || !held.exclusive || !held.active.Load() {
		return errors.New("exclusive artifact ownership is required")
	}
	return nil
}
