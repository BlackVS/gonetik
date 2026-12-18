package gosectls

import (
	"crypto/tls"
	"errors"
	"sync/atomic"
	"time"
)

var ErrConflict = errors.New("TLS generation changed")

type snapshot struct {
	generation uint64
	pair       *Pair
}

// Live is a single-host listener identity. Do not copy after first use.
type Live struct{ active atomic.Pointer[snapshot] }

func (p *Pair) usable(now time.Time) bool {
	return p != nil && p.certificate != nil && !now.Before(p.start) && now.Before(p.end)
}

func NewLive(p *Pair) (*Live, error) {
	if !p.usable(time.Now()) {
		return nil, ErrPair
	}
	l := new(Live)
	l.active.Store(&snapshot{1, p})
	return l, nil
}

func (l *Live) Current() (uint64, Info) {
	s := l.active.Load()
	if s == nil {
		return 0, Info{}
	}
	return s.generation, s.pair.Info()
}

// GetCertificate returns the immutable certificate for crypto/tls. As required
// by crypto/tls, callers must not modify the returned object or its contents.
func (l *Live) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := l.active.Load()
	if s == nil || !s.pair.usable(time.Now()) {
		return nil, ErrPair
	}
	return s.pair.certificate(), nil
}

func (l *Live) Replace(expected uint64, p *Pair) (uint64, error) {
	old := l.active.Load()
	if old == nil || expected != old.generation || expected == ^uint64(0) {
		return 0, ErrConflict
	}
	if !p.usable(time.Now()) || p.host != old.pair.host {
		return 0, ErrPair
	}
	if !l.active.CompareAndSwap(old, &snapshot{expected + 1, p}) {
		return 0, ErrConflict
	}
	return expected + 1, nil
}
