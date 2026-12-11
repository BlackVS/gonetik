package authflow

import (
	"context"
	"errors"
	"net/http"
)

// FactorInventory reads enrolled credentials even when their ceremony module
// is absent. Stored factors must never disappear from authentication policy.
type FactorInventory interface {
	EnrolledKeys(context.Context, string) (passkeys, hardware bool, err error)
}

var (
	ErrFactorUnavailable = errors.New("an enrolled second factor is unavailable in this edition; use an edition that supports it or contact an administrator")
	ErrCloneWarning      = errors.New("authflow: cloned credential refused")
	ErrCeremonyExpired   = errors.New("authflow: ceremony expired")
)

type UserInfo struct{ ID, Name string }

// PasskeyService is a typed optional adapter. Core owns pending logins, policy,
// rate limits and completion; the module owns credential ceremonies.
type PasskeyService interface {
	RPID() string
	Origins() []string
	BeginDiscoverableLogin(context.Context) ([]byte, string, error)
	FinishDiscoverableLogin(context.Context, string, *http.Request, func(context.Context, string) (UserInfo, error)) (string, error)
	BeginAssertion(context.Context, UserInfo) ([]byte, string, error)
	FinishAssertion(context.Context, UserInfo, string, *http.Request) error
	BeginSecondFactorAssertion(context.Context, UserInfo) ([]byte, string, error)
	FinishSecondFactorAssertion(context.Context, UserInfo, string, *http.Request) error
	BeginRegistration(context.Context, UserInfo) ([]byte, string, error)
	FinishRegistration(context.Context, UserInfo, string, string, *http.Request) error
	BeginSecurityKeyRegistration(context.Context, UserInfo) ([]byte, string, error)
	FinishSecurityKeyRegistration(context.Context, UserInfo, string, string, *http.Request) error
}
