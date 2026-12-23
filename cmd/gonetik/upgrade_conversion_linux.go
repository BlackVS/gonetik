//go:build linux

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"

	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func upgradeDatabase(readOnly bool) (*sql.DB, error) {
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	u := url.URL{Scheme: "file", Path: "/var/lib/gonetik/gonetik.db", RawQuery: "mode=" + mode + "&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func (h *upgradeHost) prepareCandidate(ctx context.Context, c selfupdate.Candidate) (selfupdate.Candidate, error) {
	if err := verifyStagedIdentity(ctx, c); err != nil {
		return c, err
	}
	if c.Release.Schema != 2 {
		return c, nil
	}
	db, err := upgradeDatabase(true)
	if err != nil {
		return c, err
	}
	defer db.Close()
	plan, err := sqlite.InspectEditionState(ctx, db, h.identity.Edition, c.Release.Edition, c.Release.SchemaMin, c.Release.SchemaMax, h.require2FA)
	if err != nil {
		return c, err
	}
	h.statePlan = plan
	transition := &selfupdate.Transition{From: plan.From, To: plan.To, Digest: plan.Digest, PendingWebhook: plan.PendingWebhook, StorageMonitors: plan.StorageMonitors, PendingStorage: plan.PendingStorage, SuspendedSchedules: []string{}}
	for _, s := range plan.Schedules {
		transition.SuspendedSchedules = append(transition.SuspendedSchedules, fmt.Sprintf("#%d %s (%s)", s.ID, s.Name, s.Kind))
	}
	c.Transition = transition
	return c, nil
}

func (h *upgradeHost) TransitionState(ctx context.Context, c selfupdate.Candidate) (unchanged bool, err error) {
	if c.Transition == nil || c.Transition.Digest != h.statePlan.Digest {
		return true, errors.New("missing confirmed edition state preview")
	}
	db, err := upgradeDatabase(false)
	if err != nil {
		return true, err
	}
	defer db.Close()
	return sqlite.ApplyEditionState(ctx, db, h.stateOwner, h.statePlan, c.Release.SchemaMin, c.Release.SchemaMax, h.require2FA)
}
