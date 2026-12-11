//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/selfupdate"
)

var errLegacyUpgradeIdentity = errors.New("legacy full executable has no compiled upgrade identity")

func readUpgradeIdentity(ctx context.Context, file string) (selfupdate.Identity, error) {
	var identity selfupdate.Identity
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, file, "upgrade-identity")
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/", "LANG=C.UTF-8"}
	command.WaitDelay = time.Second
	var buffer cappedBuffer
	command.Stdout, command.Stderr = &buffer, &buffer
	err := command.Run()
	output := buffer.String()
	if err != nil && strings.Contains(output, `unknown command "upgrade-identity"`) {
		return identity, errLegacyUpgradeIdentity
	}
	if err != nil {
		return identity, err
	}
	if len(output) > 8192 {
		return identity, errors.New("compiled identity exceeds size limit")
	}
	decoder := json.NewDecoder(strings.NewReader(output))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&identity); err != nil {
		return identity, errors.New("invalid compiled upgrade identity")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return identity, errors.New("compiled identity has trailing data")
	}
	return identity, nil
}

func verifyStagedIdentity(ctx context.Context, c selfupdate.Candidate) error {
	digest, size, err := fileDigest(c.File)
	if err != nil {
		return err
	}
	if digest != c.Artifact.SHA256 || size != c.Artifact.Bytes {
		return errors.New("staged binary changed before identity verification")
	}
	if c.Release.Schema == 1 {
		return nil
	}
	if err := os.Chmod(c.File, 0700); err != nil {
		return err
	}
	actual, err := readUpgradeIdentity(ctx, c.File)
	if err != nil {
		return err
	}
	return c.MatchIdentity(actual)
}
