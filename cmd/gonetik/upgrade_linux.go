//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

const upgradeStateDir = "/var/lib/gonetik-upgrades"

func executeUpgrade(cmd *cobra.Command, o upgradeOptions) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 20*time.Minute)
	defer cancel()
	key, err := embeddedReleaseKey()
	if err != nil {
		return err
	}
	host, err := upgradeHostPlan(ctx)
	if err != nil {
		return err
	}
	var savedToken string
	if o.Offline == "" && o.Repository == "" {
		saved, readErr := readUpgradeSettings()
		if readErr != nil {
			return readErr
		}
		o.Repository, o.Kind, savedToken = saved.URL, saved.Kind, saved.Token
	}
	if (o.Offline == "") == (o.Repository == "") {
		return errors.New("choose --offline, --repository, or save a repository in Settings > Instance")
	}
	if o.Offline != "" && o.TokenFile != "" {
		return errors.New("offline upgrade does not use repository credentials")
	}
	if err = prepareUpgradeDirectory(); err != nil {
		return err
	}
	lockCtx, lockCancel := context.WithTimeout(ctx, time.Second)
	guard, err := stateaccess.LockFile(lockCtx, filepath.Join(upgradeStateDir, ".upgrade.lock"))
	lockCancel()
	if err != nil {
		return err
	}
	defer guard.Close()
	var source = selfupdate.Source{Edition: o.Edition}
	if o.Repository != "" {
		targetEdition := o.Edition
		if targetEdition == "" {
			targetEdition = host.identity.Edition
		}
		repository := selfupdate.Repository{Kind: o.Kind, URL: o.Repository, Token: savedToken, Edition: targetEdition}
		if o.TokenFile != "" {
			f, err := os.Open(o.TokenFile)
			if err != nil {
				return err
			}
			if err = fsperm.CheckPrivateFile(f); err != nil {
				f.Close()
				return err
			}
			data, readErr := io.ReadAll(io.LimitReader(f, 4097))
			closeErr := f.Close()
			if err = errors.Join(readErr, closeErr); err != nil {
				return err
			}
			if len(data) > 4096 {
				return errors.New("repository credential exceeds size limit")
			}
			repository.Token = strings.TrimSpace(string(data))
			clear(data)
		}
		source, err = repository.Resolve(ctx, o.Target)
		if err != nil {
			return err
		}
	}
	candidate, err := selfupdate.VerifyEdition(ctx, upgradeStateDir, source, o.Offline, o.Target, host.identity, o.ConvertHome, key)
	if err != nil {
		return err
	}
	defer os.Remove(candidate.File)
	host.convertHome = o.ConvertHome
	candidate, err = host.prepareCandidate(ctx, candidate)
	if err != nil {
		return err
	}
	if err = host.Preflight(ctx, candidate); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Verified Gonetik %s -> %s\nSHA-256: %s\nThis will pause the service, create and verify a complete private rollback backup, install the signed binary, restart and check HTTPS.\nRollback backups are retained under %s.\n", host.installed, candidate.Release.Version, candidate.Artifact.SHA256, upgradeStateDir)
	if candidate.Transition != nil {
		t := candidate.Transition
		fmt.Fprintf(cmd.OutOrStdout(), "Edition: %s -> %s\n", t.From, t.To)
		if t.From == "pro" && t.To == "home" {
			fmt.Fprintf(cmd.OutOrStdout(), "Home conversion suspends %d Pro schedules and %d pending webhook deliveries. History and secrets remain; returning to Pro does not resume them automatically.\n", len(t.SuspendedSchedules), t.PendingWebhook)
			fmt.Fprintf(cmd.OutOrStdout(), "Storage monitoring: %d checks and %d pending storage alerts will be suspended.\n", t.StorageMonitors, t.PendingStorage)
			for _, name := range t.SuspendedSchedules {
				fmt.Fprintln(cmd.OutOrStdout(), "  "+name)
			}
		}
	}
	if o.Check {
		cmd.Println("Check complete. The running service was not changed.")
		return nil
	}
	if !o.Confirm {
		if !term.IsTerminal(os.Stdin.Fd()) {
			return errors.New("upgrade needs explicit --confirm when no terminal is available")
		}
		answer, err := installPrompt(cmd.OutOrStdout(), "Perform this upgrade? Type upgrade to continue", "")
		if err != nil {
			return err
		}
		if answer != "upgrade" {
			return errors.New("upgrade cancelled; service unchanged")
		}
	}
	maintenance, err := upgradeMaintenanceLock(ctx)
	if err != nil {
		return err
	}
	defer maintenance.Close()
	operation, err := selfupdate.Apply(ctx, upgradeStateDir, candidate, host)
	if err != nil {
		return fmt.Errorf("upgrade phase %s failed: %w; retained rollback: %s", operation.Phase, err, operation.BackupDir)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Upgrade verified: %s. Retained rollback: %s\n", operation.Version, operation.BackupDir)
	return restartUpgradeHelper(ctx)
}

// An offline upgrade can also replace the embedded key. An already running
// helper must load the new binary before it verifies another online release.
func restartUpgradeHelper(ctx context.Context) error {
	if _, err := os.Stat("/etc/systemd/system/gonetik-updater.service"); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if _, err := installRun(ctx, nil, "/usr/bin/systemctl", "try-restart", "gonetik-updater.service"); err != nil {
		return fmt.Errorf("Gonetik is running, but its updater helper could not reload the new binary: %w", err)
	}
	return nil
}

type upgradeHost struct {
	installed   string
	identity    selfupdate.Identity
	convertHome bool
	require2FA  bool
	stateOwner  *stateaccess.Owner
	statePlan   sqlite.EditionPlan
	health      *installPlan
}

func (h *upgradeHost) Current(ctx context.Context) (selfupdate.Candidate, error) {
	versionOutput, err := installRun(ctx, nil, installBinary, "--version")
	if err != nil {
		return selfupdate.Candidate{}, err
	}
	digest, size, err := fileDigest(installBinary)
	if err != nil {
		return selfupdate.Candidate{}, err
	}
	candidate := selfupdate.Candidate{Release: selfupdate.Manifest{Version: strings.TrimSpace(strings.TrimPrefix(versionOutput, "gonetik version "))}, Artifact: selfupdate.Artifact{SHA256: digest, Bytes: size}}
	identity, err := readUpgradeIdentity(ctx, installBinary)
	if errors.Is(err, errLegacyUpgradeIdentity) {
		return candidate, nil
	}
	if err != nil {
		return selfupdate.Candidate{}, err
	}
	if identity.Version != candidate.Release.Version {
		return selfupdate.Candidate{}, errors.New("installed version and compiled identity disagree")
	}
	candidate.Release = selfupdate.Manifest{Schema: 2, Product: identity.Product, Edition: identity.Edition, Version: identity.Version, Commit: identity.Commit, SourceTree: identity.SourceTree, CapabilityDigest: identity.CapabilityDigest, SchemaMin: identity.SchemaMin, SchemaMax: identity.SchemaMax}
	candidate.Artifact.OS, candidate.Artifact.Arch = identity.OS, identity.Arch
	return candidate, nil
}

func fileDigest(name string) (string, int64, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func upgradeHostPlan(ctx context.Context) (*upgradeHost, error) {
	if err := installPlatform(); err != nil {
		return nil, err
	}
	for _, item := range os.Environ() {
		if strings.HasPrefix(item, "GONETIK_") {
			return nil, errors.New("upgrade refuses GONETIK_* environment overrides; use the installed service configuration")
		}
	}
	unit, err := os.ReadFile(installUnitPath)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(unit)) != strings.TrimSpace(installUnit) {
		return nil, errors.New("upgrade supports the standard installer service unit only")
	}
	properties, err := installRun(ctx, nil, "/usr/bin/systemctl", "show", "gonetik.service", "--property=DropInPaths", "--value")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(properties) != "" {
		return nil, errors.New("service overrides require a separately reviewed upgrade procedure")
	}
	for _, name := range []string{installBinary, installUnitPath, installConfig, "/etc/gonetik", "/var/lib/gonetik", "/var/lib/gonetik-external-copies"} {
		info, err := os.Lstat(name)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("upgrade refuses linked installation path %s", name)
		}
	}
	cfg, err := config.LoadForBackupAlertStatus(installConfig)
	if err != nil {
		return nil, err
	}
	if cfg.DataDir != "/var/lib/gonetik" || cfg.API.TLSCert != "/etc/gonetik/tls/fullchain.pem" || cfg.API.TLSKey != "/etc/gonetik/tls/privkey.pem" {
		return nil, errors.New("upgrade requires the standard installer state and TLS paths")
	}
	if cfg.InstanceBackup.StateDir != "" {
		return nil, errors.New("whole-service host backup coordination must be qualified before upgrading this custom profile")
	}
	encoded, err := os.ReadFile(cfg.API.TLSCert)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(encoded)
	if block == nil {
		return nil, errors.New("installed TLS certificate is unreadable")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	publicURL, err := url.Parse(cfg.API.ExternalURL)
	if err != nil || publicURL.Scheme != "https" || publicURL.Hostname() == "" {
		return nil, errors.New("installed public HTTPS URL is invalid")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	plan := &installPlan{installOptions: installOptions{URL: cfg.API.ExternalURL, Listen: cfg.API.Listen}, host: publicURL.Hostname(), roots: roots, fingerprint: fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))}
	current, err := installRun(ctx, nil, installBinary, "--version")
	if err != nil {
		return nil, err
	}
	installed := strings.TrimSpace(strings.TrimPrefix(current, "gonetik version "))
	identity, identityErr := readUpgradeIdentity(ctx, installBinary)
	if identityErr != nil {
		// A bridge may update the original full executable, which predates the
		// identity command. Never interpret a broken identity implementation as legacy.
		if !errors.Is(identityErr, errLegacyUpgradeIdentity) {
			return nil, identityErr
		}
		identity = selfupdate.Identity{Product: "gonetik", Edition: "full", Version: installed}
	}
	if identity.Product != "gonetik" || identity.Version != installed {
		return nil, errors.New("installed upgrade identity is inconsistent")
	}
	return &upgradeHost{installed: installed, identity: identity, health: plan, require2FA: cfg.Auth.Require2FA != "off"}, nil
}

const upgradeDBPath = "/var/lib/gonetik/gonetik.db"

func upgradeIdle(ctx context.Context) error {
	return checkUpgradeIdle(ctx, upgradeDBPath)
}

func checkUpgradeIdle(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var count int
	err = db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM job_runs WHERE state IN ('queued','running'))+
 (SELECT count(*) FROM update_campaigns WHERE state IN ('canary','canary_soak','rolling'))+
 (SELECT count(*) FROM change_plans WHERE state='applying')`).Scan(&count)
	if err != nil {
		return err
	}
	if count != 0 {
		return errors.New("jobs or router campaigns are active; finish them before upgrading")
	}
	return nil
}

func (h *upgradeHost) Preflight(ctx context.Context, c selfupdate.Candidate) error {
	if c.Release.Schema == 2 {
		observed, err := h.prepareCandidate(ctx, c)
		if err != nil {
			return err
		}
		if c.Transition == nil || observed.Transition.Digest != c.Transition.Digest {
			return errors.New("edition transition preview changed; check and confirm again")
		}
	}
	if err := selfupdate.CheckTransition(h.identity, c.Identity(), h.convertHome); err != nil {
		return err
	}
	if err := verifyStagedIdentity(ctx, c); err != nil {
		return err
	}
	current, err := upgradeHostPlan(ctx)
	if err != nil {
		return err
	}
	if current.identity != h.identity || current.require2FA != h.require2FA {
		return errors.New("installed version changed; prepare a new upgrade preview")
	}
	digest, size, err := fileDigest(c.File)
	if err != nil {
		return err
	}
	if digest != c.Artifact.SHA256 || size != c.Artifact.Bytes {
		return errors.New("staged release changed; signature verification must be repeated")
	}
	active, err := installRun(ctx, nil, "/usr/bin/systemctl", "is-active", "gonetik.service")
	if err != nil || strings.TrimSpace(active) != "active" {
		return errors.New("upgrade requires the existing service to be active")
	}
	if err = upgradeIdle(ctx); err != nil {
		return err
	}
	return nil
}

func (h *upgradeHost) Stop(ctx context.Context) error {
	_, err := installRun(ctx, nil, "/usr/bin/systemctl", "stop", "gonetik.service")
	return err
}
func (h *upgradeHost) Start(ctx context.Context) error {
	_, err := installRun(ctx, nil, "/usr/bin/systemctl", "start", "gonetik.service")
	return err
}
func (h *upgradeHost) LockState(ctx context.Context) (io.Closer, error) {
	owner, err := stateaccess.Open(ctx, "/var/lib/gonetik", true)
	if err != nil {
		return nil, err
	}
	if err = upgradeIdle(ctx); err != nil {
		owner.Close()
		return nil, err
	}
	h.stateOwner = owner
	return owner, nil
}

func (h *upgradeHost) Backup(ctx context.Context, dir string) error {
	var total int64
	paths := append([]string(nil), installDestinations...)
	for _, optional := range []string{"/etc/systemd/system/gonetik-updater.socket", "/etc/systemd/system/gonetik-updater.service", filepath.Join(upgradeStateDir, "source.json")} {
		if _, err := os.Lstat(optional); err == nil {
			paths = append(paths, optional)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	for _, root := range paths {
		if err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return errors.New("complete rollback backup refuses symlinks in the installer profile")
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.IsDir() && !info.Mode().IsRegular() {
				return errors.New("unsupported special file in rollback set")
			}
			total += info.Size() + 1024
			return nil
		}); err != nil {
			return err
		}
	}
	var space unix.Statfs_t
	if err := unix.Statfs(dir, &space); err != nil {
		return err
	}
	if uint64(total+(128<<20)) > space.Bavail*uint64(space.Bsize) {
		return errors.New("insufficient space for complete rollback backup")
	}
	archive := filepath.Join(dir, "rollback.tar")
	args := []string{"--acls", "--xattrs", "--numeric-owner", "-cpf", archive, "-C", "/"}
	for _, name := range paths {
		args = append(args, strings.TrimPrefix(name, "/"))
	}
	if _, err := installRun(ctx, nil, "/usr/bin/tar", args...); err != nil {
		return fmt.Errorf("create rollback archive: %w", err)
	}
	if err := os.Chmod(archive, 0600); err != nil {
		return err
	}
	if _, err := installRun(ctx, nil, "/usr/bin/tar", "--acls", "--xattrs", "--numeric-owner", "--compare", "-f", archive, "-C", "/"); err != nil {
		return fmt.Errorf("rollback archive does not match stopped state: %w", err)
	}
	digest, _, err := fileDigest(archive)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(archive, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	return installWrite(filepath.Join(dir, "SHA256SUMS"), []byte(digest+"  rollback.tar\n"), 0600, 0, 0)
}

func (h *upgradeHost) Replace(ctx context.Context, c selfupdate.Candidate) (bool, error) {
	return replaceUpgradeBinary(ctx, c, installBinary, 0, 0, syncUpgradeDirectory)
}

// The production caller fixes the destination and ownership. Keep the proof
// and all filesystem operations together so tests exercise the same boundary.
func replaceUpgradeBinary(ctx context.Context, c selfupdate.Candidate, dst string, uid, gid int, syncDir func(string) error) (bool, error) {
	if err := ctx.Err(); err != nil {
		return true, err
	}
	input, err := os.Open(c.File)
	if err != nil {
		return true, err
	}
	defer input.Close()
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".gonetik-upgrade-")
	if err != nil {
		return true, err
	}
	defer os.Remove(f.Name())
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, hash), io.LimitReader(input, c.Artifact.Bytes+1))
	if copyErr == nil && (n != c.Artifact.Bytes || hex.EncodeToString(hash.Sum(nil)) != c.Artifact.SHA256) {
		copyErr = errors.New("staged release changed during replacement")
	}
	if err = errors.Join(copyErr, f.Chmod(0755), f.Chown(uid, gid), f.Sync(), f.Close()); err != nil {
		return true, err
	}
	// A rename error alone does not prove which binary is installed.
	if err = os.Rename(f.Name(), dst); err != nil {
		return false, err
	}
	return false, syncDir(dir)
}

func syncUpgradeDirectory(dir string) error {
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func (h *upgradeHost) Health(ctx context.Context, c selfupdate.Candidate) error {
	if c.Release.Schema == 2 {
		actual, err := readUpgradeIdentity(ctx, installBinary)
		if err != nil {
			return err
		}
		if err := c.MatchIdentity(actual); err != nil {
			return err
		}
	}
	versionOutput, err := installRun(ctx, nil, installBinary, "--version")
	if err != nil {
		return err
	}
	if strings.TrimSpace(versionOutput) != "gonetik version "+c.Release.Version {
		return errors.New("installed binary version does not match the signed release")
	}
	if err := installHealth(ctx, h.health); err != nil {
		return err
	}
	pidText, err := installRun(ctx, nil, "/usr/bin/systemctl", "show", "gonetik.service", "--property=MainPID", "--value")
	if err != nil {
		return err
	}
	pid, err := strconv.ParseInt(strings.TrimSpace(pidText), 10, 64)
	if err != nil || pid <= 0 {
		return errors.New("service has no running process")
	}
	digest, _, err := fileDigest(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return err
	}
	if digest != c.Artifact.SHA256 {
		return errors.New("running service is not the verified candidate")
	}
	return nil
}

const maintenanceLockPath = "/run/lock/gonetik-maintenance.lock"

func upgradeMaintenanceLock(ctx context.Context) (*stateaccess.Guard, error) {
	return maintenanceLockAt(ctx, maintenanceLockPath)
}

func maintenanceLockAt(ctx context.Context, path string) (*stateaccess.Guard, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return stateaccess.LockFile(ctx, path)
}

func prepareUpgradeDirectory() error {
	if err := os.MkdirAll(upgradeStateDir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(upgradeStateDir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return errors.New("upgrade state must be a private root-owned directory")
	}
	return nil
}
