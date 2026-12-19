//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/BlackVS/gonetik/internal/selfupdate"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/spf13/cobra"
)

const upgradeSocketUnit = `[Unit]
Description=Gonetik local updater socket

[Socket]
ListenStream=/run/gonetik-updater.sock
SocketUser=root
SocketGroup=gonetik
SocketMode=0660
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`
const upgradeServiceUnit = `[Unit]
Description=Gonetik privileged service updater
Requires=gonetik-updater.socket
After=network-online.target

[Service]
ExecStart=/usr/local/bin/gonetik upgrade service
User=root
Group=root
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
Restart=on-failure
RestartSec=3
TimeoutStopSec=120
Environment=GOMEMLIMIT=320MiB
`

func addUpgradePlatformCommands(parent *cobra.Command) {
	parent.AddCommand(upgradeRecoverCmd())
	parent.AddCommand(&cobra.Command{Use: "enable-web", Short: "Install the fixed local updater socket for administrator web upgrades", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if _, err := embeddedReleaseKey(); err != nil {
			return err
		}
		host, err := upgradeHostPlan(cmd.Context())
		if err != nil {
			return err
		}
		if err := prepareUpgradeDirectory(); err != nil {
			return err
		}
		for name, content := range map[string]string{"gonetik-updater.socket": upgradeSocketUnit, "gonetik-updater.service": upgradeServiceUnit} {
			path := filepath.Join("/etc/systemd/system", name)
			if old, err := os.ReadFile(path); err == nil {
				if string(old) != content {
					return errors.New("refusing to overwrite a different updater service definition")
				}
			} else if !os.IsNotExist(err) {
				return err
			} else if err = installWrite(path, []byte(content), 0644, 0, 0); err != nil {
				return err
			}
		}
		if _, err := installRun(cmd.Context(), nil, "/usr/bin/systemctl", "daemon-reload"); err != nil {
			return err
		}
		community := defaultWebUpgrades() && host.identity.Edition == "community"
		if community {
			if err := initializeCommunitySource(upgradeStateDir); err != nil {
				return err
			}
		}
		if _, err := installRun(cmd.Context(), nil, "/usr/bin/systemctl", "enable", "--now", "gonetik-updater.socket"); err != nil {
			return err
		}
		if community {
			cmd.Println("Web updater enabled. Check for upgrades in Settings > Instance.")
		} else {
			cmd.Println("Web updater enabled. Configure its repository under Settings > Instance.")
		}
		return nil
	}})
	parent.AddCommand(&cobra.Command{Use: "service", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return serveUpgrade(cmd.Context()) }})
}

func readUpgradeSettings() (selfupdate.Settings, error) {
	return readUpgradeSource(upgradeStateDir, defaultWebUpgrades())
}

const communitySourceURL = "https://github.com/BlackVS/gonetik"

func readUpgradeSource(dir string, community bool) (selfupdate.Settings, error) {
	var settings selfupdate.Settings
	path := filepath.Join(dir, "source.json")
	// Older enabled Community helpers may predate source initialization.
	// Only an absent file gets a default. Never rewrite an operator's source.
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if community {
			return selfupdate.Settings{Kind: "github", URL: communitySourceURL}, nil
		}
		return settings, nil
	}
	if err != nil {
		return settings, err
	}
	if !info.Mode().IsRegular() {
		return settings, errors.New("unexpected updater source file type")
	}
	f, err := os.Open(path)
	if err != nil {
		return settings, err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, 16384))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&settings); err != nil {
		return selfupdate.Settings{}, err
	}
	return settings, nil
}

type upgradeService struct {
	mu               sync.Mutex
	busy             bool
	phase, lastError string
	preview          *selfupdate.Preview
	staged           selfupdate.Candidate
}

func (s *upgradeService) status() selfupdate.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	settings, err := readUpgradeSettings()
	status := selfupdate.Status{Configured: err == nil && settings.URL != "", Kind: settings.Kind, URL: settings.URL, HasToken: settings.Token != "", Revision: settings.Revision, Busy: s.busy, Phase: s.phase, Error: s.lastError, Preview: s.preview}
	if err != nil {
		status.Error = "Saved updater settings could not be read."
	}
	if op, err := selfupdate.ReadOperation(upgradeStateDir); err == nil {
		status.Operation = &op
		if status.Phase == "" {
			status.Phase = op.Phase
		}
	}
	return status
}

func helperJSON(w http.ResponseWriter, status int, value selfupdate.Status) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func helperInput(w http.ResponseWriter, r *http.Request, out any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return errors.New("invalid updater request")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("updater request has trailing data")
	}
	return nil
}

func (s *upgradeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/status" {
		helperJSON(w, 200, s.status())
		return
	}
	if r.Method != http.MethodPost {
		helperJSON(w, 405, selfupdate.Status{Error: "Unsupported updater operation."})
		return
	}
	var err error
	switch r.URL.Path {
	case "/source":
		var input selfupdate.Settings
		if err = helperInput(w, r, &input); err == nil {
			err = s.saveSettings(input)
		}
	case "/check":
		var input struct {
			Target      string `json:"target"`
			Edition     string `json:"edition"`
			ConvertHome bool   `json:"convert_home"`
		}
		if err = helperInput(w, r, &input); err == nil {
			err = s.check(input.Target, input.ConvertHome, input.Edition)
		}
	case "/apply":
		var input struct {
			ID string `json:"id"`
		}
		if err = helperInput(w, r, &input); err == nil {
			err = s.apply(input.ID)
		}
	default:
		err = errors.New("unsupported updater operation")
	}
	if err != nil {
		helperJSON(w, 409, selfupdate.Status{Error: err.Error()})
		return
	}
	helperJSON(w, 202, s.status())
}

func (s *upgradeService) saveSettings(input selfupdate.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	guard, err := stateaccess.LockFile(ctx, filepath.Join(upgradeStateDir, ".upgrade.lock"))
	if err != nil {
		return err
	}
	defer guard.Close()
	if s.busy {
		return errors.New("wait for the current upgrade operation before changing its source")
	}
	// Resolve a fixed tag to validate settings without a network request.
	if _, err := (selfupdate.Repository{Kind: input.Kind, URL: input.URL, Token: input.Token}).Resolve(context.Background(), "v0.0.0"); err != nil {
		return err
	}
	current, err := readUpgradeSettings()
	if err != nil {
		return err
	}
	if input.Revision != current.Revision {
		return errors.New("updater settings changed; reload before saving")
	}
	if input.URL != current.URL && current.Token != "" && input.Token == "" && !input.ClearToken {
		return errors.New("changing the repository requires entering its token or explicitly clearing the previous token")
	}
	if input.Token == "" && !input.ClearToken {
		input.Token = current.Token
	}
	if _, err := (selfupdate.Repository{Kind: input.Kind, URL: input.URL, Token: input.Token}).Resolve(context.Background(), "v0.0.0"); err != nil {
		return err
	}
	input.ClearToken = false
	input.Revision++
	if err := writeUpgradeSettings(upgradeStateDir, input, os.Rename); err != nil {
		return err
	}
	if s.staged.File != "" {
		os.Remove(s.staged.File)
	}
	s.preview = nil
	s.staged = selfupdate.Candidate{}
	s.phase = ""
	s.lastError = ""
	return nil
}

func (s *upgradeService) check(target string, convertHome bool, targetEdition string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return errors.New("an updater operation is already running")
	}
	settings, err := readUpgradeSettings()
	if err != nil {
		return err
	}
	if settings.URL == "" {
		return errors.New("save a repository before checking for upgrades")
	}
	if s.staged.File != "" {
		os.Remove(s.staged.File)
	}
	s.preview = nil
	s.staged = selfupdate.Candidate{}
	s.busy = true
	s.phase = "checking"
	s.lastError = ""
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		var candidate selfupdate.Candidate
		var preview *selfupdate.Preview
		err := func() error {
			key, err := embeddedReleaseKey()
			if err != nil {
				return err
			}
			host, err := upgradeHostPlan(ctx)
			if err != nil {
				return err
			}
			lockCtx, stop := context.WithTimeout(ctx, time.Second)
			guard, err := stateaccess.LockFile(lockCtx, filepath.Join(upgradeStateDir, ".upgrade.lock"))
			stop()
			if err != nil {
				return err
			}
			defer guard.Close()
			if targetEdition == "" {
				targetEdition = host.identity.Edition
			}
			source, err := (selfupdate.Repository{Kind: settings.Kind, URL: settings.URL, Token: settings.Token, Edition: targetEdition}).Resolve(ctx, target)
			if err != nil {
				return err
			}
			candidate, err = selfupdate.VerifyEdition(ctx, upgradeStateDir, source, "", target, host.identity, convertHome, key)
			if err != nil {
				return err
			}
			host.convertHome = convertHome
			candidate, err = host.prepareCandidate(ctx, candidate)
			if err != nil {
				os.Remove(candidate.File)
				return err
			}
			if err = host.Preflight(ctx, candidate); err != nil {
				os.Remove(candidate.File)
				return err
			}
			var id [16]byte
			if _, err = rand.Read(id[:]); err != nil {
				os.Remove(candidate.File)
				return err
			}
			preview = &selfupdate.Preview{ID: hex.EncodeToString(id[:]), Installed: host.installed, Candidate: candidate}
			return nil
		}()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.busy = false
		if err != nil {
			s.phase = "check_failed"
			s.lastError = err.Error()
			return
		}
		s.phase = "ready"
		s.preview = preview
		s.staged = candidate
	}()
	return nil
}

func (s *upgradeService) apply(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy || s.preview == nil || s.preview.ID != id {
		return errors.New("upgrade preview expired or an operation is running; check again")
	}
	candidate := s.staged
	installed := s.preview.Installed
	s.busy = true
	s.phase = "upgrading"
	s.lastError = ""
	s.preview = nil
	s.staged = selfupdate.Candidate{}
	go func() {
		defer os.Remove(candidate.File)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		err := func() error {
			lockCtx, stop := context.WithTimeout(ctx, time.Second)
			guard, err := stateaccess.LockFile(lockCtx, filepath.Join(upgradeStateDir, ".upgrade.lock"))
			stop()
			if err != nil {
				return err
			}
			defer guard.Close()
			maintenance, err := upgradeMaintenanceLock(ctx)
			if err != nil {
				return err
			}
			defer maintenance.Close()
			host, err := upgradeHostPlan(ctx)
			if err != nil {
				return err
			}
			if host.installed != installed {
				return errors.New("installed version changed; check again")
			}
			host.convertHome = candidate.Transition != nil && candidate.Transition.From == "pro" && candidate.Transition.To == "home"
			_, err = selfupdate.Apply(ctx, upgradeStateDir, candidate, host)
			return err
		}()
		s.mu.Lock()
		s.busy = false
		if err != nil {
			s.phase = "upgrade_failed"
			s.lastError = err.Error()
		} else {
			s.phase = "completed"
		}
		s.mu.Unlock()
		if err == nil {
			// Reload the embedded key after a successful transition release. The
			// socket stays available and the completed journal survives restart.
			_, _ = installRun(ctx, nil, "/usr/bin/systemctl", "--no-block", "restart", "gonetik-updater.service")
		}
	}()
	return nil
}

func serveUpgrade(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("the updater service must run as root")
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return errors.New("updater service requires its systemd Unix socket")
	}
	if _, err := embeddedReleaseKey(); err != nil {
		return err
	}
	if err := prepareUpgradeDirectory(); err != nil {
		return err
	}
	f := os.NewFile(3, "systemd-updater-socket")
	listener, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return err
	}
	defer listener.Close()
	if _, ok := listener.(*net.UnixListener); !ok {
		return errors.New("updater accepts only its local Unix socket")
	}
	server := &http.Server{Handler: &upgradeService{}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	go func() { <-ctx.Done(); server.Close() }()
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Only explicit helper activation seeds the source. A service restart or
// upgrade must not change an existing installation's repository.
func initializeCommunitySource(dir string) error {
	info, err := os.Lstat(filepath.Join(dir, "source.json"))
	if err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("unexpected updater source file type")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	// A concurrent source save wins. Never replace a file on initialization.
	return writeUpgradeSettings(dir, selfupdate.Settings{Kind: "github", URL: communitySourceURL, Revision: 1}, os.Link)
}

func writeUpgradeSettings(dir string, input selfupdate.Settings, publish func(string, string) error) error {
	data, err := json.Marshal(input)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "source-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	if err = errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err = publish(tmp.Name(), filepath.Join(dir, "source.json")); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err = errors.Join(directory.Sync(), directory.Close()); err != nil {
		return err
	}
	return nil
}
