// gonetik is an on-premise MikroTik RouterOS fleet manager: versioned config
// backups, binary backup/restore, staged updates, WireGuard management, and
// an MCP server — all over SSH, no cloud.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/edition"
	"log/slog"
	"os"
	"os/signal"
	"time"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/api"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/domain"
	_ "github.com/BlackVS/gonetik/internal/driver/routeros" // register the RouterOS driver
	"github.com/BlackVS/gonetik/internal/events"
	"github.com/BlackVS/gonetik/internal/fleet"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/BlackVS/gonetik/internal/webui"
)

// version/commit/date are stamped at build time via
// -ldflags "-X main.version=<v> -X main.commit=<sha> -X main.date=<iso8601>".
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	if err := rootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "gonetik: "+err.Error())
		var coded interface{ ExitCode() int }
		if errors.As(err, &coded) {
			os.Exit(coded.ExitCode())
		}
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	var cfgPath string
	root := &cobra.Command{
		Use:           "gonetik",
		Short:         "On-premise MikroTik fleet manager",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", "", "path to config YAML")

	root.AddCommand(editionCmd())
	root.AddCommand(upgradeIdentityCmd())
	root.AddCommand(serveCmd(&cfgPath))
	root.AddCommand(installCmd())
	root.AddCommand(tlsCmd())
	root.AddCommand(licensesCmd())
	root.AddCommand(releaseSignCmd())
	root.AddCommand(releaseManifestCmd())
	root.AddCommand(upgradeCmd())
	root.AddCommand(instanceCmd(&cfgPath))
	root.AddCommand(tokenCmd(&cfgPath))
	root.AddCommand(userCmd(&cfgPath))
	root.AddCommand(deviceCmd(&cfgPath))
	root.AddCommand(groupCmd(&cfgPath))
	root.AddCommand(credentialCmd(&cfgPath))
	root.AddCommand(auditCmd(&cfgPath))
	root.AddCommand(factCmd(&cfgPath))
	root.AddCommand(fwCmd(&cfgPath))
	root.AddCommand(backupCmd(&cfgPath))
	root.AddCommand(restoreCmd(&cfgPath))
	root.AddCommand(updateCmd(&cfgPath))
	root.AddCommand(changeCmd(&cfgPath))
	root.AddCommand(wgCmd(&cfgPath))
	root.AddCommand(snapshotCmd(&cfgPath))
	root.AddCommand(jobCmd(&cfgPath))
	root.AddCommand(tuiCmd(&cfgPath))
	root.AddCommand(mcpCmd(&cfgPath))
	root.AddCommand(keyCmd(&cfgPath))
	return root
}

// open loads config and the store; the caller must Close the store.
func open(cfgPath string) (*config.Config, *sqlite.Store, *slog.Logger, error) {
	cfg, err := config.LoadWithNotifications(cfgPath, notificationAdapters())
	if err != nil {
		return nil, nil, nil, err
	}
	return openConfig(cfg)
}

// openConfig opens local state after the caller selects its configuration policy.
func openConfig(cfg *config.Config) (*config.Config, *sqlite.Store, *slog.Logger, error) {
	if err := stateaccess.CheckRecoveryGate(cfg.DataDir); err != nil {
		return nil, nil, nil, err
	}
	logger, err := newLogger(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, nil, nil, err
	}
	// Best-effort: on POSIX the mode bits above already restrict this to its
	// owner; on Windows they don't, so this resets the directory's ACL for
	// real (see internal/fsperm). Run every startup, not just on first
	// creation, so an existing install picks up the hardening too.
	if err := fsperm.RestrictToOwner(cfg.DataDir); err != nil {
		logger.Warn("could not restrict data_dir to the current user; secrets on disk may be readable by other accounts",
			"data_dir", cfg.DataDir, "error", err)
	}
	st, err := sqlite.OpenEdition(cfg.DBPath(), edition.Current().Name)
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg, st, logger, nil
}

func newLogger(cfg *config.Config) (*slog.Logger, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.Log.Level)); err != nil {
		return nil, fmt.Errorf("log.level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Log.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts)), nil
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts)), nil
}

func serveCmd(cfgPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Run the Gonetik daemon (API, scheduler, MCP)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()

			_, urlEnvironment := os.LookupEnv("GONETIK_API__EXTERNAL_URL")
			publicURL, err := instanceURLAtStartup(cmd.Context(), st, cfg.API.ExternalURL, urlEnvironment)
			if err != nil {
				return err
			}
			// buildEngine initializes the secret box too, so a broken
			// master key fails fast, before any job needs a credential.
			engine, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			// Live event hub for the SSE endpoint (daemon only — CLI
			// invocations have no subscribers).
			engine.Events = events.New()

			certPath, keyPath := cfg.API.TLSCert, cfg.API.TLSKey
			if certPath == "" || keyPath == "" {
				certPath, keyPath, err = api.EnsureCert(cfg.TLSDir())
				if err != nil {
					return err
				}
			}

			logger.Info("starting gonetik", "version", version, "data_dir", cfg.DataDir)
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()

			engineErr := make(chan error, 1)
			go func() { engineErr <- engine.Run(ctx) }()

			srv := &api.Server{
				PasskeyFactory: edition.Current().Passkeys,
				Store:          st, Engine: engine, Logger: logger,
				Version:            api.VersionInfo{Version: version, Commit: commit, Date: date},
				Require2FA:         cfg.Auth.Require2FA,
				ExternalURL:        publicURL,
				HostExternalURL:    cfg.API.ExternalURL,
				ExternalURLManaged: urlEnvironment,
				InstanceBackup:     webui.InstanceBackupInfo{StateDir: cfg.InstanceBackup.StateDir, MaxAge: cfg.InstanceBackup.MaxAge},
				Listen:             cfg.API.Listen,
			}
			apiErr := srv.Run(ctx, cfg.API.Listen, certPath, keyPath)
			stop() // API down -> stop the engine too
			if eerr := <-engineErr; eerr != nil {
				return eerr
			}
			return apiErr
		},
	}
}

func tokenCmd(cfgPath *string) *cobra.Command {
	token := &cobra.Command{Use: "token", Short: "Manage API tokens"}
	var scopes []string
	var expires time.Duration
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Create an API token (the secret is printed once)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()

			var expiresAt *time.Time
			if expires > 0 {
				t := time.Now().Add(expires)
				expiresAt = &t
			}
			tok := api.MintToken()
			if err := st.CreateToken(cmd.Context(), args[0], api.HashToken(tok), scopes, expiresAt); err != nil {
				return err
			}
			audit(cmd.Context(), st, "token.create", 0, map[string]any{"name": args[0], "scopes": scopes, "expires": expires.String()})
			fmt.Println(tok)
			return nil
		},
	}
	create.Flags().StringSliceVar(&scopes, "scopes", []string{"read"}, "token scopes")
	create.Flags().DurationVar(&expires, "expires", 0, "lifetime, e.g. 720h (0 = never expires)")

	list := &cobra.Command{
		Use:   "list",
		Short: "List API tokens (metadata only, never secrets)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			tokens, err := st.ListTokens(cmd.Context())
			if err != nil {
				return err
			}
			for _, t := range tokens {
				expires := "never"
				if !t.ExpiresAt.IsZero() {
					expires = t.ExpiresAt.Local().Format("2006-01-02 15:04")
					if time.Now().After(t.ExpiresAt) {
						expires += " (EXPIRED)"
					}
				}
				lastUsed := "never"
				if !t.LastUsed.IsZero() {
					lastUsed = t.LastUsed.Local().Format("2006-01-02 15:04")
				}
				fmt.Printf("%-20s scopes=%-16v expires=%-24s last-used=%s\n", t.Name, t.Scopes, expires, lastUsed)
			}
			return nil
		},
	}

	revoke := &cobra.Command{
		Use:   "revoke <name>",
		Short: "Revoke (delete) an API token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			if err := st.DeleteToken(cmd.Context(), args[0]); err != nil {
				return err
			}
			audit(cmd.Context(), st, "token.revoke", 0, map[string]any{"name": args[0]})
			fmt.Printf("token %s revoked\n", args[0])
			return nil
		},
	}

	token.AddCommand(create, list, revoke)
	return token
}

func deviceCmd(cfgPath *string) *cobra.Command {
	device := &cobra.Command{Use: "device", Short: "Manage devices"}

	var addr, credName, username, password, keyFile, keyPass string
	var port int
	var tags []string
	add := &cobra.Command{
		Use:   "add <name>",
		Short: "Register a device (creates the credential when --username is given)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()

			params := fleet.AddDeviceParams{
				Name: args[0], Address: addr, Port: port, Tags: tags,
				CredentialName: credName,
			}
			var box *secret.Box
			if username != "" {
				if box, err = secret.LoadOrCreate(cfg.MasterKeyPath()); err != nil {
					return err
				}
				spec := fleet.CredentialSpec{Username: username, Password: password, KeyPass: keyPass}
				if keyFile != "" {
					pem, err := os.ReadFile(keyFile)
					if err != nil {
						return fmt.Errorf("read key file: %w", err)
					}
					spec.KeyPEM = string(pem)
				}
				if spec.Password == "" && spec.KeyPEM == "" {
					return fmt.Errorf("--username requires --password or --key-file")
				}
				params.Credential = spec
			}
			id, _, err := fleet.AddDevice(ctx, st, box, params)
			if err != nil {
				return err
			}
			audit(ctx, st, "device.add", id, map[string]any{"name": args[0], "address": addr})
			fmt.Printf("device %d (%s) added\n", id, args[0])
			return nil
		},
	}
	add.Flags().StringVar(&addr, "address", "", "device address (required)")
	add.Flags().IntVar(&port, "port", 22, "SSH port")
	add.Flags().StringVar(&credName, "credential", "", "credential name (defaults to device name)")
	add.Flags().StringVar(&username, "username", "", "SSH username (creates a credential)")
	add.Flags().StringVar(&password, "password", "", "SSH password for the new credential")
	add.Flags().StringVar(&keyFile, "key-file", "", "SSH private key file; its content is stored encrypted")
	add.Flags().StringVar(&keyPass, "key-passphrase", "", "passphrase for --key-file")
	_ = add.MarkFlagRequired("address")
	add.Flags().StringSliceVar(&tags, "tags", nil, "device tags")

	list := &cobra.Command{
		Use:   "list",
		Short: "List devices",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			devices, err := st.ListDevices(cmd.Context())
			if err != nil {
				return err
			}
			for _, d := range devices {
				fmt.Printf("%-4d %-20s %-21s %-10s %s %s\n",
					d.ID, d.Name, fmt.Sprintf("%s:%d", d.Address, d.Port), d.Status, d.OSVersion, d.Board)
			}
			return nil
		},
	}

	check := &cobra.Command{
		Use:   "check <name>",
		Short: "Connect to a device, refresh its facts, and print them",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()

			dev, err := st.DeviceByName(ctx, args[0])
			if err != nil {
				return fmt.Errorf("device %s: %w", args[0], err)
			}
			e, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			facts, err := e.RefreshFacts(ctx, dev)
			if err != nil {
				return err
			}
			fmt.Printf("identity:  %s\nversion:   %s\nboard:     %s\narch:      %s\nserial:    %s\nuptime:    %s\n",
				facts.Identity, facts.OSVersion, facts.Board, facts.Arch, facts.Serial, facts.Uptime)
			// device-mode is in no config export, so this is the only place an
			// operator sees it. An unknown state is printed as unknown: saying
			// "not flagged" on a read that failed would invent the one verdict
			// that matters.
			switch {
			case !facts.Mode.Known:
				// The read failed; naming one cause would be a second guess on
				// top of the first. RouterOS 6 has no device-mode, RouterOS
				// before 7.17 prints the mode without the flag, and some user
				// groups cannot read the menu at all.
				fmt.Printf("device-mode: unknown — could not be read " +
					"(no device-mode on RouterOS 6, no flag in print before 7.17, or the login lacks the permission)\n")
			case facts.Mode.Flagged:
				fmt.Printf("device-mode: %s  ** FLAGGED **\n", facts.Mode.Mode)
				fmt.Print("  RouterOS detected signs of unauthorized access and restricted this device.\n" +
					"  Treat it as compromised: audit the whole configuration and rotate credentials.\n" +
					"  Clearing the flag needs a physical button press or a hard power cycle.\n")
			default:
				fmt.Printf("device-mode: %s (not flagged, detection %s)\n",
					facts.Mode.Mode, map[bool]string{true: "on", false: "OFF"}[facts.Mode.FlaggingEnabled])
			}
			return nil
		},
	}

	trust := &cobra.Command{
		Use:   "trust-hostkey <name>",
		Short: "Forget a device's pinned SSH host key (next connect re-pins)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			dev, err := st.DeviceByName(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if err := st.UnpinHostKey(cmd.Context(), dev.ID); err != nil {
				return err
			}
			audit(cmd.Context(), st, "device.trust-hostkey", dev.ID, map[string]any{"name": dev.Name})
			fmt.Printf("host key for %s forgotten; it will be re-pinned on next connect\n", dev.Name)
			return nil
		},
	}

	var newAddr string
	var newPort int
	setAddr := &cobra.Command{
		Use:   "set-address <name>",
		Short: "Change a device's address/port (keeps its pinned host key)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			dev, err := st.DeviceByName(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if err := st.SetDeviceAddress(cmd.Context(), dev.ID, newAddr, newPort); err != nil {
				return err
			}
			audit(cmd.Context(), st, "device.set-address", dev.ID, map[string]any{"address": newAddr, "port": newPort})
			fmt.Printf("device %s address set to %s\n", dev.Name, newAddr)
			return nil
		},
	}
	setAddr.Flags().StringVar(&newAddr, "address", "", "new device address (required)")
	setAddr.Flags().IntVar(&newPort, "port", 0, "new SSH port (0 keeps current)")
	_ = setAddr.MarkFlagRequired("address")

	var rmConfirm, rmKeepBlobs bool
	remove := &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove a device and all its recorded data (snapshots, backups, WG records)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, st, logger, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			dev, err := st.DeviceByName(ctx, args[0])
			if err != nil {
				return err
			}
			if !rmConfirm {
				snaps, backups, bytes, err := st.DeviceUsage(ctx, dev.ID)
				if err != nil {
					return err
				}
				fmt.Printf("Removing %s deletes %d config snapshot(s) and %d binary backup(s) (%d bytes on disk),\n",
					dev.Name, snaps, backups, bytes)
				fmt.Printf("plus its host-key pin, group memberships, WireGuard records, and job history.\n")
				fmt.Printf("The device itself is not touched. Re-run with --confirm (add --keep-blobs to leave backup files on disk).\n")
				return nil
			}
			e, err := buildEngine(cfg, st, logger)
			if err != nil {
				return err
			}
			if err := e.RemoveDevice(ctx, dev, rmKeepBlobs); err != nil {
				return err
			}
			audit(ctx, st, "device.remove", dev.ID, map[string]any{"name": dev.Name, "keep_blobs": rmKeepBlobs})
			fmt.Printf("device %s removed\n", dev.Name)
			return nil
		},
	}
	remove.Flags().BoolVar(&rmConfirm, "confirm", false, "actually remove the device and its data")
	remove.Flags().BoolVar(&rmKeepBlobs, "keep-blobs", false, "leave encrypted backup blobs on disk (not restorable through gonetik afterwards)")

	var newTags []string
	setTags := &cobra.Command{
		Use:   "set-tags <name>",
		Short: "Replace a device's tags",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			dev, err := st.DeviceByName(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if err := st.SetDeviceTags(cmd.Context(), dev.ID, newTags); err != nil {
				return err
			}
			audit(cmd.Context(), st, "device.set-tags", dev.ID, map[string]any{"tags": newTags})
			fmt.Printf("device %s tags set to %v\n", dev.Name, newTags)
			return nil
		},
	}
	setTags.Flags().StringSliceVar(&newTags, "tags", nil, "new tag list (replaces all existing tags; empty clears them)")

	device.AddCommand(add, list, check, trust, setAddr, remove, setTags, deviceProvisionCmd(cfgPath), deviceCertificatesCmd(cfgPath))
	return device
}

func audit(ctx context.Context, st *sqlite.Store, action string, deviceID int64, detail map[string]any) {
	b, err := json.Marshal(detail)
	if err != nil {
		b = []byte("{}")
	}
	// Audit failures must not fail the action itself; they are best-effort
	// from the CLI (the daemon's audit path is stricter).
	_ = st.AppendAudit(ctx, domain.AuditEntry{
		Actor: "cli", Action: action, DeviceID: deviceID, Detail: string(b), Mutating: true,
	})
}
