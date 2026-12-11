package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/spf13/cobra"
)

// Recovery opens only local storage. It never constructs a job engine.
func openRecovery(ctx context.Context, path string, create bool) (*sqlite.Store, *secret.Box, *sqlite.RecoveryStorage, error) {
	cfg, err := config.LoadForBackupAlertStatus(path)
	if err != nil {
		return nil, nil, nil, errors.New("cannot load recovery destination configuration")
	}
	return openRecoveryDataDir(ctx, cfg.DataDir, create)
}

// Explicit wizard workspaces must not be redirected by application environment
// overrides. The older configuration-based commands retain their existing behavior.
func openRecoveryDataDir(ctx context.Context, dataDir string, create bool) (*sqlite.Store, *secret.Box, *sqlite.RecoveryStorage, error) {
	cfg := &config.Config{DataDir: dataDir}
	var err error
	if err = stateaccess.CheckRecoveryGate(cfg.DataDir); err != nil {
		return nil, nil, nil, err
	}
	_, dbErr := os.Stat(cfg.DBPath())
	_, keyErr := os.Stat(cfg.MasterKeyPath())
	if (!create && (dbErr != nil || keyErr != nil)) || (dbErr == nil && keyErr != nil) {
		return nil, nil, nil, errors.New("destination database or master key is missing; restore its key or choose a fresh data directory")
	}
	if err = os.MkdirAll(cfg.DataDir, 0700); err != nil {
		return nil, nil, nil, errors.New("cannot create recovery data directory")
	}
	if err = fsperm.RestrictToOwner(cfg.DataDir); err != nil {
		return nil, nil, nil, errors.New("cannot protect recovery data directory")
	}
	st, err := sqlite.Open(cfg.DBPath())
	if err != nil {
		return nil, nil, nil, errors.New("cannot open destination storage; check permissions and active key rotation")
	}
	ok := false
	defer func() {
		if !ok {
			st.Close()
		}
	}()
	ctx, release, err := st.AcquireRecovery(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	defer release()
	box, err := secret.LoadOrCreate(cfg.MasterKeyPath())
	if err != nil {
		return nil, nil, nil, errors.New("cannot open destination master key")
	}
	storage, err := st.OpenRecoveryStorage(box)
	if err != nil {
		return nil, nil, nil, err
	}
	ok = true
	return st, box, storage, nil
}

func readRecoveryIdentity(path string) (*age.X25519Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fsperm.ErrPrivateFile
	}
	defer f.Close()
	if err = fsperm.CheckPrivateFile(f); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	defer clear(raw)
	if err != nil || len(raw) > 8192 {
		return nil, errors.New("identity file must contain one protected X25519 age identity")
	}
	identities, err := age.ParseIdentities(bytes.NewReader(raw))
	if err != nil || len(identities) != 1 {
		return nil, errors.New("identity file must contain one protected X25519 age identity")
	}
	identity, ok := identities[0].(*age.X25519Identity)
	if !ok {
		return nil, errors.New("identity file must contain one protected X25519 age identity")
	}
	return identity, nil
}

func recoveryJSON(cmd *cobra.Command, value any) error {
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	if encoder.Encode(value) != nil {
		return errors.New("cannot write result; inspect recovery status before repeating an action")
	}
	return nil
}

func recoveryStatus(cmd *cobra.Command, st *sqlite.Store, storage *sqlite.RecoveryStorage, id string) error {
	op, err := st.RecoveryOperation(cmd.Context(), id)
	if err != nil {
		return err
	}
	switch op.State {
	case "prepared":
		preview, err := storage.PreparedPreview(cmd.Context(), id)
		if err != nil {
			return err
		}
		return recoveryJSON(cmd, preview)
	case "committed":
		collection, err := storage.Collection(cmd.Context(), id)
		if err != nil {
			return err
		}
		return recoveryJSON(cmd, collection)
	default:
		return recoveryJSON(cmd, struct{ Operation sqlite.RecoveryOperation }{op})
	}
}

func backupRecoveryLocalCmd(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{Use: "recovery", Short: "Prepare, inspect and explicitly commit portable recovery archives"}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errors.New("invalid recovery options; consult --help") })
	cmd.AddCommand(recoveryPrepareCmd(cfgPath), recoveryExportCmd(cfgPath))
	status := &cobra.Command{Use: "status OPERATION", Short: "Inspect current revision, preview or recovered collection", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		st, _, storage, err := openRecovery(cmd.Context(), *cfgPath, false)
		if err != nil {
			return err
		}
		defer st.Close()
		return recoveryStatus(cmd, st, storage, args[0])
	}}
	var after string
	var limit int
	list := &cobra.Command{Use: "list", Short: "List operation IDs, including unfinished and removed operations", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		st, _, _, err := openRecovery(cmd.Context(), *cfgPath, false)
		if err != nil {
			return err
		}
		defer st.Close()
		ids, err := st.RecoveryStatusIDs(cmd.Context(), after, limit)
		if err != nil {
			return err
		}
		return recoveryJSON(cmd, ids)
	}}
	list.Flags().StringVar(&after, "after", "", "exclusive operation-ID cursor")
	list.Flags().IntVar(&limit, "limit", 100, "maximum IDs, 1 through 100")
	cmd.AddCommand(status, list)
	cmd.AddCommand(&cobra.Command{Use: "target DEVICE_ID", Short: "Read a live device's persistent identity for an explicit association plan", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		id, err := strconv.ParseInt(args[0], 10, 64)
		if err != nil || id < 1 {
			return errors.New("supply a positive numeric device ID")
		}
		st, _, _, err := openRecovery(cmd.Context(), *cfgPath, false)
		if err != nil {
			return err
		}
		defer st.Close()
		device, err := st.GetDevice(cmd.Context(), id)
		if err != nil {
			return errors.New("association target not found")
		}
		return recoveryJSON(cmd, struct {
			DeviceID                  int64
			InstanceID, Name, Address string
		}{device.ID, device.InstanceID, device.Name, device.Address})
	}})
	for _, action := range []string{"commit", "protect", "unprotect", "cancel", "delete", "cleanup"} {
		cmd.AddCommand(recoveryMutationCmd(cfgPath, action))
	}
	return cmd
}

func recoveryMutationCmd(cfgPath *string, action string) *cobra.Command {
	var rev int64
	var preview, confirmation string
	cmd := &cobra.Command{Use: action + " OPERATION", Short: "Apply " + action + " to an explicitly confirmed current revision", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		id := args[0]
		if rev < 1 {
			return errors.New("inspect status and supply its --revision")
		}
		if action == "commit" {
			if len(preview) != 64 {
				return errors.New("inspect the complete preview and supply its --confirm-preview digest")
			}
		} else if confirmation != id {
			return fmt.Errorf("this will %s the recovery operation; confirm its ID with --confirm-operation", action)
		}
		st, _, storage, err := openRecovery(ctx, *cfgPath, false)
		if err != nil {
			return err
		}
		defer st.Close()
		ctx, release, err := st.AcquireRecovery(ctx)
		if err != nil {
			return err
		}
		defer release()
		switch action {
		case "commit":
			err = storage.Commit(ctx, id, rev, preview)
		case "protect", "unprotect":
			err = st.SetRecoveryProtection(ctx, id, rev, action == "protect")
		case "cancel", "delete":
			outcome := "cancelled"
			if action == "delete" {
				outcome = "deleted"
			}
			err = st.StartRecoveryCleanup(ctx, id, rev, outcome)
			if err == nil {
				err = storage.Cleanup(ctx, id, rev+1)
			}
		case "cleanup":
			err = storage.Cleanup(ctx, id, rev)
		}
		if err != nil {
			return err
		}
		op, err := st.RecoveryOperation(ctx, id)
		if err != nil {
			return err
		}
		return recoveryJSON(cmd, struct{ Operation sqlite.RecoveryOperation }{op})
	}}
	cmd.Flags().Int64Var(&rev, "revision", 0, "current operation revision from status")
	if action == "commit" {
		cmd.Flags().StringVar(&preview, "confirm-preview", "", "exact reviewed preview digest; publishes this recovered collection")
	} else {
		cmd.Flags().StringVar(&confirmation, "confirm-operation", "", "repeat the operation ID to confirm this action")
	}
	return cmd
}
