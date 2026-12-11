package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/config"
	"github.com/BlackVS/gonetik/internal/stateaccess"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/spf13/cobra"
)

type recoveryEstimate struct {
	Blobs           int64                   `json:"blobs"`
	ByWorkFactor    []recoveryEstimateClass `json:"by_work_factor"`
	StepSeconds     float64                 `json:"key_derivation_seconds_per_step"`
	DeadlineSeconds float64                 `json:"deadline_seconds"`
	Fits            bool                    `json:"fits_deadline"`
}

type recoveryEstimateClass struct {
	WorkFactor  int     `json:"work_factor"`
	Blobs       int64   `json:"blobs"`
	SecondsEach float64 `json:"seconds_each"`
	Seconds     float64 `json:"seconds"`
}

// estimateRecovery turns a census of blobs by work factor and the cost of one
// unlock at each factor into the report. Unlocking fits when it leaves at least
// half of the deadline for the rest of a step's work.
func estimateRecovery(counts map[int]int64, deadline time.Duration, cost func(factor int) (time.Duration, error)) (recoveryEstimate, error) {
	result := recoveryEstimate{ByWorkFactor: []recoveryEstimateClass{}, DeadlineSeconds: deadline.Seconds()}
	factors := make([]int, 0, len(counts))
	for factor := range counts {
		factors = append(factors, factor)
	}
	sort.Ints(factors)
	for _, factor := range factors {
		each, err := cost(factor)
		if err != nil {
			return recoveryEstimate{}, err
		}
		class := recoveryEstimateClass{WorkFactor: factor, Blobs: counts[factor], SecondsEach: each.Seconds(), Seconds: each.Seconds() * float64(counts[factor])}
		result.ByWorkFactor = append(result.ByWorkFactor, class)
		result.Blobs += class.Blobs
		result.StepSeconds += class.Seconds
	}
	result.Fits = result.StepSeconds*2 <= result.DeadlineSeconds
	return result, nil
}

// instanceRecoveryEstimateCmd answers, on the installation itself and before
// any loss, whether its recovery would finish: validate, publish and activate
// each unlock every stored blob once, and a blob written before
// blob.WriteWorkFactor costs a key derivation of about half a second.
func instanceRecoveryEstimateCmd(cfgPath *string) *cobra.Command {
	var deadline time.Duration
	cmd := &cobra.Command{
		Use:   "estimate",
		Short: "Estimate on this installation how long each recovery step would spend unlocking its stored backups",
		Long: "Count the encrypted blobs of this installation by the cost of unlocking them, time one unlock of each cost on this host, " +
			"and report how long each of `instance recovery validate`, `publish` and `activate` would spend on key derivation alone. " +
			"fits_deadline is true when that leaves at least half of --deadline for reading the data. " +
			"The figure is for a host like this one; a slower recovery host needs more. " +
			"It covers unlocking only: the steps that write files (stage, prepare, publish) take time per stored file and are not estimated. " +
			"It reads blob headers only, opens no database, changes no stored data and does not contact a router. " +
			"Run it as the service's account with the service's --config: it takes the coordination locks the service uses. " +
			"Blobs with a high work factor are rewritten at the low one by `key rotate`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if deadline <= 0 || deadline > maxInstallationDeadline {
				return errors.New("deadline must be positive and at most 24h")
			}
			cfg, err := config.LoadWithNotifications(*cfgPath, notificationAdapters())
			if err != nil {
				return err
			}
			if err = stateaccess.CheckRecoveryGate(cfg.DataDir); err != nil {
				return err
			}
			if _, err = os.Stat(cfg.DBPath()); os.IsNotExist(err) {
				return fmt.Errorf("no installation in %s; pass the service's --config", cfg.DataDir)
			} else if err != nil {
				return fmt.Errorf("cannot inspect the installation; run this as the service's account: %w", err)
			}
			// Shared ownership admits the probe beside a running service and refuses
			// an unfinished rotation. The database is not opened, so an executable
			// newer than the service cannot migrate it by asking this question.
			owner, err := stateaccess.Open(cmd.Context(), cfg.DataDir, false)
			if err != nil {
				return err
			}
			defer owner.Close()
			counts := map[int]int64{}
			for _, dir := range []string{cfg.BlobDir(), sqlite.RecoveryBlobDir(cfg.DataDir)} {
				found, e := blob.WorkFactors(cmd.Context(), dir)
				if e != nil {
					return e
				}
				for factor, n := range found {
					counts[factor] += n
				}
			}
			result, err := estimateRecovery(counts, deadline, func(factor int) (time.Duration, error) {
				return blob.DerivationCost(cmd.Context(), factor, owner.BlobWork)
			})
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	cmd.Flags().DurationVar(&deadline, "deadline", time.Hour, "the --deadline you intend to give each recovery step, at most 24h")
	return cmd
}
