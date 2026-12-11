package main

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/BlackVS/gonetik/internal/domain"
)

// factCmd manages declared facts — operator-stated truths gonetik cannot
// discover for itself (roadmap S0b). The only consumer today is the config
// audit, which reads an "audit-ack" to accept a finding, so the subcommands are
// about acceptances; the model underneath is general.
func factCmd(cfgPath *string) *cobra.Command {
	fact := &cobra.Command{
		Use:   "fact",
		Short: "Operator-declared facts gonetik cannot discover (e.g. accepting an audit finding)",
	}

	var reason, by string
	var until time.Duration
	ack := &cobra.Command{
		Use:   "ack <device> <rule-id>",
		Short: "Accept a config-audit finding on a device — it moves to 'acknowledged' and no longer counts against a clean audit",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if reason == "" {
				return fmt.Errorf("--reason is required: an accepted finding must record why it is accepted")
			}
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			dev, err := st.DeviceByName(ctx, args[0])
			if err != nil {
				return fmt.Errorf("device %s: %w", args[0], err)
			}
			who := by
			if who == "" {
				who = "cli"
			}
			f := domain.DeclaredFact{
				Scope: domain.FactDevice, Subject: dev.Name, Kind: domain.KindAuditAck,
				Key: args[1], Reason: reason, DeclaredBy: who,
			}
			if until > 0 {
				f.ExpiresAt = time.Now().Add(until)
			}
			if err := st.SetDeclaredFact(ctx, f); err != nil {
				return err
			}
			audit(ctx, st, "fact.ack", dev.ID, map[string]any{"rule": args[1], "reason": reason, "by": who})
			exp := "never"
			if !f.ExpiresAt.IsZero() {
				exp = f.ExpiresAt.Local().Format("2006-01-02 15:04")
			}
			fmt.Printf("acknowledged %q on %s (by %s, expires %s)\n", args[1], dev.Name, who, exp)
			return nil
		},
	}
	ack.Flags().StringVar(&reason, "reason", "", "why this finding is accepted (required)")
	ack.Flags().StringVar(&by, "by", "", "who is accepting it (default: cli)")
	ack.Flags().DurationVar(&until, "until", 0, "expire the acceptance after this long, e.g. 720h (default: never — but a claim about the outside world is perishable; set one)")

	list := &cobra.Command{
		Use:   "list [device]",
		Short: "List declared facts (optionally for one device)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			var subject string
			if len(args) == 1 {
				dev, err := st.DeviceByName(ctx, args[0])
				if err != nil {
					return fmt.Errorf("device %s: %w", args[0], err)
				}
				subject = dev.Name
			}
			facts, err := st.ListDeclaredFacts(ctx, "", subject)
			if err != nil {
				return err
			}
			if len(facts) == 0 {
				fmt.Println("no declared facts")
				return nil
			}
			now := time.Now()
			for _, f := range facts {
				exp := ""
				switch {
				case f.ExpiresAt.IsZero():
					exp = ""
				case f.Active(now):
					exp = fmt.Sprintf("  until=%s", f.ExpiresAt.Local().Format("2006-01-02"))
				default:
					exp = fmt.Sprintf("  EXPIRED %s", f.ExpiresAt.Local().Format("2006-01-02"))
				}
				fmt.Printf("%-7s %-16s %-10s %-28s by=%-8s%s  %s\n",
					f.Scope, f.Subject, f.Kind, f.Key, f.DeclaredBy, exp, f.Reason)
			}
			return nil
		},
	}

	remove := &cobra.Command{
		Use:   "remove <device> <rule-id>",
		Short: "Remove an audit-finding acceptance (the finding becomes active again)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, st, _, err := open(*cfgPath)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			dev, err := st.DeviceByName(ctx, args[0])
			if err != nil {
				return fmt.Errorf("device %s: %w", args[0], err)
			}
			ok, err := st.DeleteDeclaredFact(ctx, domain.FactDevice, dev.Name, domain.KindAuditAck, args[1])
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("no acceptance of %q on %s to remove", args[1], dev.Name)
			}
			audit(ctx, st, "fact.remove", dev.ID, map[string]any{"rule": args[1]})
			fmt.Printf("removed acceptance of %q on %s\n", args[1], dev.Name)
			return nil
		},
	}

	fact.AddCommand(ack, list, remove)
	return fact
}
