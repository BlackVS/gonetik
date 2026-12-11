package mcpserver

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/BlackVS/gonetik/internal/domain"
)

func (s *Server) registerMutating(srv *mcp.Server) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "gonetik_run_config_backup",
		Description: "Stage a config (/export) backup of a device. Returns an action_id and a summary; call gonetik_confirm_action with that id to execute. Nothing runs until confirmed.",
	}, s.stageConfigBackup)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "gonetik_run_binary_backup",
		Description: "Stage an encrypted binary (.backup) backup of a device. Returns an action_id; call gonetik_confirm_action to execute. Nothing runs until confirmed.",
	}, s.stageBinaryBackup)

	// Destructive tools are only registered — and so only visible to the MCP
	// client via tools/list — when the server was started with
	// --allow-destructive. Not just gated inside the handler.
	if s.AllowDestructive {
		mcp.AddTool(srv, &mcp.Tool{
			Name:        "gonetik_restore_backup",
			Description: "Stage a DESTRUCTIVE restore of a binary backup onto its device (this REBOOTS the router and takes a pre-restore safety backup first). Returns an action_id; call gonetik_confirm_action to execute.",
		}, s.stageRestore)

		mcp.AddTool(srv, &mcp.Tool{
			Name:        "gonetik_run_update_campaign",
			Description: "Stage running a pre-planned update campaign (canary -> soak -> waves). DESTRUCTIVE: reboots devices; each gets a pre-update backup. Returns an action_id; call gonetik_confirm_action to execute. Plan campaigns via CLI/API first.",
		}, s.stageCampaign)

		mcp.AddTool(srv, &mcp.Tool{
			Name:        "gonetik_resume_campaign",
			Description: "Stage resuming a frozen (paused) update campaign: failed devices are retried and the rollout continues from the failed wave; devices already upgraded are not touched. DESTRUCTIVE: reboots devices. Returns an action_id; call gonetik_confirm_action to execute.",
		}, s.stageResumeCampaign)

		// Reversible is not the same as harmless: this rewrites router config,
		// and disabled=false re-grants VPN access to a client an operator may
		// have revoked on purpose. It lives with add/remove.
	}

	// Authoring a change plan is inert — nothing touches a device until the
	// (destructive-gated) apply — so it sits outside the destructive gate.

	// Editing the firewall policy changes stored intent only: a device carries
	// it after `fw plan` + a change apply, both of which stay where they are.
	// So these sit outside the destructive gate, like change-plan creation.

	// Aborting stops work rather than starting it — a safety action, so it is
	// available even without --allow-destructive.
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "gonetik_abort_campaign",
		Description: "Stage aborting an update campaign. A running campaign stops between devices (never mid-install); aborting is final and cannot be resumed. Returns an action_id; call gonetik_confirm_action to execute.",
	}, s.stageAbortCampaign)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "gonetik_confirm_action",
		Description: "Execute a previously staged action by its action_id — from any tool whose description says it returns one. The summary names what the action acts on; for a change plan it lists every command that will run, in full. Ids are single-use and expire after 10 minutes.",
	}, s.confirmAction)
	s.registerManagementMutating(srv)
}

type CampaignArgs struct {
	CampaignID int64 `json:"campaign_id" jsonschema:"the id of a campaign planned via CLI/API"`
}

func (s *Server) stageCampaign(ctx context.Context, _ *mcp.CallToolRequest, args CampaignArgs) (*mcp.CallToolResult, stageResult, error) {
	camp, err := s.Store.GetCampaign(ctx, args.CampaignID)
	if err != nil {
		return nil, stageResult{}, fmt.Errorf("campaign %d: %w", args.CampaignID, err)
	}
	cds, err := s.Store.CampaignDevices(ctx, camp.ID)
	if err != nil {
		return nil, stageResult{}, err
	}
	summary := fmt.Sprintf("RUN update campaign %d %q — upgrade %d device(s) to %s (canary→soak→waves), REBOOTS each",
		camp.ID, camp.Name, len(cds), camp.TargetVersion)
	id := s.stage(summary, func(ctx context.Context) (string, error) {
		if err := s.Engine.RunCampaign(ctx, camp.ID); err != nil {
			return "", err
		}
		return fmt.Sprintf("campaign %d complete", camp.ID), nil
	})
	return nil, stageResult{ActionID: id, Summary: summary, Note: "DESTRUCTIVE — call gonetik_confirm_action with this action_id"}, nil
}

func (s *Server) stageAbortCampaign(ctx context.Context, _ *mcp.CallToolRequest, args CampaignArgs) (*mcp.CallToolResult, stageResult, error) {
	camp, err := s.Store.GetCampaign(ctx, args.CampaignID)
	if err != nil {
		return nil, stageResult{}, fmt.Errorf("campaign %d: %w", args.CampaignID, err)
	}
	summary := fmt.Sprintf("ABORT campaign %d %q (currently %s) — final, cannot be resumed", camp.ID, camp.Name, camp.State)
	id := s.stage(summary, func(ctx context.Context) (string, error) {
		if err := s.Engine.AbortCampaign(ctx, camp.ID); err != nil {
			return "", err
		}
		return fmt.Sprintf("campaign %d aborted", camp.ID), nil
	})
	return nil, stageResult{ActionID: id, Summary: summary, Note: "call gonetik_confirm_action with this action_id"}, nil
}

func (s *Server) stageResumeCampaign(ctx context.Context, _ *mcp.CallToolRequest, args CampaignArgs) (*mcp.CallToolResult, stageResult, error) {
	camp, err := s.Store.GetCampaign(ctx, args.CampaignID)
	if err != nil {
		return nil, stageResult{}, fmt.Errorf("campaign %d: %w", args.CampaignID, err)
	}
	if camp.State != domain.CampaignPaused && camp.State != domain.CampaignAwaitingReboot {
		return nil, stageResult{}, fmt.Errorf("campaign %d is %s; only a paused or awaiting-reboot campaign can be resumed", camp.ID, camp.State)
	}
	summary := fmt.Sprintf("RESUME campaign %d %q — retry failed devices and continue the rollout to %s, REBOOTS each",
		camp.ID, camp.Name, camp.TargetVersion)
	if camp.State == domain.CampaignAwaitingReboot {
		summary = fmt.Sprintf("VERIFY campaign %d %q after administrator reboot — staged devices receive version checks only; remaining devices may update and reboot", camp.ID, camp.Name)
	}
	id := s.stage(summary, func(ctx context.Context) (string, error) {
		if err := s.Engine.ResumeCampaign(ctx, camp.ID); err != nil {
			return "", err
		}
		return fmt.Sprintf("campaign %d complete", camp.ID), nil
	})
	return nil, stageResult{ActionID: id, Summary: summary, Note: "DESTRUCTIVE — call gonetik_confirm_action with this action_id"}, nil
}

type stageResult struct {
	ActionID string `json:"action_id"`
	Summary  string `json:"summary"`
	Note     string `json:"note"`
}

func (s *Server) stageConfigBackup(ctx context.Context, _ *mcp.CallToolRequest, args DeviceArg) (*mcp.CallToolResult, stageResult, error) {
	dev, err := s.device(ctx, args.Device)
	if err != nil {
		return nil, stageResult{}, err
	}
	summary := fmt.Sprintf("config backup of %s (%s)", dev.Name, dev.Address)
	id := s.stageDevice(summary, dev, func(ctx context.Context, dev domain.Device) (string, error) {
		res, err := s.Engine.BackupDevice(ctx, dev, false, domain.ReasonManual, 0)
		if err != nil {
			return "", err
		}
		return res.Summary(), nil
	})
	return nil, stageResult{ActionID: id, Summary: summary, Note: "call gonetik_confirm_action with this action_id"}, nil
}

func (s *Server) stageBinaryBackup(ctx context.Context, _ *mcp.CallToolRequest, args DeviceArg) (*mcp.CallToolResult, stageResult, error) {
	dev, err := s.device(ctx, args.Device)
	if err != nil {
		return nil, stageResult{}, err
	}
	summary := fmt.Sprintf("binary backup of %s (%s)", dev.Name, dev.Address)
	id := s.stageDevice(summary, dev, func(ctx context.Context, dev domain.Device) (string, error) {
		res, err := s.Engine.BinaryBackup(ctx, dev, "manual")
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("binary backup %d stored (%d bytes)", res.BackupID, res.SizeBytes), nil
	})
	return nil, stageResult{ActionID: id, Summary: summary, Note: "call gonetik_confirm_action with this action_id"}, nil
}

// RestoreArgs selects a device and optional backup id.
type RestoreArgs struct {
	Device   string `json:"device" jsonschema:"device name"`
	BackupID int64  `json:"backup_id,omitempty" jsonschema:"binary backup id to restore (optional; default newest)"`
}

func (s *Server) stageRestore(ctx context.Context, _ *mcp.CallToolRequest, args RestoreArgs) (*mcp.CallToolResult, stageResult, error) {
	dev, err := s.device(ctx, args.Device)
	if err != nil {
		return nil, stageResult{}, err
	}
	backupID := args.BackupID
	if backupID == 0 {
		backups, err := s.Store.ListBinaryBackups(ctx, dev.ID, 1)
		if err != nil {
			return nil, stageResult{}, err
		}
		if len(backups) == 0 {
			return nil, stageResult{}, fmt.Errorf("%s has no binary backups", dev.Name)
		}
		backupID = backups[0].ID
	}
	meta, _, _, err := s.Store.GetBinaryBackup(ctx, backupID)
	if err != nil || meta.DeviceID != dev.ID {
		return nil, stageResult{}, fmt.Errorf("backup %d not found for %s", backupID, dev.Name)
	}
	summary := fmt.Sprintf("RESTORE backup %d (ros %s, %d bytes) onto %s — REBOOTS the device, takes a pre-restore safety backup first",
		backupID, meta.OSVersion, meta.SizeBytes, dev.Name)
	id := s.stageDevice(summary, dev, func(ctx context.Context, dev domain.Device) (string, error) {
		res, err := s.Engine.Restore(ctx, backupID)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("restored; device back online ros %s (pre-restore safety backup %d)", res.Version, res.PreBackupID), nil
	})
	return nil, stageResult{ActionID: id, Summary: summary, Note: "DESTRUCTIVE — call gonetik_confirm_action with this action_id to proceed"}, nil
}

// ConfirmArgs carries the staged action id.
type ConfirmArgs struct {
	ActionID string `json:"action_id" jsonschema:"the action_id returned by any staging tool"`
}

type confirmResult struct {
	Summary string `json:"summary"`
	Result  string `json:"result"`
}

func (s *Server) confirmAction(ctx context.Context, _ *mcp.CallToolRequest, args ConfirmArgs) (*mcp.CallToolResult, confirmResult, error) {
	a, err := s.take(args.ActionID)
	if err != nil {
		return nil, confirmResult{}, err
	}
	s.Logger.Info("mcp confirm", "action", a.record)
	out, err := a.run(ctx)
	// Audit the confirmed execution either way; an audit failure never fails
	// the action itself. Written on a context the run cannot have killed: an
	// interrupted restore is exactly the action that most needs a row, and it
	// is the one whose ctx is already dead by here.
	s.auditAction(context.WithoutCancel(ctx), "mcp.confirm", args.ActionID, a, err)
	if err != nil {
		return nil, confirmResult{}, fmt.Errorf("%s: %w", a.summary, err)
	}
	return nil, confirmResult{Summary: a.summary, Result: out}, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
