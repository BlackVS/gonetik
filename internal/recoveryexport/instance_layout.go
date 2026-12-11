package recoveryexport

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"strings"

	"github.com/BlackVS/gonetik/internal/config"
)

// InstanceRecoveryLayout is a pure plan, not evidence of authentication or a
// filesystem reservation. Its caller must authenticate all inputs and enforce
// private, exclusive, gated working-copy ownership before applying the plan.
type InstanceRecoveryLayout struct {
	target, originalData, snapshot string
	files                          []InstanceRecoveryPath
	present                        map[string]bool
}

type InstanceRecoveryPath struct {
	Logical  string `json:"logical"`
	Relative string `json:"relative"`
}

// InstanceRecoveryLayoutReport contains paths and identity, never payload data.
type InstanceRecoveryLayoutReport struct {
	SnapshotID string                 `json:"snapshot_id"`
	Target     string                 `json:"target"`
	Files      []InstanceRecoveryPath `json:"files"`
}

func (p InstanceRecoveryLayout) Report() InstanceRecoveryLayoutReport {
	return InstanceRecoveryLayoutReport{p.snapshot, p.target, append([]InstanceRecoveryPath(nil), p.files...)}
}

// PlanInstanceRecoveryLayout interprets Linux paths independently of the host
// running this planner. No archived executable is run and no path is accessed.
// Signature and payload authentication belong to the caller, not this parser.
func PlanInstanceRecoveryLayout(ctx context.Context, manifest []byte, target string) (InstanceRecoveryLayout, error) {
	var p InstanceRecoveryLayout
	if err := ctx.Err(); err != nil {
		return p, err
	}
	limits := DefaultInstanceValidationLimits()
	if int64(len(manifest)) > limits.ManifestBytes || len(target) > 1024 || !recoveryLinuxPath(target) {
		return p, errors.New("invalid recovery layout input or target")
	}
	m, err := validateInstanceManifest(ctx, manifest, limits)
	if ctx.Err() != nil {
		return p, ctx.Err()
	}
	if err != nil {
		return p, err
	}
	if m.Producer.OS != "linux" || recoveryStagePaths(m) != nil {
		return p, errors.New("recovery layout requires Linux payloads without reserved paths")
	}
	p.target, p.snapshot = target, m.SnapshotID
	p.present = make(map[string]bool, len(m.Files))
	var external string
	for _, root := range m.Roots {
		switch root.Logical {
		case "state":
			p.originalData = root.OriginalPath
		case "state/external-copies":
			external = root.OriginalPath
		}
	}
	if !recoveryLinuxPath(p.originalData) || external != "" && external != p.originalData+"-external-copies" {
		return InstanceRecoveryLayout{}, errors.New("unsupported original state roots")
	}
	for _, original := range []string{p.originalData, p.originalData + "-external-copies"} {
		if recoveryPathsOverlap(target, original) {
			return InstanceRecoveryLayout{}, errors.New("recovery target overlaps original state")
		}
	}
	destinations := make(map[string]bool, len(m.Files))
	for _, f := range m.Files {
		if err := ctx.Err(); err != nil {
			return InstanceRecoveryLayout{}, err
		}
		relative := f.Path
		switch {
		case f.Path == "state/database":
			relative = "data/gonetik.db"
		case f.Path == "state/master-key":
			relative = "data/master.key"
		case strings.HasPrefix(f.Path, "state/external-copies/"):
			relative = "data-external-copies/" + strings.TrimPrefix(f.Path, "state/external-copies/")
		case strings.HasPrefix(f.Path, "state/"):
			relative = "data/" + strings.TrimPrefix(f.Path, "state/")
		}
		key := strings.ToLower(relative)
		if destinations[key] {
			return InstanceRecoveryLayout{}, errors.New("recovery layout destination collision")
		}
		destinations[key] = true
		p.present[f.Path] = true
		p.files = append(p.files, InstanceRecoveryPath{f.Path, relative})
	}
	for name := range destinations {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if destinations[parent] {
				return InstanceRecoveryLayout{}, errors.New("recovery layout file/directory collision")
			}
		}
	}
	if p.present["deployment/tls/cert.pem"] != p.present["deployment/tls/key.pem"] {
		return InstanceRecoveryLayout{}, errors.New("recovery layout has incomplete TLS material")
	}
	return p, nil
}

func recoveryLinuxPath(value string) bool {
	return strings.HasPrefix(value, "/") && len(value) <= 4096 && path.Clean(value) == value && recoveryPathComponents(value)
}

func recoveryPathComponents(value string) bool {
	for _, part := range strings.Split(strings.TrimPrefix(value, "/"), "/") {
		if !instancePath(part) {
			return false
		}
	}
	return true
}

func recoveryPathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// RebaseConfiguration returns private configuration data. Never serialize it as
// a public report: it retains notification credentials and deployment identity.
// Repeating with this plan and its returned configuration is idempotent.
func (p InstanceRecoveryLayout) RebaseConfiguration(cfg config.Config) (config.Config, error) {
	if p.present == nil || cfg.DataDir != p.originalData && cfg.DataDir != path.Join(p.target, "data") {
		return config.Config{}, errors.New("configuration does not match recovery state root")
	}
	if p.present["deployment/tls/cert.pem"] {
		if !recoveryLinuxPath(cfg.API.TLSCert) || !recoveryLinuxPath(cfg.API.TLSKey) {
			return config.Config{}, errors.New("captured TLS paths are invalid")
		}
		cfg.API.TLSCert = path.Join(p.target, "deployment/tls/cert.pem")
		cfg.API.TLSKey = path.Join(p.target, "deployment/tls/key.pem")
	} else if cfg.API.TLSCert != "" || cfg.API.TLSKey != "" {
		return config.Config{}, errors.New("configuration refers to absent TLS material")
	}
	cfg.DataDir = path.Join(p.target, "data")
	cfg.Notify.BackupAlerts = false
	cfg.Notify.BackupOverdue = false
	cfg.Notify.SecurityAlerts = false
	cfg.Notify.Email.Enabled = false
	cfg.Notify.Telegram.Enabled = false
	// The legacy webhook has no enable switch and also carries non-alert events.
	// Its original value remains in authenticated staging, not the active config.
	cfg.Notify.WebhookURL = ""
	return cfg, nil
}

// RebaseCaptureReceipt changes only the known output field. Other receipt
// fields, including unknown metadata, retain their JSON values. Closed copies
// may legitimately lack an archived payload, so this does not require a file.
// Database ownership and receipt semantics must be validated by the caller.
func (p InstanceRecoveryLayout) RebaseCaptureReceipt(operationID string, raw []byte) ([]byte, error) {
	if p.present == nil || !instanceHex(operationID, 32) || len(raw) == 0 || len(raw) > 64<<10 {
		return nil, errors.New("invalid recovery capture receipt input")
	}
	var fields map[string]json.RawMessage
	if !decodeCertificateJSON(raw, &fields) || fields == nil {
		return nil, errors.New("invalid recovery capture receipt JSON")
	}
	var output string
	if json.Unmarshal(fields["output"], &output) != nil || output == "" {
		return nil, errors.New("capture receipt requires an output path")
	}
	original := path.Join(p.originalData+"-external-copies", operationID, "archive.tar.age")
	rebased := path.Join(p.target, "data-external-copies", operationID, "archive.tar.age")
	if output != original && output != rebased {
		return nil, errors.New("capture receipt output does not match its operation")
	}
	fields["output"], _ = json.Marshal(rebased)
	encoded, err := json.Marshal(fields)
	if err != nil || len(encoded) > 64<<10 {
		return nil, errors.New("rebased capture receipt exceeds its size limit")
	}
	return encoded, nil
}
