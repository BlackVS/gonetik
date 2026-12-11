package recoveryexport

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func (p *instanceInventory) requireInput(logical string) error {
	if p.required[logical] {
		return nil
	}
	if len(p.required) >= p.options.Limits.Entries {
		return errors.New("capture reference limit exceeded")
	}
	if err := p.chargeMetadata(len(logical) + 128); err != nil {
		return err
	}
	p.required[logical] = true
	return nil
}

func (p *instanceInventory) readReferences() error {
	rows, err := p.tx.QueryContext(p.ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return errors.New("cannot check capture database references")
	}
	invalid := rows.Next()
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil || invalid {
		return errors.New("capture database has invalid foreign-key references")
	}
	invalid, err = p.exists("SELECT EXISTS(SELECT 1 FROM recovery_artifacts a JOIN recovery_files f ON f.blob_id=a.blob_id JOIN recovery_operations o ON o.id=a.operation_id WHERE o.state IN ('prepared','committed') AND (f.operation_id<>a.operation_id OR f.state<>'staged'))")
	if err != nil || invalid {
		return errors.New("active recovery artifacts have inconsistent payload ownership")
	}
	queries := []struct{ query, root string }{
		{"SELECT blob_id FROM binary_backups UNION ALL SELECT c.blob_id FROM certificate_backups b JOIN certificate_captures c ON c.operation_id=b.operation_id", "state/blobs"},
		{"SELECT f.blob_id FROM recovery_files f JOIN recovery_operations o ON o.id=f.operation_id WHERE o.state IN ('prepared','committed') AND f.state='staged'", "state/recovery/blobs"},
	}
	for _, query := range queries {
		if err := p.readBlobReferences(query.query, query.root); err != nil {
			return err
		}
	}
	rows, err = p.tx.QueryContext(p.ctx, "SELECT operation_id,phase,remote_started FROM external_copies WHERE closed=0")
	if err != nil {
		return errors.New("cannot inspect external-copy references")
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		var id, phase string
		var remote bool
		if err = rows.Scan(&id, &phase, &remote); err != nil || !instanceHex(id, 32) || count > p.options.Limits.Entries {
			return errors.New("invalid or excessive external-copy references")
		}
		switch phase {
		case "awaiting_capture", "capturing", "sealed", "transferring", "verified", "reconciliation_required", "cancelled", "abandoned":
		default:
			return errors.New("unknown external-copy phase")
		}
		root := "state/external-copies/" + id + "/"
		if remote {
			if err = p.requireInput(root + "transfer.sqlite"); err != nil {
				return err
			}
		}
		if phase == "sealed" || phase == "transferring" {
			if err = p.requireInput(root + "archive.tar.age"); err != nil {
				return err
			}
		}
	}
	if err = rows.Err(); err != nil {
		return errors.New("cannot read external-copy references")
	}
	for _, optional := range []string{"blobs", "recovery", "advisories.yaml"} {
		if _, err := os.Lstat(filepath.Join(p.dir, optional)); os.IsNotExist(err) {
			p.plan.Absences = append(p.plan.Absences, "state/"+optional)
		} else if err != nil {
			return errors.New("cannot inspect optional capture input")
		}
	}
	return nil
}

func (p *instanceInventory) readBlobReferences(query, root string) error {
	rows, err := p.tx.QueryContext(p.ctx, query)
	if err != nil {
		return errors.New("cannot inspect capture blob references")
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil || !instanceHex(id, 32) {
			return errors.New("invalid capture blob reference")
		}
		if err = p.requireInput(root + "/" + id[:2] + "/" + id + ".age"); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (p *instanceInventory) exists(query string, args ...any) (bool, error) {
	var exists bool
	err := p.tx.QueryRowContext(p.ctx, query, args...).Scan(&exists)
	if err != nil {
		return false, errors.New("cannot validate capture input ownership")
	}
	return exists, nil
}

func (p *instanceInventory) checkDirectory(path, relative string) error {
	parts := strings.Split(relative, "/")
	if relative == "blobs" || relative == "recovery" || relative == "recovery/blobs" || relative == "tls" {
		return nil
	}
	if len(parts) == 2 && parts[0] == "blobs" && instanceHex(parts[1], 2) || len(parts) == 3 && parts[0] == "recovery" && parts[1] == "blobs" && instanceHex(parts[2], 2) {
		return nil
	}
	if len(parts) == 2 && parts[0] == "external" && instanceHex(parts[1], 32) && filepath.Dir(path) == p.external {
		owned, err := p.exists("SELECT EXISTS(SELECT 1 FROM external_copies WHERE operation_id=?)", parts[1])
		if err != nil {
			return err
		}
		if owned {
			return nil
		}
		return errors.New("external-copy directory has no database owner")
	}
	for selected := range p.selected {
		if strings.HasPrefix(selected, path+string(filepath.Separator)) {
			return nil
		}
	}
	return fmt.Errorf("unknown capture directory requires explicit file selections: %q", relative)
}

func captureCoordination(name string) bool {
	switch name {
	case ".gonetik-state.lock", ".gonetik-external-copy.lock", ".gonetik-artifact-admission.lock", ".gonetik-artifacts.lock", ".gonetik-capture.lock", ".gonetik-recovery.lock", ".gonetik-blob-admission.lock", ".gonetik-blob-work.lock":
		return true
	}
	return false
}

func (p *instanceInventory) classifyFile(path, relative string) (string, string, error) {
	if captureCoordination(relative) {
		return "", "exclude-coordination", nil
	}
	switch relative {
	case "gonetik.db":
		return "state/database", "sqlite-snapshot", nil
	case "master.key":
		return "state/master-key", "copy", nil
	case "advisories.yaml":
		return "state/advisories.yaml", "copy", nil
	}
	if strings.HasPrefix(relative, "gonetik.db-") {
		return p.sqliteSidecar(path, "state/database", strings.TrimPrefix(relative, "gonetik.db"))
	}
	parts := strings.Split(relative, "/")
	if strings.HasPrefix(relative, "blobs/") || strings.HasPrefix(relative, "recovery/blobs/") {
		root := "blobs"
		if parts[0] == "recovery" {
			root = "recovery/blobs"
		}
		name := filepath.Base(path)
		id := strings.TrimSuffix(strings.TrimSuffix(name, ".tmp"), ".age")
		if !instanceHex(id, 32) || relative != root+"/"+id[:2]+"/"+id+".age" && relative != root+"/"+id[:2]+"/"+id+".age.tmp" {
			return "", "", errors.New("invalid capture blob path")
		}
		query := "SELECT EXISTS(SELECT 1 FROM binary_backups WHERE blob_id=? UNION ALL SELECT 1 FROM binary_blob_deletions WHERE blob_id=? UNION ALL SELECT 1 FROM certificate_captures WHERE blob_id=?)"
		args := []any{id, id, id}
		if root == "recovery/blobs" {
			query, args = "SELECT EXISTS(SELECT 1 FROM recovery_files WHERE blob_id=?)", []any{id}
		}
		owned, err := p.exists(query, args...)
		if err != nil || !owned {
			return "", "", errors.Join(errors.New("capture blob has no database owner"), err)
		}
		return "state/" + relative, "copy", nil
	}
	if len(parts) == 3 && parts[0] == "external" && instanceHex(parts[1], 32) && path == filepath.Join(p.external, parts[1], parts[2]) {
		logical := "state/external-copies/" + parts[1] + "/"
		switch parts[2] {
		case "archive.tar.age", "archive.tar.age.partial":
			return logical + parts[2], "copy", nil
		case "transfer.sqlite", "transfer.sqlite.multipart":
			return logical + parts[2], "sqlite-snapshot", nil
		case ".gonetik-state.lock":
			return "", "exclude-coordination", nil
		}
		for _, database := range []string{"transfer.sqlite.multipart", "transfer.sqlite"} {
			if strings.HasPrefix(parts[2], database+"-") {
				return p.sqliteSidecar(path, logical+database, strings.TrimPrefix(parts[2], database))
			}
		}
	}
	if selected, ok := p.selected[path]; ok {
		return selected, "copy", nil
	}
	return "", "", fmt.Errorf("unknown capture file requires explicit selection: %q", relative)
}

func (p *instanceInventory) sqliteSidecar(path, logical, suffix string) (string, string, error) {
	if checkPath(strings.TrimSuffix(path, suffix), false) != nil {
		return "", "", errors.New("SQLite sidecar has no regular parent database")
	}
	switch suffix {
	case "-wal", "-journal":
		return logical + suffix, "sqlite-snapshot-input", nil
	case "-shm":
		return "", "exclude-coordination", nil
	}
	return "", "", errors.New("unknown SQLite sidecar")
}
