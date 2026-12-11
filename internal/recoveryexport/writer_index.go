package recoveryexport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode/utf8"
)

type manifestArtifact struct {
	DeviceID    int64      `json:"device_id"`
	ArtifactID  int64      `json:"artifact_id"`
	Kind        Kind       `json:"kind"`
	Path        string     `json:"path"`
	TakenAt     time.Time  `json:"taken_at"`
	CheckedAt   *time.Time `json:"checked_at"`
	OSVersion   string     `json:"os_version"`
	SizeBytes   int64      `json:"size_bytes"`
	SHA256      string     `json:"sha256"`
	CanonSHA256 string     `json:"canon_sha256,omitempty"`
}
type manifestDevice struct {
	ID         int64  `json:"id"`
	InstanceID string `json:"instance_id"`
	Name       string `json:"name"`
	Address    string `json:"address"`
	Board      string `json:"board"`
	OSVersion  string `json:"os_version"`
}
type archivePassword struct {
	DeviceID int64  `json:"device_id"`
	BackupID int64  `json:"backup_id"`
	Path     string `json:"path"`
	Password string `json:"password"`
}

func artifactForManifest(a Artifact) manifestArtifact {
	return manifestArtifact{a.DeviceID, a.ID, a.Kind, a.Path, a.TakenAt, a.CheckedAt, a.OSVersion, a.SizeBytes, a.SHA256, a.CanonSHA256}
}

// Check each record before JSON encoding, which can otherwise allocate from
// arbitrarily large source strings before the output buffer sees the bytes.
// JSON escaping can use up to six bytes per input byte; that per-record
// encoding overhead is additional to the strict encoded-index output limit.
func checkIndexStrings(limit int64, fields ...string) error {
	var used int64
	for _, s := range fields {
		if !utf8.ValidString(s) || int64(len(s)) > limit-used {
			return errors.New("invalid archive index metadata or byte limit")
		}
		used += int64(len(s))
	}
	return nil
}

func encodeManifest(ctx context.Context, limit int64, created time.Time, producer string, s Selection, devices []Device, artifacts []manifestArtifact) ([]byte, error) {
	header := struct {
		Version         int       `json:"version"`
		CreatedAt       time.Time `json:"created_at"`
		ProducerVersion string    `json:"producer_version"`
		Selection       struct {
			AllDevices bool    `json:"all_devices"`
			DeviceIDs  []int64 `json:"device_ids,omitempty"`
			Kinds      []Kind  `json:"kinds"`
		} `json:"selection"`
	}{Version: 1, CreatedAt: created, ProducerVersion: producer}
	header.Selection.AllDevices = s.AllDevices
	header.Selection.DeviceIDs = s.DeviceIDs
	header.Selection.Kinds = s.Kinds
	b, err := json.Marshal(header)
	if err != nil {
		return nil, errors.New("cannot encode archive manifest header")
	}
	buf := &boundedBuffer{ctx: ctx, limit: limit}
	if _, err := buf.Write(b[:len(b)-1]); err != nil {
		return nil, errors.New("archive manifest byte limit exceeded")
	}
	if err := encodeInventory(buf, limit, devices, artifacts); err != nil {
		return nil, err
	}
	if _, err := buf.Write([]byte("}\n")); err != nil {
		return nil, errors.New("archive manifest byte limit exceeded")
	}
	return buf.Bytes(), nil
}

func encodePasswords(ctx context.Context, limit int64, entries []archivePassword) ([]byte, error) {
	buf := &boundedBuffer{ctx: ctx, limit: limit}
	if _, err := buf.Write([]byte("{\"version\":1,\"backups\":[")); err != nil {
		return nil, errors.New("archive password index byte limit exceeded")
	}
	for i, p := range entries {
		if err := checkIndexStrings(limit, p.Path, p.Password); err != nil {
			return nil, err
		}
		if err := encodeIndexItem(buf, i, p); err != nil {
			return nil, errors.New("archive password index byte limit exceeded")
		}
	}
	if _, err := buf.Write([]byte("]}\n")); err != nil {
		return nil, errors.New("archive password index byte limit exceeded")
	}
	return buf.Bytes(), nil
}

func encodeIndexItem(w io.Writer, i int, value any) error {
	if i > 0 {
		if _, err := w.Write([]byte(",")); err != nil {
			return err
		}
	}
	return json.NewEncoder(w).Encode(value)
}

func encodeInventory(buf *boundedBuffer, limit int64, devices []Device, artifacts []manifestArtifact) error {
	if _, err := buf.Write([]byte(",\"devices\":[")); err != nil {
		return errors.New("archive manifest byte limit exceeded")
	}
	for i, d := range devices {
		if err := checkIndexStrings(limit, d.InstanceID, d.Name, d.Address, d.Board, d.OSVersion); err != nil {
			return err
		}
		v := manifestDevice{d.ID, d.InstanceID, d.Name, d.Address, d.Board, d.OSVersion}
		if err := encodeIndexItem(buf, i, v); err != nil {
			return errors.New("archive manifest byte limit exceeded")
		}
	}
	if _, err := buf.Write([]byte("],\"artifacts\":[")); err != nil {
		return errors.New("archive manifest byte limit exceeded")
	}
	for i, a := range artifacts {
		if err := checkIndexStrings(limit, a.Path, a.OSVersion, a.SHA256, a.CanonSHA256); err != nil {
			return err
		}
		if err := encodeIndexItem(buf, i, a); err != nil {
			return errors.New("archive manifest byte limit exceeded")
		}
	}
	if _, err := buf.Write([]byte("]")); err != nil {
		return errors.New("archive manifest byte limit exceeded")
	}
	return nil
}
