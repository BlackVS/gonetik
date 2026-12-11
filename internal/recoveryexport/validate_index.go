package recoveryexport

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

type validationManifest struct {
	Version         int       `json:"version"`
	CreatedAt       time.Time `json:"created_at"`
	ProducerVersion string    `json:"producer_version"`
	Selection       struct {
		AllDevices bool    `json:"all_devices"`
		DeviceIDs  []int64 `json:"device_ids,omitempty"`
		Kinds      []Kind  `json:"kinds"`
	} `json:"selection"`
	Devices   []manifestDevice   `json:"devices"`
	Artifacts []manifestArtifact `json:"artifacts"`
}

func validateIndexes(raw, passwords []byte, members map[string]validatedMember, maxMembers int) (int, int, error) {
	var m validationManifest
	if !decodeCertificateJSON(raw, &m) {
		return 0, 0, errInvalidArchive
	}
	return validateOrdinaryIndexes(m, passwords, members, maxMembers)
}

func validateOrdinaryIndexes(m validationManifest, passwords []byte, members map[string]validatedMember, maxMembers int) (int, int, error) {
	if m.Version != 1 || !validArchiveTime(m.CreatedAt) || m.ProducerVersion == "" || len(m.Devices) > maxMembers || len(m.Artifacts) > maxMembers || len(m.Devices) == 0 || m.Artifacts == nil {
		return 0, 0, errInvalidArchive
	}
	s := Selection{DeviceIDs: m.Selection.DeviceIDs, AllDevices: m.Selection.AllDevices, Kinds: m.Selection.Kinds}
	ids, kinds, err := normalize(s)
	if err != nil {
		return 0, 0, errInvalidArchive
	}
	devices := map[int64]bool{}
	for _, d := range m.Devices {
		if d.ID <= 0 || devices[d.ID] || !hexSize(d.InstanceID, 16) || d.Name == "" || d.Address == "" {
			return 0, 0, errInvalidArchive
		}
		devices[d.ID] = true
	}
	if !s.AllDevices {
		if len(ids) != len(devices) {
			return 0, 0, errInvalidArchive
		}
		for _, id := range ids {
			if !devices[id] {
				return 0, 0, errInvalidArchive
			}
		}
	}
	if len(m.Artifacts) != len(devices)*len(kinds) {
		return 0, 0, errInvalidArchive
	}
	selected := map[Kind]bool{}
	for _, kind := range kinds {
		selected[kind] = true
	}
	seen := map[string]bool{}
	streams := map[struct {
		device int64
		kind   Kind
	}]bool{}
	binaries := map[string]manifestArtifact{}
	for _, a := range m.Artifacts {
		stream := struct {
			device int64
			kind   Kind
		}{a.DeviceID, a.Kind}
		if !devices[a.DeviceID] || !selected[a.Kind] || a.ArtifactID <= 0 || streams[stream] || seen[a.Path] || !validArchiveTime(a.TakenAt) || (a.CheckedAt != nil && !validArchiveTime(*a.CheckedAt)) {
			return 0, 0, errInvalidArchive
		}
		streams[stream], seen[a.Path] = true, true
		ext := "rsc"
		if a.Kind == Binary {
			ext = "backup"
		}
		want := fmt.Sprintf("devices/%d/%s-%d.%s", a.DeviceID, a.Kind, a.ArtifactID, ext)
		member, exists := members[a.Path]
		if a.Path != want || !exists || a.SizeBytes != member.size || a.SHA256 != member.hash || !hexSize(a.SHA256, 32) {
			return 0, 0, errInvalidArchive
		}
		if a.Kind == Binary {
			if a.SizeBytes <= 0 || a.CanonSHA256 != "" || a.CheckedAt != nil {
				return 0, 0, errInvalidArchive
			}
			binaries[a.Path] = a
		} else if !hexSize(a.CanonSHA256, 32) {
			return 0, 0, errInvalidArchive
		}
	}
	expected := len(m.Artifacts) + 1
	if len(binaries) > 0 {
		expected++
		var p struct {
			Version int               `json:"version"`
			Backups []archivePassword `json:"backups"`
		}
		if !decodeCertificateJSON(passwords, &p) || p.Version != 1 || len(p.Backups) != len(binaries) {
			return 0, 0, errInvalidArchive
		}
		for _, entry := range p.Backups {
			a, ok := binaries[entry.Path]
			if !ok || entry.DeviceID != a.DeviceID || entry.BackupID != a.ArtifactID || entry.Password == "" {
				return 0, 0, errInvalidArchive
			}
			delete(binaries, entry.Path)
		}
	} else if _, exists := members["passwords.json"]; exists {
		return 0, 0, errInvalidArchive
	}
	if len(members) != expected {
		return 0, 0, errInvalidArchive
	}
	return len(devices), len(m.Artifacts), nil
}

func validArchiveTime(t time.Time) bool {
	_, offset := t.Zone()
	return !t.IsZero() && offset == 0
}

func validPayloadPath(path string) bool {
	parts := strings.Split(path, "/")
	if len(parts) != 3 || parts[0] != "devices" || !positiveDecimal(parts[1]) {
		return false
	}
	for _, kind := range []string{"plain", "sensitive", "binary"} {
		ext := ".rsc"
		if kind == "binary" {
			ext = ".backup"
		}
		if strings.HasPrefix(parts[2], kind+"-") && strings.HasSuffix(parts[2], ext) {
			return positiveDecimal(strings.TrimSuffix(strings.TrimPrefix(parts[2], kind+"-"), ext))
		}
	}
	return false
}

func positiveDecimal(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == s
}
