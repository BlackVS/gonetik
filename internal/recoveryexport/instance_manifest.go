package recoveryexport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
)

const InstanceSignatureDomain = "gonetik-instance-v1\x00"

type InstanceManifest struct {
	Format           string           `json:"format"`
	Version          int              `json:"version"`
	SnapshotID       string           `json:"snapshot_id"`
	ServiceNamespace string           `json:"service_namespace"`
	CaptureStarted   string           `json:"capture_started"`
	CaptureFinished  string           `json:"capture_finished"`
	Producer         InstanceProducer `json:"producer"`
	SchemaVersion    string           `json:"schema_version"`
	Roots            []InstanceRoot   `json:"roots"`
	Dependencies     []string         `json:"dependencies"`
	Absences         []string         `json:"absences"`
	Files            []InstanceFile   `json:"files"`
}

type InstanceProducer struct {
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Executable string `json:"executable"`
	SHA256     string `json:"sha256"`
}

type InstanceRoot struct {
	Logical      string `json:"logical"`
	OriginalPath string `json:"original_path"`
}

type InstanceFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size_bytes"`
	SHA256 string `json:"sha256"`
}

var instanceSchema = regexp.MustCompile(`^[0-9]{4}_[a-z0-9_]{1,100}$`)
var instanceToken = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

type InstanceSigningPublicDocument struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

func NewInstanceSigningPublicDocument(key ed25519.PublicKey) (InstanceSigningPublicDocument, error) {
	if len(key) != ed25519.PublicKeySize {
		return InstanceSigningPublicDocument{}, errors.New("invalid instance signing public key")
	}
	return InstanceSigningPublicDocument{Format: "gonetik-instance-signing-key", Version: 1, Algorithm: "Ed25519", PublicKey: base64.StdEncoding.EncodeToString(key)}, nil
}

// ParseInstanceSigningPublicKey accepts the public document exported by instance
// signing-key show. Trust comes from the caller's independently retained file.
func ParseInstanceSigningPublicKey(raw []byte) (ed25519.PublicKey, error) {
	var value InstanceSigningPublicDocument
	if len(raw) > 4096 || !decodeCertificateJSON(raw, &value) || value.Format != "gonetik-instance-signing-key" || value.Version != 1 || value.Algorithm != "Ed25519" {
		return nil, errors.New("invalid signing public-key document")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(value.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != value.PublicKey {
		return nil, errors.New("invalid signing public key")
	}
	return ed25519.PublicKey(key), nil
}

// Bound token count before the shared strict decoder builds structural values.
// The valid maximum file inventory needs fewer than one million JSON tokens.
func instanceJSONBudget(ctx context.Context, raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	depth := 0
	for count := 0; count < 1_000_000; count++ {
		if ctx.Err() != nil {
			return false
		}
		token, err := d.Token()
		if err == io.EOF {
			return depth == 0
		}
		if err != nil {
			return false
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth > 32 {
			return false
		}
	}
	return false
}

func instanceHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func instanceText(value string, maximum int) bool {
	if value == "" || len(value) > maximum {
		return false
	}
	for _, c := range value {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}

func instancePath(value string) bool {
	if len(value) > 1024 || value == "" {
		return false
	}
	for _, c := range value {
		if c < 32 || c > 126 || strings.ContainsRune(`\:*?"<>|`, c) {
			return false
		}
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." || len(part) > 255 || strings.TrimRight(part, " .") != part {
			return false
		}
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" {
			return false
		}
		if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
			return false
		}
	}
	return true
}

func validateInstanceManifest(ctx context.Context, raw []byte, limits InstanceValidationLimits) (InstanceManifest, error) {
	var m InstanceManifest
	if !instanceJSONBudget(ctx, raw) || !decodeCertificateJSON(raw, &m) || m.Format != "gonetik-instance" || m.Version != 1 || !instanceHex(m.SnapshotID, 32) || !instanceHex(m.ServiceNamespace, 32) {
		return m, errInvalidInstanceArchive
	}
	start, e1 := time.Parse(time.RFC3339Nano, m.CaptureStarted)
	finish, e2 := time.Parse(time.RFC3339Nano, m.CaptureFinished)
	if e1 != nil || e2 != nil || !strings.HasSuffix(m.CaptureStarted, "Z") || !strings.HasSuffix(m.CaptureFinished, "Z") || finish.Before(start) || !instanceSchema.MatchString(m.SchemaVersion) {
		return m, errInvalidInstanceArchive
	}
	p := m.Producer
	if !instanceText(p.Version, 128) || !instanceHex(p.Commit, 40) || !instanceToken.MatchString(p.OS) || !instanceToken.MatchString(p.Arch) || !strings.HasPrefix(p.Executable, "software/") || !instanceHex(p.SHA256, 64) {
		return m, errInvalidInstanceArchive
	}
	roots := map[string]bool{}
	previous := ""
	for _, root := range m.Roots {
		if root.Logical <= previous || !instanceText(root.OriginalPath, 4096) {
			return m, errInvalidInstanceArchive
		}
		if root.Logical != "state" && root.Logical != "deployment" && root.Logical != "software" && root.Logical != "state/external-copies" {
			return m, errInvalidInstanceArchive
		}
		roots[root.Logical] = true
		previous = root.Logical
	}
	if !roots["state"] || !roots["deployment"] || !roots["software"] || m.Dependencies == nil || m.Absences == nil || len(m.Dependencies) > 1024 || len(m.Absences) > 1024 || len(m.Files) < 4 || len(m.Files) > limits.Files {
		return m, errInvalidInstanceArchive
	}
	previous = ""
	for _, dependency := range m.Dependencies {
		if dependency <= previous || !instanceText(dependency, 4096) {
			return m, errInvalidInstanceArchive
		}
		previous = dependency
	}
	files := map[string]InstanceFile{}
	var total int64
	previous = ""
	for _, file := range m.Files {
		if ctx.Err() != nil {
			return m, ctx.Err()
		}
		root := strings.SplitN(file.Path, "/", 2)[0]
		folded := strings.ToLower(file.Path)
		if file.Path <= previous || !instancePath(file.Path) || !strings.Contains(file.Path, "/") || !roots[root] || file.Size < 0 || file.Size > limits.PayloadBytes-total || !instanceHex(file.SHA256, 64) {
			return m, errInvalidInstanceArchive
		}
		if _, exists := files[folded]; exists {
			return m, errInvalidInstanceArchive
		}
		if strings.HasPrefix(folded, "state/external-copies/") && (!roots["state/external-copies"] || !strings.HasPrefix(file.Path, "state/external-copies/")) {
			return m, errInvalidInstanceArchive
		}
		files[folded] = file
		total += file.Size
		previous = file.Path
	}
	for _, required := range []string{"state/database", "state/master-key", "deployment/config.json", p.Executable} {
		file, exists := files[strings.ToLower(required)]
		if !exists || file.Path != required || file.Size == 0 {
			return m, errInvalidInstanceArchive
		}
	}
	if files["state/master-key"].Size != 32 || files[strings.ToLower(p.Executable)].SHA256 != p.SHA256 {
		return m, errInvalidInstanceArchive
	}
	previous = ""
	absences := map[string]bool{}
	for _, absence := range m.Absences {
		if absence <= previous || !instancePath(absence) || !roots[strings.SplitN(absence, "/", 2)[0]] {
			return m, errInvalidInstanceArchive
		}
		folded := strings.ToLower(absence)
		if absences[folded] {
			return m, errInvalidInstanceArchive
		}
		absences[folded] = true
		previous = absence
	}
	for name := range files {
		if roots[name] {
			return m, errInvalidInstanceArchive
		}
		if absences[name] {
			return m, errInvalidInstanceArchive
		}
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			_, collision := files[parent]
			if collision || absences[parent] {
				return m, errInvalidInstanceArchive
			}
		}
	}
	return m, nil
}
