package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const manifestName = "gonetik-release.json"
const signatureName = "gonetik-release.json.sig"
const manifestLimit = 64 << 10
const signatureDomain = "gonetik-release-v1\n"

// Manifest is signed as exact bytes, not re-serialized JSON. There is no key
// enrollment or key URL in this format. Trust comes from the running binary.
type Manifest struct {
	Schema           int        `json:"schema"`
	Product          string     `json:"product"`
	Edition          string     `json:"edition"`
	Version          string     `json:"version"`
	Commit           string     `json:"commit"`
	Notes            string     `json:"notes"`
	Artifacts        []Artifact `json:"artifacts"`
	CapabilityDigest string     `json:"capability_digest,omitempty"`
	SourceTree       string     `json:"source_tree,omitempty"`
	SchemaMin        string     `json:"schema_min,omitempty"`
	SchemaMax        string     `json:"schema_max,omitempty"`
}

type Artifact struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type Candidate struct {
	Release    Manifest    `json:"release"`
	Artifact   Artifact    `json:"artifact"`
	File       string      `json:"-"`
	Transition *Transition `json:"transition,omitempty"`
}

var stableVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var sourceCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
var assetName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
var migrationName = regexp.MustCompile(`^[0-9]{4}_[a-z0-9_]{1,80}$`)
var digestText = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validAssetName(name string) bool { return assetName.MatchString(name) }

func parseVersion(v string) ([3]uint64, error) {
	var result [3]uint64
	matches := stableVersion.FindStringSubmatch(v)
	if matches == nil {
		return result, errors.New("upgrades require a stable vMAJOR.MINOR.PATCH version")
	}
	for i := range result {
		n, err := strconv.ParseUint(matches[i+1], 10, 64)
		if err != nil {
			return result, errors.New("invalid release version")
		}
		result[i] = n
	}
	return result, nil
}

func compareVersion(a, b string) (int, error) {
	x, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	y, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := range x {
		if x[i] < y[i] {
			return -1, nil
		}
		if x[i] > y[i] {
			return 1, nil
		}
	}
	return 0, nil
}

// SignManifest is used by release tooling with a separately held private key.
// The detached signature covers a protocol domain followed by exact JSON bytes.
func SignManifest(data []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	if _, err := decodeManifest(data); err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, append([]byte(signatureDomain), data...))
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n"), nil
}

func decodeManifest(data []byte) (Manifest, error) {
	var m Manifest
	if len(data) == 0 || len(data) > manifestLimit {
		return m, errors.New("release manifest exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return m, errors.New("invalid release manifest")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return m, errors.New("release manifest has trailing data")
	}
	if m.Product != "gonetik" || !sourceCommit.MatchString(m.Commit) || len(m.Notes) > 16384 || len(m.Artifacts) == 0 || len(m.Artifacts) > 8 {
		return m, errors.New("unsupported release manifest")
	}
	switch m.Schema {
	case 1:
		if m.Edition != "full" || m.CapabilityDigest != "" || m.SourceTree != "" || m.SchemaMin != "" || m.SchemaMax != "" {
			return m, errors.New("invalid legacy release identity")
		}
	case 2:
		if (m.Edition != "community" && m.Edition != "home" && m.Edition != "pro") || !digestText.MatchString(m.CapabilityDigest) || !sourceCommit.MatchString(m.SourceTree) || !migrationName.MatchString(m.SchemaMin) || !migrationName.MatchString(m.SchemaMax) || m.SchemaMin > m.SchemaMax {
			return m, errors.New("invalid edition release identity")
		}
	default:
		return m, errors.New("unsupported release schema")
	}
	if _, err := parseVersion(m.Version); err != nil {
		return m, err
	}
	names := map[string]bool{}
	platforms := map[string]bool{}
	for _, a := range m.Artifacts {
		platform := a.OS + "/" + a.Arch
		if !validAssetName(a.Name) || a.Name == manifestName || a.Name == signatureName || names[a.Name] || platforms[platform] || a.OS == "" || a.Arch == "" || a.Bytes <= 0 || a.Bytes > maxArtifactBytes || !digestText.MatchString(a.SHA256) {
			return m, errors.New("invalid or ambiguous release artifact")
		}
		names[a.Name] = true
		platforms[platform] = true
	}
	return m, nil
}

// Verify authenticates and stages a release without executing it. key must come
// from the embedded project key, never from a request or downloaded file. The
// caller owns stateDir and serializes maintenance. bundle selects local-only
// input; otherwise source is a resolved HTTPS release directory.
func Verify(ctx context.Context, stateDir string, source Source, bundle, requested, installed string, key ed25519.PublicKey) (Candidate, error) {
	return verify(ctx, stateDir, source, bundle, requested, installed, key, updateClient())
}

func verify(ctx context.Context, stateDir string, source Source, bundle, requested, installed string, key ed25519.PublicKey, client *http.Client) (Candidate, error) {
	return verifyForIdentity(ctx, stateDir, source, bundle, requested, Identity{Product: "gonetik", Edition: "full", Version: installed}, false, false, key, client)
}

// VerifyEdition stages an authenticated candidate and checks the requested
// transition. The caller must then inspect the staged binary's compiled identity.
func VerifyEdition(ctx context.Context, stateDir string, source Source, bundle, requested string, installed Identity, convertHome bool, key ed25519.PublicKey) (Candidate, error) {
	return verifyForIdentity(ctx, stateDir, source, bundle, requested, installed, convertHome, true, key, updateClient())
}

func verifyForIdentity(ctx context.Context, stateDir string, source Source, bundle, requested string, installed Identity, convertHome, editions bool, key ed25519.PublicKey, client *http.Client) (Candidate, error) {
	var candidate Candidate
	if len(key) != ed25519.PublicKeySize {
		return candidate, errors.New("this binary has no project release verification key")
	}
	if _, err := parseVersion(installed.Version); err != nil {
		return candidate, fmt.Errorf("installed version: %w", err)
	}
	if requested != "" {
		if _, err := parseVersion(requested); err != nil {
			return candidate, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if bundle != "" {
		source = Source{ReleaseURL: "https://offline.invalid/", Edition: source.Edition}
	}
	base, err := source.validate()
	if err != nil {
		return candidate, err
	}
	fetch := &boundedFetcher{ctx: ctx, source: source, base: base, client: client}
	if bundle != "" {
		fetch.bundle, err = os.OpenRoot(bundle)
		if err != nil {
			return candidate, errors.New("cannot open offline update bundle")
		}
		defer fetch.bundle.Close()
	}
	data, err := fetch.read(manifestName, manifestLimit)
	if err != nil {
		return candidate, err
	}
	encoded, err := fetch.read(signatureName, 256)
	if err != nil {
		return candidate, err
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || !ed25519.Verify(key, append([]byte(signatureDomain), data...), sig) {
		return candidate, errors.New("release signature does not match the embedded project key")
	}
	m, err := decodeManifest(data)
	if err != nil {
		return candidate, err
	}
	if source.Edition != "" && m.Edition != source.Edition {
		return candidate, errors.New("signed release edition differs from the selected edition")
	}
	if requested == "" {
		requested = source.Version
	}
	if requested != "" && m.Version != requested {
		return candidate, errors.New("signed release version differs from the requested version")
	}
	if editions && m.Schema == 2 && installed.Edition == "full" && installed.SourceTree == "" {
		return candidate, errors.New("install the signed legacy bridge before selecting an edition release")
	}
	if !editions && m.Schema != 1 {
		return candidate, errors.New("edition releases require the compatible bridge updater")
	}
	targetIdentity := Identity{Product: m.Product, Edition: m.Edition, Version: m.Version}
	if err := CheckTransition(installed, targetIdentity, convertHome); err != nil {
		return candidate, err
	}
	for _, a := range m.Artifacts {
		if a.OS == "linux" && a.Arch == runtime.GOARCH {
			candidate = Candidate{Release: m, Artifact: a}
			break
		}
	}
	if candidate.Artifact.Name == "" {
		return candidate, errors.New("release has no binary for this platform")
	}
	payload, err := fetch.read(candidate.Artifact.Name, candidate.Artifact.Bytes)
	if err != nil {
		return Candidate{}, err
	}
	sum := sha256.Sum256(payload)
	if int64(len(payload)) != candidate.Artifact.Bytes || hex.EncodeToString(sum[:]) != candidate.Artifact.SHA256 {
		return Candidate{}, errors.New("release binary does not match the signed size and SHA-256")
	}
	staging := filepath.Join(stateDir, "staging")
	if err = os.MkdirAll(staging, 0700); err != nil {
		return Candidate{}, err
	}
	f, err := os.CreateTemp(staging, "candidate-")
	if err != nil {
		return Candidate{}, err
	}
	candidate.File = f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(candidate.File)
		}
	}()
	_, writeErr := f.Write(payload)
	if err = errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return Candidate{}, err
	}
	if err = syncDirectory(staging); err != nil {
		return Candidate{}, err
	}
	ok = true
	return candidate, nil
}
