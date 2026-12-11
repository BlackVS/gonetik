package recoveryexport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/stateaccess"
)

type InstanceCaptureOptions struct {
	Plan                                       InstancePlanOptions
	OperationDirectory, OutputDirectory        string
	Recipient, ProducerVersion, ProducerCommit string
	Limits                                     InstanceValidationLimits
	CaptureTimeout, AssemblyTimeout            time.Duration
	// StageOnly returns once the frozen payload set is durable and source
	// ownership is released, leaving encryption to a later call on the same
	// operation. A host coordinator uses it to restart the service first.
	StageOnly bool
}

type instanceCaptureRecord struct {
	Format           string `json:"format"`
	Version          int    `json:"version"`
	SnapshotID       string `json:"snapshot_id"`
	Phase            string `json:"phase"`
	OutputDirectory  string `json:"output_directory"`
	Recipient        string `json:"recipient"`
	ManifestSHA256   string `json:"manifest_sha256,omitempty"`
	CiphertextSHA256 string `json:"ciphertext_sha256,omitempty"`
}

type instanceCaptureOps struct {
	space    func(string, int64) error
	snapshot func(context.Context, string, string, int64) error
	copy     func(context.Context, InstanceInventoryEntry, string, []byte) error
}

// CaptureInstanceArchive creates a new private operation directory, stages under
// source ownership, then releases that owner before archive assembly. A retry of
// a staged operation uses its retained frozen inputs without reopening the source.
func CaptureInstanceArchive(ctx context.Context, o InstanceCaptureOptions) (InstanceArchiveResult, error) {
	return captureInstanceArchive(ctx, o, instanceCaptureOps{instanceArchiveSpace, snapshotInstanceDatabase, copyInstanceCaptureFile})
}

func captureInstanceArchive(ctx context.Context, o InstanceCaptureOptions, ops instanceCaptureOps) (InstanceArchiveResult, error) {
	var result InstanceArchiveResult
	if runtime.GOOS != "linux" || !validInstanceLimits(o.Limits) || o.CaptureTimeout <= 0 || o.CaptureTimeout > time.Hour || o.AssemblyTimeout <= 0 || o.AssemblyTimeout > time.Hour {
		return result, errors.New("capture requires Linux and bounded capture/assembly limits")
	}
	if _, err := age.ParseX25519Recipient(o.Recipient); err != nil {
		return result, errors.New("capture requires a public X25519 recovery recipient")
	}
	operation, err := filepath.Abs(o.OperationDirectory)
	if err != nil || strings.TrimSpace(o.OperationDirectory) == "" || checkPath(filepath.Dir(operation), true) != nil {
		return result, errors.New("capture requires a new operation directory in an existing unlinked parent")
	}
	var record instanceCaptureRecord
	_, statErr := os.Lstat(operation)
	fresh := os.IsNotExist(statErr)
	if fresh {
		record, err = newInstanceCaptureRecord(o, operation)
		if err != nil {
			return result, err
		}
		if err = os.Mkdir(operation, 0700); err != nil {
			return result, errors.New("cannot create new capture operation directory")
		}
	} else if statErr != nil || checkInstanceCaptureFile(filepath.Join(operation, "operation.json")) != nil {
		return result, errors.New("existing directory has no valid capture operation record")
	}
	if checkPath(operation, true) != nil {
		return result, errors.New("invalid capture operation directory")
	}
	info, err := os.Stat(operation)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return result, errors.New("capture operation directory must be private")
	}
	lock := filepath.Join(operation, ".gonetik-state.lock")
	if _, err = os.Lstat(lock); !os.IsNotExist(err) && checkInstanceCaptureFile(lock) != nil {
		return result, errors.New("invalid capture operation lock")
	}
	owner, err := stateaccess.Open(ctx, operation, true)
	if err != nil {
		return result, err
	}
	defer owner.Close()
	if fresh {
		if err = writeCaptureRecord(operation, record); err != nil {
			return result, err
		}
		if err = syncInstanceDirectory(filepath.Dir(operation)); err != nil {
			return result, err
		}
		captureCtx, cancel := context.WithTimeout(ctx, o.CaptureTimeout)
		err = stageInstanceCapture(captureCtx, o, operation, &record, ops)
		cancel()
		if err != nil {
			record.Phase = "capture_failed"
			return result, errors.Join(err, writeCaptureRecord(operation, record))
		}
	} else {
		if err = readCaptureJSON(filepath.Join(operation, "operation.json"), 16<<10, &record); err != nil {
			return result, err
		}
		if record.Format != "gonetik-instance-capture" || record.Version != 1 || !instanceHex(record.SnapshotID, 32) || (record.Phase != "staged" && record.Phase != "sealed") || !instanceHex(record.ManifestSHA256, 64) {
			return result, errors.New("capture operation is incomplete; preserve its evidence and start a new operation directory")
		}
		if record.Recipient != o.Recipient || !filepath.IsAbs(record.OutputDirectory) {
			return result, errors.New("capture retry must use the recorded recipient and output")
		}
		if o.OutputDirectory != "" {
			output, e := filepath.Abs(o.OutputDirectory)
			if e != nil || output != record.OutputDirectory {
				return result, errors.New("capture retry output differs from its record")
			}
		}
	}
	if o.StageOnly {
		return InstanceArchiveResult{InstanceArchiveReceipt: InstanceArchiveReceipt{SnapshotID: record.SnapshotID}}, nil
	}
	return sealInstanceCapture(ctx, o, operation, record)
}

func newInstanceCaptureRecord(o InstanceCaptureOptions, operation string) (instanceCaptureRecord, error) {
	if !instanceText(o.ProducerVersion, 128) || !instanceHex(o.ProducerCommit, 40) {
		return instanceCaptureRecord{}, errors.New("capture requires a version and full 40-character producer revision")
	}
	output := o.OutputDirectory
	if output == "" {
		output = filepath.Join(operation, "publication")
	}
	output, err := filepath.Abs(output)
	if err != nil {
		return instanceCaptureRecord{}, errors.New("invalid publication path")
	}
	data, err := filepath.Abs(o.Plan.Config.DataDir)
	if err != nil || o.Plan.Config.DataDir == "" || checkPath(data, true) != nil {
		return instanceCaptureRecord{}, errors.New("existing source data directory is required")
	}
	if _, statErr := os.Lstat(data + "-external-copies"); !os.IsNotExist(statErr) && checkPath(data+"-external-copies", true) != nil {
		return instanceCaptureRecord{}, errors.New("external-copy source root is linked or unreadable")
	}
	for _, source := range []string{data, data + "-external-copies"} {
		if capturePathsOverlap(operation, source) || capturePathsOverlap(output, source) {
			return instanceCaptureRecord{}, errors.New("capture operation and publication must be outside source roots")
		}
	}
	if capturePathsOverlap(filepath.Join(operation, "payloads"), output) || output == operation {
		return instanceCaptureRecord{}, errors.New("publication and capture payloads must be separate trees")
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return instanceCaptureRecord{}, err
	}
	record := instanceCaptureRecord{Format: "gonetik-instance-capture", Version: 1, SnapshotID: hex.EncodeToString(id[:]), Phase: "capturing", OutputDirectory: output, Recipient: o.Recipient}

	return record, nil
}

func capturePathsOverlap(a, b string) bool {
	for _, pair := range [][2]string{{a, b}, {b, a}} {
		rel, err := filepath.Rel(pair[0], pair[1])
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// captureFinished is the end of a capture that began at begun and recorded
// started as its wall-clock start. It adds the monotonic time elapsed, so a wall
// clock stepped backwards during the capture — a time-sync correction right
// after boot — cannot put the end before the start and fail the manifest.
func captureFinished(started, begun time.Time) time.Time {
	return started.Add(time.Since(begun))
}

func stageInstanceCapture(ctx context.Context, o InstanceCaptureOptions, operation string, record *instanceCaptureRecord, ops instanceCaptureOps) error {
	begun := time.Now()
	started := begun.UTC()
	payloads := filepath.Join(operation, "payloads")
	if err := os.Mkdir(payloads, 0700); err != nil {
		return err
	}
	stageOwner, err := stateaccess.Open(ctx, payloads, true)
	if err != nil {
		return err
	}
	defer stageOwner.Close()
	_, err = planInstanceCapture(ctx, o.Plan, func(plan InstanceCapturePlan, configuration []byte) error {
		if plan.SourceBytes > o.Limits.PayloadBytes {
			return errors.New("capture source inventory exceeds the staging payload budget")
		}
		if err := ops.space(operation, o.Limits.PayloadBytes); err != nil {
			return err
		}
		manifest := InstanceManifest{Format: "gonetik-instance", Version: 1, SnapshotID: record.SnapshotID, ServiceNamespace: plan.ServiceNamespace,
			CaptureStarted: started.Format(time.RFC3339Nano), SchemaVersion: plan.SchemaVersion, Dependencies: plan.ExternalMaterial, Absences: plan.Absences, Files: []InstanceFile{},
			Producer: InstanceProducer{Version: o.ProducerVersion, Commit: o.ProducerCommit, OS: runtime.GOOS, Arch: runtime.GOARCH, Executable: "software/gonetik", SHA256: plan.ExecutableSHA256}}
		data, _ := filepath.Abs(o.Plan.Config.DataDir)
		deployment := data
		if o.Plan.ConfigPath != "" {
			configPath, _ := filepath.Abs(o.Plan.ConfigPath)
			deployment = filepath.Dir(configPath)
		}
		executable, _ := filepath.Abs(o.Plan.Executable)
		manifest.Roots = []InstanceRoot{{Logical: "deployment", OriginalPath: deployment}, {Logical: "software", OriginalPath: filepath.Dir(executable)}, {Logical: "state", OriginalPath: data}}
		var total int64
		for _, entry := range plan.Entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry.Method == "exclude-coordination" || entry.Method == "exclude-transient" || entry.Method == "sqlite-snapshot-input" {
				continue
			}
			if entry.Method != "sqlite-snapshot" && entry.Bytes > o.Limits.PayloadBytes-total {
				return errors.New("capture payload exceeds the remaining staging budget")
			}
			target := filepath.Join(payloads, filepath.FromSlash(entry.Logical))
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return err
			}
			var err error
			if entry.Method == "sqlite-snapshot" {
				err = ops.snapshot(ctx, entry.Source, target, o.Limits.PayloadBytes-total)
			} else {
				err = ops.copy(ctx, entry, target, configuration)
			}
			if err != nil {
				return err
			}
			file, err := hashInstanceCaptureFile(ctx, target, entry.Logical, o.Limits.PayloadBytes-total)
			if err != nil {
				return err
			}
			total += file.Size
			manifest.Files = append(manifest.Files, file)
		}
		mapping, err := json.Marshal(plan)
		if err != nil || int64(len(mapping)) > o.Limits.ManifestBytes || int64(len(mapping)) > o.Limits.PayloadBytes-total {
			return errors.New("capture mapping exceeds its metadata budget")
		}
		mappingEntry := InstanceInventoryEntry{Logical: "deployment/capture-inputs.json", Method: "generate-effective-config", Bytes: int64(len(mapping))}
		mappingPath := filepath.Join(payloads, "deployment", "capture-inputs.json")
		if err = copyInstanceCaptureFile(ctx, mappingEntry, mappingPath, mapping); err != nil {
			return err
		}
		file, err := hashInstanceCaptureFile(ctx, mappingPath, mappingEntry.Logical, o.Limits.PayloadBytes-total)
		if err != nil {
			return err
		}
		manifest.Files = append(manifest.Files, file)
		for _, file := range manifest.Files {
			if strings.HasPrefix(file.Path, "state/external-copies/") {
				manifest.Roots = append(manifest.Roots, InstanceRoot{Logical: "state/external-copies", OriginalPath: data + "-external-copies"})
				break
			}
		}
		sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
		sort.Strings(manifest.Dependencies)
		manifest.CaptureFinished = captureFinished(started, begun).Format(time.RFC3339Nano)
		raw, err := json.Marshal(manifest)
		if err != nil || int64(len(raw)) > o.Limits.ManifestBytes {
			return errors.New("capture manifest exceeds its metadata budget")
		}
		if _, err = validateInstanceManifest(ctx, raw, o.Limits); err != nil {
			return err
		}
		if err = checkInstanceInventory(ctx, payloads, manifest); err != nil {
			return err
		}
		if err = syncCaptureDirectories(payloads, manifest.Files); err != nil {
			return err
		}
		if err = writeCaptureFile(filepath.Join(operation, "manifest.json"), raw); err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		record.ManifestSHA256 = hex.EncodeToString(sum[:])
		record.Phase = "staged"
		return writeCaptureRecord(operation, *record)
	})
	return err
}

func writeCaptureFile(path string, raw []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(raw)
	return errors.Join(writeErr, file.Sync(), file.Close())
}

func writeCaptureRecord(operation string, record instanceCaptureRecord) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	path := filepath.Join(operation, "operation.json.next")
	if err = writeCaptureFile(path, raw); err != nil {
		if !os.IsExist(err) {
			return err
		}
		// The committed record is authoritative. This fixed private scratch
		// name belongs to its interrupted replacement, including a torn write.
		if _, readErr := readCaptureBytes(path, 16<<10); readErr != nil {
			return errors.New("invalid interrupted capture record replacement")
		}
		if err = os.Remove(path); err != nil {
			return err
		}
		if err = writeCaptureFile(path, raw); err != nil {
			return err
		}
	}
	if err = os.Rename(path, filepath.Join(operation, "operation.json")); err != nil {
		return err
	}
	return syncInstanceDirectory(operation)
}

func readCaptureJSON(path string, maximum int64, target any) error {
	raw, err := readCaptureBytes(path, maximum)
	if err != nil {
		return err
	}
	if !decodeCertificateJSON(raw, target) {
		return errors.New("invalid capture metadata")
	}
	return nil
}

func readCaptureBytes(path string, maximum int64) ([]byte, error) {
	if checkInstanceCaptureFile(path) != nil {
		return nil, errors.New("invalid capture metadata file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if fsperm.CheckPrivateFile(file) != nil {
		return nil, errors.New("capture metadata must be private")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		clear(raw)
		return nil, errors.New("invalid capture metadata size or read failure")
	}
	return raw, nil
}

func sealInstanceCapture(ctx context.Context, o InstanceCaptureOptions, operation string, record instanceCaptureRecord) (InstanceArchiveResult, error) {
	var result InstanceArchiveResult
	raw, err := readCaptureBytes(filepath.Join(operation, "manifest.json"), o.Limits.ManifestBytes)
	if err != nil || int64(len(raw)) > o.Limits.ManifestBytes {
		return result, errors.New("cannot read capture manifest")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != record.ManifestSHA256 {
		return result, errors.New("capture manifest differs from its operation record")
	}
	manifest, err := validateInstanceManifest(ctx, raw, o.Limits)
	if err != nil || manifest.SnapshotID != record.SnapshotID {
		return result, errors.New("invalid captured manifest")
	}
	payloads := filepath.Join(operation, "payloads")
	if capturePathsOverlap(payloads, record.OutputDirectory) || record.OutputDirectory == operation {
		return result, errors.New("invalid capture publication directory")
	}
	if record.Phase == "sealed" {
		if !instanceHex(record.CiphertextSHA256, 64) || checkInstanceCaptureFile(filepath.Join(record.OutputDirectory, "receipt.json")) != nil || checkInstanceCaptureFile(filepath.Join(record.OutputDirectory, "archive.tar.age")) != nil {
			return result, errors.New("sealed publication is missing; preserve the operation and restore its original archive and receipt")
		}
	}
	if checkPath(filepath.Dir(record.OutputDirectory), true) != nil {
		return result, errors.New("publication parent must exist without links")
	}
	if err = os.Mkdir(record.OutputDirectory, 0700); err != nil && !os.IsExist(err) {
		return result, err
	}
	if err = syncInstanceDirectory(filepath.Dir(record.OutputDirectory)); err != nil {
		return result, err
	}
	key, err := readStagedInstanceSigner(ctx, payloads)
	if err != nil {
		return result, err
	}
	defer clear(key)
	result, err = WriteInstanceArchive(ctx, InstanceArchiveOptions{StagingDirectory: payloads, OutputDirectory: record.OutputDirectory, Manifest: raw, Signer: key, Recipient: record.Recipient, Limits: o.Limits, Timeout: o.AssemblyTimeout})
	if err != nil {
		return result, err
	}
	if record.Phase == "sealed" && record.CiphertextSHA256 != result.SHA256 {
		return result, errors.New("sealed publication differs from the capture operation")
	}
	record.Phase = "sealed"
	record.CiphertextSHA256 = result.SHA256
	return result, writeCaptureRecord(operation, record)
}

func readStagedInstanceSigner(ctx context.Context, payloads string) (ed25519.PrivateKey, error) {
	keyPath := filepath.Join(payloads, "state", "master-key")
	if checkInstanceCaptureFile(keyPath) != nil {
		return nil, errors.New("invalid staged master key")
	}
	material, err := readCaptureBytes(keyPath, 32)
	defer clear(material)
	if err != nil || len(material) != 32 {
		return nil, errors.New("invalid staged master key")
	}
	box, err := secret.New(material)
	if err != nil {
		return nil, err
	}
	database := filepath.Join(payloads, "state", "database")
	if checkInstanceCaptureFile(database) != nil {
		return nil, errors.New("invalid staged database")
	}
	db, err := sql.Open("sqlite", sqliteURI(database, "mode=ro&immutable=1"))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var sealed []byte
	if err = db.QueryRowContext(ctx, "SELECT sealed_seed FROM instance_signing_key WHERE id=1 AND length(sealed_seed)<=4096").Scan(&sealed); err != nil {
		return nil, errors.New("cannot read staged signing identity")
	}
	seed, err := box.Open(sealed, secret.InstanceSigningKeyAAD())
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("staged signing identity does not authenticate")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
