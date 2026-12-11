package recoveryexport

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BlackVS/gonetik/internal/capturework"
	"github.com/BlackVS/gonetik/internal/config"
)

type InstanceInventoryLimits struct {
	Entries       int
	SourceBytes   int64
	MetadataBytes int64
}

func DefaultInstanceInventoryLimits() InstanceInventoryLimits {
	return InstanceInventoryLimits{Entries: 100_000, SourceBytes: 16 << 30, MetadataBytes: 32 << 20}
}

type InstanceDependency struct {
	Name, Path string
}

type InstancePlanOptions struct {
	Config                 config.Config
	ConfigPath, Executable string
	Dependencies           []InstanceDependency
	Limits                 InstanceInventoryLimits
}

type InstanceInventoryEntry struct {
	Source  string `json:"source,omitempty"`
	Logical string `json:"logical,omitempty"`
	Method  string `json:"method"`
	Bytes   int64  `json:"bytes"`
}

type InstanceCapturePlan struct {
	Format           string                   `json:"format"`
	Version          int                      `json:"version"`
	Scope            string                   `json:"scope"`
	SchemaVersion    string                   `json:"schema_version"`
	ServiceNamespace string                   `json:"service_namespace"`
	ExecutableSHA256 string                   `json:"executable_sha256"`
	SourceBytes      int64                    `json:"source_bytes"`
	Entries          []InstanceInventoryEntry `json:"entries"`
	Absences         []string                 `json:"absences"`
	ExternalMaterial []string                 `json:"external_material"`
	PendingChecks    []string                 `json:"pending_checks"`
}

type instanceInventory struct {
	ctx        context.Context
	tx         *sql.Tx
	dir        string
	external   string
	options    InstancePlanOptions
	plan       InstanceCapturePlan
	selected   map[string]string
	required   map[string]bool
	seen       map[string]bool
	sources    map[string]bool
	dirs       map[string]bool
	links      map[string][]int
	infos      []os.FileInfo
	visited    int
	metadata   int64
	configJSON []byte
}

// PlanInstanceCapture inventories declared inputs under one exclusive owner.
// It returns metadata only. Snapshot creation and copied-content verification
// require a fresh uninterrupted capture interval.
func PlanInstanceCapture(ctx context.Context, options InstancePlanOptions) (InstanceCapturePlan, error) {
	return planInstanceCapture(ctx, options, nil)
}

func planInstanceCapture(ctx context.Context, options InstancePlanOptions, consume func(InstanceCapturePlan, []byte) error) (InstanceCapturePlan, error) {
	maximum := DefaultInstanceInventoryLimits()
	l := options.Limits
	if l.Entries < 4 || l.Entries > maximum.Entries || l.SourceBytes <= 0 || l.SourceBytes > maximum.SourceBytes || l.MetadataBytes <= 0 || l.MetadataBytes > maximum.MetadataBytes || len(options.Dependencies) > 1024 || options.Executable == "" {
		return InstanceCapturePlan{}, errors.New("invalid capture inventory limits or executable")
	}
	var result InstanceCapturePlan
	_, err := inspectInstanceCapture(ctx, options.Config.DataDir, func(tx *sql.Tx, dir string, state InstanceCaptureCheck) error {
		p := &instanceInventory{ctx: ctx, tx: tx, dir: dir, external: dir + "-external-copies", options: options,
			selected: map[string]string{}, required: map[string]bool{}, seen: map[string]bool{}, sources: map[string]bool{}, dirs: map[string]bool{}, links: map[string][]int{}}
		defer func() { clear(p.configJSON) }()
		p.plan = InstanceCapturePlan{Format: "gonetik-instance-capture-plan", Version: 1, Scope: "capture-inventory",
			SchemaVersion: state.SchemaVersion, ServiceNamespace: state.ServiceNamespace,
			Entries: []InstanceInventoryEntry{}, Absences: []string{},
			ExternalMaterial: []string{"host operating system and service integration", "certificate renewal setup", "independent recovery identity and S3 read credentials"},
			PendingChecks:    []string{"standalone-sqlite-snapshots", "durable-copy-and-hash", "encrypted-archive-verification"}}
		if err := p.prepareSelections(); err != nil {
			return err
		}
		if err := p.readReferences(); err != nil {
			return err
		}
		if err := p.walk(dir, ""); err != nil {
			return err
		}
		if _, err := os.Lstat(p.external); os.IsNotExist(err) {
			p.plan.Absences = append(p.plan.Absences, "state/external-copies")
		} else if err != nil {
			return errors.New("cannot inspect external-copy root")
		} else if err = p.walk(p.external, "external"); err != nil {
			return err
		}
		for source, logical := range p.selected {
			if !p.sources[source] {
				if err := p.addFile(source, logical, "copy"); err != nil {
					return err
				}
			}
		}
		for logical := range p.required {
			if !p.seen[logical] {
				return fmt.Errorf("required capture input is missing: %q", logical)
			}
		}
		if err := p.checkAliases(); err != nil {
			return err
		}
		if err := p.hashExecutable(); err != nil {
			return err
		}
		sort.Slice(p.plan.Entries, func(i, j int) bool {
			return p.plan.Entries[i].Source < p.plan.Entries[j].Source || p.plan.Entries[i].Source == p.plan.Entries[j].Source && p.plan.Entries[i].Logical < p.plan.Entries[j].Logical
		})
		sort.Strings(p.plan.Absences)
		if err := ctx.Err(); err != nil {
			return err
		}
		if consume != nil {
			if err := consume(p.plan, p.configJSON); err != nil {
				return err
			}
		}
		result = p.plan
		return nil
	})
	if err != nil {
		return InstanceCapturePlan{}, err
	}
	return result, nil
}

func (p *instanceInventory) chargeMetadata(n int) error {
	if int64(n) > p.options.Limits.MetadataBytes-p.metadata {
		return errors.New("capture inventory metadata limit exceeded")
	}
	p.metadata += int64(n)
	return p.ctx.Err()
}

func (p *instanceInventory) addEntry(entry InstanceInventoryEntry, info os.FileInfo) error {
	if len(p.plan.Entries) >= p.options.Limits.Entries {
		return errors.New("capture inventory entry limit exceeded")
	}
	if entry.Logical != "" {
		folded := strings.ToLower(entry.Logical)
		if !instancePath(entry.Logical) || p.seen[folded] {
			return errors.New("capture logical input is invalid or duplicated")
		}
		p.seen[folded] = true
	}
	if entry.Source != "" {
		if !instanceText(entry.Source, 4096) || p.sources[entry.Source] {
			return errors.New("capture source is invalid or duplicated")
		}
		p.sources[entry.Source] = true
	}
	if entry.Bytes < 0 {
		return errors.New("invalid capture input size")
	}
	if entry.Method != "exclude-coordination" && entry.Method != "exclude-transient" {
		if entry.Bytes > p.options.Limits.SourceBytes-p.plan.SourceBytes {
			return errors.New("capture inventory source byte limit exceeded")
		}
		p.plan.SourceBytes += entry.Bytes
	}
	raw, err := json.Marshal(entry)
	if err != nil || p.chargeMetadata(len(raw)+128) != nil {
		return errors.New("capture inventory metadata limit exceeded")
	}
	if info != nil {
		identity, _, err := instanceFileIdentity(info)
		if err != nil {
			return err
		}
		p.links[identity] = append(p.links[identity], len(p.plan.Entries))
	}
	p.infos = append(p.infos, info)
	p.plan.Entries = append(p.plan.Entries, entry)
	return nil
}

func (p *instanceInventory) addFile(source, logical, method string) error {
	if checkPath(source, false) != nil {
		return fmt.Errorf("capture input must be a regular path without symbolic links: %q", source)
	}
	info, err := os.Lstat(source)
	if err != nil {
		return errors.New("cannot inspect capture input")
	}
	if selected, exists := p.selected[source]; exists && (selected != logical || method != "copy") {
		return errors.New("selected dependency conflicts with an application-owned input")
	}
	return p.addEntry(InstanceInventoryEntry{Source: source, Logical: logical, Method: method, Bytes: info.Size()}, info)
}

func (p *instanceInventory) selectFile(source, logical string) error {
	abs, err := filepath.Abs(source)
	if err != nil || !instanceText(abs, 4096) || checkPath(abs, false) != nil {
		return fmt.Errorf("selected capture dependency is missing or linked: %q", logical)
	}
	if _, exists := p.selected[abs]; exists {
		return errors.New("capture dependency source selected more than once")
	}
	p.selected[abs] = logical
	return p.chargeMetadata(len(abs) + len(logical) + 128)
}

func (p *instanceInventory) prepareSelections() error {
	if p.options.ConfigPath == "" {
		p.plan.Absences = append(p.plan.Absences, "deployment/source-config")
	} else if err := p.selectFile(p.options.ConfigPath, "deployment/source-config"); err != nil {
		return err
	}
	if err := p.selectFile(p.options.Executable, "software/gonetik"); err != nil {
		return err
	}
	for _, dependency := range p.options.Dependencies {
		if !instanceToken.MatchString(dependency.Name) || dependency.Path == "" {
			return errors.New("dependency names must be lowercase tokens of at most 32 characters with explicit file paths")
		}
		if err := p.selectFile(dependency.Path, "deployment/dependencies/"+dependency.Name); err != nil {
			return err
		}
	}
	var err error
	cfg := p.options.Config
	cfg.DataDir = p.dir
	cert, key := cfg.API.TLSCert, cfg.API.TLSKey
	optional := cert == "" || key == ""
	if optional {
		cert, key = filepath.Join(p.dir, "tls", "cert.pem"), filepath.Join(p.dir, "tls", "key.pem")
	}
	_, certErr := os.Lstat(cert)
	_, keyErr := os.Lstat(key)
	if optional && os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
		p.plan.Absences = append(p.plan.Absences, "deployment/tls/cert.pem", "deployment/tls/key.pem")
		cfg.API.TLSCert, cfg.API.TLSKey = "", ""
	} else {
		if err := p.selectFile(cert, "deployment/tls/cert.pem"); err != nil {
			return err
		}
		if err := p.selectFile(key, "deployment/tls/key.pem"); err != nil {
			return err
		}
		cfg.API.TLSCert, err = filepath.Abs(cert)
		if err != nil {
			return errors.New("cannot resolve TLS certificate path")
		}
		cfg.API.TLSKey, err = filepath.Abs(key)
		if err != nil {
			return errors.New("cannot resolve TLS key path")
		}
	}
	raw, err := config.CaptureJSON(cfg)
	if err != nil || len(raw) > 1<<20 {
		clear(raw)
		return errors.New("effective capture configuration exceeds its supported encoding or size")
	}
	p.configJSON = raw
	return p.addEntry(InstanceInventoryEntry{Logical: "deployment/config.json", Method: "generate-effective-config", Bytes: int64(len(raw))}, nil)
}

func (p *instanceInventory) walk(dir, relative string) error {
	if checkPath(dir, true) != nil {
		return errors.New("capture directory is linked or unreadable")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	identity, _, err := instanceFileIdentity(info)
	if err != nil || p.dirs[identity] {
		return errors.New("capture directory alias detected")
	}
	p.dirs[identity] = true
	if err = p.chargeMetadata(len(dir) + 128); err != nil {
		return err
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	for {
		entries, readErr := f.ReadDir(64)
		if readErr != nil && readErr != io.EOF {
			return errors.New("cannot enumerate capture directory")
		}
		for _, entry := range entries {
			p.visited++
			if p.visited > p.options.Limits.Entries || p.ctx.Err() != nil {
				return errors.New("capture enumeration limit or deadline exceeded")
			}
			path := filepath.Join(dir, entry.Name())
			rel := strings.TrimPrefix(relative+"/"+entry.Name(), "/")
			if entry.IsDir() {
				if rel == ".gonetik-captures-v1" {
					if err = p.inspectTransient(); err != nil {
						return err
					}
					continue
				}
				if err = p.checkDirectory(path, rel); err != nil {
					return err
				}
				if err = p.walk(path, rel); err != nil {
					return err
				}
			} else {
				logical, method, err := p.classifyFile(path, rel)
				if err != nil {
					return err
				}
				if err = p.addFile(path, logical, method); err != nil {
					return err
				}
			}
		}
		if readErr == io.EOF {
			return nil
		}
	}
}

func (p *instanceInventory) inspectTransient() error {
	return capturework.InspectTransient(p.ctx, p.dir, func(relative string, info os.FileInfo) error {
		p.visited++
		if p.visited > p.options.Limits.Entries {
			return errors.New("capture enumeration limit exceeded")
		}
		if info.IsDir() {
			return p.chargeMetadata(len(relative) + 128)
		}
		return p.addEntry(InstanceInventoryEntry{Source: filepath.Join(p.dir, relative), Method: "exclude-transient", Bytes: info.Size()}, info)
	})
}

func (p *instanceInventory) checkAliases() error {
	for _, indexes := range p.links {
		included := -1
		for _, index := range indexes {
			if p.plan.Entries[index].Method != "exclude-transient" {
				if included >= 0 {
					return errors.New("capture file alias detected")
				}
				included = index
			}
		}
		if included < 0 {
			continue
		}
		entry := p.plan.Entries[included]
		_, links, err := instanceFileIdentity(p.infos[included])
		if err != nil || links != uint64(len(indexes)) {
			return errors.New("capture file has an undeclared hard-link alias")
		}
		for _, index := range indexes {
			if index == included {
				continue
			}
			name := filepath.Base(p.plan.Entries[index].Source)
			blobPin := strings.HasPrefix(entry.Logical, "state/blobs/") && name == "blob-"+filepath.Base(entry.Source)
			archivePin := name == "archive.age" && filepath.Base(entry.Source) == "archive.tar.age" && strings.HasPrefix(entry.Logical, "state/external-copies/")
			if !blobPin && !archivePin {
				return errors.New("capture alias is not an owned transient pin")
			}
		}
	}
	return p.ctx.Err()
}

func (p *instanceInventory) hashExecutable() error {
	for i, entry := range p.plan.Entries {
		if entry.Logical != "software/gonetik" {
			continue
		}
		file, err := os.Open(entry.Source)
		if err != nil {
			return errors.New("cannot read producer executable")
		}
		defer file.Close()
		before, err := file.Stat()
		if err != nil || !os.SameFile(before, p.infos[i]) || entry.Bytes == 0 {
			return errors.New("producer executable changed or is empty")
		}
		digest := sha256.New()
		reader := &validationReader{ctx: p.ctx, r: file, limit: entry.Bytes, digest: digest}
		_, err = io.Copy(io.Discard, reader)
		after, statErr := file.Stat()
		if err != nil || statErr != nil || reader.read != entry.Bytes || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
			return errors.New("producer executable changed or is unreadable")
		}
		p.plan.ExecutableSHA256 = hex.EncodeToString(digest.Sum(nil))
		return nil
	}
	return errors.New("producer executable is missing from capture inventory")
}
