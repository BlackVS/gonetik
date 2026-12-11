package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/BlackVS/gonetik/internal/capability"
	"github.com/BlackVS/gonetik/internal/edition"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/recoveryexport"
	"github.com/BlackVS/gonetik/internal/storageformat"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"
)

// recoverSource is an optional transport contract; local recovery needs none.
type recoverSource interface {
	Download(context.Context, storageformat.DownloadOptions) (storageformat.RecoveryDownload, error)
}

type recoverOptions struct {
	Archive, Identity, Output, Key, Version, Prefix string
	Destination                                     storageformat.Destination
	Saved                                           int64
	Headless, Verify, Confirm                       bool
}

type recoverResult struct {
	State      string                          `json:"state"`
	Workspace  string                          `json:"workspace,omitempty"`
	Config     string                          `json:"config,omitempty"`
	Cleanup    string                          `json:"cleanup"`
	Preview    *sqlite.RecoveryPreview         `json:"preview,omitempty"`
	Download   *storageformat.RecoveryDownload `json:"download,omitempty"`
	Limitation string                          `json:"limitation"`
}

func backupRecoverCmd(cfgPath *string) *cobra.Command {
	o := recoverOptions{}
	c := &cobra.Command{Use: "recover", Short: "Guide archive verification and recovery into a new private collection", Args: cobra.NoArgs}
	c.Long = c.Short + ". Uses local age identity files and no router connections. S3 credentials come from a saved destination or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY (optional AWS_SESSION_TOKEN). No secrets are accepted as flags. Existing output directories are refused. This command recovers portable device archives, not whole-service archives."
	c.SetFlagErrorFunc(func(*cobra.Command, error) error { return errors.New("invalid recover options; see --help") })
	c.RunE = func(cmd *cobra.Command, _ []string) error {
		if !o.Headless && !term.IsTerminal(os.Stdin.Fd()) {
			return errors.New("recovery wizard needs a terminal; use --headless with explicit options")
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer stop()
		result, err := runRecover(ctx, cmd.InOrStdin(), cmd.ErrOrStderr(), *cfgPath, o)
		if writeErr := recoveryJSON(cmd, result); writeErr != nil {
			return writeErr
		}
		return err
	}
	f := c.Flags()
	f.StringVar(&o.Archive, "archive", "", "local encrypted portable archive")
	f.StringVar(&o.Identity, "identity-file", "", "protected local age identity file; never the private key itself")
	f.StringVar(&o.Output, "output-dir", "", "new private recovery workspace; must not exist (verification can use a temporary one)")
	f.BoolVar(&o.Headless, "headless", false, "require explicit inputs; print a structured result")
	f.BoolVar(&o.Verify, "verify-only", false, "validate without publishing; remove tool-owned temporary state")
	f.BoolVar(&o.Confirm, "confirm", false, "headless authorization to publish the validated archive into a new collection")
	f.Int64Var(&o.Saved, "destination-id", 0, "read saved S3 settings from --config without changing that instance")
	f.StringVar(&o.Destination.Endpoint, "endpoint", "", "HTTPS S3 endpoint on a fresh machine")
	f.StringVar(&o.Destination.Region, "region", "", "S3 signing region")
	f.StringVar(&o.Destination.Bucket, "bucket", "", "source bucket")
	f.StringVar(&o.Key, "key", "", "exact object key (wizard can list versions when omitted)")
	f.StringVar(&o.Version, "version-id", "", "exact non-null object version; never latest")
	f.StringVar(&o.Prefix, "prefix", "gonetik/copies/", "prefix for interactive version discovery")
	return c
}

type recoverPrompter struct {
	reader *bufio.Reader
	out    io.Writer
	ctx    context.Context
}

func (p recoverPrompter) ask(label string) (string, error) {
	if _, err := fmt.Fprint(p.out, label+": "); err != nil {
		return "", err
	}
	type answer struct {
		line string
		err  error
	}
	read := make(chan answer, 1)
	go func() { line, err := p.reader.ReadString('\n'); read <- answer{line, err} }()
	var line string
	var err error
	select {
	case a := <-read:
		line, err = a.line, a.err
	case <-p.ctx.Done():
		return "", p.ctx.Err()
	}
	if err != nil {
		return "", errors.New("input ended; recovery was not confirmed")
	}
	if len(line) > 4096 {
		return "", errors.New("recovery input is too long")
	}
	return strings.TrimSpace(line), nil
}

func runRecover(ctx context.Context, in io.Reader, out io.Writer, cfgPath string, o recoverOptions) (result recoverResult, err error) {
	result.State = "not_started"
	result.Cleanup = "not_needed"
	result.Limitation = "Archive validation does not prove router restoration, freshness or trusted origin. No router was contacted."
	p := recoverPrompter{bufio.NewReader(io.LimitReader(in, 1<<20)), out, ctx}
	if o.Confirm && (!o.Headless || o.Verify) {
		return result, errors.New("--confirm is only for headless publication")
	}
	if o.Saved < 0 || o.Saved > 0 && o.Destination != (storageformat.Destination{}) {
		return result, errors.New("choose a saved destination or explicit S3 settings")
	}
	remote := o.Saved > 0 || o.Destination != (storageformat.Destination{})
	if o.Archive != "" && remote || !remote && (o.Key != "" || o.Version != "") {
		return result, errors.New("choose a local archive or an S3 source")
	}
	if !o.Headless {
		if o.Archive == "" && !remote {
			kind, e := p.ask("Source: local or s3")
			if e != nil {
				return result, e
			}
			switch kind {
			case "local":
				o.Archive, err = p.ask("Encrypted archive path")
			case "s3":
				remote = true
				o.Destination.Endpoint, err = p.ask("HTTPS S3 endpoint")
				if err == nil {
					o.Destination.Region, err = p.ask("Signing region")
				}
				if err == nil {
					o.Destination.Bucket, err = p.ask("Bucket (credentials must already be in the AWS environment variables)")
				}
			default:
				return result, errors.New("choose local or s3")
			}
			if err != nil {
				return result, err
			}
		}
		if o.Identity == "" {
			o.Identity, err = p.ask("Local age identity file path")
			if err != nil {
				return result, err
			}
		}
		if !o.Verify && o.Output == "" {
			o.Output, err = p.ask("New recovery workspace path (must not exist)")
			if err != nil {
				return result, err
			}
		}
	}
	if remote {
		if err := edition.Current().Capabilities.Require(capability.S3); err != nil {
			return result, err
		}
	}
	if o.Identity == "" || !remote && o.Archive == "" || !o.Verify && o.Output == "" {
		return result, errors.New("supply an archive source, identity file and new output directory")
	}
	if o.Headless && !o.Verify && !o.Confirm {
		return result, errors.New("headless publication requires --confirm; use --verify-only to validate without publishing")
	}
	identity, e := readRecoveryIdentity(o.Identity)
	if e != nil {
		return result, e
	}
	var client recoverSource
	if remote {
		client, err = prepareRecoverSource(ctx, p, cfgPath, &o)
		if err != nil {
			return result, err
		}
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Only a freshly created directory is ever owned or removed by this command.
	if o.Output == "" {
		o.Output, err = os.MkdirTemp("", "gonetik-verify-")
	} else {
		o.Output, err = filepath.Abs(o.Output)
		if err == nil {
			err = os.Mkdir(o.Output, 0700)
		}
	}
	if err != nil {
		return result, errors.New("cannot create recovery workspace; choose a new path with an existing parent")
	}
	result.Workspace = o.Output
	result.Cleanup = "pending"
	keep := false
	defer func() {
		if keep {
			result.Cleanup = "retained"
			return
		}
		if e := os.RemoveAll(o.Output); e != nil {
			result.Cleanup = "failed"
			err = errors.Join(err, errors.New("temporary recovery cleanup failed; the reported workspace needs operator attention"))
		} else {
			result.Cleanup = "removed"
		}
	}()
	if err = fsperm.RestrictToOwner(o.Output); err != nil {
		return result, err
	}
	options := recoveryexport.DefaultPreparationOptions()
	options.AllMembers = true
	if remote {
		download, e := client.Download(ctx, storageformat.DownloadOptions{Key: o.Key, Version: o.Version, Output: filepath.Join(o.Output, "source.tar.age"), MaxBytes: options.Limits.CiphertextBytes, Timeout: options.Deadline})
		if e != nil {
			return result, e
		}
		result.Download = &download
		o.Archive = download.Path
		options.Source = sqlite.RecoverySource{Kind: "s3-receipt", Endpoint: o.Destination.Endpoint, Region: o.Destination.Region, Bucket: o.Destination.Bucket, Key: o.Key, Version: o.Version}
	}
	input, e := os.Open(o.Archive)
	if e != nil {
		return result, errors.New("cannot open encrypted archive")
	}
	defer input.Close()
	// JSON string quoting is also valid YAML and safely encodes Windows paths.
	configPath := filepath.Join(o.Output, "config.yaml")
	if err = os.WriteFile(configPath, []byte(fmt.Sprintf("data_dir: %q\n", filepath.ToSlash(filepath.Join(o.Output, "state")))), 0600); err != nil {
		return result, errors.New("cannot write recovery configuration")
	}
	st, box, storage, e := openRecoveryDataDir(ctx, filepath.Join(o.Output, "state"), true)
	if e != nil {
		return result, e
	}
	defer st.Close()
	prepared, e := recoveryexport.PrepareArchive(ctx, st, box, input, identity, options)
	if e != nil {
		return result, e
	}
	preview, e := storage.PreparedPreview(ctx, prepared.OperationID)
	if e != nil {
		return result, e
	}
	result.Preview = &preview
	result.State = "verified"
	if !o.Headless {
		var text strings.Builder
		fmt.Fprintln(&text, "Validated decryption, artifact hashes and sizes, and binary password bindings.")
		for _, d := range preview.Catalog.Devices {
			fmt.Fprintf(&text, "Device %q at %q; original ID %d; instance %q; board %q; RouterOS %q\n", d.Name, d.Address, d.OriginalID, d.InstanceID, d.Board, d.OSVersion)
		}
		for _, a := range preview.Catalog.Artifacts {
			fmt.Fprintf(&text, "Artifact %q: %s, %d bytes, captured %q\n", a.Member, a.Kind, a.Bytes, a.TakenAt)
		}
		fmt.Fprintln(&text, result.Limitation)
		if _, err = io.WriteString(out, text.String()); err != nil {
			return result, errors.New("cannot display recovery preview; no collection was published")
		}
	}
	if o.Verify {
		return result, nil
	}
	if !o.Headless {
		answer, e := p.ask("Publish these validated artifacts into the new protected local collection? Type recover to continue")
		if e != nil {
			return result, e
		}
		if answer != "recover" {
			result.State = "cancelled"
			return result, nil
		}
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	// Once commit is attempted its outcome may be durable even if reporting fails.
	// Never delete that state; the existing status command can reconcile it.
	keep = true
	result.Config = configPath
	result.State = "commit_uncertain"
	if err = storage.Commit(ctx, preview.Operation.ID, preview.Operation.Revision, preview.Operation.PreviewDigest); err != nil {
		return result, err
	}
	result.State = "committed"
	op, e := st.RecoveryOperation(ctx, preview.Operation.ID)
	if e != nil {
		return result, e
	}
	result.Preview.Operation = op
	return result, nil
}
