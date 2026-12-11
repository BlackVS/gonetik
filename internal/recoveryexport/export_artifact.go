package recoveryexport

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/BlackVS/gonetik/internal/fsperm"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// ExportArtifact publishes a private plaintext package only after authenticating
// the selected artifact. The caller owns the output and its eventual removal.
func ExportArtifact(ctx context.Context, st *sqlite.Store, storage *sqlite.RecoveryStorage, id, artifact, output string) error {
	dest, err := filepath.Abs(output)
	if err != nil {
		return errors.New("invalid recovery output")
	}
	if _, err = os.Lstat(dest); !os.IsNotExist(err) {
		return errors.New("recovery output exists or is unreadable")
	}
	if err = fsperm.ProbeHardLinks(filepath.Dir(dest)); err != nil {
		return err
	}
	ctx, release, err := st.AcquireArtifacts(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	collection, err := storage.Collection(ctx, id)
	if err != nil {
		return err
	}
	var selected sqlite.RecoveryArtifact
	for _, item := range collection.Catalog.Artifacts {
		if item.ID == artifact {
			selected = item
			break
		}
	}
	if selected.ID == "" {
		return sqlite.ErrRecoveryNotFound
	}
	work, err := os.MkdirTemp(filepath.Dir(dest), ".gonetik-recovery-export-")
	if err != nil {
		return errors.New("cannot create private recovery export workspace")
	}
	temp := filepath.Join(work, "artifact.tar")
	defer func() { _ = os.Remove(temp); _ = os.Remove(work) }()
	if fsperm.RestrictToOwner(work) != nil {
		return errors.New("cannot protect recovery export workspace")
	}
	f, err := os.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("cannot create recovery export")
	}
	defer f.Close()
	tw := tar.NewWriter(f)
	extension := ".rsc"
	switch selected.Kind {
	case "binary":
		extension = ".backup"
	case "certificate":
		extension = ".p12"
	}
	if tw.WriteHeader(&tar.Header{Name: "payload" + extension, Mode: 0600, Size: selected.Bytes}) != nil {
		return errors.New("cannot write recovery export")
	}
	err = storage.Read(ctx, id, artifact, tw, func(password []byte) error {
		if selected.Kind != "binary" && selected.Kind != "certificate" {
			return nil
		}
		return recoveryTarEntry(tw, "password.txt", password)
	})
	if err != nil {
		return err
	}
	metadata, err := json.MarshalIndent(struct {
		Operation sqlite.RecoveryOperation
		Artifact  sqlite.RecoveryArtifact
		Devices   []sqlite.RecoveryDevice
		Sources   []sqlite.RecoverySource
	}{collection.Operation, selected, collection.Catalog.Devices, collection.Sources}, "", "  ")
	if err != nil {
		return errors.New("cannot encode recovery metadata")
	}
	if err = recoveryTarEntry(tw, "metadata.json", metadata); err != nil {
		return err
	}
	if tw.Close() != nil || f.Sync() != nil {
		return errors.New("cannot finish recovery export")
	}
	if f.Close() != nil {
		return errors.New("cannot close recovery export")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if os.Link(temp, dest) != nil {
		return errors.New("cannot publish recovery export; check output path and inspect before retrying")
	}
	return nil
}

func recoveryTarEntry(tw *tar.Writer, name string, data []byte) error {
	if tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}) != nil {
		return errors.New("cannot write recovery export")
	}
	if _, err := tw.Write(data); err != nil {
		return errors.New("cannot write recovery export")
	}
	return nil
}
