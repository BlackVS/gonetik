package recoveryexport

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/fsperm"
)

func instanceDirectories(staging, output string) (string, string, error) {
	if strings.TrimSpace(staging) == "" || strings.TrimSpace(output) == "" {
		return "", "", errors.New("explicit staging and output operation directories are required")
	}
	dirs := []string{staging, output}
	for i, dir := range dirs {
		absolute, err := filepath.Abs(dir)
		if err != nil || i == 1 && checkPath(absolute, true) != nil {
			return "", "", errors.New("instance directories must be existing unlinked directories")
		}
		lock := filepath.Join(absolute, ".gonetik-state.lock")
		if _, err = os.Lstat(lock); !os.IsNotExist(err) && checkPath(lock, false) != nil {
			return "", "", errors.New("invalid instance coordination file")
		}
		dirs[i] = absolute
	}
	for i := range dirs {
		rel, err := filepath.Rel(dirs[i], dirs[1-i])
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", "", errors.New("staging and output directories must be separate trees")
		}
	}
	return dirs[0], dirs[1], nil
}

func checkInstanceInventory(ctx context.Context, dir string, m InstanceManifest) error {
	seen := 0
	if err := walkInstanceInventory(ctx, dir, "", m, &seen); err != nil {
		return err
	}
	if seen != len(m.Files) {
		return errors.New("staging inventory is incomplete")
	}
	return nil
}

func walkInstanceInventory(ctx context.Context, dir, prefix string, m InstanceManifest, seen *int) error {
	f, err := os.Open(dir)
	if err != nil {
		return errors.New("cannot inspect staged directory")
	}
	defer f.Close()
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		entries, readErr := f.ReadDir(128)
		if readErr != nil && readErr != io.EOF {
			return errors.New("cannot enumerate staged inventory")
		}
		for _, entry := range entries {
			logical := prefix + entry.Name()
			if logical == ".gonetik-state.lock" {
				continue
			}
			if entry.IsDir() {
				child := logical + "/"
				i := sort.Search(len(m.Files), func(i int) bool { return m.Files[i].Path >= child })
				if i == len(m.Files) || !strings.HasPrefix(m.Files[i].Path, child) {
					return errors.New("staging contains an uninventoried directory")
				}
				if err = walkInstanceInventory(ctx, filepath.Join(dir, entry.Name()), child, m, seen); err != nil {
					return err
				}
				continue
			}
			i := sort.Search(len(m.Files), func(i int) bool { return m.Files[i].Path >= logical })
			info, err := entry.Info()
			if err != nil || i == len(m.Files) || m.Files[i].Path != logical || !info.Mode().IsRegular() || info.Size() != m.Files[i].Size || !instanceSingleLink(info) {
				return errors.New("staging differs from the complete regular-file inventory")
			}
			*seen += 1
		}
		if readErr == io.EOF {
			return nil
		}
	}
}

func writeInstanceMembers(ctx context.Context, tw *tar.Writer, source string, raw []byte, m InstanceManifest, key ed25519.PrivateKey) error {
	if err := writeTarMember(tw, "manifest.json", raw); err != nil {
		return err
	}
	signature := ed25519.Sign(key, append([]byte(InstanceSignatureDomain), raw...))
	if err := writeTarMember(tw, "manifest.sig", signature); err != nil {
		return err
	}
	buffer := make([]byte, 64<<10)
	for i, file := range m.Files {
		if err := writeInstancePayload(ctx, tw, source, i, file, buffer); err != nil {
			return err
		}
	}
	return checkInstanceInventory(ctx, source, m)
}

func writeInstancePayload(ctx context.Context, tw *tar.Writer, source string, index int, item InstanceFile, buffer []byte) error {
	path := filepath.Join(source, filepath.FromSlash(item.Path))
	if checkPath(path, false) != nil {
		return errors.New("staged payload path changed")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return errors.New("staged payload unavailable")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot open staged payload")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || fsperm.CheckPrivateFile(f) != nil || !os.SameFile(before, opened) || !instanceSingleLink(opened) || opened.Size() != item.Size {
		return errors.New("staged payload must be unchanged and private")
	}
	if err = tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("payload/%06d", index), Typeflag: tar.TypeReg, Mode: 0600, Size: item.Size, ModTime: time.Unix(0, 0).UTC(), Format: tar.FormatUSTAR}); err != nil {
		return err
	}
	reader := &validationReader{ctx: ctx, r: f, limit: item.Size, digest: sha256.New()}
	n, err := io.CopyBuffer(tw, reader, buffer)
	if err != nil || n != item.Size || hex.EncodeToString(reader.digest.Sum(nil)) != item.SHA256 {
		return errors.New("staged payload bytes differ from signed inventory")
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, after) || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) || !instanceSingleLink(after) {
		return errors.New("staged payload changed during assembly")
	}
	return f.Close()
}
