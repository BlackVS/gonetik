package recoveryexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/BlackVS/gonetik/internal/blob"
	"github.com/BlackVS/gonetik/internal/secret"
)

// These opt-in synthetic measurements isolate primitives. They neither set live
// defaults nor model a database snapshot, WAL pressure, contention or disk quotas.
func BenchmarkCapturePrimitives(b *testing.B) {
	for _, size := range []int{64 << 10, 4 << 20} {
		b.Run(fmt.Sprintf("encrypted-spool-%d", size), func(b *testing.B) {
			payload := bytes.Repeat([]byte{0x5a}, size)
			path := filepath.Join(b.TempDir(), "text.age")
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				identity, err := age.GenerateX25519Identity()
				if err != nil {
					b.Fatal(err)
				}
				f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if err != nil {
					b.Fatal(err)
				}
				enc, err := age.Encrypt(f, identity.Recipient())
				if err != nil {
					b.Fatal(err)
				}
				if _, err = enc.Write(payload); err != nil {
					b.Fatal(err)
				}
				if err = enc.Close(); err != nil {
					b.Fatal(err)
				}
				if err = f.Sync(); err != nil {
					b.Fatal(err)
				}
				info, err := f.Stat()
				if err != nil {
					b.Fatal(err)
				}
				if err = f.Close(); err != nil {
					b.Fatal(err)
				}
				b.ReportMetric(float64(info.Size()), "cipher-bytes/op")
				if err = os.Remove(path); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("ciphertext-pin-16MiB", func(b *testing.B) {
		dir := b.TempDir()
		source := filepath.Join(dir, "source.age")
		pin := filepath.Join(dir, "pin.age")
		if err := os.WriteFile(source, bytes.Repeat([]byte{0x7a}, 16<<20), 0600); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := os.Link(source, pin); err != nil {
				b.Fatal(err)
			}
			info, err := os.Stat(pin)
			if err != nil {
				b.Fatal(err)
			}
			if info.Size() != 16<<20 {
				b.Fatal("pin size changed")
			}
			if err = os.Remove(pin); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(16<<20, "retained-bytes/op")
	})
	b.Run("binary-decrypt-512KiB", func(b *testing.B) {
		box, err := secret.New(bytes.Repeat([]byte{1}, 32))
		if err != nil {
			b.Fatal(err)
		}
		store, err := blob.New(b.TempDir(), box)
		if err != nil {
			b.Fatal(err)
		}
		id, err := blob.NewID()
		if err != nil {
			b.Fatal(err)
		}
		if _, err = store.Put(id, bytes.NewReader(bytes.Repeat([]byte{0x6a}, 512<<10))); err != nil {
			b.Fatal(err)
		}
		b.SetBytes(512 << 10)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := store.Get(id, io.Discard); err != nil {
				b.Fatal(err)
			}
		}
	})

	for _, count := range []int{256, 1024} {
		b.Run(fmt.Sprintf("assembly-%dx16KiB", count), func(b *testing.B) {
			source := &retainedFixture{selection: Selection{AllDevices: true, Kinds: []Kind{Plain}}}
			data := bytes.Repeat([]byte("synthetic-config-line\n"), 1024)[:16<<10]
			sum := sha256.Sum256(data)
			hash := hex.EncodeToString(sum[:])
			for i := 1; i <= count; i++ {
				id := int64(i)
				source.devices = append(source.devices, Device{ID: id, InstanceID: fmt.Sprintf("%032x", i), Name: fmt.Sprintf("fixture-%d", i), Address: "192.0.2.1"})
				source.ordinary = append(source.ordinary, Content{Artifact: Artifact{DeviceID: id, ID: id, Kind: Plain, Path: fmt.Sprintf("devices/%d/plain-%d.rsc", i, i), SHA256: hash, CanonSHA256: hash, TakenAt: time.Unix(1, 0).UTC(), SizeBytes: int64(len(data))}, Data: data})
			}
			writer := &archiveWriter{source: source, sourceDirs: []string{b.TempDir()}}
			identity, err := age.GenerateX25519Identity()
			if err != nil {
				b.Fatal(err)
			}
			options := ArchiveOptions{OutputPath: filepath.Join(b.TempDir(), "archive.age"), Recipient: identity.Recipient().String(), ProducerVersion: "synthetic-measurement", Limits: DefaultArchiveLimits()}
			b.SetBytes(int64(count * len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				result, err := writer.writeArchive(context.Background(), source.selection, options, defaultArchiveOps())
				if err != nil {
					b.Fatal(err)
				}
				b.ReportMetric(float64(result.CiphertextBytes), "cipher-bytes/op")
				if err = os.Remove(options.OutputPath); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
