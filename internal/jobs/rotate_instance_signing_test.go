package jobs

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/BlackVS/gonetik/internal/secret"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

func TestRotateMasterKeyPreservesInstanceSigningIdentity(t *testing.T) {
	for _, resume := range []bool{false, true} {
		name := "fresh"
		if resume {
			name = "resumed"
		}
		t.Run(name, func(t *testing.T) {
			f := newRotateFixture(t)
			ctx := context.Background()
			before, err := f.st.InitializeInstanceSigningKey(ctx, f.oldBox)
			if err != nil {
				t.Fatal(err)
			}
			if resume {
				material, err := loadOrCreateRotatingKey(f.masterKeyPath + ".rotating")
				if err != nil {
					t.Fatal(err)
				}
				pending, err := secret.New(material)
				if err != nil {
					t.Fatal(err)
				}
				if err = f.st.RotateInstanceSigningKey(ctx, f.oldBox, pending); err != nil {
					t.Fatal(err)
				}
				if err = f.st.Close(); err != nil {
					t.Fatal(err)
				}
				f.st, err = sqlite.OpenForRotation(ctx, filepath.Join(filepath.Dir(f.masterKeyPath), "gonetik.db"))
				if err != nil {
					t.Fatal(err)
				}
				defer f.st.Close()
			}
			if err = RotateMasterKey(ctx, f.st, f.blobDir, f.masterKeyPath, slog.New(slog.DiscardHandler)); err != nil {
				t.Fatal(err)
			}
			current, err := secret.LoadOrCreate(f.masterKeyPath)
			if err != nil {
				t.Fatal(err)
			}
			after, err := f.st.InstanceSigningKey(ctx, current)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("identity changed during rotation: %v", err)
			}
			if _, err = f.st.InstanceSigningKey(ctx, f.oldBox); err == nil {
				t.Fatal("old master key still accepted")
			}
			f.verify(t)
		})
	}
}
