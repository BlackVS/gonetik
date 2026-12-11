package main

import (
	"bytes"
	"context"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"path/filepath"
	"testing"
)

func TestInstanceURLResetCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GONETIK_DATA_DIR", dir)
	st, err := sqlite.Open(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err = st.SaveInstanceURL(context.Background(), "https://old.example", 0, "admin"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	cmd := rootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"instance", "reset-url"})
	if err = cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	st, err = sqlite.Open(filepath.Join(dir, "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, err := st.GetInstanceURL(context.Background())
	if err != nil || v.PublicURL != "" || v.Revision != 2 {
		t.Fatalf("reset: %+v %v", v, err)
	}
}

func TestInstanceURLStartupPrecedence(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "instance.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	check := func(host string, override bool, want string) {
		t.Helper()
		got, err := instanceURLAtStartup(ctx, st, host, override)
		if err != nil || got != want {
			t.Fatalf("got %q %v, want %q", got, err, want)
		}
	}
	check("https://host.example", false, "https://host.example")
	if err = st.SaveInstanceURL(ctx, "https://saved.example", 0, "admin"); err != nil {
		t.Fatal(err)
	}
	check("https://host.example", false, "https://saved.example")
	check("https://environment.example", true, "https://environment.example")
	check("", true, "")
	if err = st.SaveInstanceURL(ctx, "", 1, "admin"); err != nil {
		t.Fatal(err)
	}
	check("https://host.example", false, "https://host.example")
}
