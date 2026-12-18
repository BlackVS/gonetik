package mcpserver

import (
	"context"

	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/driver"

	"github.com/BlackVS/gonetik/internal/jobs"

	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"

	"reflect"
)

// TestBuildRegistersTools ensures every tool's input/output schema is valid —
// the SDK panics at registration on a bad schema (e.g. a non-object output),
// so simply building the server is the check.
func TestBuildRegistersTools(t *testing.T) {
	s := New(nil, nil, slog.New(slog.DiscardHandler), false)
	srv := s.build("test")
	if srv == nil {
		t.Fatal("nil server")
	}
}

// TestStageEvictsExpiredEntries is a regression test: staged actions that
// are never confirmed used to sit in the pending map forever (unbounded
// growth under sustained use). stage() must sweep expired entries first.
func TestStageEvictsExpiredEntries(t *testing.T) {
	s := New(nil, nil, slog.New(slog.DiscardHandler), false)
	noop := func(context.Context) (string, error) { return "", nil }

	s.mu.Lock()
	s.pending["expired"] = &action{summary: "old", expires: time.Now().Add(-time.Minute), run: noop}
	s.mu.Unlock()

	s.stage("new", noop)

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pending["expired"]; ok {
		t.Fatal("expired pending action was not evicted by a subsequent stage()")
	}
	if len(s.pending) != 1 {
		t.Fatalf("pending map = %v, want only the new entry", s.pending)
	}
}

// TestSensitiveSnapshotsAreNotServedOverMCP is a regression test: a snapshot
// taken with `/export show-sensitive` carries cleartext passwords and private
// keys, and snapshots are compressed but not encrypted. The read-only tools
// used to hand those bodies straight to the MCP client — a surface reachable
// without --allow-destructive, because the destructive gate is about changing
// devices, not about secrets.
func TestSensitiveSnapshotsAreNotServedOverMCP(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()

	devID, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	insert := func(body string, sensitive bool) int64 {
		t.Helper()
		var c snapshot.Canonicalizer
		canon := c.Canonicalize(body)
		id, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{
			DeviceID: devID, SHA256: canon.Hash(), OSVersion: "7.23.1",
			Reason: domain.ReasonManual, Sensitive: sensitive,
		}, snapshot.Compress(body), snapshot.Compress(canon.Text()))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	plain := insert("/ip pool\nadd name=a ranges=10.0.0.2-10.0.0.9\n", false)
	secret := insert("/ppp secret\nadd name=vpn password=hunter2 service=any\n", true)

	s := New(st, nil, slog.New(slog.DiscardHandler), false)

	// A diff touching the sensitive snapshot must be refused outright...
	_, _, err = s.diffSnapshots(ctx, nil, DiffArgs{Device: "r1", OldID: plain, NewID: secret})
	if err == nil {
		t.Fatal("diff_snapshots served a show-sensitive snapshot body")
	}
	if !strings.Contains(err.Error(), "cleartext secrets") {
		t.Fatalf("unhelpful refusal: %v", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatal("the refusal leaked the secret it was refusing to serve")
	}
	// ...on either side. A diff's removals are the OLD body verbatim, so a
	// check that only looked at the new id would serve the secret anyway.
	if _, _, err := s.diffSnapshots(ctx, nil, DiffArgs{Device: "r1", OldID: secret, NewID: plain}); err == nil {
		t.Fatal("diff_snapshots served a show-sensitive snapshot as the OLD side of a diff")
	}

	if _, _, err := s.diffSnapshots(ctx, nil, DiffArgs{Device: "r1"}); err == nil || !strings.Contains(err.Error(), "same export type") {
		t.Fatal("expected missing predecessor")
	}
	latest := insert("/ip pool\nadd name=b\n", false)
	_, pair, err := s.diffSnapshots(ctx, nil, DiffArgs{Device: "r1"})
	if err != nil || pair.OldID != plain || pair.NewID != latest {
		t.Fatalf("default plain pair %d and %d, error %v", pair.OldID, pair.NewID, err)
	}
	insert("/ip pool\nadd name=c\n", true)
	if _, _, err := s.diffSnapshots(ctx, nil, DiffArgs{Device: "r1"}); err == nil || !strings.Contains(err.Error(), "cleartext secrets") {
		t.Fatal("default sensitive pair should be refused")
	}

	// A PLAIN export can still carry a credential — inside a script body. The
	// recovery watchdog schedules a backup load with its password; if the
	// disarm after a change fails, the next export captures it with
	// Sensitive=false. The flag is not the whole rule.
	leftover := insert("/system scheduler\nadd name=gonetik-deadman-1 interval=3m "+
		"on-event=\"/system/backup/load name=gonetik-deadman-1 password=0badf00dcafe\"\n", false)
	for _, args := range []DiffArgs{
		{Device: "r1", OldID: plain, NewID: leftover},
		{Device: "r1", OldID: leftover, NewID: plain},
	} {
		_, _, err := s.diffSnapshots(ctx, nil, args)
		if err == nil {
			t.Fatalf("diff_snapshots served a plain export carrying the watchdog's backup password (%+v)", args)
		}
		if strings.Contains(err.Error(), "0badf00dcafe") {
			t.Fatal("the refusal leaked the password it was refusing to serve")
		}
	}
	// A snapshot whose body cannot be read is treated as sensitive: "could not
	// check" must never become "served".
	if !s.snapshotCarriesSecret(ctx, 999999) {
		t.Fatal("an unreadable snapshot was treated as safe to serve")
	}

	// ...while an ordinary snapshot pair still diffs normally.
	older := insert("/ip pool\nadd name=a ranges=10.0.0.2-10.0.0.20\n", false)
	if _, res, err := s.diffSnapshots(ctx, nil, DiffArgs{Device: "r1", OldID: plain, NewID: older}); err != nil {
		t.Fatalf("a non-sensitive diff was refused: %v", err)
	} else if res.Diff == "" {
		t.Fatal("empty diff for a real change")
	}
}

// An action id runs once, and not after its expiry — the two properties the
// whole stage/confirm design rests on.
func TestAStagedActionRunsOnceAndNotAfterExpiry(t *testing.T) {
	s := New(nil, nil, slog.New(slog.DiscardHandler), false)
	runs := 0
	id := s.stage("x", func(context.Context) (string, error) { runs++; return "ok", nil })

	a, err := s.take(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.run(context.Background()); err != nil || runs != 1 {
		t.Fatalf("first take did not run once: runs=%d err=%v", runs, err)
	}
	if _, err := s.take(id); err == nil {
		t.Fatal("the same action id was handed out twice; a confirmed restore could be replayed in a loop")
	}

	// Expired but not yet swept: the sweep only runs on the next stage, so
	// take has to refuse on its own.
	id2 := s.stage("y", func(context.Context) (string, error) { return "", nil })
	s.mu.Lock()
	s.pending[id2].expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if _, err := s.take(id2); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("an expired action was confirmable: %v", err)
	}
}

// The read-only update check's argument struct has no channel field. This is
// a shape guard, kept alongside the behavioural test: that test passes an
// empty argument set, so it cannot notice a field an agent could fill.
func TestCheckUpdateArgsHaveNoChannelField(t *testing.T) {
	rt := reflect.TypeOf(CheckUpdateArgs{})
	for i := 0; i < rt.NumField(); i++ {
		name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		if strings.Contains(strings.ToLower(name), "chan") {
			t.Fatalf("CheckUpdateArgs.%s: naming a chain here writes it to the router from a tool that is "+
				"registered read-only", rt.Field(i).Name)
		}
	}
}

// channelRecorder pins what the read-only update check actually passes to the
// driver: a non-empty channel is written to the router and stays there.
type channelRecorder struct{ channel *string }

type recordingUpdater struct{ channel *string }

func (r *recordingUpdater) Close() error { return nil }

func (r *recordingUpdater) Facts(context.Context) (driver.Facts, error) { return driver.Facts{}, nil }

func (r *recordingUpdater) Run(context.Context, string) (string, error) { return "", nil }

func (r *recordingUpdater) DownloadInstall(context.Context) error { return nil }

func (r *recordingUpdater) UpgradeFirmware(context.Context) error { return nil }

func (r *recordingUpdater) CheckUpdate(_ context.Context, channel string) (driver.UpdateInfo, error) {
	*r.channel = channel
	return driver.UpdateInfo{Installed: "7.24.2", Latest: "7.24.2", Channel: "stable"}, nil
}

func TestReadOnlyUpdateCheckPassesNoChannelToTheDevice(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "gonetik.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	if _, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	got := "UNSET"
	e := jobs.New(st, channelRecorder{&got}, nil, slog.New(slog.DiscardHandler), 1)
	s := New(st, e, slog.New(slog.DiscardHandler), false)

	if _, _, err := s.checkUpdate(ctx, nil, CheckUpdateArgs{Device: "r1"}); err != nil {
		t.Fatal(err)
	}
	if got == "UNSET" {
		t.Fatal("the driver's CheckUpdate was never reached, so this proves nothing")
	}
	if got != "" {
		t.Fatalf("the read-only update check asked the device for channel %q; a non-empty channel is "+
			"written to the router with /system/package/update/set and stays there", got)
	}
}

// carriesScriptSecret is coarse on purpose: any sensitive key with a value.
// What it must not do is fire on the ordinary shape of a plain export, where
// RouterOS has already withheld every password value.
func TestCarriesScriptSecretMatchesScriptBodiesNotPlainExports(t *testing.T) {
	for text, want := range map[string]bool{
		"/user\nadd name=admin group=full\n":                                                   false,
		"/ppp secret\nadd name=vpn service=any\n":                                              false, // value withheld: no password= at all
		"/user\nadd name=svc password= group=full\n":                                           true,  // whitespace after '=' does not prove an empty value
		"/system scheduler\nadd name=w on-event=\"/system/backup/load name=x password=abc\"\n": true,
		"/system script\nadd name=s source=\"/user set 0 password=abc\"\n":                     true,
		"/interface wireguard\nadd name=wg0 private-key=\"AAAA\"\n":                            true, // only show-sensitive prints this; if it is here, refuse
		"/ip route\nadd comment=\"the password=x is mentioned\" gateway=1.1.1.1\n":             true, // coarse by design
		"/radius\nadd address=1.1.1.1 secret=shh\n":                                            true,
		"/user\nadd name=x comment=notapassword=x\n":                                           false, // key is comment; notapassword is not a sensitive key
	} {
		if got := carriesScriptSecret(text); got != want {
			t.Errorf("carriesScriptSecret(%q) = %v, want %v", text, got, want)
		}
	}
}

func (d channelRecorder) Dial(context.Context, domain.Device) (driver.Session, error) {
	return &recordingUpdater{channel: d.channel}, nil
}
