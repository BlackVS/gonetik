package tui

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

// newTestModel builds a Model without a real store — sufficient for tests
// that drive Update/View directly with synthetic messages rather than
// exercising the store-backed load commands.
func newTestModel() *Model {
	ctx, cancel := context.WithCancel(context.Background())
	return &Model{ctx: ctx, cancel: cancel, text: viewport.New(80, 24)}
}

// TestWindowSizeFloorsViewportHeight is a regression test: a terminal
// shorter than 3 rows used to compute a negative viewport height
// (msg.Height - 3), which viewport.Model rejects/misbehaves on.
func TestWindowSizeFloorsViewportHeight(t *testing.T) {
	m := newTestModel()
	m.Update(tea.WindowSizeMsg{Width: 80, Height: 2})
	if m.text.Height < 1 {
		t.Fatalf("viewport height = %d, want >= 1 for a 2-row terminal", m.text.Height)
	}

	m2 := newTestModel()
	m2.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	if m2.text.Height != 21 {
		t.Fatalf("viewport height = %d, want 21 for a normal 24-row terminal", m2.text.Height)
	}
}

func TestDevicesMsgResetsOutOfRangeCursor(t *testing.T) {
	m := newTestModel()
	m.devCursor = 5
	newModel, _ := m.Update(devicesMsg{{Name: "r1"}, {Name: "r2"}})
	m = newModel.(*Model)
	if m.devCursor != 0 {
		t.Fatalf("devCursor = %d, want reset to 0 when out of range of the new list", m.devCursor)
	}
	if len(m.devices) != 2 {
		t.Fatalf("devices not stored: %+v", m.devices)
	}
}

func TestDeviceCursorNavigationStaysInBounds(t *testing.T) {
	m := newTestModel()
	m.devices = []domain.Device{{Name: "r1"}, {Name: "r2"}, {Name: "r3"}}

	// "k"/up at the top must not go negative.
	newModel, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("k")})
	m = newModel.(*Model)
	if m.devCursor != 0 {
		t.Fatalf("devCursor = %d, want 0 (clamped at top)", m.devCursor)
	}

	// "j"/down moves forward, one step at a time.
	for range 5 {
		newModel, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("j")})
		m = newModel.(*Model)
	}
	if m.devCursor != len(m.devices)-1 {
		t.Fatalf("devCursor = %d, want clamped at %d (last device)", m.devCursor, len(m.devices)-1)
	}
}

func TestEnterOnEmptyDeviceListDoesNothing(t *testing.T) {
	m := newTestModel()
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil {
		t.Fatal("enter on an empty device list should not produce a command")
	}
}

func TestSnapsMsgSwitchesToSnapshotsView(t *testing.T) {
	m := newTestModel()
	m.snCursor = 3
	newModel, _ := m.Update(snapsMsg{{ID: 1}, {ID: 2}})
	m = newModel.(*Model)
	if m.view != viewSnapshots {
		t.Fatalf("view = %v, want viewSnapshots", m.view)
	}
	if m.snCursor != 0 {
		t.Fatalf("snCursor = %d, want reset to 0 on a fresh snapshot list", m.snCursor)
	}
}

func TestTextMsgSwitchesToTextView(t *testing.T) {
	m := newTestModel()
	newModel, _ := m.Update(textMsg{title: "snapshot 1", body: "some diff"})
	m = newModel.(*Model)
	if m.view != viewText || m.textTitle != "snapshot 1" {
		t.Fatalf("view=%v textTitle=%q", m.view, m.textTitle)
	}
}

func TestErrMsgSetsStatus(t *testing.T) {
	m := newTestModel()
	newModel, _ := m.Update(errMsg{err: errTest{"boom"}})
	m = newModel.(*Model)
	if m.status != "boom" || !m.statusErr {
		t.Fatalf("status = %q statusErr=%v, want %q with statusErr", m.status, m.statusErr, "boom")
	}
}

type errTest struct{ msg string }

func (e errTest) Error() string { return e.msg }

func TestQuitOnlyFromDeviceView(t *testing.T) {
	m := newTestModel()
	m.view = viewSnapshots
	m.status = "leftover"
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if m.view != viewDevices {
		t.Fatalf("view = %v, want back() to have returned to viewDevices", m.view)
	}
	if m.status != "" {
		t.Fatal("back() should clear status")
	}
	if cmd != nil {
		if _, isQuit := cmd().(tea.QuitMsg); isQuit {
			t.Fatal("q from a non-device view should navigate back, not quit")
		}
	}

	// From the device view, "q" quits and cancels the model's context.
	m2 := newTestModel()
	_, cmd2 := m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd2 == nil {
		t.Fatal("q from the device view should return a command")
	}
	if _, isQuit := cmd2().(tea.QuitMsg); !isQuit {
		t.Fatal("q from the device view should quit")
	}
	if m2.ctx.Err() == nil {
		t.Fatal("q from the device view should cancel the model's context")
	}
}

func TestBackNavigatesOneLevelAtATime(t *testing.T) {
	m := newTestModel()
	m.view = viewText
	m.back()
	if m.view != viewSnapshots {
		t.Fatalf("view = %v, want viewSnapshots after one back()", m.view)
	}
	m.back()
	if m.view != viewDevices {
		t.Fatalf("view = %v, want viewDevices after a second back()", m.view)
	}
}

// TestViewDoesNotPanic is a light smoke test: View() must render without
// panicking in every reachable state, including indexing m.devices at
// m.devCursor from the snapshots view.
func TestViewDoesNotPanic(t *testing.T) {
	m := newTestModel()
	m.devices = []domain.Device{{Name: "r1", Address: "10.0.0.1"}}
	m.snaps = []domain.ConfigSnapshot{{ID: 1, SHA256: "abcdef0123456789"}}
	m.text.SetContent("some content")

	for _, v := range []view{viewDevices, viewSnapshots, viewText} {
		m.view = v
		_ = m.View()
	}
}

func TestSnapshotDiffSelectedMode(t *testing.T) {
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	dev, err := st.CreateDevice(ctx, domain.Device{Name: "r1", Address: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"alpha", "bravo", "charlie", "delta"} {
		z := snapshot.Compress("/ip pool\nadd name=" + name + "\n")
		if _, err := st.InsertSnapshot(ctx, domain.ConfigSnapshot{DeviceID: dev, SHA256: "0123456789abcdef", Reason: domain.ReasonManual, Sensitive: i%2 == 1}, z, z); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := st.ListSnapshots(ctx, dev, 3)
	if err != nil {
		t.Fatal(err)
	}
	// The previous plain export is outside this page.
	m := Model{ctx: ctx, store: st, snaps: rows, snCursor: 1}
	m.devices = []domain.Device{{Name: "r1"}}
	m.view = viewSnapshots
	if view := m.View(); !strings.Contains(view, "Plain") || !strings.Contains(view, "Sensitive") {
		t.Fatal("missing mode labels")
	}
	msg, ok := m.loadDiff()().(textMsg)
	if !ok || !strings.Contains(msg.body, "alpha") || !strings.Contains(msg.body, "charlie") || strings.Contains(msg.body, "bravo") {
		t.Error("wrong pair for selected plain snapshot")
	}
	m.snCursor = 2
	msg, ok = m.loadDiff()().(textMsg)
	if !ok || !strings.Contains(msg.body, "No earlier") || strings.Contains(msg.body, "bravo") {
		t.Error("first sensitive snapshot should give guidance without a body")
	}
}
