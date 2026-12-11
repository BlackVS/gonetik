// Package tui is Gonetik's terminal UI: a device list, per-device snapshot
// history, a scrollable diff/export viewer, and on-demand config backups.
// It reads the store directly (same access model as the CLI); the REST
// client comes with remote mode later.
package tui

import (
	"context"
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/jobs"
	"github.com/BlackVS/gonetik/internal/snapshot"
	"github.com/BlackVS/gonetik/internal/store/sqlite"
)

type view int

const (
	viewDevices view = iota
	viewSnapshots
	viewText
)

var (
	titleStyle    = lipgloss.NewStyle().Bold(true).Padding(0, 1)
	selectedStyle = lipgloss.NewStyle().Reverse(true)
	dimStyle      = lipgloss.NewStyle().Faint(true)
	changedStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("3")) // yellow
	errStyle      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("1")) // red
)

// Model is the bubbletea model. bubbletea's Init/Update/View methods take no
// context parameter, so there is no way to thread one through per call; ctx
// is scoped to this Model's lifetime instead, with cancel guaranteeing that
// scope actually ends (on Run returning, and eagerly on quit) rather than
// silently outliving the TUI.
type Model struct {
	store  *sqlite.Store
	engine *jobs.Engine // nil disables actions (read-only mode)
	ctx    context.Context
	cancel context.CancelFunc

	view      view
	devices   []domain.Device
	devCursor int
	snaps     []domain.ConfigSnapshot
	snCursor  int
	text      viewport.Model
	textTitle string
	status    string
	statusErr bool // status is an error (styled red, "error: " prefix)
	busy      bool // a backup is in flight; don't start another
	quitting  bool // quit requested while busy; exit when the backup lands
	width     int
	height    int
}

func (m *Model) setStatus(text string, isErr bool) {
	m.status = text
	m.statusErr = isErr
}

// New builds the TUI model. engine enables the trigger actions (config
// backup); pass nil for a read-only browser.
func New(ctx context.Context, st *sqlite.Store, engine *jobs.Engine) *Model {
	ctx, cancel := context.WithCancel(ctx)
	return &Model{store: st, engine: engine, ctx: ctx, cancel: cancel, text: viewport.New(80, 24)}
}

// Run starts the program. The model's context is cancelled when this
// returns, regardless of how the program exited.
func (m *Model) Run() error {
	defer m.cancel()
	_, err := tea.NewProgram(m, tea.WithAltScreen()).Run()
	return err
}

// Init implements tea.Model.
func (m *Model) Init() tea.Cmd { return m.loadDevices }

func (m *Model) loadDevices() tea.Msg {
	devices, err := m.store.ListDevices(m.ctx)
	if err != nil {
		return errMsg{err}
	}
	return devicesMsg(devices)
}

type devicesMsg []domain.Device
type snapsMsg []domain.ConfigSnapshot
type textMsg struct {
	title string
	body  string
}
type errMsg struct{ err error }
type backupDoneMsg struct {
	device  string
	summary string
	err     error
}

// runBackup takes a config backup of one device in the background; the
// engine serializes against any other operation on the same device.
func (m *Model) runBackup(dev domain.Device) tea.Cmd {
	return func() tea.Msg {
		res, err := m.engine.BackupDevice(m.ctx, dev, false, domain.ReasonManual, 0)
		if err != nil {
			return backupDoneMsg{device: dev.Name, err: err}
		}
		return backupDoneMsg{device: dev.Name, summary: res.Summary()}
	}
}

func (m *Model) loadSnapshots(deviceID int64) tea.Cmd {
	return func() tea.Msg {
		snaps, err := m.store.ListSnapshots(m.ctx, deviceID, 200)
		if err != nil {
			return errMsg{err}
		}
		return snapsMsg(snaps)
	}
}

// loadDiff shows the change the snapshot at cursor introduced (diff against
// the next-older snapshot); for the oldest, the raw export is shown.
func (m *Model) loadDiff() tea.Cmd {
	sn := m.snaps[m.snCursor]
	var older *domain.ConfigSnapshot
	if m.snCursor+1 < len(m.snaps) {
		older = &m.snaps[m.snCursor+1]
	}
	return func() tea.Msg {
		if older == nil {
			rawZ, _, err := m.store.SnapshotBlobs(m.ctx, sn.ID)
			if err != nil {
				return errMsg{err}
			}
			raw, err := snapshot.Decompress(rawZ)
			if err != nil {
				return errMsg{err}
			}
			return textMsg{fmt.Sprintf("snapshot %d (baseline export)", sn.ID), raw}
		}
		_, oldZ, err := m.store.SnapshotBlobs(m.ctx, older.ID)
		if err != nil {
			return errMsg{err}
		}
		_, newZ, err := m.store.SnapshotBlobs(m.ctx, sn.ID)
		if err != nil {
			return errMsg{err}
		}
		oldC, err := snapshot.Decompress(oldZ)
		if err != nil {
			return errMsg{err}
		}
		newC, err := snapshot.Decompress(newZ)
		if err != nil {
			return errMsg{err}
		}
		var c snapshot.Canonicalizer
		diff := snapshot.Render(c.Diff(c.Canonicalize(oldC), c.Canonicalize(newC)))
		if diff == "" {
			diff = "(no differences)"
		}
		return textMsg{fmt.Sprintf("snapshot %d vs %d", older.ID, sn.ID), diff}
	}
}

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.text.Width = msg.Width
		m.text.Height = max(msg.Height-3, 1)
		return m, nil

	case devicesMsg:
		m.devices = msg
		if m.devCursor >= len(m.devices) {
			m.devCursor = 0
		}
		return m, nil
	case backupDoneMsg:
		m.busy = false
		if m.quitting {
			// The user quit mid-backup; the store must not be closed under a
			// still-running command, so the exit waited for this message.
			return m, tea.Quit
		}
		if msg.err != nil {
			m.setStatus(fmt.Sprintf("backup %s: %v", msg.device, msg.err), true)
			return m, nil
		}
		m.setStatus(fmt.Sprintf("backup %s: %s", msg.device, msg.summary), false)
		return m, m.loadDevices // facts were refreshed along the way
	case snapsMsg:
		m.snaps = msg
		m.snCursor = 0
		m.view = viewSnapshots
		return m, nil
	case textMsg:
		m.textTitle = msg.title
		m.text.SetContent(msg.body)
		m.text.GotoTop()
		m.view = viewText
		return m, nil
	case errMsg:
		m.setStatus(msg.err.Error(), true)
		return m, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			if m.view == viewDevices {
				m.cancel() // stop any in-flight work now, rather than waiting for Run to return
				if m.busy {
					// A backup command is still running against the store the
					// caller closes right after Run returns; the cancel above
					// aborts it quickly, and its done message performs the quit.
					m.quitting = true
					m.setStatus("finishing backup, then exiting…", false)
					return m, nil
				}
				return m, tea.Quit
			}
			m.back()
			return m, nil
		case "esc":
			m.back()
			return m, nil
		}
		switch m.view {
		case viewDevices:
			switch msg.String() {
			case "j", "down":
				if m.devCursor < len(m.devices)-1 {
					m.devCursor++
				}
			case "k", "up":
				if m.devCursor > 0 {
					m.devCursor--
				}
			case "enter":
				if len(m.devices) > 0 {
					return m, m.loadSnapshots(m.devices[m.devCursor].ID)
				}
			case "r":
				return m, m.loadDevices
			case "b":
				if m.engine != nil && len(m.devices) > 0 && !m.busy {
					dev := m.devices[m.devCursor]
					m.busy = true
					m.setStatus("backing up "+dev.Name+"…", false)
					return m, m.runBackup(dev)
				}
			}
		case viewSnapshots:
			switch msg.String() {
			case "j", "down":
				if m.snCursor < len(m.snaps)-1 {
					m.snCursor++
				}
			case "k", "up":
				if m.snCursor > 0 {
					m.snCursor--
				}
			case "enter":
				if len(m.snaps) > 0 {
					return m, m.loadDiff()
				}
			}
		case viewText:
			var cmd tea.Cmd
			m.text, cmd = m.text.Update(msg)
			return m, cmd
		}
	}
	return m, nil
}

func (m *Model) back() {
	switch m.view {
	case viewText:
		m.view = viewSnapshots
	case viewSnapshots:
		m.view = viewDevices
	}
	m.setStatus("", false)
}

// View implements tea.Model.
func (m *Model) View() string {
	var b strings.Builder
	switch m.view {
	case viewDevices:
		b.WriteString(titleStyle.Render("gonetik — devices") + "\n")
		for i, d := range m.devices {
			line := fmt.Sprintf(" %-20s %-21s %-12s %-8s %s",
				d.Name, fmt.Sprintf("%s:%d", d.Address, d.Port), d.Status, d.OSVersion, d.Board)
			if i == m.devCursor {
				line = selectedStyle.Render(line)
			} else if d.Status != domain.StatusUp {
				line = dimStyle.Render(line)
			}
			b.WriteString(line + "\n")
		}
		help := "\n enter: snapshots  r: refresh  q: quit"
		if m.engine != nil {
			help = "\n enter: snapshots  b: backup now  r: refresh  q: quit"
		}
		b.WriteString(dimStyle.Render(help))
	case viewSnapshots:
		dev := m.devices[m.devCursor]
		b.WriteString(titleStyle.Render("snapshots — "+dev.Name) + "\n")
		if len(m.snaps) == 0 {
			b.WriteString(dimStyle.Render(" no snapshots yet — run: gonetik backup run "+dev.Name) + "\n")
		}
		for i, s := range m.snaps {
			mark := "  "
			if s.Changed {
				mark = " *"
			}
			line := fmt.Sprintf("%s %-6d %s %s ros=%s (%s)",
				mark, s.ID, s.TakenAt.Local().Format("2006-01-02 15:04:05"),
				s.SHA256[:12], s.OSVersion, s.Reason)
			switch {
			case i == m.snCursor:
				line = selectedStyle.Render(line)
			case s.Changed:
				line = changedStyle.Render(line)
			}
			b.WriteString(line + "\n")
		}
		b.WriteString(dimStyle.Render("\n enter: diff vs previous  esc: back  q: back"))
	case viewText:
		b.WriteString(titleStyle.Render(m.textTitle) + "\n")
		b.WriteString(m.text.View() + "\n")
		b.WriteString(dimStyle.Render(" j/k/pgup/pgdn: scroll  esc: back"))
	}
	if m.status != "" {
		if m.statusErr {
			b.WriteString("\n" + errStyle.Render("error: "+m.status))
		} else {
			b.WriteString("\n" + changedStyle.Render(m.status))
		}
	}
	return b.String()
}
