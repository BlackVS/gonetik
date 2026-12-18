package webui

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

// snapOption is one dated snapshot entry in a diff picker.
type snapOption struct {
	ID    int64
	Label string
}

type diffData struct {
	Devices            []domain.Device
	OldID, NewID       int64
	OldDevID, NewDevID int64
	BackDeviceID       int64
	OldSnaps, NewSnaps []snapOption
	OldDev, NewDev     string
	Raw                bool // plain-text diff of the raw exports (syntax-aware off)
	Lines              []diffLine
	Identical          bool
	Err                string
	PickerNote         string
}

// snapOptionsData feeds the snap-options fragment (re-rendered when a diff
// picker's device select changes).
type snapOptionsData struct {
	Snaps    []snapOption
	Selected int64
}

// diffPage renders the cross-device / cross-time diff viewer: pick any two
// snapshots by device and date (same device for history, different devices
// for drift). ?old=&new= stays the canonical URL form, so history-diff links
// from the device page keep working. syntax=0 switches from the structural,
// order-aware diff to a plain unified diff of the raw exports.
func (u *ui) diffPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// A checkbox omits its value when cleared. The form marker distinguishes
	// that from old links, where an absent syntax parameter means structural.
	if q.Has("syntax_form") || len(q["syntax"]) > 1 {
		mode := q.Get("syntax")
		if mode != "1" {
			mode = "0"
		}
		q.Del("syntax_form")
		q.Set("syntax", mode)
		http.Redirect(w, r, "/ui/diff?"+q.Encode(), http.StatusSeeOther)
		return
	}
	d := diffData{Raw: r.URL.Query().Get("syntax") == "0"}
	d.Devices, _ = u.Store.ListDevices(r.Context())
	oldID, _ := strconv.ParseInt(r.URL.Query().Get("old"), 10, 64)
	newID, _ := strconv.ParseInt(r.URL.Query().Get("new"), 10, 64)
	d.OldID, d.NewID = oldID, newID

	// Seed the pickers: device of the chosen snapshot, else the first device.
	if oldID > 0 {
		if meta, err := u.Store.GetSnapshotMeta(r.Context(), oldID); err == nil {
			d.OldDevID = meta.DeviceID
		}
	}
	if newID > 0 {
		if meta, err := u.Store.GetSnapshotMeta(r.Context(), newID); err == nil {
			d.NewDevID = meta.DeviceID
		}
	}
	if d.OldDevID > 0 && d.OldDevID == d.NewDevID {
		d.BackDeviceID = d.OldDevID
	}
	if oldID == 0 {
		d.OldDevID, _ = strconv.ParseInt(r.URL.Query().Get("first_device"), 10, 64)
	}
	if newID == 0 {
		d.NewDevID, _ = strconv.ParseInt(r.URL.Query().Get("second_device"), 10, 64)
	}
	if d.OldDevID == 0 && len(d.Devices) > 0 {
		d.OldDevID = d.Devices[0].ID
	}
	if d.NewDevID == 0 {
		d.NewDevID = d.OldDevID
	}
	// Explicit snapshot links keep their identities. Only an intentional router
	// selection resets snapshots; changing the second router leaves the left
	// selection alone. This also supports the plain-form fallback buttons.
	pick := r.URL.Query().Get("pick")
	if pick == "first" {
		d.OldDevID, _ = strconv.ParseInt(r.URL.Query().Get("first_device"), 10, 64)
		d.NewDevID = d.OldDevID
		d.OldID, d.NewID = 0, 0
	} else if pick == "second" {
		d.NewDevID, _ = strconv.ParseInt(r.URL.Query().Get("second_device"), 10, 64)
		d.NewID = 0
	}
	d.OldSnaps = u.snapOptions(r, d.OldDevID)
	d.NewSnaps = d.OldSnaps
	if d.NewDevID != d.OldDevID {
		d.NewSnaps = u.snapOptions(r, d.NewDevID)
	}
	if pick == "first" || (!r.URL.Query().Has("old") && !r.URL.Query().Has("new")) {
		if len(d.NewSnaps) > 0 {
			d.NewID = d.NewSnaps[0].ID
		}
		if d.OldDevID == d.NewDevID && d.NewID > 0 {
			d.OldID, _ = u.Store.PreviousSnapshotID(r.Context(), d.NewID)
		} else if d.OldDevID != d.NewDevID && len(d.OldSnaps) > 0 {
			d.OldID = d.OldSnaps[0].ID
		}
	} else if pick == "second" {
		if len(d.NewSnaps) > 0 {
			d.NewID = d.NewSnaps[0].ID
		}
		if d.OldDevID == d.NewDevID && len(d.OldSnaps) == 1 && d.OldID == d.NewID {
			d.OldID = 0
		}
		if d.OldID == 0 && d.OldDevID != d.NewDevID && len(d.OldSnaps) > 0 {
			d.OldID = d.OldSnaps[0].ID
		}
	}
	// An explicit link can name a retained snapshot older than the latest 50.
	// Keep that choice in the form rather than silently selecting another one.
	d.OldSnaps = u.includeDiffSelection(r, d.OldSnaps, d.OldID)
	d.NewSnaps = u.includeDiffSelection(r, d.NewSnaps, d.NewID)
	if len(d.OldSnaps) == 0 || len(d.NewSnaps) == 0 {
		d.PickerNote = "A selected router has no configuration snapshots. Create a config backup or select another router."
	} else if d.OldID == 0 || d.NewID == 0 {
		d.PickerNote = "Two snapshots of the same export type are needed for automatic comparison. Choose snapshots manually or wait for another capture of that type."
	}
	if pick == "first" || pick == "second" {
		d.BackDeviceID = 0
	} else if oldID > 0 && newID > 0 {
		u.computeDiff(r, &d, oldID, newID)
	}

	u.render(w, r, "diff", u.newPage(r, "Diff", d))
}

func (u *ui) computeDiff(r *http.Request, d *diffData, oldID, newID int64) {
	oldT, oldDev, err := u.snapshotText(r, oldID, d.Raw)
	if err != nil {
		d.Err = err.Error()
		return
	}
	newT, newDev, err := u.snapshotText(r, newID, d.Raw)
	if err != nil {
		d.Err = err.Error()
		return
	}
	d.OldDev, d.NewDev = oldDev, newDev
	if d.Raw {
		// CRLF and LF render identically in the config viewer. Compare the same
		// visible text without rewriting either stored export.
		oldT = strings.ReplaceAll(oldT, "\r\n", "\n")
		newT = strings.ReplaceAll(newT, "\r\n", "\n")
		if uni := snapshot.UnifiedDiff("old", "new", oldT, newT); uni == "" {
			d.Identical = true
		} else {
			d.Lines = classifyUnified(uni, nil)
			highlightDiffFragments(d.Lines)
		}
		return
	}
	var c snapshot.Canonicalizer
	diffs := c.Diff(c.Canonicalize(oldT), c.Canonicalize(newT))
	if len(diffs) == 0 {
		d.Identical = true
		return
	}
	d.Lines = diffLines(diffs)
	highlightDiffFragments(d.Lines)
}

// diffSnapOptions re-renders one picker's snapshot options when its device
// select changes.
func (u *ui) diffSnapOptions(w http.ResponseWriter, r *http.Request) {
	devID, _ := strconv.ParseInt(r.URL.Query().Get("device"), 10, 64)
	u.renderPageBlock(w, "diff", "snap-options",
		u.newPage(r, "", snapOptionsData{Snaps: u.snapOptions(r, devID)}))
}

func snapshotOption(s domain.ConfigSnapshot) snapOption {
	mode := "Plain"
	if s.Sensitive {
		mode = "Sensitive"
	}
	label := fmt.Sprintf("#%d · %s · %s", s.ID, mode, s.TakenAt.Local().Format("2006-01-02 15:04"))
	if s.Reason != "" {
		label += " · " + string(s.Reason)
	}
	return snapOption{ID: s.ID, Label: label}
}

func (u *ui) snapOptions(r *http.Request, deviceID int64) []snapOption {
	if deviceID == 0 {
		return nil
	}
	snaps, _ := u.Store.ListSnapshots(r.Context(), deviceID, 50)
	out := make([]snapOption, 0, len(snaps))
	for _, s := range snaps {
		out = append(out, snapshotOption(s))
	}
	return out
}

func (u *ui) includeDiffSelection(r *http.Request, options []snapOption, id int64) []snapOption {
	if id <= 0 {
		return options
	}
	for _, option := range options {
		if option.ID == id {
			return options
		}
	}
	if meta, err := u.Store.GetSnapshotMeta(r.Context(), id); err == nil {
		options = append(options, snapshotOption(meta))
	}
	return options
}

// snapshotText loads one snapshot body: the canonical form for structural
// diffs, or the raw export for plain-text diffs.
func (u *ui) snapshotText(r *http.Request, snapID int64, raw bool) (text, deviceName string, err error) {
	meta, err := u.Store.GetSnapshotMeta(r.Context(), snapID)
	if err != nil {
		return "", "", err
	}
	// Same admin gate as the snapshot page: a diff of a show-sensitive
	// snapshot reproduces its secrets line by line.
	if meta.Sensitive && !session(r).IsAdmin() {
		return "", "", fmt.Errorf("snapshot %d was captured with show-sensitive and contains cleartext secrets; diffing it requires the admin scope", snapID)
	}
	dev, err := u.Store.GetDevice(r.Context(), meta.DeviceID)
	if err != nil {
		return "", "", err
	}
	rawZ, canonZ, err := u.Store.SnapshotBlobs(r.Context(), snapID)
	if err != nil {
		return "", "", err
	}
	blob := canonZ
	if raw {
		blob = rawZ
	}
	text, err = snapshot.Decompress(blob)
	return text, dev.Name, err
}
