package webui

import (
	"net/http"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/snapshot"
)

// snapshotView backs the single-snapshot page: the stored config itself, which
// the CLI (`snapshot export`) and the REST API could always hand over but the
// UI could only diff. Reading what was actually on the device is the whole
// point of keeping the snapshots.
type snapshotView struct {
	Snap   domain.ConfigSnapshot
	Device domain.Device
	Text   string
	// Canonical reports which form is on screen: the raw /export as the device
	// printed it, or the order-normalized form change detection compares. They
	// differ, and an operator reading a config to decide something needs to
	// know which one they are looking at.
	Canonical bool
	PrevID    int64 // 0 when this is the device's first snapshot
}

func (u *ui) snapshotPage(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	meta, err := u.Store.GetSnapshotMeta(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "snapshot not found")
		return
	}
	// A show-sensitive snapshot holds cleartext secrets: its body follows the
	// audit log's rule (admin only), matching the REST API and the MCP
	// server's refusal — a session minted from a read-scope token must not
	// read here what the other surfaces withhold from it.
	if meta.Sensitive && !session(r).IsAdmin() {
		u.fail(w, r, http.StatusForbidden, "this snapshot was captured with show-sensitive and contains cleartext secrets; reading it requires the admin scope")
		return
	}
	rawZ, canonZ, err := u.Store.SnapshotBlobs(r.Context(), id)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "storage error")
		return
	}

	canonical := r.URL.Query().Get("form") == "canonical"
	blob := rawZ
	if canonical {
		blob = canonZ
	}
	text, err := snapshot.Decompress(blob)
	if err != nil {
		u.fail(w, r, http.StatusInternalServerError, "could not decompress the snapshot")
		return
	}

	dev, _ := u.Store.GetDevice(r.Context(), meta.DeviceID)
	view := snapshotView{Snap: meta, Device: dev, Text: text, Canonical: canonical}

	// The previous snapshot, for a one-click "what changed since then".
	if snaps, err := u.Store.ListSnapshots(r.Context(), meta.DeviceID, 200); err == nil {
		view.PrevID = prevSnapMap(snaps)[meta.ID]
	}
	u.render(w, r, "snapshot", u.newPage(r, dev.Name+" · snapshot", view))
}
