package webui

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/BlackVS/gonetik/internal/retention"
	"github.com/go-chi/chi/v5"
)

func (u *ui) snapshotDelete(w http.ResponseWriter, r *http.Request) {
	u.backupManage(w, r, retention.Text, false)
}
func (u *ui) binaryBackupDelete(w http.ResponseWriter, r *http.Request) {
	u.backupManage(w, r, retention.Binary, false)
}

func (u *ui) snapshotProtection(w http.ResponseWriter, r *http.Request) {
	u.backupManage(w, r, retention.Text, true)
}

func (u *ui) binaryBackupProtection(w http.ResponseWriter, r *http.Request) {
	u.backupManage(w, r, retention.Binary, true)
}

func (u *ui) backupManage(w http.ResponseWriter, r *http.Request, kind retention.Kind, protection bool) {
	if !u.needAdmin(w, r) || !u.needEngine(w, r) {
		return
	}
	deviceID, err := pathID(r)
	if err != nil {
		u.fail(w, r, http.StatusBadRequest, "invalid device id")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "backup"), 10, 64)
	if err != nil || id <= 0 {
		u.fail(w, r, http.StatusBadRequest, "invalid backup id")
		return
	}
	device, err := u.Store.GetDevice(r.Context(), deviceID)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "device not found")
		return
	}
	meta, err := u.Store.BackupForDeletion(r.Context(), deviceID, id, kind)
	if err != nil {
		u.fail(w, r, http.StatusNotFound, "backup not found for this device")
		return
	}
	taken, err := time.Parse(time.RFC3339, meta.TakenAt)
	if err != nil {
		u.fail(w, r, http.StatusConflict, "backup capture time is invalid")
		return
	}
	label := "config backup"
	back := fmt.Sprintf("/ui/devices/%d", deviceID)
	if kind == retention.Binary {
		label = "binary backup"
		back += "?tab=binary"
	}
	if r.FormValue("intent") == "" {
		_ = r.ParseForm()
		r.PostForm.Set("backup_identity", meta.Identity)
		r.PostForm.Set("protected", strconv.FormatBool(!meta.Protected))
	}
	if protection {
		action, intentKind, detail := "Protect", "backup-protect", "Automatic retention will keep this backup outside its counts and calendar buckets. Remove protection before deleting it."
		if meta.Protected {
			action, intentKind, detail = "Unprotect", "backup-unprotect", "This backup will become eligible for automatic retention and manual deletion. The next retention run may remove it."
		}
		values, ok := u.confirmed(w, r, intentKind, fmt.Sprintf("%s %s #%d from %q (%s), captured %s?", action, label, id, device.Name, device.Address, taken.UTC().Format("2006-01-02 15:04:05 UTC")), detail)
		if !ok {
			return
		}
		if err := u.Store.SetBackupProtection(r.Context(), deviceID, id, kind, values.Get("backup_identity"), values.Get("protected") == "true", session(r).Actor); err != nil {
			u.fail(w, r, http.StatusConflict, err.Error())
			return
		}
		u.flashRedirect(w, r, back, fmt.Sprintf("Protection updated for %s #%d.", label, id))
		return
	}
	if meta.Protected {
		u.fail(w, r, http.StatusConflict, "Remove protection before deleting this backup.")
		return
	}
	phrase := fmt.Sprintf("delete %d", id)
	values, ok := u.confirmedTyping(w, r, "backup-delete", fmt.Sprintf("Permanently delete %s #%d from %q (%s), captured %s?", label, id, device.Name, device.Address, taken.UTC().Format("2006-01-02 15:04:05 UTC")), "This removes the stored recovery point and its contents. This action is irreversible. Backups referenced by change plans are protected.", phrase)
	if !ok {
		return
	}
	pending, err := u.Engine.DeleteBackup(r.Context(), deviceID, id, kind, values.Get("backup_identity"), session(r).Actor)
	if err != nil {
		u.fail(w, r, http.StatusConflict, err.Error())
		return
	}
	message := fmt.Sprintf("%s #%d deleted.", label, id)
	if pending {
		message += " Encrypted file cleanup is queued for retry."
	}
	u.flashRedirect(w, r, back, message)
}
