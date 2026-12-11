package webui

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/BlackVS/gonetik/internal/store/sqlite"
	"github.com/go-chi/chi/v5"
)

func (u *ui) recoveryAssociation(w http.ResponseWriter, r *http.Request) {
	storage, ok := u.recoveryStorage(w, r)
	if !ok {
		return
	}
	id, deviceID := chi.URLParam(r, "operation"), chi.URLParam(r, "device")
	collection, err := storage.Collection(r.Context(), id)
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	d := recoveryPageData{Mode: "association", Collection: collection}
	for _, device := range collection.Catalog.Devices {
		if device.ID == deviceID {
			d.Device = device
			break
		}
	}
	if d.Device.ID == "" {
		u.recoveryFail(w, r, sqlite.ErrRecoveryNotFound)
		return
	}
	for _, link := range collection.Links {
		if link.RecoveryDeviceID == deviceID {
			d.Link = link
			break
		}
	}
	if r.Method == http.MethodPost {
		summary := "Change the explicit recovery-device association?"
		if r.FormValue("intent") == "" {
			if err = r.ParseForm(); err != nil {
				u.fail(w, r, 400, "Invalid association form.")
				return
			}
			revision, _ := strconv.ParseInt(r.FormValue("revision"), 10, 64)
			if revision != collection.Operation.Revision {
				u.recoveryFail(w, r, sqlite.ErrRecoveryConflict)
				return
			}
			targetID, parseErr := strconv.ParseInt(r.FormValue("target"), 10, 64)
			if parseErr != nil || targetID < 0 {
				u.fail(w, r, 400, "Choose an existing target device.")
				return
			}
			instance := ""
			summary = fmt.Sprintf("Remove the live-device association for recovered device %q (%s)?", d.Device.Name, d.Device.Address)
			if targetID > 0 {
				target, e := u.Store.GetDevice(r.Context(), targetID)
				if e != nil {
					u.recoveryFail(w, r, sqlite.ErrRecoveryConflict)
					return
				}
				instance = target.InstanceID
				if instance != d.Device.InstanceID && r.FormValue("acknowledge") != "yes" {
					u.fail(w, r, 400, "Acknowledge the different persistent device identity before linking.")
					return
				}
				summary = fmt.Sprintf("Link recovered %q (%s, original ID %d) to live %q (%s, ID %d)?", d.Device.Name, d.Device.Address, d.Device.OriginalID, target.Name, target.Address, target.ID)
			}
			// Bind the confirmation to the server-observed target incarnation.
			r.PostForm.Set("target_instance", instance)
			r.Form.Set("target_instance", instance)
		}
		form, confirmed := u.confirmed(w, r, "recovery-associate", summary, "This changes only the explicit association. Original provenance is retained. Router enrollment and configuration restoration require separate operator actions.")
		if !confirmed {
			return
		}
		revision, _ := strconv.ParseInt(form.Get("revision"), 10, 64)
		targetID, parseErr := strconv.ParseInt(form.Get("target"), 10, 64)
		if parseErr != nil {
			u.fail(w, r, 400, "Invalid association target.")
			return
		}
		association := sqlite.RecoveryAssociation{DeviceID: targetID, InstanceID: form.Get("target_instance"), MismatchAcknowledged: targetID > 0 && form.Get("acknowledge") == "yes"}
		if err = storage.Associate(r.Context(), id, revision, deviceID, association); err != nil {
			u.recoveryFail(w, r, err)
			return
		}
		u.audit(r, "recovery.associate", targetID, "operation="+id+" recovery_device="+deviceID)
		u.flashRedirect(w, r, r.URL.Path+"?"+recoveryContextQuery(r).Encode(), "Recovery association updated.")
		return
	}
	q := recoveryContextQuery(r)
	d.ListPage, d.CollectionPage = recoveryPageNumber(q.Get("list_page")), recoveryPageNumber(q.Get("collection_page"))
	d.Back = recoveryLocation(id, d.CollectionPage, d.ListPage) + "&tab=devices"
	d.Search = q.Get("q")
	if len(d.Search) > 256 {
		u.fail(w, r, 400, "Search is limited to 256 bytes.")
		return
	}
	page := recoveryPageNumber(q.Get("page"))
	var total int
	d.Targets, total, err = u.Store.RecoveryTargets(r.Context(), d.Search, 25, (page-1)*25)
	if err != nil {
		u.recoveryFail(w, r, err)
		return
	}
	d.Pager = newPagerAt(r.URL.Path, q, page, 25, total)
	u.render(w, r, "recovery", u.newPage(r, "Recovery device association", d))
}
