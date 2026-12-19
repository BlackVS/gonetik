package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BlackVS/gonetik/internal/domain"
	"github.com/BlackVS/gonetik/internal/selfupdate"
)

const communityUpgradeRepository = "https://github.com/BlackVS/gonetik"

func publicCommunitySource(s selfupdate.Status) bool {
	return s.Kind == "github" && strings.EqualFold(strings.TrimSuffix(s.URL, "/"), communityUpgradeRepository) && !s.HasToken
}

func webSourceReady(s selfupdate.Status) bool {
	return s.Configured && !s.Busy && (binaryEdition() == "Community" || !publicCommunitySource(s))
}

func webPreviewAllowed(s selfupdate.Status) bool {
	if !webSourceReady(s) || s.Preview == nil {
		return false
	}
	c := s.Preview.Candidate
	installed := strings.ToLower(binaryEdition())
	return (c.Release.Edition == "" || c.Release.Edition == installed) && (c.Transition == nil || c.Transition.To == installed)
}

type upgradePageData struct {
	Ready       bool
	NeedsCustom bool
	Source      string
	Notes       []noteBlock
	Status      selfupdate.Status
	Unavailable string
	Watch       bool
	Version     string
}

func (u *ui) upgradeData(r *http.Request) upgradePageData {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	status, err := u.UpgradeCall(ctx, http.MethodGet, "/status", nil)
	source := "custom"
	if binaryEdition() == "Community" && (status.URL == "" || publicCommunitySource(status)) {
		source = "community"
	}
	needsCustom := binaryEdition() != "Community" && publicCommunitySource(status)
	if status.Error == "update download returned HTTP 404 for gonetik-release.json" {
		status.Error = "The release manifest was not found (HTTP 404). Check the source address, package availability for this edition and repository read access."
	}
	if status.Preview != nil && !webPreviewAllowed(status) {
		if webSourceReady(status) {
			status.Error = "This package is for a different edition. Choose a release source for the installed edition."
		}
		status.Preview = nil
	}
	data := upgradePageData{Status: status, Version: u.Version, Watch: status.Busy, Source: source, Ready: err == nil && webSourceReady(status), NeedsCustom: needsCustom}
	if err != nil {
		data.Unavailable = err.Error()
		data.Watch = r.URL.Query().Get("watch") == "1"
	}
	if preview := status.Preview; err == nil && preview != nil {
		data.Notes = releaseNotes(preview.Candidate.Release.Notes)
	}
	return data
}

func (u *ui) upgradeStatus(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	data := adminData{Tab: "instance", Instance: instanceData{Upgrade: u.upgradeData(r)}}
	u.renderPageBlock(w, "admin", "instance-upgrade-status", u.newPage(r, "Gonetik upgrade", data))
}

func (u *ui) upgradeSourceSave(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	revision, err := strconv.ParseInt(r.FormValue("revision"), 10, 64)
	if err != nil || revision < 0 {
		u.fail(w, r, 400, "Invalid settings revision; reload this page.")
		return
	}
	settings := selfupdate.Settings{Kind: r.FormValue("kind"), URL: r.FormValue("repository"), Token: r.FormValue("token"), ClearToken: r.FormValue("clear_token") == "1", Revision: revision}
	switch r.FormValue("source") {
	case "community":
		if binaryEdition() != "Community" {
			u.fail(w, r, 400, "Choose a custom source for the installed edition.")
			return
		}
		// A preset must never reuse or forward a custom source's credential.
		settings = selfupdate.Settings{Kind: "github", URL: communityUpgradeRepository, ClearToken: true, Revision: revision}
	case "custom", "": // Retain submissions from pages opened before this UI upgrade.
	case "subscription":
		u.fail(w, r, 400, "Subscription distribution is not available yet. Use a supplied signed offline bundle or an administrator-configured custom source.")
		return
	default:
		u.fail(w, r, 400, "Unknown update source; reload this page.")
		return
	}
	if _, err = u.UpgradeCall(r.Context(), http.MethodPost, "/source", settings); err != nil {
		u.fail(w, r, 400, err.Error())
		return
	}
	u.flashRedirect(w, r, "/ui/admin?tab=instance", "Upgrade source saved. Check for a signed release before upgrading.")
}

func (u *ui) upgradeCheck(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	revision, err := strconv.ParseInt(r.FormValue("revision"), 10, 64)
	status, readErr := u.UpgradeCall(r.Context(), http.MethodGet, "/status", nil)
	if err != nil || readErr != nil || revision != status.Revision {
		u.fail(w, r, 409, "Updater settings changed or are unavailable; reload before checking.")
		return
	}
	if !webSourceReady(status) {
		u.fail(w, r, 409, "Check the updater status and save a compatible source before checking for upgrades.")
		return
	}
	for _, field := range []string{"target", "edition", "convert_home"} {
		for _, value := range r.Form[field] {
			if value != "" {
				u.fail(w, r, 400, "Web upgrades keep the installed edition. Reload the page to check the latest release. Use the CLI for a specific version.")
				return
			}
		}
	}
	if _, err = u.UpgradeCall(r.Context(), http.MethodPost, "/check", map[string]any{"target": "", "edition": "", "convert_home": false}); err != nil {
		u.fail(w, r, 400, err.Error())
		return
	}
	u.flashRedirect(w, r, "/ui/admin?tab=instance", "Checking the update source and verifying the release. The service is unchanged.")
}

func (u *ui) upgradeApply(w http.ResponseWriter, r *http.Request) {
	if !u.needAdmin(w, r) {
		return
	}
	status, err := u.UpgradeCall(r.Context(), http.MethodGet, "/status", nil)
	if err != nil || !webPreviewAllowed(status) {
		u.fail(w, r, 409, "No verified upgrade is ready. Check for updates again.")
		return
	}
	preview := status.Preview
	title := "Upgrade this Gonetik service from " + preview.Installed + " to " + preview.Candidate.Release.Version + "?"
	detailText := "This pauses the web UI and jobs, creates a complete private rollback backup, replaces the service binary, restarts it and verifies HTTPS. Keep this page open; it will reconnect. The backup remains on the host."
	if transition := preview.Candidate.Transition; transition != nil {
		title = fmt.Sprintf("Upgrade Gonetik %s %s to %s %s?", transition.From, preview.Installed, transition.To, preview.Candidate.Release.Version)
		if transition.From == "pro" && transition.To == "home" {
			detailText += fmt.Sprintf(" Home conversion suspends %d Pro schedules, %d storage checks, %d pending webhook deliveries and %d pending storage alerts. History and secrets remain. Returning to Pro requires explicit re-enabling; suspended deliveries are not replayed.", len(transition.SuspendedSchedules), transition.StorageMonitors, transition.PendingWebhook, transition.PendingStorage)
		}
	}
	values, ok := u.confirmed(w, r, "instance-upgrade", title, detailText)
	if !ok {
		return
	}
	if values.Get("preview") != preview.ID {
		u.fail(w, r, 409, "The verified release changed. Check and confirm again.")
		return
	}
	detail, _ := json.Marshal(map[string]string{"from": preview.Installed, "to": preview.Candidate.Release.Version, "sha256": preview.Candidate.Artifact.SHA256})
	if err = u.Store.AppendAudit(r.Context(), domain.AuditEntry{Actor: session(r).Actor, Action: "instance.upgrade.requested", Detail: string(detail), Mutating: true}); err != nil {
		u.fail(w, r, 500, "Could not record the upgrade request; nothing was started.")
		return
	}
	if _, err = u.UpgradeCall(r.Context(), http.MethodPost, "/apply", map[string]string{"id": preview.ID}); err != nil {
		u.fail(w, r, 409, err.Error())
		return
	}
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Retarget", "#instance-upgrade-status")
		w.Header().Set("HX-Reswap", "outerHTML")
		u.upgradeStatus(w, r)
		return
	}
	u.flashRedirect(w, r, "/ui/admin?tab=instance", "Upgrade requested. Follow the status below; success is reported only after the service checks pass.")
}

// Keep all publisher text in html/template text contexts. Only the small
// subset used by our release manifests (at most 16 KiB) has formatting.
type noteSpan struct{ Kind, Text string }
type noteBlock struct {
	Kind  string
	Lines [][]noteSpan
}

var noteMarkup = regexp.MustCompile("`[^`\\n]+`|\\*\\*[^*\\n]+\\*\\*")

func noteSpans(line string) []noteSpan {
	var spans []noteSpan
	start := 0
	for _, pair := range noteMarkup.FindAllStringIndex(line, -1) {
		if pair[0] > start {
			spans = append(spans, noteSpan{"", line[start:pair[0]]})
		}
		item := line[pair[0]:pair[1]]
		if item[0] == '`' {
			spans = append(spans, noteSpan{"code", item[1 : len(item)-1]})
		} else {
			spans = append(spans, noteSpan{"strong", item[2 : len(item)-2]})
		}
		start = pair[1]
	}
	if start < len(line) {
		spans = append(spans, noteSpan{"", line[start:]})
	}
	return spans
}

func releaseNotes(text string) []noteBlock {
	var blocks []noteBlock
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		kind := "paragraph"
		switch {
		case strings.HasPrefix(line, "## "):
			kind, line = "title", line[3:]
		case strings.HasPrefix(line, "### "):
			kind, line = "section", line[4:]
		case strings.HasPrefix(line, "- "):
			kind, line = "list", line[2:]
			start := i
			for i+1 < len(lines) && strings.HasPrefix(lines[i+1], "  ") && strings.TrimSpace(lines[i+1]) != "" {
				i++
			}
			if i > start {
				line += " " + strings.Join(lines[start+1:i+1], " ")
			}
		}
		if kind != "list" || len(blocks) == 0 || blocks[len(blocks)-1].Kind != "list" {
			blocks = append(blocks, noteBlock{Kind: kind})
		}
		b := &blocks[len(blocks)-1]
		b.Lines = append(b.Lines, noteSpans(strings.ReplaceAll(line, "\r", "")))
	}
	return blocks
}
