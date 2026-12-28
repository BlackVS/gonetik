/* gonetik web UI enhancements — small vanilla helpers over htmx (see
   VENDOR.md). Everything here is progressive enhancement: pages stay fully
   usable with scripting disabled.

   ┌──────────────────────────────────────────────────────────────────────────┐
   │ `go test ./...` CANNOT SEE ANY OF THIS.                                   │
   │ It asserts the headers and HTML the server sends; it cannot assert what   │
   │ htmx and the DOM then *do* with them. Every behavior below has shipped    │
   │ broken at least once *while the Go suite was green*, and each fails       │
   │ silently — the symptom is "the button did nothing", with no exception     │
   │ and no log line.                                                          │
   │                                                                            │
   │ So they are covered by browser tests instead. Run them if you touch this  │
   │ file — CI does:                                                           │
   │                                                                            │
   │     go test -tags browser ./internal/webui/ ./internal/api/   (needs      │
   │                                                               Chrome)     │
   │                                                                            │
   │  • htmx:beforeSwap — htmx discards 4xx/5xx bodies by default, so without  │
   │    it EVERY error in the app renders nothing and the button looks dead.   │
   │  • revealFlash — the banner then rendered off-screen, which to the user   │
   │    is indistinguishable from the dead button above.                       │
   │  • setPending — a rejected passkey re-mints the one-shot login handle;    │
   │    without adopting it, one mis-tap ends the login. Covered in            │
   │    internal/api/browser_test.go, which drives a CDP virtual               │
   │    authenticator against the real WebAuthn backend (the webui tests stub  │
   │    the ceremonies, so they cannot see this).                              │
   └──────────────────────────────────────────────────────────────────────────┘ */
(function () {
	"use strict";
	// Disabling a select blurs it before htmx can remember focus for the swap.
	document.addEventListener("htmx:beforeRequest", function (event) {
		var el = event.detail.elt;
		if (el && el.matches(".diff-device") && document.activeElement === el) {
			event.detail.requestConfig.diffFocusID = el.id;
		}
	});
	document.addEventListener("htmx:afterRequest", function (event) {
		var config = event.detail.requestConfig;
		var el = config && config.diffFocusID && document.getElementById(config.diffFocusID);
		if (el && document.activeElement === document.body) el.focus({preventScroll: true});
	});
	// Keep disclosure state across metadata-only coverage refreshes. State is
	// scoped to this page; it contains only device IDs, never backup contents.
	var openCoverage = new Set();
	document.addEventListener("htmx:beforeSwap", function (event) {
		if (!event.detail.target || event.detail.target.id !== "backup-coverage") return;
		event.detail.target.querySelectorAll("details[data-coverage-details]").forEach(function (el) {
			if (el.open) openCoverage.add(el.dataset.coverageDetails); else openCoverage.delete(el.dataset.coverageDetails);
		});
	});
	document.addEventListener("toggle", function (event) {
		var el = event.target;
		if (!el.matches || !el.matches("details[data-coverage-details]") || !el.isConnected) return;
		var id = el.dataset.coverageDetails;
		if (el.open) {
			openCoverage.add(id);
			if (el.contains(document.activeElement)) el.scrollIntoView({block: "nearest", inline: "nearest"});
		} else openCoverage.delete(id);
	}, true);
	document.addEventListener("htmx:afterSwap", function () {
		document.querySelectorAll("details[data-coverage-details]").forEach(function (el) {
			el.open = openCoverage.has(el.dataset.coverageDetails);
		});
	});

	// Attach swapped form handlers in the same event-loop turn as insertion.
	// Otherwise a fast click on a visible form during the default 20 ms settle
	// delay can submit natively and navigate to a fragment-only response.
	htmx.config.defaultSettleDelay = 0;

	function updateNewJobExportMode() {
		var form = document.querySelector('#new-job form');
		if (!form) return;
		var configuration = form.elements.kind.value === 'config_backup';
		form.querySelector('#new-job-export-mode').hidden = !configuration;
		form.elements.sensitive.disabled = !configuration;
	}
	["DOMContentLoaded", "htmx:afterSwap", "change"].forEach(function (name) {
		document.addEventListener(name, updateNewJobExportMode);
	});

	function updateProviderFields() {
		var form = document.querySelector("#doh-provider form");
		if (!form) return;
		form.querySelectorAll("[data-provider-option]").forEach(function (group) {
			var active = group.dataset.providerOption === form.elements.provider.value;
			var input = group.querySelector("input");
			group.hidden = !active;
			input.disabled = !active;
			input.required = active;
		});
	}
	["DOMContentLoaded", "htmx:afterSwap", "change"].forEach(function (name) {
		document.addEventListener(name, updateProviderFields);
	});
	window.addEventListener("pageshow", updateProviderFields);

	// Native validation runs before submit. Reveal the control synchronously
	// so the browser can focus it and display its own validation message.
	document.addEventListener("invalid", function (event) {
		if (event.target.matches("#upgrade-custom-source input[name=repository]")) {
			event.target.closest("details").open = true;
		}
	}, true);

	var upgradeBaseline = new WeakMap();
	function updateUpgradeControls() {
		var form = document.getElementById("upgrade-settings");
		if (!form) return;
		var custom = form.elements.source.value === "custom";
		var details = document.getElementById("upgrade-custom-source");
		if (custom && details.hidden) details.open = true;
		details.hidden = !custom;
		form.querySelectorAll("#upgrade-custom-source input, #upgrade-custom-source select").forEach(function (field) {
			field.disabled = !custom;
		});
		form.elements.repository.required = custom;
		var state = JSON.stringify(Array.from(new FormData(form).entries()));
		if (!upgradeBaseline.has(form)) upgradeBaseline.set(form, state);
		var dirty = state !== upgradeBaseline.get(form);
		var status = document.getElementById("instance-upgrade-status");
		var busy = !status || status.dataset.busy === "true";
		document.getElementById("upgrade-source-save").disabled = (!dirty && form.dataset.configured === "true") || busy;
		document.getElementById("upgrade-unsaved").hidden = !dirty;
		document.querySelectorAll(".upgrade-saved-action button").forEach(function (button) {
			button.disabled = busy || dirty || button.dataset.savedEnabled !== "true";
		});
	}
	["DOMContentLoaded", "htmx:afterSwap", "input", "change"].forEach(function (name) {
		document.addEventListener(name, updateUpgradeControls);
	});
	var upgradeReconnectTimer;
	document.addEventListener("htmx:beforeRequest", function (event) {
		var form = event.target.closest("form");
		if (!form || form.getAttribute("action") !== "/ui/admin/upgrade/apply" || !form.elements.intent) return;
		clearInterval(upgradeReconnectTimer);
		upgradeReconnectTimer = setInterval(function () {
			var status = document.getElementById("instance-upgrade-status");
			if (!status) { clearInterval(upgradeReconnectTimer); return; }
			htmx.ajax("GET", "/ui/admin/upgrade/status?watch=1", {target:status, swap:"outerHTML"});
		}, 5000);
	});
	document.addEventListener("htmx:afterSwap", function () {
		var status = document.getElementById("instance-upgrade-status");
		if (status && (status.hasAttribute("hx-trigger") || ["completed", "upgrade_failed", "recovery_required", "failed_before_replace"].includes(status.dataset.upgradePhase))) clearInterval(upgradeReconnectTimer);
	});
	document.addEventListener("htmx:afterRequest", function (event) {
		var form = event.target.closest("form");
		if (form && form.getAttribute("action") === "/ui/admin/upgrade/apply" && event.detail.xhr.status >= 400) clearInterval(upgradeReconnectTimer);
	});

	document.addEventListener("click", async function (event) {
		var button = event.target.closest("[data-copy-script]");
		if (!button) return;
		var source = document.getElementById(button.dataset.copyScript);
		var status = document.getElementById(button.dataset.copyStatus || "setup-copy-status");
		if (!source || !status) return;
		var label = button.dataset.copyLabel || "Script";
		try {
			await navigator.clipboard.writeText(typeof source.value === "string" ? source.value : source.textContent);
			status.textContent = label + " copied.";
		} catch (err) {
			source.focus();
			if (typeof source.select === "function") {
				source.select();
			} else {
				var range = document.createRange();
				range.selectNodeContents(source);
				var selection = window.getSelection();
				selection.removeAllRanges();
				selection.addRange(range);
			}
			status.textContent = "Clipboard access is unavailable. The " + label.toLowerCase() + " is selected; copy it manually.";
		}
	});

	// One-shot messages must not survive a reload. ?flash= is already one-shot
	// (the server redeems the token and will not honor it twice), but the login
	// page's ?reason= is a plain whitelisted key — so refreshing the login page
	// replayed "your session expired" forever, long after it stopped being true.
	// Strip both from the address bar once the page has rendered them: the
	// banner stays on screen, the URL stops carrying it.
	function stripOneShotParams() {
		if (!window.history || !window.history.replaceState) {
			return;
		}
		var url = new URL(window.location.href);
		if (!url.searchParams.has("flash") && !url.searchParams.has("reason")) {
			return;
		}
		url.searchParams.delete("flash");
		url.searchParams.delete("reason");
		window.history.replaceState(null, "", url.pathname + url.search + url.hash);
	}

	// Clear the previous action's error before a new response can arrive.
	// Background swaps must not dismiss errors the operator has yet to read.
	function clearFlashErrors() {
		document.querySelectorAll("#flash > .banner-error").forEach(function (b) { b.remove(); });
	}
	// Native validation can stop a button activation before submit fires.
	document.addEventListener("click", function (e) {
		var button = e.target.closest("button, input");
		if (button && button.type === "submit" && button.form && !button.matches(":disabled")) {
			clearFlashErrors();
		}
	}, true);
	document.addEventListener("submit", function (e) {
		if (e.submitter) {
			clearFlashErrors();
		}
	}, true);

	// Prepare server-rendered and swapped banners. Only successes time out.
	function dismissBanners() {
		document.querySelectorAll("#flash > .banner-error").forEach(function (b) {
			if (b.querySelector(".flash-close")) {
				return;
			}
			var close = document.createElement("button");
			close.type = "button";
			close.className = "flash-close";
			close.setAttribute("aria-label", "Dismiss error");
			close.addEventListener("click", function () { b.remove(); });
			b.appendChild(close);
		});
		document.querySelectorAll("#flash .banner-ok").forEach(function (b) {
			if (b.dataset.dismiss) {
				return;
			}
			b.dataset.dismiss = "1";
			setTimeout(function () { b.classList.add("fading"); }, 5600);
			setTimeout(function () { b.remove(); }, 6000);
		});
	}

	// The banner slot is at the top of the page, so a form submitted from
	// further down — a narrow viewport, a long table — swaps its banner in
	// off-screen. An error you cannot see is indistinguishable from a button
	// that did nothing, which is the whole bug the beforeSwap handler below
	// exists to fix, so bring the banner into view whenever one lands.
	// (htmx's own `show:` swap modifier does not reliably do this here.)
	function revealFlash() {
		var flash = document.getElementById("flash");
		if (flash && flash.firstElementChild) {
			// Scroll the document, not the slot: #flash is the first thing in
			// <main>, and the sidebar is `position: sticky` — at ≤900px it is a
			// top bar, so aligning #flash with the viewport top tucks it under
			// that bar. At the top of the document the bar sits in normal flow
			// and the banner clears it.
			window.scrollTo({ top: 0, behavior: "smooth" });
		}
	}

	document.addEventListener("DOMContentLoaded", dismissBanners);
	document.addEventListener("DOMContentLoaded", stripOneShotParams);
	document.addEventListener("htmx:afterSwap", dismissBanners);
	document.addEventListener("htmx:afterSwap", function (e) {
		if (e.target && e.target.id === "flash") {
			revealFlash();
		}
	});

	// htmx does not swap 4xx/5xx bodies by default, so every error fail() sends
	// would render nothing at all — a wrong password or a bad TOTP code would
	// look like a dead button. fail() answers with a banner fragment and
	// retargets it at #flash (htmx applies HX-Retarget before this event), so
	// opt those responses back into the swap. isError is left alone: the request
	// did fail, and htmx should still say so on the console.
	document.addEventListener("htmx:beforeSwap", function (e) {
		var xhr = e.detail.xhr;
		if (xhr && xhr.status >= 400 && xhr.getResponseHeader("HX-Retarget")) {
			e.detail.shouldSwap = true;
		}
	});

	// Dialogs swapped in with data-autoshow (confirm dialogs, one-time
	// results) open as modals and remove themselves on close, keeping the
	// #modal slot clean between confirms.
	document.addEventListener("htmx:afterSwap", function (e) {
		if (!e.target.querySelector) {
			return;
		}
		var d = e.target.querySelector("dialog[data-autoshow]");
		if (!d) {
			return;
		}
		d.addEventListener("close", function () { d.remove(); });
		armTypeToConfirm(d);
		d.showModal();
	});

	// Type-to-confirm: the irreversible actions ask the operator to retype the
	// resource's name, so a second reflexive click cannot carry the action
	// through. The server enforces this (the phrase is staged with the intent);
	// here we only keep Confirm disabled until the text matches, and focus the
	// field so the keyboard lands where the work is.
	//
	// The button is NOT disabled in the markup — only here. Without JS nothing
	// would re-enable it and the no-JS operator would face a dead button; the
	// server check still holds for them.
	function armTypeToConfirm(root) {
		var input = root.querySelector("[data-confirm-phrase]");
		var submit = root.querySelector("[data-confirm-submit]");
		if (!input || !submit) {
			return;
		}
		var want = input.getAttribute("data-confirm-phrase");
		var sync = function () {
			submit.disabled = input.value.trim() !== want;
		};
		input.addEventListener("input", sync);
		sync();
		input.focus();
	}

	function clearDialogPasswords(d) {
		d.querySelectorAll('input[type="password"]').forEach(function (i) {
			i.value = "";
		});
	}

	var pointerTriggers = new WeakMap();
	function onDialogClose(e) {
		var d = e.currentTarget;
		// close() queues its event. A rapid reopen may already own the input.
		if (d.open) {
			return;
		}
		d.removeEventListener("close", onDialogClose);
		clearDialogPasswords(d);
		var trigger = pointerTriggers.get(d);
		if (trigger) {
			pointerTriggers.delete(d);
			trigger.blur();
		}
	}

	// <button data-open-dialog="id"> opens the named create dialog.
	//
	// On close the browser restores focus to the trigger, which is correct — a
	// keyboard user must land back where they were. But it restores it
	// programmatically, which Chrome treats as keyboard-ish, so a MOUSE user who
	// opened and closed the dialog is left staring at a focus ring they did not
	// ask for. Drop the ring only for the pointer case: if the click that opened
	// the dialog came from a real pointer (e.detail > 0 — 0 means keyboard
	// Enter/Space), blur the trigger once the dialog closes. Keyboard users keep
	// the ring, which is the whole point of it.
	document.addEventListener("click", function (e) {
		var b = e.target.closest("[data-open-dialog]");
		if (!b) {
			return;
		}
		var d = document.getElementById(b.dataset.openDialog);
		if (!d) {
			return;
		}
		clearFlashErrors();
		if (e.detail > 0) {
			pointerTriggers.set(d, b);
		} else {
			pointerTriggers.delete(d);
		}
		// Reuse one listener across rapid retries. Always start blank even
		// when the preceding close has not fired yet.
		d.addEventListener("close", onDialogClose);
		clearDialogPasswords(d);
		d.showModal();
	});

	// Keep Add device open during accidental outside clicks. Backdrop clicks land on
	// the dialog element itself but outside its box, so check the bounds
	// (a click on the dialog's own padding must not close it).
	document.addEventListener("click", function (e) {
		if (!(e.target instanceof HTMLDialogElement) || !e.target.open || e.target.id === "add-device") {
			return;
		}
		var r = e.target.getBoundingClientRect();
		if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) {
			e.target.close();
		}
	});

	// Clickable rows: tr[data-href] navigates unless the click hit a real
	// control inside the row. Modifier and middle clicks open a new tab,
	// like the row's real link would. Keyboard users take that link.
	function rowTarget(e) {
		var tr = e.target.closest ? e.target.closest("tr[data-href]") : null;
		if (!tr || e.target.closest("a, button, input, select, textarea, form, label")) {
			return null;
		}
		return tr.dataset.href;
	}
	document.addEventListener("click", function (e) {
		var href = rowTarget(e);
		if (!href) {
			return;
		}
		if (e.ctrlKey || e.metaKey || e.shiftKey) {
			window.open(href, "_blank");
		} else {
			location.href = href;
		}
	});
	document.addEventListener("auxclick", function (e) {
		var href = rowTarget(e);
		if (href && e.button === 1) {
			window.open(href, "_blank");
		}
	});

	// ARIA tabs with a roving tabindex: click selects; arrow keys move and
	// select (via click() so an hx-get on the tab still lazy-loads its pane).
	function selectTab(tab) {
		var list = tab.closest('[role="tablist"]');
		list.querySelectorAll('[role="tab"]').forEach(function (t) {
			var sel = t === tab;
			t.classList.toggle("active", sel);
			t.setAttribute("aria-selected", String(sel));
			t.tabIndex = sel ? 0 : -1;
			var pane = document.getElementById(t.getAttribute("aria-controls"));
			if (pane) {
				pane.classList.toggle("hidden", !sel);
			}
		});
		var deviceTabs = {"tabbtn-snap":"snapshots", "tabbtn-bin":"binary", "tabbtn-upd":"update", "tabbtn-dns":"dns", "tabbtn-certificates":"certificates", "tabbtn-logs":"logs"};
		if (deviceTabs[tab.id]) {
			var url = new URL(window.location.href);
			url.searchParams.set("tab", deviceTabs[tab.id]);
			window.history.replaceState(null, "", url.pathname + url.search + url.hash);
		}
	}
	document.addEventListener("DOMContentLoaded", function () {
		var tabs = {snapshots:"tabbtn-snap", binary:"tabbtn-bin", update:"tabbtn-upd", dns:"tabbtn-dns", certificates:"tabbtn-certificates", logs:"tabbtn-logs"};
		var id = tabs[new URL(window.location.href).searchParams.get("tab")];
		var tab = id && document.getElementById(id);
		if (tab && tab.getAttribute("aria-selected") !== "true") tab.click();
	});
	document.addEventListener("click", function (e) {
		var t = e.target.closest('[role="tab"]');
		if (t) {
			selectTab(t);
		}
	});
	document.addEventListener("keydown", function (e) {
		var list = e.target.closest ? e.target.closest('[role="tablist"]') : null;
		if (!list) {
			return;
		}
		var tabs = Array.prototype.slice.call(list.querySelectorAll('[role="tab"]'));
		var i = tabs.indexOf(e.target);
		if (i < 0) {
			return;
		}
		var j = null;
		if (e.key === "ArrowRight") {
			j = (i + 1) % tabs.length;
		} else if (e.key === "ArrowLeft") {
			j = (i - 1 + tabs.length) % tabs.length;
		} else if (e.key === "Home") {
			j = 0;
		} else if (e.key === "End") {
			j = tabs.length - 1;
		}
		if (j === null) {
			return;
		}
		e.preventDefault();
		tabs[j].focus();
		tabs[j].click();
	});

	// Client-side table filter: hides non-matching rows of the loaded page
	// (deep queries go through the server-side filters). Re-applied after
	// htmx swaps because SSE refreshes replace the rows.
	function applyFilter(input) {
		var table = document.querySelector(input.dataset.table);
		if (!table) {
			return;
		}
		var q = input.value.trim().toLowerCase();
		table.querySelectorAll("tbody tr").forEach(function (tr) {
			tr.hidden = q !== "" && tr.textContent.toLowerCase().indexOf(q) === -1;
		});
	}
	document.addEventListener("input", function (e) {
		if (e.target.classList && e.target.classList.contains("table-filter")) {
			applyFilter(e.target);
		}
	});

	function filterGroupMembers(input) {
		var card = input.closest(".group-card");
		var rows = card.querySelectorAll(".group-member-list li");
		var query = input.value.trim().toLowerCase();
		var shown = 0;
		rows.forEach(function (row) {
			row.hidden = row.querySelector("a").textContent.toLowerCase().indexOf(query) === -1;
			if (!row.hidden) { shown++; }
		});
		card.querySelector(".group-search-count").textContent = shown + " of " + rows.length + " members shown";
		card.querySelector(".group-no-match").hidden = shown !== 0;
		card.querySelector(".group-member-scroll").scrollTop = 0;
	}
	function initGroupSearch() {
		document.querySelectorAll(".group-member-search").forEach(function (input) {
			input.closest(".group-search").hidden = false;
			filterGroupMembers(input);
		});
	}
	document.addEventListener("input", function (e) {
		if (e.target.matches(".group-member-search")) { filterGroupMembers(e.target); }
	});
	document.addEventListener("DOMContentLoaded", initGroupSearch);
	document.addEventListener("htmx:afterSwap", initGroupSearch);

	// Resizable widgets (.widget[id]): the height is the user's, persisted
	// per widget id. Defaults when nothing is stored: the dashboard runs
	// widget bottom-aligns with the left column; list widgets fill the
	// viewport, leaving room for the pager below.
	function storageKey(w) { return "gonetik-size-" + w.id; }

	function defaultSize(w) {
		if (w.id === "w-runs") {
			var left = document.getElementById("dash-left");
			if (left) {
				var h = left.getBoundingClientRect().bottom - w.getBoundingClientRect().top;
				if (h > 96) {
					w.style.height = h + "px";
				}
				return;
			}
		}
		var fill = window.innerHeight - w.getBoundingClientRect().top - 64;
		if (fill > 200) {
			w.style.height = fill + "px";
		}
	}

	function initWidgets() {
		document.querySelectorAll(".widget[id]").forEach(function (w) {
			if (w.dataset.widgetInit) {
				return;
			}
			w.dataset.widgetInit = "1";
			var stored = null;
			try { stored = localStorage.getItem(storageKey(w)); } catch (err) {}
			if (stored) {
				w.style.height = stored;
			} else {
				defaultSize(w);
			}
			var t = null;
			new ResizeObserver(function () {
				clearTimeout(t);
				t = setTimeout(function () {
					// Persist only explicit sizes: the observer also fires
					// once at observation start, and storing the natural
					// height would permanently defeat the defaults.
					if (!w.style.height) {
						return;
					}
					try { localStorage.setItem(storageKey(w), w.style.height); } catch (err) {}
				}, 250);
			}).observe(w);
		});
	}
	document.addEventListener("DOMContentLoaded", initWidgets);
	document.addEventListener("htmx:afterSwap", function () {
		initWidgets(); // SSE refreshes recreate widget containers
		document.querySelectorAll(".table-filter").forEach(applyFilter);
	});

	// Theme toggle: auto (follow OS) → light → dark. The pre-paint script in
	// layout.tmpl applies the stored choice before the stylesheet loads.
	// Theme and syntax scheme are two of the same thing: a <select> that writes
	// a data-* attribute on <html> and remembers the choice. layout.tmpl applies
	// both pre-paint from localStorage, so a reload never flashes the default.
	// The default value writes NO attribute (and clears the key), so "auto"
	// keeps following the OS rather than pinning whatever it resolved to today.
	document.addEventListener("DOMContentLoaded", function () {
		bindChoice("theme-scheme", "gonetik-theme", "theme", "auto");
		bindChoice("syntax-scheme", "gonetik-syntax", "syntax", "default");
		bindChoice("conf-font", "gonetik-conf-font", "confFont", "default");
		bindChoice("conf-size", "gonetik-conf-size", "confSize", "default");
	});

	function bindChoice(selectID, storageKey, dataKey, dflt) {
		var sel = document.getElementById(selectID);
		if (!sel) {
			return;
		}
		var current = dflt;
		try { current = localStorage.getItem(storageKey) || dflt; } catch (err) {}
		sel.value = current;
		sel.addEventListener("change", function () {
			var v = sel.value;
			if (v === dflt) {
				delete document.documentElement.dataset[dataKey];
			} else {
				document.documentElement.dataset[dataKey] = v;
			}
			try {
				if (v === dflt) {
					localStorage.removeItem(storageKey);
				} else {
					localStorage.setItem(storageKey, v);
				}
			} catch (err) {}
		});
	}

	// Collapsed top-bar nav (≤900px): the ☰ button folds the menu open;
	// following a link folds it back.
	document.addEventListener("click", function (e) {
		var sidebar = document.getElementById("sidebar");
		if (!sidebar) {
			return;
		}
		if (e.target.closest("#nav-toggle")) {
			var open = sidebar.classList.toggle("open");
			document.getElementById("nav-toggle").setAttribute("aria-expanded", String(open));
		} else if (e.target.closest("#site-nav a")) {
			sidebar.classList.remove("open");
			document.getElementById("nav-toggle").setAttribute("aria-expanded", "false");
		}
	});
/* gonetik:optional-scripts */
})();

// Certificates moved out of Instance. Preserve existing deep links.
if (location.pathname === "/ui/admin" && location.hash === "#instance-tls" &&
    new URLSearchParams(location.search).get("tab") === "instance") {
  location.replace("/ui/admin?tab=certificates");
}
