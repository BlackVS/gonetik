# Vendored web assets

Committed verbatim so the web UI builds hermetically (no Node toolchain, no
CDN at runtime — the binary embeds and serves these itself).

| File | Version | Upstream | SHA-256 |
|------|---------|----------|---------|
| `htmx.min.js` | htmx.org 2.0.4 | https://unpkg.com/htmx.org@2.0.4/dist/htmx.min.js | `e209dda5c8235479f3166defc7750e1dbcd5a5c1808b7792fc2e6733768fb447` |
| `sse.js` | htmx-ext-sse 2.2.2 | https://unpkg.com/htmx-ext-sse@2.2.2/sse.js | `83eca6fa0611fe2b0bf1700b424b88b5eced38ef448ef9760a2ea08fbc875611` |

To upgrade: download the new pinned version from the upstream URL, verify it
against the release announcement, replace the file, and update this table.
`app.css` is hand-written, not vendored.
