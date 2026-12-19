# Gonetik Community v0.18.2

### Changed

- Open a router's **DNS** tab and select **Check DNS** to test normal DNS
  resolution and the configured DoH endpoint separately. The results show
  provider name resolution for public destinations, certificate trust and
  a direct HTTPS query from Router Fetch. An ordinary lookup can follow local
  rules and cannot identify which upstream server answered.
- Web upgrades stay on the installed edition. Use **Settings → Instance** to
  check the latest release from the saved source. Custom source fields appear
  only when selected. Save edits before checking for an upgrade.

### Fixed

- When the local updater is unavailable, the page explains how to enable it
  and disables upgrade actions. Community uses public GitHub releases without
  a token when the updater has the project verification key and no saved source.
