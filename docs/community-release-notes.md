# Gonetik Community v0.18.1

### Changed

- **Fresh Community installations** with the project verification key now
  enable the privileged web updater after HTTPS verification. Setup selects
  public GitHub releases without a token if no source is configured.
  To opt out, choose **No** in Advanced or pass `--enable-web=false` in
  headless mode. An administrator still confirms every upgrade.
- Existing installations keep their updater settings.

### Fixed

- **Target edition** now shows the verified candidate after an upgrade check.
  The preview shows edition changes beside the versions and keeps conversion
  warnings above the actions.
- **Upgrade** and **Refresh** share a row when space allows. Expand
  **Changelog** below them to read formatted release notes. Long notes
  scroll inside the panel.
