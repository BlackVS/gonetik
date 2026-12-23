# Gonetik Community v0.20.2

### Fixed

- When a RouterBOARD firmware read fails, the device page shows the last known version if available. Refresh device facts or use Check now to confirm the current version. A historical version cannot trigger an update.
- Settings → Instance reveals the custom repository URL field when validation fails, including when browser scripts are disabled.
- If an edition conversion is refused before any changes and the previous service can safely resume, Gonetik restarts it.
