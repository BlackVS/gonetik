# Gonetik Community v0.21.3

### Fixed

- Diff keeps configuration lines that start with `--` or `++`. When several
  entries change in an unordered section, syntax-aware Diff highlights whole
  rows to avoid pairing unrelated words.
- Changing your password now requires entering the new password twice.
  Reopening a dialog immediately no longer clears newly entered passwords.
- Clicking outside Add device leaves the dialog open. Use Cancel to close it.
- Gonetik recognizes x86 virtual machines and CHR devices without RouterBOARD
  firmware. The device page hides firmware actions on these platforms, and
  a failed board read no longer blocks a RouterOS update on a recognized VM.
