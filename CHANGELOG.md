# Changelog

All notable changes to this project should be documented in this file.

The format is based on Keep a Changelog, and this project follows a
human-readable versioning approach while under active research development.

## [Unreleased]

### Added
- Global `--help`/`-h` and per-mode `--help`/`-h` with exit 0 (spec #3 S8).
- `--version --json`, `--list-modes --json`, and `--help --json` emit `cbm/1` JSON.
- Robust `--json` handling: leading `--json`, command recomputation after strip, fallback `cbm/1` ok/error when a mode writes no JSON body.
- `.editorconfig`, `SECURITY.md`, `CONTRIBUTING.md`, and GitHub issue/PR templates (spec #3 S14).

### Changed
- Extracted CLI mode handlers into `cmd_*.c/.h` modules (D1): cdb-capture, diff, fuzz, scan, heatmap, tui, container, recon.
- Build ratchet: `-Werror` enabled in default CFLAGS (spec #3 S1).

### Fixed
- `scan --all-hits <path>` accepted when flag appears before path (deferred minor #6).
- PE backend missing-path error names `CBM_PE_PATH` explicitly (deferred minor #1).
