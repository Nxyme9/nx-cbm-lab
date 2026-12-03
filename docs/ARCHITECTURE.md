# Architecture

## Overview

`cbm-aptool-linux` is a Linux-native research/forensics CLI for CBMUsbDisk
container formats. It favors read-only defaults, explicit opt-in writes, and
evidence-based claims.

## CLI dispatch

- `main.c` — global flag parsing, `--json` capture, mode dispatch table,
  discovery flags (`--version`, `--list-modes`, `--help`).
- `cmd_*.c/.h` — per-mode handlers extracted from `main.c` (D1): container,
  diff, fuzz, scan, heatmap, tui, cdb-capture, recon.
- `*_cli_ex` in module files — vault, trust, doctor, telemetry expose their own
  CLI entry points and are wrapped by `main.c`.

## Core modules

- `cbm_container.c` / `cbm_file.c` / `paced_write.c` — container/file I/O.
- `tea_crypto.c` / `tea_native.c` — crypto backend dispatch and native cipher.
- `cbm_scan.c` / `cbm_scan_report.c` — structural scan and report output.
- `cbm_decode.c` / `cbm_diff.c` / `cbm_fuzz.c` — decode/diff/fuzz helpers.
- `entropy_map.c` / `png_write.c` — heatmap generation.
- `cbm_doctor.c` / `cbm_tui.c` — diagnosis and TUI rendering.
- `recon.c` / `pelib.c` / `cdb_shim.c` — PE/recon/capture support.
- `cli_json.c` — `cbm/1` JSON envelope emission.

## Safety model

- Read-only by default for scan/heatmap/doctor/tui/recon/trust/cdb-capture.
- Device writes require explicit flags and safety checks.
- `make ci` is the local ratchet: build, tests, gap-closure, asan, fuzz smoke,
  shellcheck, gitleaks, count verifier, device-open audit.

## Evidence rules

- Counts must come from fresh logs.
- Gap closure requires artifacts/evidence, not green tests.
- Vendor PE/firmware/device dumps are not committed.

## Measured counts (no-PE, 2026-12-03)

Fresh log: `/tmp/opencode/cbm-test-2026-12-03.log` (`CBM_PE_PATH` unset, no
device). **20 `Results:` lines summing to 183 passed, 0 failed, 2 skipped**.
Separately formatted `test_pelib: 10 passed, 0 failed` (10 without PE) is
outside the `Results:` sums. With-PE counts require a fresh log with a
user-supplied `CBM_PE_PATH`.
