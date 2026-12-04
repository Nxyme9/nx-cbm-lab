# Changelog

## Unreleased

- Hardened S11 bounds/allocation guards and boundary tests across diff, entropy, recon, and pelib paths.
- Hardened S12 fail-closed behavior: parse/usage exit-code contracts, flag/env naming in errors, and partial-output cleanup on write failures.
- Added recon cbm/1 `--json` CLI contract coverage in `test_json_cli.sh`.
- Wired P3 count-drift verification into CI and refreshed measured no-PE count literals.
- CLI polish: `--quiet`, `--no-color`, and `NO_COLOR` environment support.
- I/O safety contract documented in `docs/io-safety.md`; safety tests strengthened for read-only defaults and path/write guards.
