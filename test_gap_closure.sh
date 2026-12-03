#!/bin/sh
# test_gap_closure.sh - contract tests for scripts/close-gaps.sh
#
# Runs against the synthetic PE from mk_synthetic_pe (no vendor binary, no
# device, no network). All fixtures and output live under a fresh /tmp/opencode
# directory. Prints its own summary line, so it stays outside the frozen
# `Results:` count sums, the same convention as test_recon and test_vault.
set -u

KIT=${CBM_KIT:-./scripts/close-gaps.sh}
TOOL=${CBM_TOOL:-./cbm-tool}
MKPE=${CBM_MKPE:-./mk_synthetic_pe}

if ! mkdir -p /tmp/opencode; then
    printf 'FAIL: cannot create /tmp/opencode scratch root\n' >&2
    exit 1
fi
SCRATCH=$(mktemp -d /tmp/opencode/cbm-gap-closure-test.XXXXXX) || {
    printf 'FAIL: cannot create scratch directory\n' >&2
    exit 1
}
trap 'rm -rf "$SCRATCH"' EXIT
trap 'rm -rf "$SCRATCH"; exit 1' INT TERM
PE_DIR=$SCRATCH/pe
OUT_DIR=$SCRATCH/out
PE=$PE_DIR/synthetic.pe

passed=0
failed=0
skipped=0

TEST() { printf 'TEST: %s ... ' "$1"; }
PASS() { printf 'PASS\n'; passed=$((passed + 1)); }
FAIL_CASE() { printf 'FAIL: %s\n' "$1"; failed=$((failed + 1)); }
SKIP_CASE() { printf 'SKIP (%s)\n' "$1"; skipped=$((skipped + 1)); }

if [ ! -x "$TOOL" ]; then
    printf 'FAIL: %s is not built (run make cbm-tool)\n' "$TOOL"
    exit 1
fi
if [ ! -x "$MKPE" ]; then
    printf 'FAIL: %s is not built (run make mk_synthetic_pe)\n' "$MKPE"
    exit 1
fi
mkdir -p "$PE_DIR" || { printf 'FAIL: cannot create %s\n' "$PE_DIR"; exit 1; }
"$MKPE" "$PE" >/dev/null 2>&1 || { printf 'FAIL: cannot build the synthetic PE\n'; exit 1; }

sha_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

# 1. Missing CBM_PE_PATH is a usage error that names the variable.
TEST 'missing CBM_PE_PATH is a usage error naming the variable'
env -u CBM_PE_PATH sh "$KIT" >"$SCRATCH/no-env.out" 2>"$SCRATCH/no-env.err"
rc=$?
if [ "$rc" -ne 2 ]; then
    FAIL_CASE "exit $rc, want 2"
elif ! grep -q 'CBM_PE_PATH' "$SCRATCH/no-env.err"; then
    FAIL_CASE 'stderr does not name CBM_PE_PATH'
else
    PASS
fi

# 2. A directory is refused.
TEST 'a directory is refused'
CBM_PE_PATH=$PE_DIR sh "$KIT" --out "$SCRATCH/refuse-dir" \
    >"$SCRATCH/dir.out" 2>"$SCRATCH/dir.err"
rc=$?
if [ "$rc" -ne 2 ]; then
    FAIL_CASE "exit $rc, want 2"
elif ! grep -q 'regular file' "$SCRATCH/dir.err"; then
    FAIL_CASE 'stderr does not explain the regular-file requirement'
elif [ -e "$SCRATCH/refuse-dir" ]; then
    FAIL_CASE 'output directory was created before validation'
else
    PASS
fi

# 3. A character device is refused.
TEST 'a device node is refused'
CBM_PE_PATH=/dev/null sh "$KIT" --out "$SCRATCH/refuse-dev" \
    >"$SCRATCH/dev.out" 2>"$SCRATCH/dev.err"
rc=$?
if [ "$rc" -ne 2 ]; then
    FAIL_CASE "exit $rc, want 2"
elif ! grep -q 'devices are refused' "$SCRATCH/dev.err"; then
    FAIL_CASE 'stderr does not say devices are refused'
else
    PASS
fi

# 4. Unknown option and --help behaviour.
TEST 'unknown option exits 2 and --help exits 0'
CBM_PE_PATH=$PE sh "$KIT" --bogus >"$SCRATCH/bogus.out" 2>"$SCRATCH/bogus.err"
rc_bogus=$?
CBM_PE_PATH=$PE sh "$KIT" --help >"$SCRATCH/help.out" 2>"$SCRATCH/help.err"
rc_help=$?
if [ "$rc_bogus" -ne 2 ]; then
    FAIL_CASE "unknown option exit $rc_bogus, want 2"
elif [ "$rc_help" -ne 0 ]; then
    FAIL_CASE "--help exit $rc_help, want 0"
elif ! grep -q '^Usage:' "$SCRATCH/help.err"; then
    FAIL_CASE '--help does not print Usage'
else
    PASS
fi

# 5. Non-numeric --top is rejected.
TEST 'non-numeric --top is rejected'
CBM_PE_PATH=$PE sh "$KIT" --top xyz >"$SCRATCH/top.out" 2>"$SCRATCH/top.err"
rc=$?
if [ "$rc" -ne 2 ]; then
    FAIL_CASE "exit $rc, want 2"
elif ! grep -q 'non-negative integer' "$SCRATCH/top.err"; then
    FAIL_CASE 'stderr does not explain --top'
else
    PASS
fi

# 6. The happy path runs end to end and writes exactly the documented set.
sha_before=$(sha_of "$PE")
files_before=$(find "$PE_DIR" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')
TEST 'synthetic PE run produces the documented outputs'
CBM_PE_PATH=$PE sh "$KIT" --out "$OUT_DIR" --top 5 \
    >"$SCRATCH/run.out" 2>"$SCRATCH/run.err"
rc=$?
if [ "$rc" -ne 0 ]; then
    FAIL_CASE "exit $rc, want 0 ($(sed -n '1p' "$SCRATCH/run.err"))"
else
    missing=
    for f in cdb-capture.txt cdb-capture.log recon.txt recon.json recon.err summary.md; do
        [ -f "$OUT_DIR/$f" ] || missing="$missing $f"
    done
    if [ -n "$missing" ]; then
        FAIL_CASE "missing output(s):$missing"
    else
        PASS
    fi
fi

# 7. The capture always starts with the documented header line.
TEST 'capture starts with the documented header'
if [ "$(sed -n '1p' "$OUT_DIR/cdb-capture.txt" 2>/dev/null)" = 'cbm-cdb-capture/1' ]; then
    PASS
else
    FAIL_CASE 'first line is not cbm-cdb-capture/1'
fi

# 8. recon.json is one compact JSON document naming the mode.
TEST 'recon.json is one compact JSON document'
if [ -s "$OUT_DIR/recon.json" ] &&
   [ "$(wc -l < "$OUT_DIR/recon.json" | tr -d ' ')" = "1" ] &&
   [ "$(cut -c1 "$OUT_DIR/recon.json")" = "{" ] &&
   grep -q '"recon"' "$OUT_DIR/recon.json"; then
    PASS
else
    FAIL_CASE 'recon.json is not a single-line JSON document for recon'
fi

# 9. summary.md records the PE hash, the event count and the honest limits.
TEST 'summary records hash, event count and honest limits'
if grep -q "pe_sha256: $sha_before" "$OUT_DIR/summary.md" &&
   grep -q 'cdb-capture: exit=0 events=0' "$OUT_DIR/summary.md" &&
   grep -q 'empty capture is a valid published outcome' "$OUT_DIR/summary.md" &&
   grep -q 'does not decrypt CBMUsbDisk.dll' "$OUT_DIR/summary.md"; then
    PASS
else
    FAIL_CASE 'summary is missing a required fact'
fi

# 10. The kit never modifies the PE and never writes beside it.
TEST 'PE is unchanged and no files appear beside it'
sha_after=$(sha_of "$PE")
files_after=$(find "$PE_DIR" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')
if [ "$sha_before" != "$sha_after" ]; then
    FAIL_CASE 'PE bytes changed'
elif [ "$files_before" != "$files_after" ]; then
    FAIL_CASE "PE directory file count changed ($files_before -> $files_after)"
else
    PASS
fi

# 11. The PE is never copied into the output directory.
TEST 'the PE is not copied into the output directory'
if find "$OUT_DIR" -type f -size "$(wc -c < "$PE" | tr -d ' ')c" 2>/dev/null | grep -q .; then
    FAIL_CASE 'a file the size of the PE exists in the output directory'
else
    PASS
fi

printf '\ntest_gap_closure: %d passed, %d failed' "$passed" "$failed"
[ "$skipped" -gt 0 ] && printf ', %d skipped' "$skipped"
printf '\n'

rm -rf "$SCRATCH"
[ "$failed" -eq 0 ]
