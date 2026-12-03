#!/bin/sh
# close-gaps.sh - one-command evidence run for the vendor-dependent gaps.
#
# Usage: CBM_PE_PATH=<vendor PE> sh scripts/close-gaps.sh [--out DIR]
#                                                       [--top N] [--export NAME]
#
# Writes into the output directory (default: a fresh mktemp directory under
# /tmp/opencode):
#   cdb-capture.txt  control-code / SCSI CDB capture (docs/cdb-table.md format)
#   cdb-capture.log  the capture run's own stdout and stderr
#   recon.txt        ranked block-cipher candidates (docs/universal-re.md)
#   recon.json       the same report as one compact cbm/1 JSON document
#   recon.err        stderr from both recon runs
#   summary.md       metadata, exit codes and the honest reading of the result
#
# Read-only: the PE is opened for reading and never copied or modified; no
# device node is opened; nothing is written outside the output directory.
set -u

TOOL=${CBM_TOOL:-./cbm-tool}
OUT=
TOP=20
EXPORT=

usage() {
    printf 'Usage: CBM_PE_PATH=<pe> %s [--out DIR] [--top N] [--export NAME]\n' "$0" >&2
    printf '  --out DIR      output directory (default: fresh mktemp under /tmp/opencode)\n' >&2
    printf '  --top N        recon candidates printed in recon.txt (default 20)\n' >&2
    printf '  --export NAME  call this PE export under the import shims (optional)\n' >&2
    printf 'Read-only: the PE is never copied or modified and no device is opened.\n' >&2
}

fail() {
    printf 'Error: %s\n' "$1" >&2
    exit "${2:-1}"
}

while [ $# -gt 0 ]; do
    case $1 in
        --out)
            [ $# -ge 2 ] || fail '--out needs a directory' 2
            OUT=$2
            shift 2
            ;;
        --top)
            [ $# -ge 2 ] || fail '--top needs a value' 2
            TOP=$2
            shift 2
            ;;
        --export)
            [ $# -ge 2 ] || fail '--export needs a name' 2
            EXPORT=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf "Error: unknown option '%s'\n" "$1" >&2
            usage
            exit 2
            ;;
    esac
done

case $TOP in
    ''|*[!0-9]*) fail '--top must be a non-negative integer' 2 ;;
esac

PE=${CBM_PE_PATH:-}
[ -n "$PE" ] || fail 'CBM_PE_PATH is not set; point it at your own legally obtained copy of the vendor PE' 2
[ -e "$PE" ] || fail "CBM_PE_PATH '$PE' does not exist" 2
if [ ! -f "$PE" ] || [ ! -r "$PE" ]; then
    fail "CBM_PE_PATH '$PE' must be a readable regular file; directories and devices are refused" 2
fi

if [ ! -x "$TOOL" ]; then
    if [ -f Makefile ] && command -v make >/dev/null 2>&1; then
        printf 'Building %s ...\n' "$TOOL" >&2
        make cbm-tool >/dev/null 2>&1 || fail 'build failed; run make cbm-tool' 1
    else
        fail "$TOOL is not built; run 'make cbm-tool' first" 1
    fi
fi

if [ -z "$OUT" ]; then
    mkdir -p /tmp/opencode || fail 'cannot create /tmp/opencode' 1
    OUT=$(mktemp -d /tmp/opencode/cbm-gap-closure.XXXXXX) \
        || fail 'cannot create the output directory' 1
else
    mkdir -p "$OUT" || fail "cannot create the output directory '$OUT'" 1
fi

PE_DIR=$(cd "$(dirname "$PE")" 2>/dev/null && pwd) || fail "cannot resolve the directory of '$PE'" 2
PE_ABS=$PE_DIR/$(basename "$PE")
PE_SIZE=$(wc -c < "$PE" | tr -d ' ')
PE_SHA=
if command -v sha256sum >/dev/null 2>&1; then
    PE_SHA=$(sha256sum "$PE" | cut -d' ' -f1)
elif command -v shasum >/dev/null 2>&1; then
    PE_SHA=$(shasum -a 256 "$PE" | cut -d' ' -f1)
fi
[ -n "$PE_SHA" ] || PE_SHA=unavailable

if [ -n "$EXPORT" ]; then
    "$TOOL" cdb-capture "$PE" --out "$OUT/cdb-capture.txt" --export "$EXPORT" \
        >"$OUT/cdb-capture.log" 2>&1
else
    "$TOOL" cdb-capture "$PE" --out "$OUT/cdb-capture.txt" \
        >"$OUT/cdb-capture.log" 2>&1
fi
CAP_RC=$?

"$TOOL" recon "$PE" --top "$TOP" >"$OUT/recon.txt" 2>"$OUT/recon.err"
RECON_RC=$?
"$TOOL" recon "$PE" --top "$TOP" --json >"$OUT/recon.json" 2>>"$OUT/recon.err"
JSON_RC=$?

EVENTS=0
if [ -f "$OUT/cdb-capture.txt" ]; then
    EVENTS=$(grep -c '^event=' "$OUT/cdb-capture.txt" 2>/dev/null || true)
fi
[ -n "$EVENTS" ] || EVENTS=0
CANDIDATES=$(sed -n 's/^Candidates: \([0-9][0-9]*\).*/\1/p' "$OUT/recon.txt" 2>/dev/null | sed -n '1p')
[ -n "$CANDIDATES" ] || CANDIDATES=unknown

{
    printf '%s\n' '# Gap-closure evidence run'
    printf '\n%s\n' '## Run'
    printf '%s\n' "- date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf '%s\n' "- host: $(uname -srm)"
    printf '%s\n' "- tool: $TOOL"
    printf '%s\n' "- pe: $PE_ABS"
    printf '%s\n' "- pe_size: $PE_SIZE bytes"
    printf '%s\n' "- pe_sha256: $PE_SHA"
    printf '%s\n' "- export: ${EXPORT:-(none)}"
    printf '\n%s\n' '## Results'
    printf '%s\n' "- cdb-capture: exit=$CAP_RC events=$EVENTS"
    printf '%s\n' "- recon: exit=$RECON_RC candidates=$CANDIDATES"
    printf '%s\n' "- recon --json: exit=$JSON_RC"
    printf '\n%s\n' '## Honest reading'
    if [ "$EVENTS" -eq 0 ]; then
        printf '%s\n' '- The capture contains no event records. An empty capture is a valid published outcome: the frontend may delegate to the encrypted DLL, so Gap 1 stays open for this PE. No vendor CDB is claimed.'
    else
        printf '%s\n' "- The capture holds $EVENTS event record(s). A control code or CDB is evidence of what this PE issued under the shims, not proof of the device's full vendor command set."
    fi
    printf '%s\n' '- A recon hit is a ranked candidate for manual review, never confirmation of a cipher (docs/universal-re.md).'
    printf '%s\n' '- This run does not decrypt CBMUsbDisk.dll, does not dump firmware, does not read or write any device, and does not copy the PE.'
    printf '%s\n' '- Gap 2 (DLL internals) needs a decrypted image; Gap 3 (BCH ECC / balanced erase) needs a firmware dump and a datasheet. Neither is closed by this run.'
} > "$OUT/summary.md"

printf 'Gap-closure run: %s\n' "$OUT/summary.md"
printf '  cdb-capture exit=%s events=%s\n' "$CAP_RC" "$EVENTS"
printf '  recon exit=%s candidates=%s (json exit=%s)\n' "$RECON_RC" "$CANDIDATES" "$JSON_RC"

if [ "$CAP_RC" -ne 0 ] || [ "$RECON_RC" -ne 0 ] || [ "$JSON_RC" -ne 0 ]; then
    fail "one or more steps failed; see $OUT" 1
fi
exit 0
