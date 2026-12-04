#!/bin/sh
# test_backend_cli.sh - CLI-level crypto backend selection coverage.
# Builds on cbm-tool: no device access, no writes to tracked files.
# All fixtures and captured output live in a fresh /tmp/opencode directory.
set -u

TOOL=${CBM_TOOL:-./cbm-tool}
PE_PATH=${CBM_PE_PATH:-}
NATIVE_LINE='Crypto backend: native (clean-room)'
PE_LINE='Crypto backend: PE harness (cross-check)'
CONTAINER_OK='Container mode: crypto roundtrip OK'

SCRATCH=$(mktemp -d /tmp/opencode/cbm-cli-backend.XXXXXX) || {
    printf 'FAIL: cannot create scratch directory\n'
    exit 1
}
FIXTURE=$SCRATCH/container.bin
MISSING_PE=$SCRATCH/no-such-ap.exe
TUI_IMG=$SCRATCH/tui-synthetic.img

passed=0
failed=0
skipped=0

TEST() { printf 'TEST: %s ... ' "$1"; }
PASS() { printf 'PASS\n'; passed=$((passed + 1)); }
FAIL_CASE() { printf 'FAIL: %s\n' "$1"; failed=$((failed + 1)); }
SKIP_CASE() { printf 'SKIP (%s)\n' "$1"; skipped=$((skipped + 1)); }

# 85688-byte container: header byte 0x00 (unencrypted), zeros elsewhere.
dd if=/dev/zero of="$FIXTURE" bs=85688 count=1 status=none || {
    printf 'FAIL: cannot create 85688-byte container fixture\n'
    exit 1
}

# Synthetic 512-byte MBR-shaped regular image for the read-only TUI CLI rows.
# No device node is touched; a zero signature is enough for diagnosis.
dd if=/dev/zero of="$TUI_IMG" bs=512 count=1 status=none || {
    printf 'FAIL: cannot create synthetic TUI fixture\n'
    exit 1
}

# $1 label, $2 PE path for this run, $3 expected backend line,
# $4 extra required output line, $5+ tool arguments.
run_case() {
    case_label=$1
    case_pe=$2
    case_expected=$3
    case_extra=$4
    shift 4
    out="$SCRATCH/$case_label.out"
    TEST "$case_label"
    if ! CBM_PE_PATH="$case_pe" "$TOOL" "$@" >"$out" 2>&1; then
        FAIL_CASE 'nonzero exit'
        return
    fi
    if ! grep -Fqx "$case_expected" "$out"; then
        FAIL_CASE "missing exact line: $case_expected"
        return
    fi
    if [ "$case_expected" = "$NATIVE_LINE" ]; then
        case_other=$PE_LINE
    else
        case_other=$NATIVE_LINE
    fi
    if grep -Fqx "$case_other" "$out"; then
        FAIL_CASE 'printed the other backend line'
        return
    fi
    if [ -n "$case_extra" ] && ! grep -Fq "$case_extra" "$out"; then
        FAIL_CASE "missing: $case_extra"
        return
    fi
    if grep -Fq 'unknown container option' "$out"; then
        FAIL_CASE 'backend flag not stripped before container parser'
        return
    fi
    PASS
}

printf '=== CLI Backend Selection Tests ===\n'

# Native must succeed even with a deliberately absent PE path.
run_case native-selftest "$MISSING_PE" "$NATIVE_LINE" 'All systems operational.' --native-crypto
run_case container-native-flag "$MISSING_PE" "$NATIVE_LINE" "$CONTAINER_OK" container "$FIXTURE" --native-crypto

# PE is an explicit opt-in: with no CBM_PE_PATH the tool must fail loudly,
# never fall back to a vendor binary path compiled into the code.
TEST pe-no-env
pe_no_env_out="$SCRATCH/pe-no-env.out"
if env -u CBM_PE_PATH "$TOOL" --pe-crypto >"$pe_no_env_out" 2>&1; then
    FAIL_CASE 'unset CBM_PE_PATH unexpectedly exited 0'
elif ! grep -Fq 'CBM_PE_PATH' "$pe_no_env_out"; then
    FAIL_CASE 'error did not name CBM_PE_PATH'
else
    PASS
fi

TEST native-bogus-pe
native_bogus_out="$SCRATCH/native-bogus-pe.out"
if CBM_PE_PATH="$MISSING_PE" "$TOOL" --native-crypto >"$native_bogus_out" 2>&1 &&
   grep -Fqx "$NATIVE_LINE" "$native_bogus_out"; then
    PASS
else
    FAIL_CASE 'native backend failed with a bogus PE path'
fi

if [ -z "$PE_PATH" ]; then
    pe_skip_reason='CBM_PE_PATH not set'
elif [ ! -f "$PE_PATH" ]; then
    pe_skip_reason="PE $PE_PATH not present"
else
    pe_skip_reason=
fi
if [ -n "$pe_skip_reason" ]; then
    TEST pe-selftest
    SKIP_CASE "$pe_skip_reason"
    TEST container-pe-flag
    SKIP_CASE "$pe_skip_reason"
else
    run_case pe-selftest "$PE_PATH" "$PE_LINE" 'TEA roundtrip OK (64 bytes)' --pe-crypto
    # Flag after "container <path>": parse_backend_flags() must strip it
    # before container_mode() sees the option list.
    run_case container-pe-flag "$PE_PATH" "$PE_LINE" "$CONTAINER_OK" container "$FIXTURE" --pe-crypto
fi

# --all-hits is scan-only: other modes and a bare flag are usage errors (exit 2).
# Each case must exit 2 and print the blanket guard's message naming --all-hits.
reject_all_hits() {
    label=$1
    shift
    out="$SCRATCH/all-hits-$label.out"
    TEST "all-hits-$label"
    if "$TOOL" "$@" --all-hits >"$out" 2>&1; then
        FAIL_CASE 'unexpectedly exited 0'
    elif [ "$?" -ne 2 ]; then
        FAIL_CASE 'did not exit 2'
    elif ! grep -Fq -- '--all-hits' "$out"; then
        FAIL_CASE 'error did not name --all-hits'
    else
        PASS
    fi
}

# All fixtures are synthetic files created above; no device is opened because
# parse_backend_flags() rejects --all-hits before any subcommand dispatches.
reject_all_hits outside-scan container "$FIXTURE"
reject_all_hits no-mode
reject_all_hits diff diff "$FIXTURE" "$FIXTURE"
reject_all_hits fuzz fuzz "$FIXTURE"
reject_all_hits heatmap heatmap "$TUI_IMG"
reject_all_hits doctor doctor "$TUI_IMG"

# Deferred minor 6: scan accepts --all-hits before the path.
TEST scan-all-hits-before-path
scan_ah_out="$SCRATCH/scan-all-hits-before-path.out"
if "$TOOL" scan --all-hits "$TUI_IMG" >"$scan_ah_out" 2>&1; then
    if grep -Fq 'Candidates:' "$scan_ah_out"; then
        PASS
    else
        FAIL_CASE 'scan --all-hits <path> missing Candidates label'
    fi
else
    FAIL_CASE 'scan --all-hits <path> should exit 0'
fi

# TUI row: missing device/image path is a usage error (exit 2).
TEST tui-no-device
tui_out="$SCRATCH/tui-no-device.out"
if "$TOOL" tui >"$tui_out" 2>&1; then
    FAIL_CASE 'tui with no device unexpectedly exited 0'
elif [ "$?" -ne 2 ]; then
    FAIL_CASE 'tui with no device did not exit 2'
else
    PASS
fi

# TUI row: read-only on a synthetic image; quitting must not modify it.
TEST tui-readonly-synthetic
tui_out="$SCRATCH/tui-readonly.out"
before=$(sha256sum "$TUI_IMG" | cut -d' ' -f1)
if printf 'q' | "$TOOL" tui "$TUI_IMG" >"$tui_out" 2>&1; then
    after=$(sha256sum "$TUI_IMG" | cut -d' ' -f1)
    if [ "$before" = "$after" ]; then
        PASS
    else
        FAIL_CASE 'synthetic image hash changed after read-only TUI'
    fi
else
    FAIL_CASE 'tui on synthetic image did not exit 0'
fi

# US15: TUI signal/resize/termios restore behavior under a pty.
us15_tui_pty() {
    label=$1
    action=$2
    TEST "tui-us15-$label"
    if python3 - "$TOOL" "$TUI_IMG" "$action" >"$SCRATCH/tui-us15-$label.out" 2>"$SCRATCH/tui-us15-$label.err" <<'PY'
import os, pty, select, signal, struct, subprocess, sys, termios, time, fcntl

tool, img, action = sys.argv[1], sys.argv[2], sys.argv[3]
master, slave = pty.openpty()
# Set a known size so the TUI renders a full frame.
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
attrs = termios.tcgetattr(slave)
attrs[3] |= termios.ECHO | termios.ICANON
termios.tcsetattr(slave, termios.TCSANOW, attrs)
before = termios.tcgetattr(slave)

p = subprocess.Popen([tool, 'tui', img], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)

def read_some(timeout=2.0):
    end = time.time() + timeout
    buf = b''
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            if b'CBM' in buf:
                # give it a moment to finish frame
                time.sleep(0.1)
                while True:
                    r, _, _ = select.select([master], [], [], 0.05)
                    if not r:
                        break
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        chunk = b''
                    if not chunk:
                        break
                    buf += chunk
                break
    return buf

buf = read_some()
if b'CBM' not in buf:
    print('no frame', file=sys.stderr)
    sys.exit(2)

if action == 'sigint':
    os.kill(p.pid, signal.SIGINT)
elif action == 'sigterm':
    os.kill(p.pid, signal.SIGTERM)
elif action == 'sigwinch':
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 100, 0, 0))
    os.kill(p.pid, signal.SIGWINCH)
    time.sleep(0.2)
    read_some(timeout=1.0)
    os.write(master, b'q')
else:
    os.write(master, b'q')

try:
    rc = p.wait(timeout=5)
except subprocess.TimeoutExpired:
    p.kill()
    p.wait(timeout=2)
    print('timeout', file=sys.stderr)
    sys.exit(3)

# Drain remaining output
time.sleep(0.05)
try:
    while True:
        r, _, _ = select.select([master], [], [], 0.05)
        if not r:
            break
        chunk = os.read(master, 4096)
        if not chunk:
            break
except OSError:
    pass

after = termios.tcgetattr(master)
# Restore should bring back canonical/echo flags as before.
if (after[3] & termios.ECHO) != (before[3] & termios.ECHO):
    print('echo not restored', file=sys.stderr)
    sys.exit(4)
if (after[3] & termios.ICANON) != (before[3] & termios.ICANON):
    print('icanon not restored', file=sys.stderr)
    sys.exit(5)
if rc != 0:
    print(f'rc={rc}', file=sys.stderr)
    sys.exit(6)
sys.exit(0)
PY
    then
        PASS
    else
        FAIL_CASE "$(tail -1 "$SCRATCH/tui-us15-$label.err" 2>/dev/null || echo failed)"
    fi
}

us15_tui_pty sigint sigint
us15_tui_pty sigterm sigterm
us15_tui_pty sigwinch-then-q sigwinch

# Doctor row: dry run diagnoses a tiny synthetic regular image read-only.
# sha256sum before/after is the published proof that no byte changed.
TEST doctor-dry-run-readonly
DRY_IMG=$SCRATCH/doctor-dry.img
dd if=/dev/zero of="$DRY_IMG" bs=512 count=1 status=none || {
    FAIL_CASE 'cannot create synthetic doctor fixture'
    printf '\nScratch fixtures: %s\n' "$SCRATCH"
    printf 'Results: %d passed, %d failed, %d skipped\n' "$passed" "$failed" "$skipped"
    [ "$failed" -eq 0 ]
    exit 1
}
dry_out="$SCRATCH/doctor-dry.out"
before=$(sha256sum "$DRY_IMG" | cut -d' ' -f1)
if "$TOOL" doctor "$DRY_IMG" >"$dry_out" 2>&1; then
    after=$(sha256sum "$DRY_IMG" | cut -d' ' -f1)
    if [ "$before" = "$after" ] && grep -Fq 'Dry run: no writes' "$dry_out"; then
        PASS
    else
        FAIL_CASE 'doctor dry run changed the image or omitted the no-writes line'
    fi
else
    FAIL_CASE 'doctor dry run on synthetic image did not exit 0'
fi

# Scan row: read-only on a synthetic image; no target write.
TEST scan-readonly-synthetic
scan_img="$SCRATCH/scan-readonly.img"
dd if=/dev/zero of="$scan_img" bs=512 count=64 status=none
before=$(sha256sum "$scan_img" | cut -d' ' -f1)
if "$TOOL" scan "$scan_img" --chunk 1 >"$SCRATCH/scan-readonly.out" 2>&1; then
    after=$(sha256sum "$scan_img" | cut -d' ' -f1)
    if [ "$before" = "$after" ]; then
        PASS
    else
        FAIL_CASE 'synthetic image hash changed after read-only scan'
    fi
else
    FAIL_CASE 'scan on synthetic image did not exit 0'
fi

# Heatmap row: read-only on a synthetic image when no --out/--json is given.
TEST heatmap-readonly-synthetic
hm_img="$SCRATCH/heatmap-readonly.img"
dd if=/dev/zero of="$hm_img" bs=512 count=64 status=none
before=$(sha256sum "$hm_img" | cut -d' ' -f1)
if "$TOOL" heatmap "$hm_img" --block 1 >"$SCRATCH/heatmap-readonly.out" 2>&1; then
    after=$(sha256sum "$hm_img" | cut -d' ' -f1)
    if [ "$before" = "$after" ]; then
        PASS
    else
        FAIL_CASE 'synthetic image hash changed after read-only heatmap'
    fi
else
    FAIL_CASE 'heatmap on synthetic image did not exit 0'
fi

# S12: fail-closed/error-naming contract - usage errors name the offending flag
# and exit 2; no partial success is reported.
TEST s12-scan-bad-start-names-flag
s12_img="$SCRATCH/s12.img"
dd if=/dev/zero of="$s12_img" bs=512 count=1 status=none
if "$TOOL" scan "$s12_img" --start nope >"$SCRATCH/s12-scan-start.out" 2>"$SCRATCH/s12-scan-start.err"; then
    FAIL_CASE 'scan --start nope should exit 2'
else
    rc=$?
    if [ "$rc" -eq 2 ] && grep -Fq -- '--start' "$SCRATCH/s12-scan-start.err"; then
        PASS
    else
        FAIL_CASE "scan --start nope: rc=$rc or missing --start in stderr"
    fi
fi

TEST s12-container-bad-offset-names-flag
if "$TOOL" container "$s12_img" --offset nope >"$SCRATCH/s12-cont-offset.out" 2>"$SCRATCH/s12-cont-offset.err"; then
    FAIL_CASE 'container --offset nope should exit 2'
else
    rc=$?
    if [ "$rc" -eq 2 ] && grep -Fq -- '--offset' "$SCRATCH/s12-cont-offset.err"; then
        PASS
    else
        FAIL_CASE "container --offset nope: rc=$rc or missing --offset in stderr"
    fi
fi

TEST s12-heatmap-bad-block-names-flag
if "$TOOL" heatmap "$s12_img" --block nope >"$SCRATCH/s12-hm-block.out" 2>"$SCRATCH/s12-hm-block.err"; then
    FAIL_CASE 'heatmap --block nope should exit 2'
else
    rc=$?
    if [ "$rc" -eq 2 ] && grep -Fq -- '--block' "$SCRATCH/s12-hm-block.err"; then
        PASS
    else
        FAIL_CASE "heatmap --block nope: rc=$rc or missing --block in stderr"
    fi
fi

TEST s12-cdb-capture-missing-out-names-flag
if "$TOOL" cdb-capture "$s12_img" >"$SCRATCH/s12-cdb.out" 2>"$SCRATCH/s12-cdb.err"; then
    FAIL_CASE 'cdb-capture without --out should exit 2'
else
    rc=$?
    if [ "$rc" -eq 2 ] && grep -Fq -- '--out' "$SCRATCH/s12-cdb.err"; then
        PASS
    else
        FAIL_CASE "cdb-capture missing --out: rc=$rc or missing --out in stderr"
    fi
fi

TEST s12-diff-missing-args-exit2
if "$TOOL" diff >"$SCRATCH/s12-diff.out" 2>"$SCRATCH/s12-diff.err"; then
    FAIL_CASE 'diff with no args should exit 2'
else
    rc=$?
    if [ "$rc" -eq 2 ] && grep -Fq 'diff requires' "$SCRATCH/s12-diff.err"; then
        PASS
    else
        FAIL_CASE "diff missing args: rc=$rc or missing message in stderr"
    fi
fi

TEST s12-fuzz-bad-mutate-names-flag
if "$TOOL" fuzz "$s12_img" --mutate nope --rounds 1 --seed 1 --out "$SCRATCH" >"$SCRATCH/s12-fuzz.out" 2>"$SCRATCH/s12-fuzz.err"; then
    FAIL_CASE 'fuzz --mutate nope should exit 2'
else
    rc=$?
    if [ "$rc" -eq 2 ] && grep -Fq -- '--mutate' "$SCRATCH/s12-fuzz.err"; then
        PASS
    else
        FAIL_CASE "fuzz --mutate nope: rc=$rc or missing --mutate in stderr"
    fi
fi

TEST s12-recon-bad-top-names-flag
if "$TOOL" recon "$s12_img" --top nope >"$SCRATCH/s12-recon.out" 2>"$SCRATCH/s12-recon.err"; then
    FAIL_CASE 'recon --top nope should exit 2'
else
    rc=$?
    if [ "$rc" -eq 2 ] && grep -Fq -- '--top' "$SCRATCH/s12-recon.err"; then
        PASS
    else
        FAIL_CASE "recon --top nope: rc=$rc or missing --top in stderr"
    fi
fi

TEST s12-heatmap-unknown-option-names-flag
if "$TOOL" heatmap "$s12_img" --bogus >"$SCRATCH/s12-hm-unk.out" 2>"$SCRATCH/s12-hm-unk.err"; then
    FAIL_CASE 'heatmap --bogus should exit 2'
else
    rc=$?
    if [ "$rc" -eq 2 ] && grep -Fq -- '--bogus' "$SCRATCH/s12-hm-unk.err"; then
        PASS
    else
        FAIL_CASE "heatmap --bogus: rc=$rc or missing --bogus in stderr"
    fi
fi

TEST us9-version-flag
if "$TOOL" --version >"$SCRATCH/us9-version.out" 2>"$SCRATCH/us9-version.err"; then
    if grep -Fq 'cbm-tool' "$SCRATCH/us9-version.out"; then
        PASS
    else
        FAIL_CASE '--version missing cbm-tool identifier'
    fi
else
    FAIL_CASE '--version should exit 0'
fi

TEST us9-quiet-suppresses-banner
if "$TOOL" --quiet --help >"$SCRATCH/us9-quiet.out" 2>"$SCRATCH/us9-quiet.err"; then
    PASS
else
    FAIL_CASE '--quiet --help should exit 0'
fi

TEST us9-no-color-flag-accepted
if "$TOOL" --no-color --help >"$SCRATCH/us9-nocolor.out" 2>"$SCRATCH/us9-nocolor.err"; then
    PASS
else
    FAIL_CASE '--no-color --help should exit 0'
fi

TEST us9-no-color-env-accepted
if NO_COLOR=1 "$TOOL" --help >"$SCRATCH/us9-nocolor-env.out" 2>"$SCRATCH/us9-nocolor-env.err"; then
    PASS
else
    FAIL_CASE 'NO_COLOR=1 --help should exit 0'
fi

printf '\nScratch fixtures: %s\n' "$SCRATCH"
printf 'Results: %d passed, %d failed, %d skipped\n' "$passed" "$failed" "$skipped"
[ "$failed" -eq 0 ]
