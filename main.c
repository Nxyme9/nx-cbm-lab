/* main.c - Linux-native CBMUsbDisk tool entry point
 *
 * Modes:
 *   cbm-tool                 self-test (crypto/container/pacing/layout/nand logic)
 *   cbm-tool <blockdev>      self-test + real-device validation (read-only layout,
 *                             then safe read/write/restore on unpartitioned tail)
 *   cbm-tool container <path> [options]
 *                            read/decrypt/inspect/re-encrypt one 85688-byte
 *                            container; write only with --write-back/--output
 *   cbm-tool diff <a.plain> <b.plain> [--context N]
 *                            byte diff + entropy delta + heatmap, offline
 *   cbm-tool fuzz <container> --mutate N --rounds N --seed N [--out <dir>]
 *                            deterministic offline mutation corpus
 *   cbm-tool scan <device> [--start LBA] [--end LBA] [--chunk MiB]
 *                            [--carve <dir>] [--json <report>]
 *                            read-only forensic candidate scan; optional
 *                            carved containers and deterministic JSON report
 *   cbm-tool heatmap <device|image> [--block MiB] [--width N]
 *                            [--out <png>] [--json <path>]
 *                            read-only block-entropy PNG + JSON sidecar;
 *                            writes nothing without --out/--json
 *   cbm-tool doctor <device|image> [--repair-mbr --yes --backup <file>]
 *                            [--window-gib 26|27|28]
 *                            default READ-ONLY diagnosis; repair only with
 *                            all three flags plus a verified backup
 *   cbm-tool tui <device|image>
 *                            strictly read-only ANSI live view; q/ESC quits,
 *                            never opens the target for writing
 *   cbm-tool cdb-capture <pe-path> --out <capture-file> [--export <name>]
 *                            [--arg0 N] [--arg1 N] [--arg2 N]
 *                            shimmed PE import capture; writes only --out
 *   cbm-tool recon <pe> [--top N] [--all] [--json]
 *                            read-only heuristic ranking of candidate
 *                            block-cipher functions in a vendor PE
 *   cbm-tool trust <device|observation.json> --baseline <json> [--json]
 *                            read-only host-observable fingerprint compare;
 *                            fails closed without a baseline, never opens
 *                            the device for I/O, never claims firmware
 *   cbm-tool telemetry --listen :PORT [--device PATH] [--state-file PATH]
 *                            read-only Prometheus exporter; loopback by default
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/time.h>
#include <termios.h>
#include <linux/fs.h>

#include "tea_crypto.h"
#include "cbm_backend.h"
#include "tea_native.h"
#include "cbm_container.h"
#include "vault.h"
#include "trust.h"
#include "telemetry.h"
#include "cbm_file.h"
#include "cbm_inspect.h"
#include "paced_write.h"
#include "usb_mass.h"
#include "cbm_layout.h"
#include "nand_info.h"
#include "cbm_diff.h"
#include "cbm_decode.h"
#include "cbm_fuzz.h"
#include "cbm_scan.h"
#include "cbm_scan_report.h"
#include "entropy_map.h"
#include "png_write.h"
#include "cbm_doctor.h"
#include "cbm_tui.h"
#include "cli_json.h"
#include "cdb_shim.h"
#include "cmd_cdb_capture.h"
#include "cmd_container.h"
#include "cmd_common.h"
#include "cmd_diff.h"
#include "cmd_fuzz.h"
#include "cmd_heatmap.h"
#include "cmd_scan.h"
#include "cmd_tui.h"
#include "recon.h"

/* Published RE artifact key (see .gitleaks.toml allowlist). */
static const char CBM_TEA_KEY[] = "1a2b3c4d5e6fTENG";

/* Strip bare --json before mode argument parsing. scan/heatmap keep the old
 * sidecar spelling: --json followed by a non-flag token is still a path, while
 * a final --json or one followed by another flag is the compact stdout form.
 * container/diff/fuzz/doctor have no sidecar, so --json is always bare.
 * Returns the updated argc and sets *json when a bare --json was removed. */
static int strip_json_flags(int argc, char **argv, int *json) {
    int cmd_idx = 1;
    *json = 0;
    /* --json before the command name is always the bare stdout form. */
    while (cmd_idx < argc && strcmp(argv[cmd_idx], "--json") == 0) {
        *json = 1;
        for (int k = cmd_idx; k + 1 < argc; k++) argv[k] = argv[k + 1];
        argv[--argc] = NULL;
    }
    int sidecar = 0;
    if (cmd_idx < argc)
        sidecar = (strcmp(argv[cmd_idx], "scan") == 0 ||
                   strcmp(argv[cmd_idx], "heatmap") == 0);
    for (int i = cmd_idx + 1; i < argc;) {
        if (strcmp(argv[i], "--json") != 0) { i++; continue; }
        if (sidecar && i + 1 < argc && argv[i + 1][0] != '-') {
            i += 2; /* --json <path> sidecar: leave both tokens to the mode */
            continue;
        }
        *json = 1;
        for (int k = i; k + 1 < argc; k++) argv[k] = argv[k + 1];
        argv[--argc] = NULL;
    }
    return argc;
}

/* JSON mode runs the unchanged mode function with stdout pointed at a scratch
 * file (so human prose is suppressed without touching dozens of print sites)
 * and stderr pointed at a second scratch file. On success the one object the
 * mode emitted is copied to the real stdout; on failure that partial object is
 * discarded and a single error object is built from the captured human error.
 * stderr is always replayed byte-for-byte. Nothing here changes a mode's
 * return code or writes to the target. */
typedef struct {
    FILE *json_buf;
    FILE *err_buf;
    FILE *prose_sink;
    int saved_out;
    int saved_err;
} cbm_json_capture_t;

static void json_capture_restore(cbm_json_capture_t *c) {
    (void)fflush(stdout);
    (void)fflush(stderr);
    if (c->saved_out >= 0) {
        (void)dup2(c->saved_out, STDOUT_FILENO);
        (void)close(c->saved_out);
        c->saved_out = -1;
    }
    if (c->saved_err >= 0) {
        (void)dup2(c->saved_err, STDERR_FILENO);
        (void)close(c->saved_err);
        c->saved_err = -1;
    }
}

static int json_capture_start(cbm_json_capture_t *c) {
    c->json_buf = NULL;
    c->err_buf = NULL;
    c->prose_sink = NULL;
    c->saved_out = -1;
    c->saved_err = -1;
    c->json_buf = tmpfile();
    c->err_buf = tmpfile();
    c->prose_sink = tmpfile();
    if (!c->json_buf || !c->err_buf || !c->prose_sink) goto fail;
    (void)fflush(stdout);
    (void)fflush(stderr);
    c->saved_out = dup(STDOUT_FILENO);
    c->saved_err = dup(STDERR_FILENO);
    if (c->saved_out < 0 || c->saved_err < 0 ||
        dup2(fileno(c->prose_sink), STDOUT_FILENO) < 0 ||
        dup2(fileno(c->err_buf), STDERR_FILENO) < 0)
        goto fail;
    return 0;
fail:
    json_capture_restore(c);
    if (c->json_buf) (void)fclose(c->json_buf);
    if (c->err_buf) (void)fclose(c->err_buf);
    if (c->prose_sink) (void)fclose(c->prose_sink);
    c->json_buf = NULL;
    c->err_buf = NULL;
    c->prose_sink = NULL;
    return -1;
}

static void json_capture_copy(FILE *src, FILE *dst) {
    char buf[4096];
    size_t n;
    rewind(src);
    while ((n = fread(buf, 1, sizeof(buf), src)) > 0)
        if (fwrite(buf, 1, n, dst) != n) break;
}

/* Flatten captured human errors into one escaped JSON string. */
static void json_capture_message(FILE *src, char *dst, size_t len) {
    size_t n = 0;
    if (!dst || !len) return;
    rewind(src);
    int ch;
    while (n + 1u < len && (ch = fgetc(src)) != EOF) {
        if (ch == '\n' || ch == '\r' || ch == '\t') ch = ' ';
        dst[n++] = (char)ch;
    }
    dst[n] = '\0';
    while (n > 0u && dst[n - 1u] == ' ') dst[--n] = '\0';
}

static void json_capture_finish(cbm_json_capture_t *c, int rc,
                                const char *command) {
    json_capture_restore(c);
    json_capture_copy(c->err_buf, stderr);
    (void)fflush(stderr);
    if (rc == 0) {
        (void)fseek(c->json_buf, 0L, SEEK_END);
        long sz = ftell(c->json_buf);
        if (sz > 0) {
            json_capture_copy(c->json_buf, stdout);
        } else {
            cbm_json_t j;
            cbm_json_object_begin(&j, stdout, command ? command : "cbm-tool", "ok");
            cbm_json_end(&j);
        }
    } else {
        /* If the mode already emitted a JSON object, preserve it. */
        (void)fseek(c->json_buf, 0L, SEEK_END);
        long sz = ftell(c->json_buf);
        if (sz > 0) {
            json_capture_copy(c->json_buf, stdout);
        } else {
            char msg[1024];
            json_capture_message(c->err_buf, msg, sizeof(msg));
            cbm_json_error(stdout, command, msg[0] ? msg : "command failed");
        }
    }
    (void)fflush(stdout);
    (void)fclose(c->json_buf);
    (void)fclose(c->err_buf);
    (void)fclose(c->prose_sink);
}

static int g_quiet = 0;
static int g_no_color = 0;

/* Parse global flags once, before mode dispatch. Recognised flags are stripped
 * from argv so modes never treat them as unknown options. */
static int parse_backend_flags(int argc, char **argv) {
    int backend = CBM_BACKEND_NATIVE; /* native is the no-PE default */
    int out = 1;                      /* preserve argv[0] */
    g_quiet = 0;
    {
        const char *no_color = getenv("NO_COLOR");
        g_no_color = (no_color && no_color[0] != '\0') ? 1 : 0;
    }
    for (int i = 1; i < argc; i++) {
        int parsed;
        if (strcmp(argv[i], "--quiet") == 0) {
            g_quiet = 1;
        } else if (strcmp(argv[i], "--no-color") == 0) {
            g_no_color = 1;
        } else if (cbm_backend_from_arg(argv[i], &parsed) == 0) {
            backend = parsed;         /* last flag wins */
        } else {
            argv[out++] = argv[i];
        }
    }
    argv[out] = NULL;
    cbm_backend_set(backend);
    return out;
}

void print_backend(void) {
    if (cbm_backend_get() == CBM_BACKEND_PE)
        printf("Crypto backend: PE harness (cross-check)\n");
    else
        printf("Crypto backend: native (clean-room)\n");
}

/* PE is an explicit opt-in: the only path comes from CBM_PE_PATH; there is no
 * compiled-in vendor default. Native mode never needs this value. */
const char *pe_path_from_env(void) {
    const char *p = getenv("CBM_PE_PATH");
    return (p && *p) ? p : NULL;
}

/* PE mode only: report whether the clean-room cipher matches the vendor
 * oracle. Runs BEFORE tea_init() because the selfcheck maps and unmaps the PE
 * at 0x400000 itself and would otherwise clobber the live backend mapping. */
void print_pe_selfcheck(const char *pe_path) {
    if (!pe_path || cbm_backend_get() != CBM_BACKEND_PE ||
        access(pe_path, F_OK) != 0)
        return; /* a missing PE is reported by tea_init() as a hard error */
    printf("PE self-check: %s\n",
           tea_native_selfcheck(pe_path) == 0
               ? "PASS (native byte-identical to PE)"
               : "FAIL (native differs from PE)");
}

static int selftest(void) {
    printf("=== Self-Test ===\n");
    print_backend();
    const char *pe_path = pe_path_from_env();
    if (cbm_backend_get() == CBM_BACKEND_PE && !pe_path) {
        fprintf(stderr, "Error: --pe-crypto requires CBM_PE_PATH (no vendor binary default)\n");
        return 1;
    }
    print_pe_selfcheck(pe_path);
    if (tea_init(pe_path) != 0) {
        if (cbm_backend_get() == CBM_BACKEND_PE)
            fprintf(stderr, "Failed to initialize crypto: PE harness '%s' could not load\n",
                    pe_path);
        else
            fprintf(stderr, "Failed to initialize crypto: native backend unavailable\n");
        return 1;
    }
    printf("Crypto initialized\n");

    unsigned char test_data[64];
    for (int i = 0; i < 64; i++) test_data[i] = (unsigned char)(i * 7 + 3);
    unsigned char enc_copy[64];
    memcpy(enc_copy, test_data, 64);
    const char *key = CBM_TEA_KEY;

    if (tea_encrypt(enc_copy, 64, key) != 0) {
        fprintf(stderr, "Encrypt failed\n"); tea_cleanup(); return 1;
    }
    if (tea_decrypt(enc_copy, 64, key) != 0 || memcmp(enc_copy, test_data, 64) != 0) {
        fprintf(stderr, "Roundtrip mismatch\n"); tea_cleanup(); return 1;
    }
    printf("TEA roundtrip OK (64 bytes)\n");

    printf("CBM Container: %d bytes; HLEN(85688)=%zu\n",
           CBM_CONTAINER_SIZE, cbm_compute_hlen(85688));

    paced_writer_t pw;
    paced_init(&pw);
    printf("Paced writer: burst=%d bytes, cooldown=%d sec\n",
           PACED_BURST_SIZE, PACED_COOLDOWN_SEC);

    tea_cleanup();
    return 0;
}

/* Validate a real USB mass-storage device. Read-only layout checks plus a
 * write/read/restore roundtrip in the unpartitioned tail (outside the MBR
 * window), so no filesystem data is touched. */
static int verify_device(const char *path) {
    printf("\n=== Real-Device Validation: %s ===\n", path);
    usb_mass_dev_t dev;
    if (usb_mass_open(path, &dev) != 0) {
        fprintf(stderr, "open failed (need disk group / root?) \n");
        return 1;
    }
    long long cap = usb_mass_capacity(&dev);
    printf("Capacity (BLKGETSIZE64): %lld bytes (%lld sectors)\n",
           cap, cap / CBM_SECTOR_SIZE);
    if (cap < (long long)CBM_EXPECTED_WINDOW_SECTORS * CBM_SECTOR_SIZE) {
        fprintf(stderr, "capacity below 28 GiB window\n");
        usb_mass_close(&dev);
        return 1;
    }

    /* MBR + layout */
    unsigned char mbr[CBM_SECTOR_SIZE];
    if (usb_mass_read_at(&dev, mbr, CBM_SECTOR_SIZE, 0) != 0) {
        fprintf(stderr, "MBR read failed\n"); usb_mass_close(&dev); return 1;
    }
    cbm_layout_t L;
    if (cbm_layout_parse(mbr, CBM_SECTOR_SIZE, &L) != 0) {
        fprintf(stderr, "MBR parse failed (bad signature)\n");
        usb_mass_close(&dev); return 1;
    }
    printf("MBR signature: 0x55AA OK; partitions: %d\n", L.part_count);
    for (int i = 0; i < L.part_count; i++) {
        printf("  part%d: type=0x%02x start=%llu size=%llu sectors (%llu MiB)\n",
               i + 1, L.parts[i].type, L.parts[i].start_lba, L.parts[i].size_lba,
               L.parts[i].size_lba / (1024 * 1024 / CBM_SECTOR_SIZE));
    }
    unsigned long long disk_sectors = (unsigned long long)(cap / CBM_SECTOR_SIZE);
    if (cbm_layout_validate(&L, disk_sectors) != 0) {
        fprintf(stderr, "DJ partition layout validation FAILED\n");
        usb_mass_close(&dev); return 1;
    }
    printf("DJ partition layout: MATCH (512M/4G/rest within 28G window)\n");

    /* NAND controller identity (host-observable) */
    const char *devname = strrchr(path, '/');
    devname = devname ? devname + 1 : path;
    nand_info_t ni;
    if (nand_info_probe(devname, &ni) == 0) {
        printf("USB controller: vid=%s pid=%s vendor='%s' model='%s' driver=%s\n",
               ni.vendor_id, ni.product_id, ni.vendor, ni.model,
               ni.driver[0] ? ni.driver : "(unknown)");
        printf("Chipsbank-class controller: %s\n",
               nand_info_is_chipsbank(&ni) ? "YES" : "NO");
    } else {
        printf("USB controller identity: not available via sysfs\n");
    }

    /* Safe write/read/restore on unpartitioned tail outside MBR window. */
    unsigned long long last_part_end = 0;
    for (int i = 0; i < L.part_count; i++) {
        unsigned long long end = L.parts[i].start_lba + L.parts[i].size_lba;
        if (end > last_part_end) last_part_end = end;
    }
    unsigned long long scratch = last_part_end + 1024;
    if (scratch + 1 >= disk_sectors) {
        fprintf(stderr, "no unpartitioned tail after last partition "
                        "(last part ends at LBA %llu, disk has %llu sectors)\n",
                last_part_end, disk_sectors);
        usb_mass_close(&dev); return 1;
    }
    long long off = (long long)(scratch * CBM_SECTOR_SIZE);

    unsigned char orig[CBM_SECTOR_SIZE], pat[CBM_SECTOR_SIZE], rb[CBM_SECTOR_SIZE];
    if (usb_mass_read_at(&dev, orig, CBM_SECTOR_SIZE, off) != 0) {
        fprintf(stderr, "scratch read failed\n"); usb_mass_close(&dev); return 1;
    }
    for (int i = 0; i < CBM_SECTOR_SIZE; i++) pat[i] = (unsigned char)(i * 13 + 7);
    if (usb_mass_write_at(&dev, pat, CBM_SECTOR_SIZE, off) != 0) {
        fprintf(stderr, "scratch write failed\n"); usb_mass_close(&dev); return 1;
    }
    if (usb_mass_read_at(&dev, rb, CBM_SECTOR_SIZE, off) != 0 ||
        memcmp(rb, pat, CBM_SECTOR_SIZE) != 0) {
        if (usb_mass_write_at(&dev, orig, CBM_SECTOR_SIZE, off) != 0)
            fprintf(stderr, "write/read verify FAILED; restore write also FAILED "
                            "(test pattern may remain at LBA %llu)\n", scratch);
        else
            fprintf(stderr, "write/read verify FAILED\n");
        usb_mass_close(&dev); return 1;
    }
    printf("Write/read roundtrip at LBA %llu: OK\n", scratch);
    if (usb_mass_write_at(&dev, orig, CBM_SECTOR_SIZE, off) != 0) {
        fprintf(stderr, "scratch restore write failed\n"); usb_mass_close(&dev); return 1;
    }
    if (usb_mass_read_at(&dev, rb, CBM_SECTOR_SIZE, off) != 0 ||
        memcmp(rb, orig, CBM_SECTOR_SIZE) != 0) {
        fprintf(stderr, "restore verify FAILED\n"); usb_mass_close(&dev); return 1;
    }
    printf("Original sector restored and verified: OK\n");

    usb_mass_close(&dev);
    printf("Real-device validation: PASS\n");
    return 0;
}

/* Strict non-negative decimal parser for --offset / --min-string. */
int parse_nonneg_ll(const char *s, long long *out) {
    if (!s || !*s || !out) return -1;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    if (errno != 0 || !end || end == s || *end != '\0' || v < 0) return -1;
    *out = v;
    return 0;
}

/* ---- deterministic offline fuzz mode ----------------------------------- */

/* Strict non-negative decimal LBA / MiB parser (64-bit, no sign, no suffix). */
int parse_nonneg_ull(const char *s, unsigned long long *out) {
    if (!s || !*s || !out || s[0] == '-') return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || end == s || *end != '\0') return -1;
    *out = v;
    return 0;
}

/* Strict non-negative integer bounded to unsigned (the fuzz API's type). */
int parse_unsigned_arg(const char *s, unsigned long *out) {
    if (!s || !*s || !out) return -1;
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || !end || end == s || *end != '\0' || v > UINT_MAX) return -1;
    *out = v;
    return 0;
}



/* D1: uniform dispatch table.  Every CLI mode exposes the same signature so
 * main() can resolve a command name to its handler without a long if/else
 * chain.  Thin wrappers adapt the modes whose helpers take (stdout, stderr). */
typedef int (*cbm_mode_fn)(int argc, char **argv, FILE *json_out);

static int w_vault(int a, char **v, FILE *j)   { return vault_cli_ex(a, v, stdout, stderr, j); }
static int w_trust(int a, char **v, FILE *j)   { return trust_cli_ex(a, v, stdout, stderr, j); }
static int w_doctor(int a, char **v, FILE *j) { return cbm_doctor_cli_ex(a, v, stdout, stderr, j); }
static int w_recon(int a, char **v, FILE *j)    { return recon_cli_ex(a, v, stdout, stderr, j); }
static int w_telemetry(int a, char **v, FILE *j){ return telemetry_cli_ex(a, v, stdout, stderr, j); }
static int w_tui(int a, char **v, FILE *j)     { (void)j; return tui_mode(a, v); }

typedef struct { const char *name; cbm_mode_fn fn; const char *desc; } cbm_mode_entry_t;

static const cbm_mode_entry_t CBM_MODES[] = {
    { "vault",       w_vault,       "encrypted secret store on a container" },
    { "trust",       w_trust,       "BadUSB descriptor trust scanner" },
    { "container",   container_mode, "container inspect/dump/inject" },
    { "diff",        diff_mode,     "classification-aware body diff" },
    { "fuzz",        fuzz_mode,     "deterministic mutation lab" },
    { "scan",        scan_mode,     "read-only structural container scan" },
    { "heatmap",     heatmap_mode,  "entropy visualisation" },
    { "doctor",      w_doctor,      "health checks and repair" },
    { "tui",         w_tui,         "interactive terminal UI" },
    { "cdb-capture", cdb_capture_mode, "vendor CDB control-code capture" },
    { "recon",       w_recon,       "universal RE framework" },
    { "telemetry",   w_telemetry,   "Prometheus exporter" },
};
#define CBM_MODE_COUNT (sizeof(CBM_MODES) / sizeof(CBM_MODES[0]))

int main(int argc, char **argv) {
    argc = parse_backend_flags(argc, argv);
    /* D1/D3: --version and --list-modes discovery flags. */
    int want_json = 0;
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], "--json") == 0) { want_json = 1; break; }
    if (argc >= 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0)) {
        if (want_json) {
            cbm_json_t j;
            cbm_json_object_begin(&j, stdout, "--version", "ok");
            cbm_json_field_string(&j, "version", "1.0.0");
            cbm_json_field_string(&j, "product", "cbm-aptool-linux");
            cbm_json_end(&j);
        } else {
            printf("cbm-tool 1.0.0 (cbm-aptool-linux)\n");
        }
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--list-modes") == 0) {
        if (want_json) {
            cbm_json_t j;
            cbm_json_object_begin(&j, stdout, "--list-modes", "ok");
            cbm_json_array_begin(&j, "modes");
            for (size_t mi = 0; mi < CBM_MODE_COUNT; mi++) {
                cbm_json_element_object(&j);
                cbm_json_field_string(&j, "name", CBM_MODES[mi].name);
                cbm_json_field_string(&j, "description", CBM_MODES[mi].desc);
                cbm_json_object_end(&j);
            }
            cbm_json_array_end(&j);
            cbm_json_end(&j);
        } else {
            printf("Available modes:\n");
            for (size_t mi = 0; mi < CBM_MODE_COUNT; mi++)
                printf("  %-14s %s\n", CBM_MODES[mi].name, CBM_MODES[mi].desc);
        }
        return 0;
    }
    if (argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        if (want_json) {
            cbm_json_t j;
            cbm_json_object_begin(&j, stdout, "--help", "ok");
            cbm_json_field_string(&j, "usage", "cbm-tool [--version|-V] [--list-modes] [--help|-h] [--quiet] [--no-color] | cbm-tool <mode> [args] [--json] [--quiet] [--no-color]");
            cbm_json_array_begin(&j, "modes");
            for (size_t mi = 0; mi < CBM_MODE_COUNT; mi++) {
                cbm_json_element_object(&j);
                cbm_json_field_string(&j, "name", CBM_MODES[mi].name);
                cbm_json_field_string(&j, "description", CBM_MODES[mi].desc);
                cbm_json_object_end(&j);
            }
            cbm_json_array_end(&j);
            cbm_json_end(&j);
        } else {
            printf("Usage: cbm-tool [--version|-V] [--list-modes] [--help|-h] [--quiet] [--no-color]\n");
            printf("       cbm-tool <mode> [args] [--json] [--quiet] [--no-color]\n\n");
            printf("Modes:\n");
            for (size_t mi = 0; mi < CBM_MODE_COUNT; mi++)
                printf("  %-14s %s\n", CBM_MODES[mi].name, CBM_MODES[mi].desc);
            printf("\nExit codes: 0 ok, 1 runtime error, 2 usage error.\n");
        }
        return 0;
    }
    int json = 0;
    argc = strip_json_flags(argc, argv, &json);
    const char *command = (argc >= 2) ? argv[1] : NULL;
    cbm_json_capture_t cap;
    FILE *json_out = NULL;
    if (json && json_capture_start(&cap) != 0) json = 0; /* fall back to prose */
    if (json) json_out = cap.json_buf;
    int rc = 0;

    if (!json && !g_quiet && !(command && strcmp(command, "telemetry") == 0)) {
        printf("CBMUsbDisk Linux-Native Tool v1.0\n");
        printf("==================================\n\n");
    }
    /* --all-hits is scan-only. Reject it before dispatch so no other mode and
     * no bare invocation can mistake it for a device path or ignore it. */
    if (argc >= 2 && strcmp(argv[1], "scan") != 0) {
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--all-hits") == 0) {
                fprintf(stderr, "Error: --all-hits is only valid with scan\n");
                rc = 2;
                goto done;
            }
        }
    }
    /* Container/vault/trust/fuzz/scan modes load the crypto backend themselves
     * and must not run the selftest first (that would init/cleanup TEA twice).
     * diff and heatmap are pure byte analysis and need no crypto at all.
     * doctor/tui are read-only diagnostics except the explicitly authorised
     * repair path. recon is a pure read-only PE analysis and needs no crypto
     * backend. trust is a read-only descriptor comparison and never opens the
     * device for I/O. telemetry is a read-only Prometheus exporter that binds
     * loopback by default and never opens a device for writing. All twelve
     * subcommands are dispatched before the device path so nothing can be
     * mistaken for a block-device argument. */
    /* D1: dispatch via table instead of a long if/else chain. */
    if (argc >= 2) {
        int dispatched = 0;
        for (size_t mi = 0; mi < CBM_MODE_COUNT; mi++) {
            if (strcmp(argv[1], CBM_MODES[mi].name) == 0) {
                rc = CBM_MODES[mi].fn(argc, argv, json_out);
                dispatched = 1;
                break;
            }
        }
        if (dispatched) goto done;
    }
    if (argc > 1) {
        int has_container = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--container") == 0) { has_container = 1; break; }
        }
        if (has_container) {
            /* Rebuild argv as "container <path> [opts]" for container_mode. */
            if (argc < 0 || (size_t)(argc + 1) > (size_t)-1 / sizeof(char *)) {
                rc = 1;
                goto done;
            }
            char **nargv = (char **)malloc((size_t)(argc + 1) * sizeof(char *));
            if (!nargv) { rc = 1; goto done; }
            nargv[0] = argv[0];
            nargv[1] = (char *)"container";
            nargv[2] = argv[1];
            int ni = 3;
            for (int i = 2; i < argc; i++) {
                if (strcmp(argv[i], "--container") == 0) continue;
                nargv[ni++] = argv[i];
            }
            nargv[ni] = NULL;
            rc = container_mode(ni, nargv, json_out);
            free(nargv);
        } else
            rc = verify_device(argv[1]);
    }
    else if (selftest() != 0)
        rc = 1;
    else
        printf("\nAll systems operational.\n");

done:
    if (json) json_capture_finish(&cap, rc, command);
    return rc;
}
