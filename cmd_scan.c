/* cmd_scan.c - read-only forensic scan mode (wave 5B) */
#include "cmd_scan.h"
#include "cbm_backend.h"
#include "cbm_container.h"
#include "cbm_layout.h"
#include "cbm_scan.h"
#include "cbm_scan_report.h"
#include "cli_json.h"
#include "cmd_common.h"
#include "tea_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static void print_scan_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s scan <device|image> [--start LBA] [--end LBA] [--chunk MiB]\n"
        "                            [--carve <dir>] [--json <report>] [--all-hits]\n"
        "  --start LBA   first INCLUSIVE 512-byte LBA (default 0)\n"
        "  --end LBA     last INCLUSIVE 512-byte LBA (default: last LBA)\n"
        "  --chunk MiB   read chunk size, minimum 1 (default 8)\n"
        "  --carve <dir> write hit-NNN-<offset>.cbm (85688 bytes per hit)\n"
        "  --json <rpt>  write a deterministic JSON report\n"
        "  --all-hits    keep every candidate, including close distinct containers\n"
        "Scan is READ-ONLY: --carve/--json write only to the explicit local paths.\n"
        "Hits are CANDIDATES, not confirmed containers; magic is UNVERIFIED and\n"
        "advisory, detection uses the structural probe. Exit: 0 ok, 1 runtime\n"
        "error, 2 usage error.\n",
        prog);
}

int image_last_lba(const char *path, unsigned long long *last_lba) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    unsigned long long bytes;
    if (S_ISBLK(st.st_mode)) {
        char syspath[256];
        const char *base = strrchr(path, '/');
        base = base ? base + 1 : path;
        snprintf(syspath, sizeof(syspath), "/sys/block/%s/size", base);
        FILE *sf = fopen(syspath, "r");
        unsigned long long sectors = 0;
        int sys_ok = 0;
        if (sf) {
            if (fscanf(sf, "%llu", &sectors) == 1 && sectors > 0) {
                bytes = sectors * (unsigned long long)CBM_SECTOR_SIZE;
                sys_ok = 1;
            }
            fclose(sf);
        }
        if (!sys_ok) {
            int fd = open(path, O_RDONLY);
            if (fd < 0) return -1;
            int ok = (ioctl(fd, BLKGETSIZE64, &bytes) == 0 && bytes > 0);
            close(fd);
            if (!ok) return -1;
        }
    } else if (S_ISREG(st.st_mode)) {
        bytes = (unsigned long long)st.st_size;
    } else {
        return -1;
    }
    *last_lba = bytes ? (bytes - 1ULL) / (unsigned long long)CBM_SECTOR_SIZE : 0ULL;
    return 0;
}

int scan_mode(int argc, char **argv, FILE *json_out) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_scan_usage(stdout, argv[0] ? argv[0] : "cbm-tool");
            return 0;
        }
    }
    const char *path = NULL;
    const char *carve = NULL, *json_report = NULL;
    unsigned long long start_lba = 0ULL, end_lba = 0ULL, chunk_mib = 8ULL;
    int have_end = 0, all_hits = 0;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--all-hits") == 0) {
            all_hits = 1;
        } else if (strcmp(a, "--start") == 0 || strcmp(a, "--end") == 0) {
            unsigned long long *slot = (a[2] == 's') ? &start_lba : &end_lba;
            if (++i >= argc || parse_nonneg_ull(argv[i], slot) != 0) {
                fprintf(stderr, "Error: %s needs a non-negative LBA\n", a);
                print_scan_usage(stderr, argv[0]);
                return 2;
            }
            if (slot == &end_lba) have_end = 1;
        } else if (strcmp(a, "--chunk") == 0) {
            if (++i >= argc || parse_nonneg_ull(argv[i], &chunk_mib) != 0 ||
                chunk_mib < 1ULL) {
                fprintf(stderr, "Error: --chunk needs a positive integer (MiB)\n");
                print_scan_usage(stderr, argv[0]);
                return 2;
            }
        } else if (strcmp(a, "--carve") == 0 || strcmp(a, "--json") == 0) {
            if (++i >= argc || !argv[i][0]) {
                fprintf(stderr, "Error: %s needs a local path\n", a);
                print_scan_usage(stderr, argv[0]);
                return 2;
            }
            if (a[2] == 'c') carve = argv[i];
            else json_report = argv[i];
        } else if (a[0] == '-' && a[1] != '\0') {
            fprintf(stderr, "Error: unknown scan option '%s'\n", a);
            print_scan_usage(stderr, argv[0]);
            return 2;
        } else if (!path) {
            path = a;
        } else {
            fprintf(stderr, "Error: unexpected scan argument '%s'\n", a);
            print_scan_usage(stderr, argv[0]);
            return 2;
        }
    }
    if (!path || !path[0]) {
        fprintf(stderr, "Error: scan requires a device or image path\n");
        print_scan_usage(stderr, argv[0]);
        return 2;
    }
    if (!have_end && image_last_lba(path, &end_lba) != 0) {
        fprintf(stderr, "Error: cannot determine image size for '%s'\n", path);
        return 1;
    }
    if (start_lba > end_lba) {
        fprintf(stderr, "Error: --start LBA is after --end LBA\n");
        print_scan_usage(stderr, argv[0]);
        return 2;
    }
    const unsigned long long max_lba =
        (ULLONG_MAX - (unsigned long long)(CBM_SECTOR_SIZE - 1)) /
        (unsigned long long)CBM_SECTOR_SIZE;
    if (start_lba > max_lba || end_lba > max_lba) {
        fprintf(stderr, "Error: --start/--end LBA exceeds the addressable byte range\n");
        return 2;
    }
    if (chunk_mib > (unsigned long long)(SIZE_MAX / 1048576ULL)) {
        fprintf(stderr, "Error: --chunk too large for this build\n");
        return 2;
    }
    const size_t chunk_bytes = (size_t)(chunk_mib * 1048576ULL);
    if (chunk_bytes <= 2u * CBM_CONTAINER_SIZE +
                       (size_t)CBM_SECTOR_SIZE) {
        fprintf(stderr, "Error: --chunk must exceed the scanner overlap (2 containers + 1 LBA)\n");
        return 2;
    }

    char err[256];
    err[0] = '\0';
    if (json_report && cbm_scan_report_check_output(json_report, path, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error: %s\n", err);
        return 2;
    }
    if (carve && cbm_scan_report_check_output(carve, path, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error: %s\n", err);
        return 2;
    }

    const unsigned long long start_byte =
        start_lba * (unsigned long long)CBM_SECTOR_SIZE;
    const unsigned long long end_byte =
        end_lba * (unsigned long long)CBM_SECTOR_SIZE +
        (unsigned long long)(CBM_SECTOR_SIZE - 1);

    const char *pe_path = pe_path_from_env();
    if (cbm_backend_get() == CBM_BACKEND_PE && !pe_path) {
        fprintf(stderr, "Error: --pe-crypto requires CBM_PE_PATH (no vendor binary default)\n");
        return 1;
    }
    printf("=== Scan Mode: %s ===\n", path);
    print_backend();
    if (cbm_backend_get() == CBM_BACKEND_PE)
        printf("Loading TEA cores from PE: %s\n", pe_path);
    printf("Range: LBA %llu-%llu (bytes %llu-%llu)\n",
           start_lba, end_lba, start_byte, end_byte);
    printf("Chunk: %llu MiB (%zu bytes)\n", chunk_mib, chunk_bytes);
    puts("Detection: structural probe only; magic UNVERIFIED/advisory");
    if (all_hits) puts("Candidates: exhaustive (--all-hits; candidates only)");
    if (tea_init(pe_path) != 0) {
        fprintf(stderr, "Error: failed to initialize crypto backend\n");
        return 1;
    }

    cbm_scan_hit_t *hits = NULL;
    size_t n = 0;
    int rc = 1;
    if (cbm_scan_image_ex(path, start_byte, end_byte, chunk_bytes, NULL, 0,
                          all_hits ? 0 : 1, &hits, &n, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error: %s\n", err[0] ? err : "scan failed");
        goto out;
    }
    printf("Candidates: %zu\n", n);
    puts("offset_bytes header_hex entropy_bits_per_byte sha256_hex token_count [offset:token]...");
    cbm_scan_print(stdout, hits, n);
    if (json_report) {
        if (cbm_scan_write_json(json_report, path, hits, n, err, sizeof(err)) != 0) {
            fprintf(stderr, "Error: %s\n", err[0] ? err : "JSON write failed");
            goto out;
        }
        printf("JSON report: %s\n", json_report);
    }
    if (carve) {
        if (cbm_scan_carve(carve, path, hits, n, err, sizeof(err)) != 0) {
            fprintf(stderr, "Error: %s\n", err[0] ? err : "carve failed");
            goto out;
        }
        printf("Carved %zu candidate container(s) into '%s'\n", n, carve);
    }
    if (!json_report && !carve) puts("No report written (read-only default).");
    puts("Scan complete: candidates only, not confirmed containers.");
    if (json_out) {
        cbm_json_t jb;
        cbm_json_object_begin(&jb, json_out, "scan", "ok");
        cbm_json_field_string(&jb, "path", path);
        cbm_json_field_u64(&jb, "start_lba", start_lba);
        cbm_json_field_u64(&jb, "end_lba", end_lba);
        cbm_json_field_u64(&jb, "candidates", (unsigned long long)n);
        cbm_json_field_bool(&jb, "all_hits", all_hits);
        cbm_json_array_begin(&jb, "hits");
        for (size_t i = 0; i < n; i++) {
            const cbm_scan_hit_t *h = &hits[i];
            char sha[65];
            for (size_t k = 0; k < 32u; k++)
                snprintf(sha + k * 2u, 3u, "%02x", (unsigned)h->sha256[k]);
            size_t nt = h->token_count > 8u ? 8u : h->token_count;
            cbm_json_element_object(&jb);
            cbm_json_field_u64(&jb, "offset", h->offset);
            cbm_json_field_u64(&jb, "header", h->header);
            cbm_json_field_fixed6(&jb, "entropy", h->entropy);
            cbm_json_field_string(&jb, "sha256", sha);
            cbm_json_array_begin(&jb, "tokens");
            for (size_t k = 0; k < nt; k++) {
                cbm_json_element_object(&jb);
                cbm_json_field_u64(&jb, "offset", h->token_offsets[k]);
                cbm_json_field_string(&jb, "text", h->tokens[k]);
                cbm_json_object_end(&jb);
            }
            cbm_json_array_end(&jb);
            cbm_json_object_end(&jb);
        }
        cbm_json_array_end(&jb);
        cbm_json_end(&jb);
    }
    rc = 0;
out:
    cbm_scan_free_hits(hits);
    tea_cleanup();
    return rc;
}
