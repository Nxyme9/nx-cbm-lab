/* cmd_diff.c - classification-aware body diff (wave 5C) */
#include "cmd_diff.h"
#include "cbm_decode.h"
#include "cbm_diff.h"
#include "cli_json.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

static void print_diff_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s diff <a.plain> <b.plain> [--context N]\n"
        "  --context N   merge spans separated by <= N bytes (default 3)\n"
        "  Exit: 0 ok, 1 runtime error, 2 usage error.\n",
        prog);
}

static int read_plain_file(const char *path, unsigned char **buf, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseeko(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    off_t end = ftello(f);
    if (end < 0 || (unsigned long long)end > (unsigned long long)SIZE_MAX ||
        fseeko(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    unsigned char *data = (unsigned char *)malloc((size_t)end ? (size_t)end : 1u);
    if (!data) { fclose(f); return -1; }
    size_t got = end ? fread(data, 1, (size_t)end, f) : 0;
    int bad = ferror(f) || got != (size_t)end;
    fclose(f);
    if (bad) { free(data); return -1; }
    *buf = data;
    *len = (size_t)end;
    return 0;
}

static void print_body_entropy(const char *label, double value) {
    unsigned scaled = (unsigned)(value * 1000000.0 + 0.5);
    printf("%s %u.%06u\n", label, scaled / 1000000u, scaled % 1000000u);
}

int diff_mode(int argc, char **argv, FILE *json_out) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_diff_usage(stdout, argv[0] ? argv[0] : "cbm-tool");
            return 0;
        }
    }
    const char *a_path = (argc >= 3) ? argv[2] : NULL;
    const char *b_path = (argc >= 4) ? argv[3] : NULL;
    long long ctx = 3;

    if (!a_path || !b_path) {
        fprintf(stderr, "Error: diff requires two plain body files\n");
        print_diff_usage(stderr, argv[0]);
        return 2;
    }
    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--context") == 0) {
            if (++i >= argc || parse_nonneg_ll(argv[i], &ctx) != 0 ||
                (unsigned long long)ctx > (unsigned long long)SIZE_MAX) {
                fprintf(stderr, "Error: --context needs a non-negative integer\n");
                print_diff_usage(stderr, argv[0]);
                return 2;
            }
        } else {
            fprintf(stderr, "Error: unknown diff option '%s'\n", argv[i]);
            print_diff_usage(stderr, argv[0]);
            return 2;
        }
    }

    unsigned char *a = NULL, *b = NULL;
    size_t alen = 0, blen = 0;
    if (read_plain_file(a_path, &a, &alen) != 0) {
        fprintf(stderr, "Error: cannot read plain body '%s'\n", a_path);
        free(a);
        return 1;
    }
    if (read_plain_file(b_path, &b, &blen) != 0) {
        fprintf(stderr, "Error: cannot read plain body '%s'\n", b_path);
        free(a); free(b);
        return 1;
    }

    printf("=== Diff Mode: %s vs %s ===\n", a_path, b_path);
    printf("body sizes: a=%zu b=%zu context=%lld\n", alen, blen, ctx);
    puts("--- Body entropy (bits/byte) ---");
    print_body_entropy("entropy_body_a", cbm_decode_entropy(a, alen));
    print_body_entropy("entropy_body_b", cbm_decode_entropy(b, blen));
    puts("--- Changed ranges / heatmap ---");
    cbm_diff_print(a, alen, b, blen, (size_t)ctx, stdout);
    if (json_out) {
        size_t common = alen < blen ? alen : blen;
        size_t rcap = common / 2u + 2u;
        cbm_diff_range_t *ranges = NULL;
        size_t nr = 0;
        if (rcap <= SIZE_MAX / sizeof(*ranges)) {
            ranges = (cbm_diff_range_t *)malloc(rcap * sizeof(*ranges));
            if (ranges)
                nr = cbm_diff_ranges(a, alen, b, blen, (size_t)ctx, ranges, rcap);
        }
        cbm_json_t j;
        cbm_json_object_begin(&j, json_out, "diff", "ok");
        cbm_json_field_string(&j, "a", a_path);
        cbm_json_field_string(&j, "b", b_path);
        cbm_json_field_u64(&j, "body_len_a", (unsigned long long)alen);
        cbm_json_field_u64(&j, "body_len_b", (unsigned long long)blen);
        cbm_json_field_u64(&j, "context", (unsigned long long)ctx);
        cbm_json_field_fixed6(&j, "entropy_body_a", cbm_decode_entropy(a, alen));
        cbm_json_field_fixed6(&j, "entropy_body_b", cbm_decode_entropy(b, blen));
        cbm_json_field_u64(&j, "changed_ranges", (unsigned long long)nr);
        cbm_json_field_u64(&j, "changed_bytes",
                           (unsigned long long)cbm_diff_changed_bytes(a, alen, b, blen));
        cbm_json_end(&j);
        free(ranges);
    }
    free(a); free(b);
    return 0;
}
