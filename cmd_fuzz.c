/* cmd_fuzz.c - deterministic offline fuzz mode (wave 5C) */
#include "cmd_fuzz.h"
#include "cbm_fuzz.h"
#include "cbm_backend.h"
#include "cli_json.h"
#include "cmd_common.h"
#include "tea_crypto.h"

#include <stdio.h>
#include <string.h>

static void print_fuzz_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s fuzz <container> --mutate N --rounds N --seed N [--out <dir>]\n"
        "  --out <dir>   existing directory for round-NNN.cbm and manifest.txt\n"
        "                (required: fuzz never writes outside --out)\n"
        "  Exit: 0 ok, 1 runtime error, 2 usage error.\n",
        prog);
}

int fuzz_mode(int argc, char **argv, FILE *json_out) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_fuzz_usage(stdout, argv[0] ? argv[0] : "cbm-tool");
            return 0;
        }
    }
    const char *path = (argc >= 3) ? argv[2] : NULL;
    const char *out = NULL;
    unsigned long mutate = 0, rounds = 0, seed = 0;
    int have_mutate = 0, have_rounds = 0, have_seed = 0;

    if (!path) {
        fprintf(stderr, "Error: fuzz requires a container path\n");
        print_fuzz_usage(stderr, argv[0]);
        return 2;
    }
    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--mutate") == 0 || strcmp(a, "--rounds") == 0 ||
            strcmp(a, "--seed") == 0) {
            unsigned long *slot = (strcmp(a, "--mutate") == 0) ? &mutate
                                : (strcmp(a, "--rounds") == 0) ? &rounds : &seed;
            if (++i >= argc || parse_unsigned_arg(argv[i], slot) != 0) {
                fprintf(stderr, "Error: %s needs a non-negative integer\n", a);
                print_fuzz_usage(stderr, argv[0]);
                return 2;
            }
            if (slot == &mutate) have_mutate = 1;
            else if (slot == &rounds) have_rounds = 1;
            else have_seed = 1;
        } else if (strcmp(a, "--out") == 0) {
            if (++i >= argc || !argv[i][0]) {
                fprintf(stderr, "Error: --out needs a directory path\n");
                print_fuzz_usage(stderr, argv[0]);
                return 2;
            }
            out = argv[i];
        } else {
            fprintf(stderr, "Error: unknown fuzz option '%s'\n", a);
            print_fuzz_usage(stderr, argv[0]);
            return 2;
        }
    }
    if (!have_mutate || !have_rounds || !have_seed || !out) {
        fprintf(stderr, "Error: fuzz requires --mutate, --rounds, --seed and --out\n");
        print_fuzz_usage(stderr, argv[0]);
        return 2;
    }

    const char *pe_path = pe_path_from_env();
    if (cbm_backend_get() == CBM_BACKEND_PE && !pe_path) {
        fprintf(stderr, "Error: --pe-crypto requires CBM_PE_PATH (no vendor binary default)\n");
        return 2;
    }
    printf("=== Fuzz Mode: %s ===\n", path);
    print_backend();
    if (cbm_backend_get() == CBM_BACKEND_PE)
        printf("Loading TEA cores from PE: %s\n", pe_path);
    print_pe_selfcheck(pe_path);
    if (tea_init(pe_path) != 0) {
        fprintf(stderr, "Error: failed to initialize crypto backend\n");
        return 1;
    }
    printf("Crypto initialized\n");

    char err[256];
    err[0] = '\0';
    if (cbm_fuzz_run(path, out, (unsigned)mutate, (unsigned)rounds,
                     seed, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error: %s\n", err[0] ? err : "fuzz run failed");
        tea_cleanup();
        return 1;
    }
    printf("Fuzz corpus: seed %lu, %u rounds x %u mutations -> '%s'\n",
           seed, (unsigned)rounds, (unsigned)mutate, out);
    printf("Fuzz mode: corpus verified (decrypt -> mutate -> encrypt -> decrypt)\n");
    if (json_out) {
        cbm_json_t j;
        cbm_json_object_begin(&j, json_out, "fuzz", "ok");
        cbm_json_field_string(&j, "path", path);
        cbm_json_field_u64(&j, "seed", (unsigned long long)seed);
        cbm_json_field_u64(&j, "rounds", (unsigned long long)rounds);
        cbm_json_field_u64(&j, "mutations", (unsigned long long)mutate);
        cbm_json_field_string(&j, "out", out);
        cbm_json_field_bool(&j, "corpus_verified", 1);
        cbm_json_end(&j);
    }
    tea_cleanup();
    return 0;
}
