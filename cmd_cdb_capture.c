/* cmd_cdb_capture.c - vendor CDB control-code capture (wave 5E/G1) */
#include "cmd_cdb_capture.h"
#include "cdb_shim.h"
#include "cli_json.h"
#include "pelib.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* parse_unsigned_arg is defined in main.c; forward-declare to avoid duplication. */
int parse_unsigned_arg(const char *s, unsigned long *out);

static void print_cdb_capture_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s cdb-capture <pe-path> --out <capture-file> [--export <name>]\n"
        "                        [--arg0 N] [--arg1 N] [--arg2 N]\n"
        "  --out <file>    required capture file; devices/directories are refused\n"
        "  --export <name> optional PE export called with three uint32 words\n"
        "  Exit: 0 ok, 1 runtime error, 2 usage error.\n",
        prog);
}

int cdb_capture_mode(int argc, char **argv, FILE *json_out) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_cdb_capture_usage(stdout, argv[0] ? argv[0] : "cbm-tool");
            return 0;
        }
    }
    const char *path = (argc >= 3) ? argv[2] : NULL;
    const char *out = NULL;
    const char *export_name = NULL;
    uint32_t args[3] = {0u, 0u, 0u};
    pe_image_t *img = NULL;
    uint32_t rva = 0;
    size_t events = 0;
    int rc = 0, called = 0;

    if (!path || !*path || path[0] == '-') {
        fprintf(stderr, "Error: cdb-capture requires <pe-path>\n");
        print_cdb_capture_usage(stderr, argv[0]);
        return 2;
    }
    if (access(path, F_OK) != 0) {
        fprintf(stderr, "Error: cdb-capture <pe-path> cannot access '%s'\n", path);
        print_cdb_capture_usage(stderr, argv[0]);
        return 2;
    }
    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            print_cdb_capture_usage(stdout, argv[0]);
            return 0;
        }
        if (strcmp(a, "--out") == 0 || strcmp(a, "--export") == 0) {
            if (++i >= argc || !argv[i][0]) {
                fprintf(stderr, "Error: %s needs a non-empty path\n", a);
                print_cdb_capture_usage(stderr, argv[0]);
                return 2;
            }
            if (strcmp(a, "--out") == 0) out = argv[i];
            else export_name = argv[i];
        } else if (strcmp(a, "--arg0") == 0 || strcmp(a, "--arg1") == 0 ||
                   strcmp(a, "--arg2") == 0) {
            unsigned long slot;
            int idx = (a[6] == '0') ? 0 : (a[6] == '1') ? 1 : 2;
            if (++i >= argc || parse_unsigned_arg(argv[i], &slot) != 0) {
                fprintf(stderr, "Error: %s needs a non-negative integer\n", a);
                print_cdb_capture_usage(stderr, argv[0]);
                return 2;
            }
            args[idx] = (uint32_t)slot;
        } else {
            fprintf(stderr, "Error: unknown cdb-capture option '%s'\n", a);
            print_cdb_capture_usage(stderr, argv[0]);
            return 2;
        }
    }
    if (!out || (export_name && !*export_name)) {
        fprintf(stderr, "Error: cdb-capture requires --out <capture-file>\n");
        print_cdb_capture_usage(stderr, argv[0]);
        return 2;
    }
    if (cdb_capture_open(out) != 0) return 1;
    if (pe_load(&img, path, cdb_shim_hooks()) != 0 || !img) {
        fprintf(stderr, "Error: cdb-capture cannot load PE '%s'\n", path);
        cdb_capture_close();
        return 1;
    }
    if (export_name) {
        if (pe_export(img, export_name, &rva) != 0) {
            fprintf(stderr, "Error: cdb-capture --export '%s' not found in '%s'\n",
                    export_name, path);
            rc = 1;
        } else if (pe_call_void(img, rva, args, sizeof args) != 0) {
            fprintf(stderr, "Error: cdb-capture --export '%s' call failed\n", export_name);
            rc = 1;
        } else {
            called = 1;
        }
    }
    events = cdb_capture_count();
    pe_unload(img);
    cdb_capture_close();

    if (json_out && rc == 0) {
        cbm_json_t j;
        cbm_json_object_begin(&j, json_out, "cdb-capture", "ok");
        cbm_json_field_string(&j, "path", path);
        cbm_json_field_string(&j, "capture", out);
        cbm_json_field_string(&j, "export", export_name ? export_name : "");
        cbm_json_field_bool(&j, "called", called);
        cbm_json_field_u64(&j, "events", (unsigned long long)events);
        cbm_json_end(&j);
    } else if (!json_out) {
        printf("CDB capture: %s\n", out);
        printf("Events: %lu\n", (unsigned long)events);
        printf("Export: %s (%s)\n", export_name ? export_name : "(none)",
               called ? "called" : "not called");
    }
    return rc;
}
