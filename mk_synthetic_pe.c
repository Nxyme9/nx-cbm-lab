/* mk_synthetic_pe.c - write the synthetic PE32 fixture used by the tests
 *
 * Usage: mk_synthetic_pe <out-file>
 *
 * The fixture is built from constants in synthetic_pe.c (one kernel32.dll
 * DeviceIoControl import). It exists so the gap-closure kit test can exercise
 * `cbm-tool cdb-capture` end to end without a vendor binary.
 */
#include <stdio.h>

#include "synthetic_pe.h"

int main(int argc, char **argv) {
    unsigned char buf[4096];
    size_t size = synthetic_pe_size();
    FILE *f;

    if (argc != 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <out-file>\n", argv[0]);
        return 2;
    }
    if (size > sizeof buf || synthetic_pe_build_import(buf, sizeof buf) != 0) {
        fprintf(stderr, "Error: cannot build the synthetic PE fixture\n");
        return 1;
    }
    f = fopen(argv[1], "wb");
    if (!f) {
        perror(argv[1]);
        return 1;
    }
    if (fwrite(buf, 1, size, f) != size) {
        fprintf(stderr, "Error: short write to '%s'\n", argv[1]);
        fclose(f);
        return 1;
    }
    if (fclose(f) != 0) {
        fprintf(stderr, "Error: close failed for '%s'\n", argv[1]);
        return 1;
    }
    printf("Wrote %lu-byte synthetic PE: %s\n", (unsigned long)size, argv[1]);
    return 0;
}
