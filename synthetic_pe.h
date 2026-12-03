/* synthetic_pe.h - synthetic PE32 fixture with one kernel32 import (test use)
 *
 * Extracted from test_cdb_shim.c so the gap-closure kit test can produce the
 * same fixture through mk_synthetic_pe. The file is built from constants in
 * synthetic_pe.c and imports only kernel32.dll!DeviceIoControl: no vendor
 * bytes, no vendor path, no device node.
 */
#ifndef SYNTHETIC_PE_H
#define SYNTHETIC_PE_H

#include <stddef.h>

/* Total file size of the fixture in bytes (section raw offset + raw size). */
size_t synthetic_pe_size(void);

/* Fill buf (at least synthetic_pe_size() bytes) with the fixture.
 * Returns 0 on success, -1 when buf is NULL or len is too small; on failure
 * the buffer contents are unspecified. */
int synthetic_pe_build_import(unsigned char *buf, size_t len);

#endif /* SYNTHETIC_PE_H */
