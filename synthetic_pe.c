/* synthetic_pe.c - build a minimal PE32 with a single import descriptor
 *
 * Shared by test_cdb_shim (in-process shim tests) and mk_synthetic_pe (the
 * file form used by test_gap_closure.sh). Layout: one .idata section holding
 * one import descriptor, one OFT/IAT slot, the DLL name and the
 * IMAGE_IMPORT_BY_NAME for DeviceIoControl. Nothing here is derived from a
 * vendor binary.
 */
#include <stdint.h>
#include <string.h>

#include "pelib.h"
#include "synthetic_pe.h"

#define SYN_PEOFF 0x80u
#define SYN_OPT 224u
#define SYN_SEC_RVA 0x1000u
#define SYN_SEC_RAW 0x200u
#define SYN_SEC_SIZE 0x400u
#define SYN_IMPORT_SIZE 40u
#define SYN_OFT_RVA 0x1040u
#define SYN_IAT_RVA 0x1050u
#define SYN_DLL_RVA 0x1060u
#define SYN_HINT_RVA 0x1070u

size_t synthetic_pe_size(void) {
    return (size_t)SYN_SEC_RAW + (size_t)SYN_SEC_SIZE;
}

static void put16(unsigned char *p, size_t o, uint16_t v) {
    p[o] = (unsigned char)(v & 0xffu);
    p[o + 1] = (unsigned char)((v >> 8) & 0xffu);
}

static void put32(unsigned char *p, size_t o, uint32_t v) {
    p[o] = (unsigned char)(v & 0xffu);
    p[o + 1] = (unsigned char)((v >> 8) & 0xffu);
    p[o + 2] = (unsigned char)((v >> 16) & 0xffu);
    p[o + 3] = (unsigned char)((v >> 24) & 0xffu);
}

int synthetic_pe_build_import(unsigned char *buf, size_t len) {
    size_t pe = SYN_PEOFF, opt = pe + 24u, sh = opt + SYN_OPT;

    if (!buf || len < synthetic_pe_size()) return -1;

    memset(buf, 0, len);
    buf[0] = 'M';
    buf[1] = 'Z';
    put32(buf, 0x3c, (uint32_t)pe);
    memcpy(buf + pe, "PE\0\0", 4);
    put16(buf, pe + 4, 0x14c);        /* IMAGE_FILE_MACHINE_I386 */
    put16(buf, pe + 6, 1);            /* one section */
    put16(buf, pe + 20, (uint16_t)SYN_OPT);
    put16(buf, opt, 0x10b);           /* PE32 */
    put32(buf, opt + 28, PE_BASE);
    put32(buf, opt + 56, PE_MAPSZ);   /* pe_call_void's state lives at 0x131328 */
    put32(buf, opt + 92, 16u);        /* NumberOfRvaAndSizes */
    put32(buf, opt + 104, SYN_SEC_RVA); /* data directory[1]: import RVA */
    put32(buf, opt + 108, SYN_IMPORT_SIZE);

    memcpy(buf + sh, ".idata\0\0", 8);
    put32(buf, sh + 8, SYN_SEC_SIZE); /* VirtualSize */
    put32(buf, sh + 12, SYN_SEC_RVA); /* VirtualAddress */
    put32(buf, sh + 16, SYN_SEC_SIZE); /* SizeOfRawData */
    put32(buf, sh + 20, SYN_SEC_RAW); /* PointerToRawData */
    /* IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA | MEM_EXECUTE | MEM_READ:
     * recon only scans the first executable section, so the fixture must mark
     * its one section executable for the kit's recon step to run. */
    put32(buf, sh + 36, 0x60000060u);

    /* Import descriptor at file 0x200 (RVA 0x1000); 0x214 is the zero
     * terminator. RVA 0x1040 -> file 0x240, etc. */
    put32(buf, 0x200, SYN_OFT_RVA);
    put32(buf, 0x200 + 12, SYN_DLL_RVA);
    put32(buf, 0x200 + 16, SYN_IAT_RVA);
    put32(buf, 0x240, SYN_HINT_RVA);  /* OriginalFirstThunk[0] */
    put32(buf, 0x250, SYN_HINT_RVA);  /* FirstThunk[0] - patched by pelib */
    memcpy(buf + 0x260, "kernel32.dll", 13);
    put16(buf, 0x270, 0);             /* IMAGE_IMPORT_BY_NAME hint */
    memcpy(buf + 0x272, "DeviceIoControl", 16);
    return 0;
}
