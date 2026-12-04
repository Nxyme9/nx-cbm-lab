/* cmd_container.c - file-level container mode (wave 5A/5C) */
#include "cmd_container.h"
#include "cbm_backend.h"
#include "cbm_container.h"
#include "cbm_decode.h"
#include "cbm_file.h"
#include "cbm_inspect.h"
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

static const char CBM_TEA_KEY[] = "1a2b3c4d5e6fTENG";

static void print_container_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s container <path> [options]\n"
        "Options:\n"
        "  --offset N       byte offset on block device (default 0)\n"
        "  --write-back     write re-encrypted container back to target\n"
        "  --output <p>     write re-encrypted container to a different file\n"
        "  --hex-full       full hex dump (default: first 320 + last 320 bytes)\n"
        "  --min-string N   minimum printable string length (default 4)\n"
        "  --dump-plain <p> write decrypted body (85687 bytes) to file <p>\n"
        "  --inject <p>     replace decrypted body with exact-size file <p> before re-encrypt\n"
        "  Exit: 0 ok, 1 runtime error, 2 usage error.\n",
        prog);
}

/* File-level container mode: decrypt, inspect, re-encrypt, verify. Writes
 * nothing unless --write-back or --output is given (safe default). */
int container_mode(int argc, char **argv, FILE *json_out) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_container_usage(stdout, argv[0] ? argv[0] : "cbm-tool");
            return 0;
        }
    }
    const char *path = (argc >= 3) ? argv[2] : NULL;
    const char *output = NULL;
    const char *dump_plain = NULL;
    const char *inject = NULL;
    long long offset = 0;
    long long min_string = 4;
    int write_back = 0, hex_full = 0;

    if (!path) {
        fprintf(stderr, "Error: container mode requires <path>\n");
        print_container_usage(stderr, argv[0]);
        return 2;
    }

    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--offset") == 0) {
            if (++i >= argc || parse_nonneg_ll(argv[i], &offset) != 0) {
                fprintf(stderr, "Error: --offset needs a non-negative byte count\n");
                print_container_usage(stderr, argv[0]);
                return 2;
            }
        } else if (strcmp(a, "--output") == 0) {
            if (++i >= argc || !argv[i][0]) {
                fprintf(stderr, "Error: --output needs a file path\n");
                print_container_usage(stderr, argv[0]);
                return 2;
            }
            output = argv[i];
        } else if (strcmp(a, "--min-string") == 0) {
            if (++i >= argc || parse_nonneg_ll(argv[i], &min_string) != 0) {
                fprintf(stderr, "Error: --min-string needs a non-negative length\n");
                print_container_usage(stderr, argv[0]);
                return 2;
            }
        } else if (strcmp(a, "--write-back") == 0) {
            write_back = 1;
        } else if (strcmp(a, "--hex-full") == 0) {
            hex_full = 1;
        } else if (strcmp(a, "--dump-plain") == 0) {
            if (++i >= argc || !argv[i][0]) {
                fprintf(stderr, "Error: --dump-plain needs a file path\n");
                print_container_usage(stderr, argv[0]);
                return 2;
            }
            dump_plain = argv[i];
        } else if (strcmp(a, "--inject") == 0) {
            if (++i >= argc || !argv[i][0]) {
                fprintf(stderr, "Error: --inject needs a file path\n");
                print_container_usage(stderr, argv[0]);
                return 2;
            }
            inject = argv[i];
        } else if (strcmp(a, "--container") == 0) {
            /* no-op: accepted for device-mode invocation (cbm-tool <dev> --container) */
        } else {
            fprintf(stderr, "Error: unknown container option '%s'\n", a);
            print_container_usage(stderr, argv[0]);
            return 2;
        }
    }

    const size_t body_len = CBM_CONTAINER_SIZE - CBM_HEADER_SIZE; /* 85687 */
    /* Any minimum longer than the body simply yields no strings; clamp so a
     * huge value cannot wrap when converted to size_t on 32-bit. */
    size_t min_run = (min_string > (long long)body_len) ? body_len : (size_t)min_string;
    unsigned char orig_cipher[CBM_CONTAINER_SIZE];
    unsigned char plain[CBM_CONTAINER_SIZE];
    unsigned char reenc[CBM_CONTAINER_SIZE];
    int rc = 1;

    printf("=== Container Mode: %s ===\n", path);
    print_backend();
    printf("Target type: %s; offset: %lld bytes\n",
           cbm_file_is_blockdev(path) ? "block device" : "regular file", offset);
    if (output) printf("Output file: %s (offset 0)\n", output);
    if (write_back) printf("Write-back: enabled\n");
    if (dump_plain) printf("Dump plaintext: %s\n", dump_plain);
    if (inject) printf("Inject plaintext: %s\n", inject);

    const char *pe_path = pe_path_from_env();
    if (cbm_backend_get() == CBM_BACKEND_PE && !pe_path) {
        fprintf(stderr, "Error: --pe-crypto requires CBM_PE_PATH (no vendor binary default)\n");
        return 2;
    }
    if (cbm_backend_get() == CBM_BACKEND_PE)
        printf("Loading TEA cores from PE: %s\n", pe_path);
    print_pe_selfcheck(pe_path);
    if (tea_init(pe_path) != 0) {
        if (cbm_backend_get() == CBM_BACKEND_PE)
            fprintf(stderr, "Error: failed to initialize crypto (TEA PE '%s' could not load); cannot proceed\n",
                    pe_path);
        else
            fprintf(stderr, "Error: failed to initialize crypto (native backend); cannot proceed\n");
        return 1;
    }
    printf("Crypto initialized\n");

    /* Offset validation for block-device targets. */
    if (cbm_file_is_blockdev(path)) {
        int _fd = open(path, O_RDONLY);
        if (_fd >= 0) {
            long long _cap = 0;
            if (ioctl(_fd, BLKGETSIZE64, &_cap) == 0 && _cap > 0) {
                if (offset < 0 || (long long)CBM_CONTAINER_SIZE > _cap - offset) {
                    fprintf(stderr, "Error: --offset %lld + %d exceeds device capacity %lld\n",
                            offset, CBM_CONTAINER_SIZE, _cap);
                    close(_fd);
                    goto out;
                }
            }
            close(_fd);
        }
    }

    if (cbm_file_read(path, offset, orig_cipher, CBM_CONTAINER_SIZE) != 0) {
        fprintf(stderr, "Error: failed to read %d bytes from '%s' at offset %lld\n",
                CBM_CONTAINER_SIZE, path, offset);
        goto out;
    }
    printf("Read %d bytes from '%s' at offset %lld\n",
           CBM_CONTAINER_SIZE, path, offset);

    cbm_status_t enc = cbm_check_encrypted(orig_cipher, CBM_CONTAINER_SIZE);
    printf("Header byte: 0x%02x\n", orig_cipher[0]);
    printf("Encrypted flag: %s\n",
           enc == CBM_ERR_ENCRYPTED ? "YES (high bit set)" : "NO (high bit clear)");
    if (enc == CBM_ERR_SIZE) {
        fprintf(stderr, "Error: header check failed (invalid container size)\n");
        goto out;
    }

    memcpy(plain, orig_cipher, CBM_CONTAINER_SIZE);
    if (cbm_cbc_decrypt(plain + CBM_HEADER_SIZE, body_len, CBM_TEA_KEY) != 0) {
        fprintf(stderr, "Error: TEA decryption of %zu-byte body failed\n", body_len);
        goto out;
    }
    printf("Decrypted body: %zu bytes\n", body_len);

    if (inject) {
        FILE *inf = fopen(inject, "rb");
        if (!inf) {
            fprintf(stderr, "Error: cannot open inject file '%s': %s\n", inject, strerror(errno));
            goto out;
        }
        if (fseeko(inf, 0, SEEK_END) != 0) {
            fprintf(stderr, "Error: cannot seek inject file '%s'\n", inject);
            fclose(inf);
            goto out;
        }
        long long inject_size = ftello(inf);
        if (inject_size < 0 || inject_size != (long long)body_len) {
            fprintf(stderr, "Error: inject file '%s' must be exactly %zu bytes (got %lld)\n",
                    inject, body_len, inject_size);
            fclose(inf);
            goto out;
        }
        if (fseeko(inf, 0, SEEK_SET) != 0) {
            fprintf(stderr, "Error: cannot rewind inject file '%s'\n", inject);
            fclose(inf);
            goto out;
        }
        size_t got = fread(plain + CBM_HEADER_SIZE, 1, body_len, inf);
        int inject_err = ferror(inf);
        if (fclose(inf) != 0) inject_err = 1;
        if (inject_err || got != body_len) {
            fprintf(stderr, "Error: failed to read %zu bytes from inject file '%s'\n", body_len, inject);
            goto out;
        }
        printf("Injected %zu bytes from '%s' into plaintext body\n", body_len, inject);
    }

    if (dump_plain) {
        if (cbm_file_is_blockdev(dump_plain)) {
            fprintf(stderr, "Error: --dump-plain must not target a block device\n");
            goto out;
        }
        FILE * outf = fopen(dump_plain, "wb");
        if (!outf) {
            fprintf(stderr, "Error: cannot open dump file '%s': %s\n", dump_plain, strerror(errno));
            goto out;
        }
        size_t put = fwrite(plain + CBM_HEADER_SIZE, 1, body_len, outf);
        int dump_err = (put != body_len || fflush(outf) != 0);
        if (fclose(outf) != 0) dump_err = 1;
        if (dump_err) {
            unlink(dump_plain);
            fprintf(stderr, "Error: failed to write %zu bytes to dump file '%s'\n", body_len, dump_plain);
            goto out;
        }
        printf("Dumped %zu bytes of plaintext to '%s'\n", body_len, dump_plain);
    }

    puts("\n--- Plaintext inspection ---");
    fputs("[stats]\n", stdout);
    cbm_inspect_stats(plain + CBM_HEADER_SIZE, body_len, stdout);
    fputs("\n[hex dump]\n", stdout);
    /* Design asks for first 256 + last 64 bytes (= 320 total), but
     * cbm_inspect_hex splits a cap symmetrically and cannot express an
     * asymmetric head/tail. Using 640 (= 320 head + 320 tail) shows a
     * symmetric window with double the design's byte count. */
    cbm_inspect_hex(plain + CBM_HEADER_SIZE, body_len, hex_full ? 0 : 640, stdout);
    printf("\n[strings (minimum length %zu)]\n", min_run);
    cbm_inspect_strings(plain + CBM_HEADER_SIZE, body_len, min_run, stdout);
    fputs("\n[known tokens]\n", stdout);
    cbm_inspect_tokens(plain + CBM_HEADER_SIZE, body_len, stdout);

    puts("\n--- Roundtrip verification ---");
    memcpy(reenc, plain, CBM_CONTAINER_SIZE);
    if (cbm_cbc_encrypt(reenc + CBM_HEADER_SIZE, body_len, CBM_TEA_KEY) != 0) {
        fprintf(stderr, "Error: TEA re-encryption of %zu-byte body failed\n", body_len);
        goto out;
    }
    if (!inject) {
        if (memcmp(reenc + CBM_HEADER_SIZE, orig_cipher + CBM_HEADER_SIZE, body_len) != 0) {
            fprintf(stderr, "Error: re-encrypted body differs from original ciphertext\n");
            goto out;
        }
        printf("In-memory encrypt(decrypt(x)) == x OK (%zu body bytes, header preserved)\n",
               body_len);
    } else {
        /* For an injected body, equality to the original ciphertext is not
         * expected; prove the re-encryption is reversible instead. */
        unsigned char check[CBM_CONTAINER_SIZE];
        memcpy(check, reenc, CBM_CONTAINER_SIZE);
        if (cbm_cbc_decrypt(check + CBM_HEADER_SIZE, body_len, CBM_TEA_KEY) != 0) {
            fprintf(stderr, "Error: TEA decryption of re-encrypted body failed\n");
            goto out;
        }
        if (memcmp(check + CBM_HEADER_SIZE, plain + CBM_HEADER_SIZE, body_len) != 0) {
            fprintf(stderr, "Error: re-encrypted body is not reversible to injected plaintext\n");
            goto out;
        }
        printf("In-memory re-encryption of modified body OK (%zu body bytes, reversible, header preserved)\n",
               body_len);
    }

    if (output) {
        if (cbm_file_is_blockdev(output)) {
            fprintf(stderr, "Error: --output must not target a block device (use --write-back for in-place device writes)\n");
            goto out;
        }
        printf("\nWriting re-encrypted container to '%s' ...\n", output);
        if (cbm_file_write(output, 0, reenc, CBM_CONTAINER_SIZE) != 0) {
            unlink(output);
            fprintf(stderr, "Error: write to '%s' failed\n", output);
            goto out;
        }
        /* Read-back verification for --output (same proof as --write-back). */
        unsigned char verify_buf[CBM_CONTAINER_SIZE];
        if (cbm_file_read(output, 0, verify_buf, CBM_CONTAINER_SIZE) != 0) {
            unlink(output);
            fprintf(stderr, "Error: failed to read back '%s' for verification\n", output);
            goto out;
        }
        if (memcmp(verify_buf, reenc, CBM_CONTAINER_SIZE) != 0) {
            unlink(output);
            fprintf(stderr, "Error: read-back of '%s' differs from written data\n", output);
            goto out;
        }
        printf("Write + read-back verify OK (%d bytes)\n", CBM_CONTAINER_SIZE);
    }
    if (write_back) {
        printf("\nWriting re-encrypted container back to '%s' at offset %lld ...\n",
               path, offset);
        if (cbm_file_write(path, offset, reenc, CBM_CONTAINER_SIZE) != 0) {
            fprintf(stderr, "Error: write-back to '%s' at offset %lld failed\n", path, offset);
            goto out;
        }
        printf("Write-back OK (%d bytes)\n", CBM_CONTAINER_SIZE);

        /* Device/file roundtrip proof: read back, decrypt, compare with the
         * original plaintext still held in `plain`. orig_cipher is reusable
         * now that the in-memory ciphertext comparison has passed. */
        if (cbm_file_read(path, offset, orig_cipher, CBM_CONTAINER_SIZE) != 0) {
            fprintf(stderr, "Error: failed to read back %d bytes from '%s' at offset %lld\n",
                    CBM_CONTAINER_SIZE, path, offset);
            goto out;
        }
        if (cbm_cbc_decrypt(orig_cipher + CBM_HEADER_SIZE, body_len, CBM_TEA_KEY) != 0) {
            fprintf(stderr, "Error: TEA decryption of read-back body failed\n");
            goto out;
        }
        if (memcmp(orig_cipher + CBM_HEADER_SIZE, plain + CBM_HEADER_SIZE, body_len) != 0) {
            fprintf(stderr, "Error: read-back decrypt differs from original plaintext\n");
            goto out;
        }
        printf("Read-back decrypt roundtrip OK (%zu body bytes)\n", body_len);
    }
    if (!output && !write_back) {
        fputs("\nNo write performed (safe default).\n", stdout);
    }

    printf("\nContainer mode: crypto roundtrip OK (no container authenticity claim)\n");
    if (json_out) {
        cbm_json_t j;
        cbm_json_object_begin(&j, json_out, "container", "ok");
        cbm_json_field_string(&j, "path", path);
        cbm_json_field_string(&j, "backend", cbm_backend_get() == CBM_BACKEND_PE
                              ? "pe" : "native");
        cbm_json_field_u64(&j, "header_byte", orig_cipher[0]);
        cbm_json_field_bool(&j, "encrypted", enc == CBM_ERR_ENCRYPTED);
        cbm_json_field_u64(&j, "body_len", (unsigned long long)body_len);
        cbm_json_field_fixed6(&j, "entropy_body",
                              cbm_decode_entropy(plain + CBM_HEADER_SIZE, body_len));
        cbm_json_field_bool(&j, "roundtrip_ok", 1);
        cbm_json_end(&j);
    }
    rc = 0;
out:
    tea_cleanup();
    return rc;
}


