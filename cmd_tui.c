/* cmd_tui.c - strictly read-only ANSI live TUI (wave 5D) */
#include "cmd_tui.h"
#include "cbm_backend.h"
#include "cbm_doctor.h"
#include "cbm_file.h"
#include "cbm_layout.h"
#include "cbm_tui.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

static volatile sig_atomic_t g_tui_stop = 0;
static volatile sig_atomic_t g_tui_resize = 0;

static void tui_handle_signal(int sig) {
    if (sig == SIGWINCH) g_tui_resize = 1;
    else g_tui_stop = 1;
}

/* ---- strictly read-only ANSI live TUI ---------------------------------- */
static void print_tui_usage(FILE *out, const char *prog) {
    fprintf(out,
            "Usage: %s tui <device|image>\n"
            "  read-only ANSI live view; q/ESC quits. No target writes.\n"
            "  Exit: 0 ok, 1 runtime error, 2 usage error.\n",
            prog);
}

/* The frame comes only from cbm_tui_render (pure) fed by cbm_doctor_report
 * (read-only). This function never calls usb_mass_open or any write path, so
 * even a device target is opened for reads only. */
int tui_mode(int argc, char **argv) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_tui_usage(stdout, argv[0] ? argv[0] : "cbm-tool");
            return 0;
        }
    }
    const char *path = (argc >= 3) ? argv[2] : NULL;
    if (!path || !path[0]) {
        fprintf(stderr, "Error: tui requires a device or image path\n");
        print_tui_usage(stderr, argv[0]);
        return 2;
    }
    for (int i = 3; i < argc; i++) {
        fprintf(stderr, "Error: unknown tui option '%s'\n", argv[i]);
        print_tui_usage(stderr, argv[0]);
        return 2;
    }

    char err[256] = {0};
    cbm_doctor_report_t r;
    if (cbm_doctor_report(path, 26ULL, &r, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error: %s\n", err);
        return 1;
    }

    /* Window is derived from the measured size: the largest supported window
     * that fits, else 26 (which naturally reports window_consistent=no). */
    const unsigned long long gib = 1024ULL * 1024ULL * 1024ULL;
    unsigned long long window = 26ULL;
    if (r.size_bytes >= 28ULL * gib) window = 28ULL;
    else if (r.size_bytes >= 27ULL * gib) window = 27ULL;
    if (window != 26ULL && cbm_doctor_report(path, window, &r, err, sizeof(err)) != 0) {
        fprintf(stderr, "Error: %s\n", err);
        return 1;
    }

    /* Display the ACTUAL first sector, never the nominal candidate. A MBR
     * that does not parse shows zero partition rows and mbr_status=INVALID. */
    unsigned char mbr[CBM_SECTOR_SIZE];
    if (cbm_file_read(path, 0, mbr, sizeof(mbr)) != 0) {
        fprintf(stderr, "Error: cannot read first sector for TUI\n");
        return 1;
    }
    cbm_layout_t actual;
    int parsed = (cbm_layout_parse(mbr, sizeof(mbr), &actual) == 0);

    cbm_tui_state_t st;
    memset(&st, 0, sizeof(st));
    snprintf(st.target, sizeof(st.target), "%s", path);
    st.size_bytes = r.size_bytes;
    st.window_gib = window;
    st.is_blockdev = cbm_file_is_blockdev(path);
    snprintf(st.mbr_status, sizeof(st.mbr_status), "%s", parsed ? "VALID" : "INVALID");
    snprintf(st.dj_status, sizeof(st.dj_status), "%s", r.dj_ok ? "VALID" : "INVALID");
    if (parsed) {
        static const char *names[4] = {"DJ_BOOT", "DJ_OS", "DJ_DATA", "PART3"};
        int n = actual.part_count > 4 ? 4 : actual.part_count;
        for (int i = 0; i < n; i++) {
            snprintf(st.parts[i].name, sizeof(st.parts[i].name), "%s", names[i]);
            st.parts[i].start_lba = actual.parts[i].start_lba;
            st.parts[i].sectors = actual.parts[i].size_lba;
            st.parts[i].type = actual.parts[i].type;
            st.parts[i].inferred = 0; /* read from the device's real MBR */
        }
        st.part_count = n;
    }
    snprintf(st.backend, sizeof(st.backend), "%s",
             cbm_backend_get() == CBM_BACKEND_PE ? "pe" : "native");
    memcpy(st.hex, mbr, sizeof(st.hex));
    st.hex_len = sizeof(st.hex);
    st.hex_scroll = 0;
    /* scan_hits/last_hit_offset/entropy stay zero: the renderer prints n/a
     * because this mode does not run a scan or an entropy sampler. */

    size_t w = 80, h = 24;
    struct winsize ws;
    if (isatty(STDIN_FILENO) &&
        ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col && ws.ws_row) {
        w = ws.ws_col;
        h = ws.ws_row;
    }
    st.term_width = w;
    st.term_height = h;

    g_tui_stop = 0;
    g_tui_resize = 0;
    struct sigaction sa, old_int, old_term, old_winch;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = tui_handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, &old_int);
    (void)sigaction(SIGTERM, &sa, &old_term);
    (void)sigaction(SIGWINCH, &sa, &old_winch);

    int tty = isatty(STDIN_FILENO);
    struct termios saved, raw;
    memset(&saved, 0, sizeof(saved));
    if (tty) {
        if (tcgetattr(STDIN_FILENO, &saved) != 0) {
            (void)sigaction(SIGINT, &old_int, NULL);
            (void)sigaction(SIGTERM, &old_term, NULL);
            (void)sigaction(SIGWINCH, &old_winch, NULL);
            return 1;
        }
        raw = saved;
        cfmakeraw(&raw);
        if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
            (void)sigaction(SIGINT, &old_int, NULL);
            (void)sigaction(SIGTERM, &old_term, NULL);
            (void)sigaction(SIGWINCH, &old_winch, NULL);
            return 1;
        }
    }

    int rc = 1;
    for (;;) {
        if (g_tui_stop) { rc = 0; break; }
        if (g_tui_resize) {
            g_tui_resize = 0;
            struct winsize ws2;
            if (isatty(STDIN_FILENO) &&
                ioctl(STDIN_FILENO, TIOCGWINSZ, &ws2) == 0 && ws2.ws_col && ws2.ws_row) {
                w = ws2.ws_col;
                h = ws2.ws_row;
                st.term_width = w;
                st.term_height = h;
            }
        }
        char *frame = cbm_tui_render(&st, w, h);
        if (!frame) {
            fprintf(stderr, "Error: out of memory rendering TUI frame\n");
            goto done;
        }
        fputs(frame, stdout);
        fflush(stdout);
        free(frame);
        if (!tty) {
            /* Canonical / piped input: never block waiting for a key. */
            fd_set rd;
            struct timeval tv;
            FD_ZERO(&rd);
            FD_SET(STDIN_FILENO, &rd);
            tv.tv_sec = 0;
            tv.tv_usec = 0;
            if (select(STDIN_FILENO + 1, &rd, NULL, NULL, &tv) <= 0) {
                rc = 0;
                break;
            }
        }
        int key = getchar();
        if (g_tui_stop) { rc = 0; break; }
        if (key == EOF || key == 'q' || key == '\033') {
            rc = 0;
            break;
        }
        if (key == 'n' || key == 'p')
            st.hex_scroll = cbm_tui_hex_scroll(key, st.hex_scroll, st.hex_len);
    }
done:
    if (tty) (void)tcsetattr(STDIN_FILENO, TCSANOW, &saved); /* always restore */
    (void)sigaction(SIGINT, &old_int, NULL);
    (void)sigaction(SIGTERM, &old_term, NULL);
    (void)sigaction(SIGWINCH, &old_winch, NULL);
    return rc;
}

