#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Only a broken run reaches this limit. The test never waits for time to
 * pass: it sends a key once the screen shows that the last one took effect. */
#define FAIL_AFTER_MS 3000
#define CAP_SIZE 262144

typedef struct {
    int master;
    pid_t pid;
    char *cap;      /* everything the program wrote, NUL terminated */
    size_t len;
    size_t seen;    /* end of the last match; the next search starts here */
} session_t;

static long long now_ms(void) {
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void fail_session(const session_t *s, const char *what) {
    fprintf(stderr, "test_pty: %s (len=%zu seen=%zu)\n", what, s->len, s->seen);
    if (s->len > s->seen) {
        size_t n = s->len - s->seen;
        size_t start = n > 300 ? s->len - 300 : s->seen;
        fprintf(stderr, "test_pty: end: ");
        for (size_t i = start; i < s->len; i++) {
            unsigned char c = (unsigned char)s->cap[i];
            if (c >= 0x20 && c <= 0x7e) fputc(c, stderr);
            else fprintf(stderr, "\\x%02x", c);
        }
        fputc('\n', stderr);
    }
    kill(s->pid, SIGKILL);
    waitpid(s->pid, NULL, 0);
    exit(1);
}

/* Read once. Returns false when the program has closed the terminal. */
static bool read_more(session_t *s, long long deadline, const char *what) {
    struct pollfd pfd = { .fd = s->master, .events = POLLIN };
    for (;;) {
        long long left = deadline - now_ms();
        int r = left > 0 ? poll(&pfd, 1, (int)left) : 0;
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) fail_session(s, what);
        if (s->len + 1 >= CAP_SIZE) fail_session(s, "too much output");
        ssize_t n = read(s->master, s->cap + s->len, CAP_SIZE - 1 - s->len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        s->len += (size_t)n;
        s->cap[s->len] = '\0';
        return true;
    }
}

/* Read until text appears after the last match. */
static void wait_for_at(session_t *s, const char *text, int line) {
    char what[192];
    snprintf(what, sizeof(what), "line %d: \"%s\" did not appear", line, text);
    long long deadline = now_ms() + FAIL_AFTER_MS;
    for (;;) {
        const char *hit = memmem(s->cap + s->seen, s->len - s->seen, text, strlen(text));
        if (hit != NULL) {
            s->seen = (size_t)(hit - s->cap) + strlen(text);
            return;
        }
        if (!read_more(s, deadline, what)) fail_session(s, what);
    }
}
#define wait_for(s, text) wait_for_at((s), (text), __LINE__)

static void send_bytes(const session_t *s, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(s->master, buf + off, len - off);
        assert(n > 0);
        off += (size_t)n;
    }
}

static void send_str(const session_t *s, const char *str) {
    send_bytes(s, str, strlen(str));
}

static void send_key(const session_t *s, char key) {
    send_bytes(s, &key, 1);
}

static void send_sgr_click(const session_t *s, int btn, int col, int row) {
    char seq[64];
    int n = snprintf(seq, sizeof(seq), "\033[<%d;%d;%dM\033[<%d;%d;%dm",
                     btn, col, row, btn, col, row);
    assert(n > 0);
    send_bytes(s, seq, (size_t)n);
}

static void send_sgr_wheel(const session_t *s, int btn, int col, int row) {
    char seq[64];
    int n = snprintf(seq, sizeof(seq), "\033[<%d;%d;%dM", btn, col, row);
    assert(n > 0);
    send_bytes(s, seq, (size_t)n);
}

static void create_stub_tam_open(const char *dir, const char *log_path) {
    char path[512];
    snprintf(path, sizeof(path), "%s/tam-open", dir);
    FILE *f = fopen(path, "w");
    assert(f != NULL);
    fprintf(f,
            "#!/bin/sh\n"
            "printf 'hold=%%s args=%%s %%s\\n' \"${TAM_OPEN_HOLD:-}\" \"$1\" \"$2\" >> '%s'\n"
            "case \"$2\" in\n"
            "  *fail-open*) exit 2 ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n",
            log_path);
    fclose(f);
    assert(chmod(path, 0755) == 0);
}

static void run_pty_session(const char *bin, const char *target, const char *term,
                            const char *extra_arg, bool test_mouse) {
    char tmpdir[] = "/tmp/tam-dump-pty-XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);
    char log_path[512];
    snprintf(log_path, sizeof(log_path), "%s/open.log", tmpdir);
    create_stub_tam_open(tmpdir, log_path);

    const char *old_path = getenv("PATH");
    char new_path[2048];
    snprintf(new_path, sizeof(new_path), "%s:%s", tmpdir, old_path ? old_path : "/usr/bin:/bin");

    session_t s = { .master = -1 };
    struct winsize ws = { .ws_row = 24, .ws_col = 80 };
    s.pid = forkpty(&s.master, NULL, NULL, &ws);
    assert(s.pid >= 0);

    if (s.pid == 0) {
        setenv("TERM", term, 1);
        setenv("PATH", new_path, 1);
        /* Private home: user key files must never leak in from the real
         * config, or a rebinding there would change these tests. */
        setenv("HOME", tmpdir, 1);
        char cfg[512], data[512];
        snprintf(cfg, sizeof(cfg), "%s/config", tmpdir);
        snprintf(data, sizeof(data), "%s/data", tmpdir);
        setenv("XDG_CONFIG_HOME", cfg, 1);
        setenv("XDG_DATA_HOME", data, 1);
        unsetenv("TAMLINUX_ACTIONS_FILE");
        unsetenv("TAM_UI");
        if (extra_arg) {
            char *const argv[] = { (char *)bin, (char *)extra_arg, (char *)target, NULL };
            execv(bin, argv);
        } else {
            char *const argv[] = { (char *)bin, (char *)target, NULL };
            execv(bin, argv);
        }
        _exit(127);
    }

    s.cap = calloc(1, CAP_SIZE);
    assert(s.cap != NULL);

    /* Initial Overview view */
    wait_for(&s, "tam-dump");
    wait_for(&s, "Entropy");

    /* Hex view + Inspector */
    send_key(&s, '2');
    wait_for(&s, "Inspector");
    wait_for(&s, "H=");
    send_key(&s, 'e');
    /* libtam-tui diffs per cell: LE 17791 -> BE 32581 writes "3258" (trailing '1' unchanged) */
    wait_for(&s, "3258");

    /* Disasm view + syntax toggle */
    send_key(&s, '3');
    wait_for(&s, "Disassembly");
    send_key(&s, 'M');
    wait_for(&s, "%");

    /* Structure view + follow to Hex + Backspace return */
    send_key(&s, '4');
    wait_for(&s, "Sections");
    send_key(&s, '\r');
    wait_for(&s, "Inspector");
    send_key(&s, '\x7f');
    wait_for(&s, "Sections");

    /* Ctrl+G Guide + Escape close */
    send_key(&s, '\x07');
    wait_for(&s, "Ctrl+E");
    send_key(&s, '\x1b');
    wait_for(&s, "PROGBITS");

    /* Plain g Guide + q closes guide without quitting */
    send_key(&s, 'g');
    wait_for(&s, "Ctrl+E");
    send_key(&s, 'q');
    wait_for(&s, "PROGBITS");

    /* Ctrl+E Commands menu + Escape close */
    send_key(&s, '\x05');
    wait_for(&s, "Ctrl+O");
    send_key(&s, '\x1b');
    wait_for(&s, "PROGBITS");

    /* Jump prompt (j) */
    send_key(&s, 'j');
    wait_for(&s, "Jump");
    send_str(&s, "0x10\r");
    wait_for(&s, "off=0x10");

    /* Find prompt (/) */
    send_key(&s, '/');
    wait_for(&s, "Find");
    send_str(&s, "ELF\r");
    wait_for(&s, "Match");

    /* Reload file (Ctrl+U) */
    send_key(&s, '\x15');
    wait_for(&s, "Reloaded");

    /* Open file via tam-open (Ctrl+O): success then refusal */
    send_key(&s, '\x0f');
    wait_for(&s, "Open");
    send_str(&s, "sample-ok.txt\r");
    wait_for(&s, "Inspector");

    send_key(&s, '\x0f');
    wait_for(&s, "Open");
    send_str(&s, "fail-open.bin\r");
    wait_for(&s, "2)");

    if (test_mouse) {
        /* Click Tab 4:Structure (1-based col 46, row 1) */
        send_sgr_click(&s, 0, 46, 1);
        wait_for(&s, "Sections");

        /* Click Segments sub-table button (1-based col 18, row 2) */
        send_sgr_click(&s, 0, 18, 2);
        wait_for(&s, "LOAD");

        /* Mouse wheel down on list (btn 65) */
        send_sgr_wheel(&s, 65, 10, 5);

        /* Right-click on list row opens context menu (btn 2) */
        send_sgr_click(&s, 2, 10, 5);
        wait_for(&s, "Reload");
        send_key(&s, '\x1b');
        wait_for(&s, "vaddr=");

        /* Click "g Guide" status hint (1-based col 4, row 24) */
        send_sgr_click(&s, 0, 4, 24);
        wait_for(&s, "Ctrl+E");
        send_key(&s, '\x1b');
        wait_for(&s, "vaddr=");

        /* Click "q Quit" status hint (1-based col 12, row 24) */
        send_sgr_click(&s, 0, 12, 24);
    } else {
        send_key(&s, 'q');
    }

    long long deadline = now_ms() + FAIL_AFTER_MS;
    while (read_more(&s, deadline, "program did not quit")) {}

    int status = 0;
    assert(waitpid(s.pid, &status, 0) == s.pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* Verify stub tam-open received TAM_OPEN_HOLD=1 and -- <path> */
    FILE *lf = fopen(log_path, "r");
    assert(lf != NULL);
    char lbuf[512];
    size_t lread = fread(lbuf, 1, sizeof(lbuf) - 1, lf);
    lbuf[lread] = '\0';
    fclose(lf);
    assert(strstr(lbuf, "hold=1 args=-- sample-ok.txt") != NULL);
    assert(strstr(lbuf, "hold=1 args=-- fail-open.bin") != NULL);

    if (strcmp(term, "linux") == 0) {
        /* Kernel VT must use ASCII borders and ASCII sparklines */
        assert(strstr(s.cap, "\xe2\x94\x82") == NULL);
        assert(strstr(s.cap, "\xe2\x96") == NULL);
    }

    char stub_path[512];
    snprintf(stub_path, sizeof(stub_path), "%s/tam-open", tmpdir);
    unlink(stub_path);
    unlink(log_path);
    rmdir(tmpdir);
    free(s.cap);
    close(s.master);
}

/* User key file (0.6.3): goto moves from j to F6. F6 must open the Jump
 * prompt and j must not: if j still opened it, the closing q would type
 * into the prompt instead of quitting, and the wait below would fail. */
static void run_pty_rebind_session(const char *bin, const char *target) {
    char tmpdir[] = "/tmp/tam-dump-pty-keys-XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);
    char keys_dir[512], keys_path[512], cfg[512], data[512];
    snprintf(cfg, sizeof(cfg), "%s/config", tmpdir);
    snprintf(data, sizeof(data), "%s/data", tmpdir);
    snprintf(keys_dir, sizeof(keys_dir), "%s/config/tamlinux/keys", tmpdir);
    snprintf(keys_path, sizeof(keys_path), "%s", keys_dir);
    assert(strlen(keys_path) + strlen("/tam-dump.keys") < sizeof(keys_path));
    strcat(keys_path, "/tam-dump.keys");
    assert(mkdir(cfg, 0755) == 0);
    assert(mkdir(data, 0755) == 0);
    char tamlinux_dir[512];
    snprintf(tamlinux_dir, sizeof(tamlinux_dir), "%s/config/tamlinux", tmpdir);
    assert(mkdir(tamlinux_dir, 0755) == 0);
    assert(mkdir(keys_dir, 0755) == 0);
    FILE *kf = fopen(keys_path, "w");
    assert(kf != NULL);
    assert(fputs("include standard\nunbind tam-dump j\nbind tam-dump F6 goto\n", kf) >= 0);
    assert(fclose(kf) == 0);

    session_t s = { .master = -1 };
    struct winsize ws = { .ws_row = 24, .ws_col = 80 };
    s.pid = forkpty(&s.master, NULL, NULL, &ws);
    assert(s.pid >= 0);
    if (s.pid == 0) {
        setenv("TERM", "xterm-256color", 1);
        setenv("HOME", tmpdir, 1);
        setenv("XDG_CONFIG_HOME", cfg, 1);
        setenv("XDG_DATA_HOME", data, 1);
        unsetenv("TAMLINUX_ACTIONS_FILE");
        unsetenv("TAM_UI");
        char *const argv[] = { (char *)bin, "--tui", (char *)target, NULL };
        execv(bin, argv);
        _exit(127);
    }
    s.cap = calloc(1, CAP_SIZE);
    assert(s.cap != NULL);

    wait_for(&s, "tam-dump");
    wait_for(&s, "Entropy");

    send_str(&s, "\033[17~"); /* F6 */
    wait_for(&s, "Jump");
    send_key(&s, '\x1b');
    /* The prompt's status line is replaced by the hints again; the cell
     * differ does not resend unchanged body text such as "Entropy". */
    wait_for(&s, "Guide");

    send_key(&s, 'j');
    send_key(&s, 'q');

    long long deadline = now_ms() + FAIL_AFTER_MS;
    while (read_more(&s, deadline, "program did not quit after rebound keys")) {}

    int status = 0;
    assert(waitpid(s.pid, &status, 0) == s.pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    unlink(keys_path);
    rmdir(keys_dir);
    rmdir(tamlinux_dir);
    rmdir(cfg);
    rmdir(data);
    rmdir(tmpdir);
    free(s.cap);
    close(s.master);
}

int main(int argc, char **argv) {
    assert(argc >= 2);
    const char *bin = argv[1];
    /* Test interactive TUI with --tui (overriding desktop WAYLAND_DISPLAY) and on kernel VT (TERM=linux) */
    run_pty_session(bin, bin, "xterm-256color", "--tui", true);
    run_pty_session(bin, bin, "linux", NULL, false);
    run_pty_rebind_session(bin, bin);
    puts("test_pty: all passed (xterm-256color + mouse, TERM=linux, rebound keys)");
    return 0;
}
