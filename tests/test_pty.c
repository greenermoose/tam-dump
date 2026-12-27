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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Only a broken run reaches this limit. The test never waits for time to
 * pass: it sends a key once the screen shows that the last one took effect. */
#define FAIL_AFTER_MS 30000
#define CAP_SIZE 65536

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
    fprintf(stderr, "test_pty: %s\n", what);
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
static void wait_for(session_t *s, const char *text) {
    char what[128];
    snprintf(what, sizeof(what), "\"%s\" did not appear", text);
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

static void send_key(const session_t *s, char key) {
    assert(write(s->master, &key, 1) == 1);
}

static void run_pty_session(const char *bin, const char *target, const char *term) {
    session_t s = { .master = -1 };
    struct winsize ws = { .ws_row = 24, .ws_col = 80 };
    s.pid = forkpty(&s.master, NULL, NULL, &ws);
    assert(s.pid >= 0);

    if (s.pid == 0) {
        setenv("TERM", term, 1);
        char *const argv[] = { (char *)bin, (char *)target, NULL };
        execv(bin, argv);
        _exit(127);
    }

    s.cap = calloc(1, CAP_SIZE);
    assert(s.cap != NULL);

    wait_for(&s, "tam-dump");
    wait_for(&s, "Entropy");
    send_key(&s, '2');      /* Hex + Inspector */
    wait_for(&s, "Inspector");
    wait_for(&s, "H=");
    send_key(&s, '3');
    wait_for(&s, "[3:Disasm]");
    send_key(&s, '4');
    wait_for(&s, "Sub-table");
    send_key(&s, '\x07');   /* Ctrl+G guidance */
    wait_for(&s, "tam-dump keybindings");
    /* Esc closes the guidance, which shows the Structure view again. Send q
     * only then: the two bytes read together are Alt+Q, which does not quit. */
    send_key(&s, '\x1b');
    wait_for(&s, "Sub-table");
    send_key(&s, 'g');      /* plain g is the guide too; q closes it */
    wait_for(&s, "tam-dump keybindings");
    send_key(&s, 'q');
    wait_for(&s, "Sub-table");
    send_key(&s, 'j');      /* jump to */
    wait_for(&s, "Jump to");
    send_key(&s, '\x1b');
    wait_for(&s, "g Guide");    /* the footer returns once the prompt is gone */
    send_key(&s, 'q');
    long long deadline = now_ms() + FAIL_AFTER_MS;
    while (read_more(&s, deadline, "q did not quit")) {}

    int status = 0;
    assert(waitpid(s.pid, &status, 0) == s.pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    if (strcmp(term, "linux") == 0) {
        /* Kernel VT must use ASCII borders and ASCII sparklines */
        assert(strstr(s.cap, "\xe2\x94\x82") == NULL);
        assert(strstr(s.cap, "\xe2\x96") == NULL);
        assert(strstr(s.cap, "VT") != NULL);
    }

    free(s.cap);
    close(s.master);
}

int main(int argc, char **argv) {
    assert(argc >= 2);
    const char *bin = argv[1];
    /* Test interactive TUI on both tam-last (xterm-256color) and kernel VT (TERM=linux) */
    run_pty_session(bin, bin, "xterm-256color");
    run_pty_session(bin, bin, "linux");
    puts("test_pty: all passed (xterm-256color and TERM=linux)");
    return 0;
}
