#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

static void drain_pty(int master_fd, char *out, size_t cap, size_t *len, int ms) {
    struct pollfd pfd = { .fd = master_fd, .events = POLLIN };
    for (int i = 0; i < 20; i++) {
        int r = poll(&pfd, 1, ms);
        if (r <= 0) break;
        if (pfd.revents & POLLIN) {
            char tmp[1024];
            ssize_t n = read(master_fd, tmp, sizeof(tmp));
            if (n <= 0) break;
            size_t avail = (cap - 1 > *len) ? (cap - 1 - *len) : 0;
            size_t cp = (size_t)n < avail ? (size_t)n : avail;
            if (cp > 0) {
                memcpy(out + *len, tmp, cp);
                *len += cp;
                out[*len] = '\0';
            }
        }
    }
}

static void run_pty_session(const char *bin, const char *target, const char *term) {
    int master = -1;
    struct winsize ws = { .ws_row = 24, .ws_col = 80 };
    pid_t pid = forkpty(&master, NULL, NULL, &ws);
    assert(pid >= 0);

    if (pid == 0) {
        setenv("TERM", term, 1);
        char *const argv[] = { (char *)bin, (char *)target, NULL };
        execv(bin, argv);
        _exit(127);
    }

    char *cap = calloc(1, 65536);
    assert(cap != NULL);
    size_t cap_len = 0;

    drain_pty(master, cap, 65536, &cap_len, 80);
    assert(strstr(cap, "Entropy") != NULL);
    /* Switch views: 2 (Hex + Inspector), 3 (Disasm), 4 (Structure), Ctrl+G (Help), Esc, q (Quit) */
    assert(write(master, "2", 1) == 1);
    drain_pty(master, cap, 65536, &cap_len, 50);
    assert(strstr(cap, "H=") != NULL);
    assert(write(master, "3", 1) == 1);
    drain_pty(master, cap, 65536, &cap_len, 50);
    assert(write(master, "4", 1) == 1);
    drain_pty(master, cap, 65536, &cap_len, 50);
    assert(write(master, "\x07", 1) == 1); /* Ctrl+G guidance */
    drain_pty(master, cap, 65536, &cap_len, 50);
    assert(write(master, "\x1b", 1) == 1); /* Esc */
    drain_pty(master, cap, 65536, &cap_len, 50);
    assert(write(master, "q", 1) == 1);    /* Quit */
    drain_pty(master, cap, 65536, &cap_len, 50);

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    assert(strstr(cap, "tam-dump") != NULL);
    assert(strstr(cap, "Inspector") != NULL);
    assert(strstr(cap, "tam-dump keybindings") != NULL);
    if (strcmp(term, "linux") == 0) {
        /* Kernel VT must use ASCII borders and ASCII sparklines */
        assert(strstr(cap, "\xe2\x94\x82") == NULL);
        assert(strstr(cap, "\xe2\x96") == NULL);
        assert(strstr(cap, "VT") != NULL);
    }

    free(cap);
    close(master);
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
