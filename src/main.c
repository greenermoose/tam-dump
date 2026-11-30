#include "tam_dump.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void print_help(FILE *out) {
    fputs(
        "tam-dump " TAM_DUMP_VERSION " - binary, ELF, and core dump inspector\n"
        "\n"
        "Usage: tam-dump [OPTIONS] [FILE]\n"
        "\n"
        "Hex / binary options (hexdump + xxd + hexyl):\n"
        "  -C, --canonical       Canonical hex + ASCII dump (default)\n"
        "  -b, --bits            Binary bit dump (xxd -b)\n"
        "  -p, --plain           Plain continuous hex stream (xxd -p)\n"
        "  -i, --include         C include array output (xxd -i)\n"
        "  -r, --reverse         Reverse hex dump back to binary (xxd -r)\n"
        "  -c, --cols N          Bytes per line (default 16, or 6 for -b)\n"
        "  -g, --group N         Bytes per group (1, 2, 4, 8; default 1)\n"
        "  -s, --skip N          Skip N bytes (supports 0x, K, M, G)\n"
        "  -n, --length N        Dump at most N bytes\n"
        "  -o, --offset N        Add N to displayed offsets\n"
        "  -u, --upper           Uppercase hex digits\n"
        "  -v, --no-squeeze      Show all lines (do not squeeze duplicates)\n"
        "      --strings[=N]     Extract printable strings (min length N, default 4)\n"
        "\n"
        "Display options:\n"
        "      --color[=WHEN]    Color output: auto, always, never\n"
        "      --no-color        Disable color output\n"
        "      --border=STYLE    Border style: auto, unicode, ascii, none\n"
        "      --no-tui          Force non-interactive CLI output\n"
        "  -V, --version         Print version and exit\n"
        "      --help            Show this help and exit\n",
        out);
}

static bool parse_color_mode(const char *s, td_color_mode_t *out) {
    if (!s || strcmp(s, "auto") == 0) { *out = TD_COLOR_AUTO; return true; }
    if (strcmp(s, "always") == 0)     { *out = TD_COLOR_ALWAYS; return true; }
    if (strcmp(s, "never") == 0)      { *out = TD_COLOR_NEVER; return true; }
    return false;
}

static bool parse_border_mode(const char *s, td_border_mode_t *out) {
    if (!s || strcmp(s, "auto") == 0) { *out = TD_BORDER_AUTO; return true; }
    if (strcmp(s, "unicode") == 0)    { *out = TD_BORDER_UNICODE; return true; }
    if (strcmp(s, "ascii") == 0)      { *out = TD_BORDER_ASCII; return true; }
    if (strcmp(s, "none") == 0)       { *out = TD_BORDER_NONE; return true; }
    return false;
}

int main(int argc, char **argv) {
    td_opts_t opts;
    td_opts_default(&opts);

    bool end_opts = false;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!end_opts && strcmp(a, "--") == 0) {
            end_opts = true;
            continue;
        }
        if (!end_opts && a[0] == '-' && a[1] != '\0') {
            if (strcmp(a, "--help") == 0) {
                print_help(stdout);
                return 0;
            }
            if (strcmp(a, "--version") == 0 || strcmp(a, "-V") == 0) {
                puts("tam-dump " TAM_DUMP_VERSION);
                return 0;
            }
            if (strcmp(a, "-C") == 0 || strcmp(a, "--canonical") == 0) {
                opts.hex_style = TD_HEX_CANONICAL;
            } else if (strcmp(a, "-b") == 0 || strcmp(a, "--bits") == 0) {
                opts.hex_style = TD_HEX_BITS;
            } else if (strcmp(a, "-p") == 0 || strcmp(a, "--plain") == 0) {
                opts.hex_style = TD_HEX_PLAIN;
            } else if (strcmp(a, "-i") == 0 || strcmp(a, "--include") == 0) {
                opts.hex_style = TD_HEX_C_INCLUDE;
            } else if (strcmp(a, "-r") == 0 || strcmp(a, "--reverse") == 0) {
                opts.reverse = true;
            } else if (strcmp(a, "-u") == 0 || strcmp(a, "--upper") == 0) {
                opts.uppercase = true;
            } else if (strcmp(a, "-v") == 0 || strcmp(a, "--no-squeeze") == 0) {
                opts.squeeze = false;
            } else if (strcmp(a, "--no-color") == 0) {
                opts.color_mode = TD_COLOR_NEVER;
            } else if (strcmp(a, "--color") == 0) {
                opts.color_mode = TD_COLOR_ALWAYS;
            } else if (strncmp(a, "--color=", 8) == 0) {
                if (!parse_color_mode(a + 8, &opts.color_mode)) {
                    fprintf(stderr, "tam-dump: invalid --color value: %s\n", a + 8);
                    return 2;
                }
            } else if (strncmp(a, "--border=", 9) == 0) {
                if (!parse_border_mode(a + 9, &opts.border_mode)) {
                    fprintf(stderr, "tam-dump: invalid --border value: %s\n", a + 9);
                    return 2;
                }
            } else if (strcmp(a, "--strings") == 0) {
                opts.want_strings = true;
            } else if (strncmp(a, "--strings=", 10) == 0) {
                uint64_t v = 0;
                if (!td_parse_size(a + 10, &v) || v == 0) {
                    fprintf(stderr, "tam-dump: invalid --strings length: %s\n", a + 10);
                    return 2;
                }
                opts.want_strings = true;
                opts.strings_min = (size_t)v;
            } else if (strcmp(a, "--no-tui") == 0) {
                opts.no_tui = true;
            } else if (strcmp(a, "-I") == 0 || strcmp(a, "--interactive") == 0) {
                opts.force_tui = true;
            } else if ((strcmp(a, "-c") == 0 || strcmp(a, "--cols") == 0) && i + 1 < argc) {
                uint64_t v = 0;
                if (!td_parse_size(argv[++i], &v) || v == 0 || v > 256) {
                    fprintf(stderr, "tam-dump: invalid --cols value\n");
                    return 2;
                }
                opts.cols = (size_t)v;
                opts.cols_set = true;
            } else if ((strcmp(a, "-g") == 0 || strcmp(a, "--group") == 0) && i + 1 < argc) {
                uint64_t v = 0;
                if (!td_parse_size(argv[++i], &v) || v == 0 || v > 16) {
                    fprintf(stderr, "tam-dump: invalid --group value\n");
                    return 2;
                }
                opts.group = (size_t)v;
            } else if ((strcmp(a, "-s") == 0 || strcmp(a, "--skip") == 0) && i + 1 < argc) {
                if (!td_parse_size(argv[++i], &opts.skip)) {
                    fprintf(stderr, "tam-dump: invalid --skip value\n");
                    return 2;
                }
            } else if ((strcmp(a, "-n") == 0 || strcmp(a, "--length") == 0) && i + 1 < argc) {
                if (!td_parse_size(argv[++i], &opts.length)) {
                    fprintf(stderr, "tam-dump: invalid --length value\n");
                    return 2;
                }
                opts.has_length = true;
            } else if ((strcmp(a, "-o") == 0 || strcmp(a, "--offset") == 0) && i + 1 < argc) {
                if (!td_parse_size(argv[++i], &opts.display_offset)) {
                    fprintf(stderr, "tam-dump: invalid --offset value\n");
                    return 2;
                }
            } else {
                fprintf(stderr, "tam-dump: unknown option: %s (try --help)\n", a);
                return 2;
            }
            continue;
        }
        if (!opts.path) {
            opts.path = a;
        } else {
            fprintf(stderr, "tam-dump: unexpected extra argument: %s\n", a);
            return 2;
        }
    }

    td_buf_t buf;
    if (td_buf_open(&buf, opts.path) != 0) {
        fprintf(stderr, "tam-dump: %s: %s\n", opts.path ? opts.path : "<stdin>", strerror(errno));
        return 1;
    }

    bool is_tty = isatty(STDOUT_FILENO) != 0;
    td_theme_t theme;
    td_theme_init(&theme, opts.color_mode, opts.border_mode, is_tty);

    int rc = 0;
    if (opts.reverse) {
        rc = td_hex_reverse(&buf, opts.hex_style == TD_HEX_PLAIN, stdout);
    } else if (opts.want_strings) {
        rc = td_strings_dump(&buf, opts.strings_min, &theme, stdout);
    } else {
        rc = td_hex_dump(&buf, &opts, &theme, stdout);
    }

    td_buf_close(&buf);
    return rc == 0 ? 0 : 1;
}
