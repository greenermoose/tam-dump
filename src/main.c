#include "tam_dump.h"

#include <tam_uni.h>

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
        "ELF and disassembly options (objdump + readelf):\n"
        "  -h, --elf-header      Display ELF file header and security flags\n"
        "  -l, --program-headers Display ELF program headers (segments)\n"
        "  -S, --section-headers Display ELF section headers\n"
        "      --syms            Display ELF symbol tables\n"
        "      --lines           Display DWARF .debug_line rows (addr file:line:col)\n"
        "      --dynamic         Display ELF dynamic section\n"
        "      --notes           Display ELF notes\n"
        "  -x, --hex-section SEC Hex dump a named ELF section\n"
        "  -d, --disassemble     Disassemble executable ELF sections\n"
        "      --disassemble=SYM Disassemble a single symbol\n"
        "  -D, --disassemble-all Disassemble all sections (or raw blob)\n"
        "  -j, --section SEC     Restrict disassembly to section SEC\n"
        "  -M, --syntax SYN      Disassembly syntax: intel (default) or att\n"
        "      --arch=ARCH       Disassembly architecture: auto (default), x86_64, or aarch64\n"
        "      --no-show-raw-insn Hide raw machine bytes in disassembly\n"
        "      --no-visualize-jumps Disable control-flow jump arrows\n"
        "      --core            Display Linux ELF core dump triage summary\n"
        "\n"
        "Analysis options:\n"
        "      --diff FILE_A FILE_B Side-by-side byte comparison\n"
        "      --entropy[=BLOCK] Shannon entropy per block (default 256 bytes)\n"
        "\n"
        "Display options:\n"
        "      --color[=WHEN]    Color output: auto, always, never\n"
        "      --no-color        Disable color output\n"
        "      --border=STYLE    Border style: auto, unicode, ascii, none\n"
        "      --gui             Open a window\n"
        "      --tui             Use the terminal interface\n"
        "      --no-tui          Force non-interactive CLI output\n"
        "      --binds           Print effective interactive keybindings and exit\n"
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

static bool has_other_output_mode(const td_opts_t *o) {
    return o->reverse || o->want_strings || o->want_elf_hdr || o->want_phdrs ||
           o->want_shdrs || o->want_syms || o->want_lines || o->want_dynamic || o->want_notes ||
           o->want_core || o->want_disasm || o->hex_section != NULL;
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
            if (strcmp(a, "--help") == 0) { print_help(stdout); return 0; }
            if (strcmp(a, "--binds") == 0) {
                return td_binds_print(stdout) == 0 ? 0 : 1;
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
            } else if (strcmp(a, "-h") == 0 || strcmp(a, "--elf-header") == 0) {
                opts.want_elf_hdr = true;
            } else if (strcmp(a, "-l") == 0 || strcmp(a, "--program-headers") == 0) {
                opts.want_phdrs = true;
            } else if (strcmp(a, "-S") == 0 || strcmp(a, "--section-headers") == 0) {
                opts.want_shdrs = true;
            } else if (strcmp(a, "--syms") == 0) {
                opts.want_syms = true;
            } else if (strcmp(a, "--lines") == 0) {
                opts.want_lines = true;
            } else if (strcmp(a, "--dynamic") == 0) {
                opts.want_dynamic = true;
            } else if (strcmp(a, "--notes") == 0) {
                opts.want_notes = true;
            } else if (strcmp(a, "--core") == 0) {
                opts.want_core = true;
            } else if (strcmp(a, "-d") == 0 || strcmp(a, "--disassemble") == 0) {
                opts.want_disasm = true;
            } else if (strncmp(a, "--disassemble=", 14) == 0) {
                opts.want_disasm = true;
                opts.sym_filter = a + 14;
            } else if (strcmp(a, "-D") == 0 || strcmp(a, "--disassemble-all") == 0) {
                opts.want_disasm = true;
                opts.want_disasm_all = true;
            } else if (strcmp(a, "--no-show-raw-insn") == 0) {
                opts.show_raw_insn = false;
            } else if (strcmp(a, "--no-visualize-jumps") == 0) {
                opts.visualize_jumps = false;
            } else if (strcmp(a, "--visualize-jumps") == 0) {
                opts.visualize_jumps = true;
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
            } else if (tam_ui_option(a, &opts.ui_ask)) {
                /* --gui or --tui recorded in opts.ui_ask */
            } else if (strcmp(a, "--diff") == 0) {
                opts.diff_mode = true;
            } else if (strncmp(a, "--diff=", 7) == 0) {
                opts.diff_mode = true;
                opts.diff_path_b = a + 7;
            } else if (strcmp(a, "--entropy") == 0) {
                opts.want_entropy = true;
            } else if (strncmp(a, "--entropy=", 10) == 0) {
                uint64_t v = 0;
                if (!td_parse_size(a + 10, &v) || v == 0 || v > (1ULL << 30)) {
                    fprintf(stderr, "tam-dump: invalid --entropy block size: %s\n", a + 10);
                    return 2;
                }
                opts.want_entropy = true;
                opts.entropy_block = (size_t)v;
            } else if ((strcmp(a, "-j") == 0 || strcmp(a, "--section") == 0) && i + 1 < argc) {
                opts.section_filter = argv[++i];
            } else if ((strcmp(a, "-x") == 0 || strcmp(a, "--hex-section") == 0) && i + 1 < argc) {
                opts.hex_section = argv[++i];
            } else if (strncmp(a, "--arch=", 7) == 0) {
                if (strcmp(a + 7, "auto") == 0) opts.arch = TD_ARCH_AUTO;
                else if (strcmp(a + 7, "x86_64") == 0) opts.arch = TD_ARCH_X86_64;
                else if (strcmp(a + 7, "aarch64") == 0) opts.arch = TD_ARCH_AARCH64;
                else {
                    fprintf(stderr, "tam-dump: invalid --arch value: %s\n", a + 7);
                    return 2;
                }
            } else if ((strcmp(a, "-M") == 0 || strcmp(a, "--syntax") == 0) && i + 1 < argc) {
                const char *syn = argv[++i];
                if (strcmp(syn, "intel") == 0) opts.asm_syntax = TD_SYNTAX_INTEL;
                else if (strcmp(syn, "att") == 0) opts.asm_syntax = TD_SYNTAX_ATT;
                else {
                    fprintf(stderr, "tam-dump: invalid syntax '%s' (use intel or att)\n", syn);
                    return 2;
                }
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
        } else if (opts.diff_mode && !opts.diff_path_b) {
            opts.diff_path_b = a;
        } else {
            fprintf(stderr, "tam-dump: unexpected extra argument: %s\n", a);
            return 2;
        }
    }

    if (opts.diff_mode && (!opts.path || !opts.diff_path_b)) {
        fprintf(stderr, "tam-dump: --diff needs two files: FILE_A FILE_B\n");
        return 2;
    }
    if (opts.diff_mode && strcmp(opts.path, "-") == 0 &&
        strcmp(opts.diff_path_b, "-") == 0) {
        fprintf(stderr, "tam-dump: --diff can read stdin for only one side\n");
        return 2;
    }
    if (opts.diff_mode &&
        (has_other_output_mode(&opts) || opts.want_entropy || opts.force_tui)) {
        fprintf(stderr, "tam-dump: --diff cannot be combined with other output modes\n");
        return 2;
    }
    if (opts.want_entropy &&
        (has_other_output_mode(&opts) || opts.force_tui)) {
        fprintf(stderr, "tam-dump: --entropy cannot be combined with other output modes\n");
        return 2;
    }
    if ((opts.diff_mode || opts.want_entropy) &&
        opts.hex_style != TD_HEX_CANONICAL) {
        fprintf(stderr, "tam-dump: --diff and --entropy cannot be combined with -b, -p, or -i\n");
        return 2;
    }

    (void)tam_locale_init();

    bool in_tty = isatty(STDIN_FILENO) != 0;
    bool out_tty = isatty(STDOUT_FILENO) != 0;
    bool cli_only = opts.diff_mode || opts.reverse || has_other_output_mode(&opts) ||
                    opts.want_entropy || opts.want_disasm || opts.no_tui ||
                    opts.hex_style != TD_HEX_CANONICAL || opts.has_length ||
                    opts.skip != 0;
    bool piped_cli = (!in_tty || !out_tty) && !opts.force_tui &&
                     opts.ui_ask != TAM_UI_GUI;

    tam_ui_t chosen_ui = TAM_UI_PLAIN;
    if (!cli_only && !piped_cli) {
        char problem[256] = "";
        tam_ui_t ask = opts.ui_ask;
        if (ask == TAM_UI_AUTO && opts.force_tui) ask = TAM_UI_TUI;
        const tam_ui_where_t where = {
            .program = "tam-dump",
            .ask = ask,
            .in_tty = in_tty,
            .out_tty = out_tty
        };
        chosen_ui = tam_ui_choose(&where, NULL, problem, sizeof(problem));
        if (problem[0] != '\0') fprintf(stderr, "tam-dump: %s\n", problem);
    }

    if (chosen_ui == TAM_UI_GUI && !opts.path) {
        td_buf_t buf;
        td_elf_t elf;
        td_core_t core;
        memset(&elf, 0, sizeof(elf));
        memset(&core, 0, sizeof(core));
        if (td_buf_from_mem(&buf, NULL, 0, NULL) != 0) {
            fprintf(stderr, "tam-dump: out of memory\n");
            return 1;
        }
        char why[256] = "";
        int wrc = td_window_run(&buf, &elf, &core, &opts, false, why, sizeof(why));
        td_core_free(&core);
        td_elf_free(&elf);
        td_buf_close(&buf);
        if (wrc != TD_WINDOW_NONE) return wrc == 0 ? 0 : 1;
        if (!in_tty || !out_tty) {
            fprintf(stderr, "tam-dump: cannot open a window: %s\n", why);
            return 1;
        }
        fprintf(stderr, "tam-dump: no window: %s\n", why);
        chosen_ui = TAM_UI_TUI;
    }

    td_buf_t buf;
    if (td_buf_open(&buf, opts.path) != 0) {
        fprintf(stderr, "tam-dump: %s: %s\n", opts.path ? opts.path : "<stdin>", strerror(errno));
        return 1;
    }

    td_theme_t theme;
    td_theme_init(&theme, opts.color_mode, opts.border_mode, out_tty);

    if (opts.diff_mode) {
        td_buf_t buf_b;
        if (td_buf_open(&buf_b, opts.diff_path_b) != 0) {
            fprintf(stderr, "tam-dump: %s: %s\n", opts.diff_path_b, strerror(errno));
            td_buf_close(&buf);
            return 1;
        }
        int drc = td_diff_dump(&buf, &buf_b, &opts, &theme, stdout);
        td_buf_close(&buf_b);
        td_buf_close(&buf);
        return drc == 0 ? 0 : 1;
    }

    td_elf_t elf;
    memset(&elf, 0, sizeof(elf));
    bool has_elf = td_elf_parse(&buf, &elf);

    int rc = 0;
    bool did_elf_action = false;

    if (opts.reverse) {
        rc = td_hex_reverse(&buf, opts.hex_style == TD_HEX_PLAIN, stdout);
        did_elf_action = true;
    } else {
        if (opts.want_elf_hdr || opts.want_phdrs || opts.want_shdrs ||
            opts.want_syms || opts.want_lines || opts.want_dynamic || opts.want_notes || opts.hex_section) {
            if (!has_elf) {
                fprintf(stderr, "tam-dump: %s is not a valid ELF file\n", buf.path);
                rc = 1;
            } else {
                if (opts.want_elf_hdr) td_elf_print_header(&elf, &theme, stdout);
                if (opts.want_phdrs)   td_elf_print_phdrs(&elf, &theme, stdout);
                if (opts.want_shdrs)   td_elf_print_shdrs(&elf, &theme, stdout);
                if (opts.want_syms)    td_elf_print_syms(&elf, &theme, stdout);
                if (opts.want_lines)   rc = td_dwarf_dump(&buf, &elf, &theme, stdout);
                if (opts.want_dynamic) td_elf_print_dynamic(&elf, &theme, stdout);
                if (opts.want_notes)   td_elf_print_notes(&buf, &elf, &theme, stdout);
                if (opts.hex_section) {
                    const td_shdr_t *sec = td_elf_find_section(&elf, opts.hex_section);
                    if (!sec) {
                        fprintf(stderr, "tam-dump: section not found: %s\n", opts.hex_section);
                        rc = 1;
                    } else {
                        td_opts_t ho = opts;
                        ho.skip = sec->offset;
                        ho.length = sec->size;
                        ho.has_length = true;
                        ho.display_offset = sec->addr ? (sec->addr - sec->offset) : 0;
                        rc = td_hex_dump(&buf, &ho, &theme, stdout);
                    }
                }
            }
            did_elf_action = true;
        }
        if (opts.want_entropy && rc == 0) {
            rc = td_entropy_dump(&buf, &opts, &theme, stdout);
            did_elf_action = true;
        }
        if (opts.want_core && rc == 0) {
            td_core_t core;
            if (!has_elf || !td_core_parse(&buf, &elf, &core)) {
                fprintf(stderr, "tam-dump: %s is not an ELF core dump (ET_CORE)\n", buf.path);
                rc = 1;
            } else {
                td_core_print_summary(&buf, &elf, &core, &opts, &theme, stdout);
                td_core_free(&core);
            }
            did_elf_action = true;
        }
        if (opts.want_disasm && rc == 0) {
            rc = td_disasm_elf(&buf, has_elf ? &elf : NULL, &opts, &theme, stdout);
            did_elf_action = true;
        }
        if (opts.want_strings && rc == 0) {
            rc = td_strings_dump(&buf, opts.strings_min, &theme, stdout);
            did_elf_action = true;
        }
        if (!did_elf_action && rc == 0) {
            if (chosen_ui == TAM_UI_GUI || chosen_ui == TAM_UI_TUI) {
                td_core_t core;
                memset(&core, 0, sizeof(core));
                if (has_elf) (void)td_core_parse(&buf, &elf, &core);
                if (chosen_ui == TAM_UI_GUI) {
                    char why[256] = "";
                    rc = td_window_run(&buf, &elf, &core, &opts, true, why, sizeof(why));
                    if (rc == TD_WINDOW_NONE) {
                        if (in_tty && out_tty) {
                            fprintf(stderr, "tam-dump: no window: %s\n", why);
                            rc = td_tui_run(&buf, &elf, &core, &opts);
                        } else {
                            fprintf(stderr, "tam-dump: cannot open a window: %s\n", why);
                            rc = 1;
                        }
                    }
                } else {
                    rc = td_tui_run(&buf, &elf, &core, &opts);
                }
                td_core_free(&core);
            } else {
                rc = td_hex_dump(&buf, &opts, &theme, stdout);
            }
        }
    }

    td_elf_free(&elf);
    td_buf_close(&buf);
    return rc == 0 ? 0 : 1;
}
