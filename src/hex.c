#include "tam_dump.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

void td_opts_default(td_opts_t *o) {
    memset(o, 0, sizeof(*o));
    o->color_mode = TD_COLOR_AUTO;
    o->border_mode = TD_BORDER_AUTO;
    o->hex_style = TD_HEX_CANONICAL;
    o->squeeze = true;
    o->cols = 16;
    o->group = 1;
    o->strings_min = 4;
    o->entropy_block = TD_ENTROPY_DEFAULT_BLOCK;
    o->asm_syntax = TD_SYNTAX_INTEL;
    o->show_raw_insn = true;
    o->visualize_jumps = true;
}

void td_theme_init(td_theme_t *t, td_color_mode_t cm, td_border_mode_t bm, bool is_tty) {
    memset(t, 0, sizeof(*t));
    const char *term = getenv("TERM");
    const char *no_color = getenv("NO_COLOR");
    bool dumb = (term && strcmp(term, "dumb") == 0);
    bool linux_vt = (term && strcmp(term, "linux") == 0);
    t->linux_vt = linux_vt;

    if (cm == TD_COLOR_ALWAYS) {
        t->use_color = true;
    } else if (cm == TD_COLOR_NEVER) {
        t->use_color = false;
    } else {
        t->use_color = is_tty && !dumb && !(no_color && no_color[0] != '\0');
    }

    if (bm == TD_BORDER_NONE) {
        t->show_borders = false;
        t->unicode_borders = false;
    } else if (bm == TD_BORDER_ASCII) {
        t->show_borders = true;
        t->unicode_borders = false;
    } else if (bm == TD_BORDER_UNICODE) {
        t->show_borders = true;
        t->unicode_borders = true;
    } else {
        t->show_borders = true;
        t->unicode_borders = !linux_vt && !dumb;
    }

    if (!t->use_color) {
        t->c_reset = "";
        t->c_dim = "";
        t->c_bold = "";
        t->c_offset = "";
        t->c_null = "";
        t->c_ascii = "";
        t->c_space = "";
        t->c_ctrl = "";
        t->c_high = "";
        t->c_border = "";
        t->c_sym = "";
        t->c_addr = "";
        t->c_mnem = "";
        t->c_reg = "";
        t->c_err = "";
        t->c_warn = "";
        return;
    }

    t->c_reset = "\033[0m";
    t->c_dim   = "\033[2m";
    t->c_bold  = "\033[1m";

    if (linux_vt) {
        /* 16-color SGR palette tuned for Linux kernel VT */
        t->c_offset = "\033[1;34m";
        t->c_null   = "\033[1;30m";
        t->c_ascii  = "\033[36m";
        t->c_space  = "\033[32m";
        t->c_ctrl   = "\033[35m";
        t->c_high   = "\033[33m";
        t->c_border = "\033[1;30m";
        t->c_sym    = "\033[1;32m";
        t->c_addr   = "\033[34m";
        t->c_mnem   = "\033[1;36m";
        t->c_reg    = "\033[33m";
        t->c_err    = "\033[1;31m";
        t->c_warn   = "\033[1;33m";
    } else {
        /* 256-color palette for tam-last / xterm-256color */
        t->c_offset = "\033[38;5;75m";
        t->c_null   = "\033[38;5;240m";
        t->c_ascii  = "\033[38;5;44m";
        t->c_space  = "\033[38;5;77m";
        t->c_ctrl   = "\033[38;5;176m";
        t->c_high   = "\033[38;5;214m";
        t->c_border = "\033[38;5;242m";
        t->c_sym    = "\033[1;38;5;114m";
        t->c_addr   = "\033[38;5;75m";
        t->c_mnem   = "\033[1;38;5;81m";
        t->c_reg    = "\033[38;5;221m";
        t->c_err    = "\033[1;38;5;203m";
        t->c_warn   = "\033[1;38;5;215m";
    }
}

const char *td_byte_color(uint8_t byte, const td_theme_t *t) {
    if (!t->use_color) return "";
    if (byte == 0x00) return t->c_null;
    if (byte == ' ' || byte == '\t' || byte == '\n' || byte == '\r') return t->c_space;
    if (byte >= 0x21 && byte <= 0x7e) return t->c_ascii;
    if (byte < 0x20 || byte == 0x7f) return t->c_ctrl;
    return t->c_high;
}

static void print_border_line(FILE *out, const td_theme_t *t, size_t cols, size_t group, bool top) {
    if (!t->show_borders) return;
    const char *h = t->unicode_borders ? "─" : "-";
    const char *l = t->unicode_borders ? (top ? "┌" : "└") : "+";
    const char *m = t->unicode_borders ? (top ? "┬" : "┴") : "+";
    const char *r = t->unicode_borders ? (top ? "┐" : "┘") : "+";

    /* Calculate hex column inner width */
    size_t hex_w = 1; /* leading space */
    for (size_t i = 0; i < cols; i++) {
        hex_w += 2;
        if (i + 1 < cols) {
            if (group > 0 && ((i + 1) % group == 0)) hex_w += 1;
            if (cols == 16 && i == 7) hex_w += 1;
        }
    }
    hex_w += 1; /* trailing space */

    fputs(t->c_border, out);
    fputs(l, out);
    for (size_t i = 0; i < 10; i++) fputs(h, out);
    fputs(m, out);
    for (size_t i = 0; i < hex_w; i++) fputs(h, out);
    fputs(m, out);
    for (size_t i = 0; i < cols + 2; i++) fputs(h, out);
    fputs(r, out);
    fputs(t->c_reset, out);
    fputc('\n', out);
}

static int dump_plain(const uint8_t *p, size_t n, size_t cols, bool upper, FILE *out) {
    const char *fmt = upper ? "%02X" : "%02x";
    size_t col_limit = cols ? cols : 30;
    for (size_t i = 0; i < n; i++) {
        fprintf(out, fmt, p[i]);
        if (col_limit > 0 && ((i + 1) % col_limit == 0)) fputc('\n', out);
    }
    if (n > 0 && (col_limit == 0 || (n % col_limit != 0))) fputc('\n', out);
    return ferror(out) ? -1 : 0;
}

static int dump_c_include(const td_buf_t *b, const uint8_t *p, size_t n, FILE *out) {
    char sym[128];
    const char *src = b->path ? b->path : "stdin";
    const char *slash = strrchr(src, '/');
    if (slash) src = slash + 1;
    size_t j = 0;
    if (!isalpha((unsigned char)src[0]) && src[0] != '_') sym[j++] = '_';
    for (size_t i = 0; src[i] && j + 1 < sizeof(sym); i++) {
        unsigned char c = (unsigned char)src[i];
        sym[j++] = (isalnum(c) || c == '_') ? (char)c : '_';
    }
    sym[j] = '\0';

    fprintf(out, "unsigned char %s[] = {", sym);
    for (size_t i = 0; i < n; i++) {
        if (i % 12 == 0) fputs("\n  ", out);
        else fputc(' ', out);
        fprintf(out, "0x%02x%s", p[i], (i + 1 < n) ? "," : "");
    }
    fprintf(out, "\n};\nunsigned int %s_len = %zu;\n", sym, n);
    return ferror(out) ? -1 : 0;
}

static int dump_bits(const uint8_t *p, size_t n, uint64_t base_off, size_t cols,
                     const td_theme_t *t, FILE *out) {
    if (cols == 0) cols = 6;
    for (size_t i = 0; i < n; i += cols) {
        size_t chunk = (n - i < cols) ? (n - i) : cols;
        fprintf(out, "%s%08llx%s: ", t->c_offset, (unsigned long long)(base_off + i), t->c_reset);
        for (size_t j = 0; j < cols; j++) {
            if (j < chunk) {
                uint8_t byte = p[i + j];
                fputs(td_byte_color(byte, t), out);
                for (int bit = 7; bit >= 0; bit--) {
                    fputc((byte & (1u << bit)) ? '1' : '0', out);
                }
                fputs(t->c_reset, out);
            } else {
                fputs("        ", out);
            }
            fputc(' ', out);
        }
        fputc(' ', out);
        for (size_t j = 0; j < chunk; j++) {
            uint8_t byte = p[i + j];
            fputs(td_byte_color(byte, t), out);
            fputc((byte >= 0x20 && byte <= 0x7e) ? (char)byte : '.', out);
            fputs(t->c_reset, out);
        }
        fputc('\n', out);
    }
    return ferror(out) ? -1 : 0;
}

int td_hex_dump(const td_buf_t *b, const td_opts_t *o, const td_theme_t *t, FILE *out) {
    if (!b || !o || !t || !out) return -1;

    size_t start = (o->skip < b->len) ? (size_t)o->skip : b->len;
    size_t avail = b->len - start;
    size_t n = (o->has_length && o->length < avail) ? (size_t)o->length : avail;
    const uint8_t *p = b->data + start;
    uint64_t base_off = o->skip + o->display_offset;

    if (o->hex_style == TD_HEX_PLAIN) {
        return dump_plain(p, n, o->cols_set ? o->cols : 30, o->uppercase, out);
    }
    if (o->hex_style == TD_HEX_C_INCLUDE) {
        return dump_c_include(b, p, n, out);
    }
    if (o->hex_style == TD_HEX_BITS) {
        return dump_bits(p, n, base_off, o->cols_set ? o->cols : 6, t, out);
    }

    size_t cols = o->cols_set ? o->cols : 16;
    if (cols == 0) cols = 16;
    size_t group = o->group ? o->group : 1;
    const char *hfmt = o->uppercase ? "%02X" : "%02x";
    const char *vbar = t->show_borders ? (t->unicode_borders ? "│" : "|") : "";

    print_border_line(out, t, cols, group, true);

    bool in_squeeze = false;
    for (size_t i = 0; i < n; i += cols) {
        size_t chunk = (n - i < cols) ? (n - i) : cols;

        if (o->squeeze && i > 0 && chunk == cols && i + cols < n &&
            memcmp(p + i, p + i - cols, cols) == 0) {
            if (!in_squeeze) {
                if (t->show_borders) {
                    fprintf(out, "%s%s%s %s*%s\n", t->c_border, vbar, t->c_reset, t->c_dim, t->c_reset);
                } else {
                    fprintf(out, "%s*%s\n", t->c_dim, t->c_reset);
                }
                in_squeeze = true;
            }
            continue;
        }
        in_squeeze = false;

        if (t->show_borders) {
            fprintf(out, "%s%s%s %s%08llx%s %s%s%s ",
                    t->c_border, vbar, t->c_reset,
                    t->c_offset, (unsigned long long)(base_off + i), t->c_reset,
                    t->c_border, vbar, t->c_reset);
        } else {
            fprintf(out, "%s%08llx%s  ",
                    t->c_offset, (unsigned long long)(base_off + i), t->c_reset);
        }

        for (size_t j = 0; j < cols; j++) {
            if (j < chunk) {
                uint8_t byte = p[i + j];
                fputs(td_byte_color(byte, t), out);
                fprintf(out, hfmt, byte);
                fputs(t->c_reset, out);
            } else {
                fputs("  ", out);
            }
            if (j + 1 < cols) {
                if ((j + 1) % group == 0) fputc(' ', out);
                if (cols == 16 && j == 7) fputc(' ', out);
            }
        }

        if (t->show_borders) {
            fprintf(out, " %s%s%s ", t->c_border, vbar, t->c_reset);
        } else {
            fputs("  |", out);
        }

        for (size_t j = 0; j < cols; j++) {
            if (j < chunk) {
                uint8_t byte = p[i + j];
                fputs(td_byte_color(byte, t), out);
                fputc((byte >= 0x20 && byte <= 0x7e) ? (char)byte : '.', out);
                fputs(t->c_reset, out);
            } else if (t->show_borders) {
                fputc(' ', out);
            }
        }

        if (t->show_borders) {
            fprintf(out, " %s%s%s\n", t->c_border, vbar, t->c_reset);
        } else {
            fputs("|\n", out);
        }
    }

    print_border_line(out, t, cols, group, false);
    return ferror(out) ? -1 : 0;
}

static int hex_nibble(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int td_hex_reverse(const td_buf_t *b, bool plain, FILE *out) {
    if (!b || !out) return -1;

    if (plain) {
        int hi = -1;
        for (size_t i = 0; i < b->len; i++) {
            int nib = hex_nibble(b->data[i]);
            if (nib < 0) continue;
            if (hi < 0) {
                hi = nib;
            } else {
                fputc((hi << 4) | nib, out);
                hi = -1;
            }
        }
        return ferror(out) ? -1 : 0;
    }

    /* Canonical / xxd / bordered hex dump reverse parser:
     * Reads line by line, skips optional leading border and hex offset,
     * stops before the ASCII column ('|' or Unicode '│' or double-space after hex). */
    size_t pos = 0;
    while (pos < b->len) {
        size_t line_start = pos;
        while (pos < b->len && b->data[pos] != '\n') pos++;
        size_t line_end = pos;
        if (pos < b->len && b->data[pos] == '\n') pos++;

        /* Skip empty or border/squeeze lines */
        const uint8_t *s = b->data + line_start;
        size_t slen = line_end - line_start;
        size_t i = 0;
        while (i < slen && isspace(s[i])) i++;
        if (i >= slen || s[i] == '*' || s[i] == '+' || s[i] == '-') continue;
        /* Skip UTF-8 box drawing border lines (0xE2 0x94 ..) */
        if (i + 2 < slen && s[i] == 0xe2 && s[i + 1] == 0x94) {
            if (s[i + 2] == 0x8c || s[i + 2] == 0x94 || s[i + 2] == 0x80) continue;
            if (s[i + 2] == 0x82) i += 3; /* leading │ */
        } else if (s[i] == '|') {
            i++;
        }

        while (i < slen && isspace(s[i])) i++;
        if (i >= slen || s[i] == '*') continue;

        /* Skip address column (hex digits followed by ':' or '|' or '│' or whitespace) */
        size_t addr_start = i;
        while (i < slen && hex_nibble(s[i]) >= 0) i++;
        if (i == addr_start) continue;
        if (i < slen && s[i] == ':') i++;
        while (i < slen && isspace(s[i])) i++;
        if (i + 2 < slen && s[i] == 0xe2 && s[i + 1] == 0x94 && s[i + 2] == 0x82) i += 3;
        else if (i < slen && s[i] == '|') i++;

        /* Parse hex bytes until '|' or Unicode '│' or end-of-hex */
        int hi = -1;
        while (i < slen) {
            if (s[i] == '|') break;
            if (i + 2 < slen && s[i] == 0xe2 && s[i + 1] == 0x94 && s[i + 2] == 0x82) break;
            /* Two consecutive spaces followed by '|' or non-hex marks ASCII column */
            if (s[i] == ' ' && i + 1 < slen && s[i + 1] == ' ') {
                size_t k = i;
                while (k < slen && s[k] == ' ') k++;
                if (k < slen && (s[k] == '|' || hex_nibble(s[k]) < 0)) break;
            }
            int nib = hex_nibble(s[i]);
            if (nib >= 0) {
                if (hi < 0) {
                    hi = nib;
                } else {
                    fputc((hi << 4) | nib, out);
                    hi = -1;
                }
            } else if (!isspace(s[i])) {
                break;
            }
            i++;
        }
    }
    return ferror(out) ? -1 : 0;
}

int td_strings_dump(const td_buf_t *b, size_t min_len, const td_theme_t *t, FILE *out) {
    if (!b || !t || !out) return -1;
    if (min_len == 0) min_len = 4;

    size_t i = 0;
    while (i < b->len) {
        size_t start = i;
        while (i < b->len && (b->data[i] == '\t' || (b->data[i] >= 0x20 && b->data[i] <= 0x7e))) {
            i++;
        }
        size_t run = i - start;
        if (run >= min_len) {
            fprintf(out, "%s%08zx%s  %s", t->c_offset, start, t->c_reset, t->c_ascii);
            fwrite(b->data + start, 1, run, out);
            fprintf(out, "%s\n", t->c_reset);
        }
        i++;
    }
    return ferror(out) ? -1 : 0;
}
