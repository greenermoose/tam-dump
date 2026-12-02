#include "tam_dump.h"

#include <string.h>

void td_diff_analyze(const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen,
                     size_t max_compare, td_diff_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));

    size_t limit = (alen > blen) ? alen : blen;
    if (limit > max_compare) limit = max_compare;
    out->compared = limit;

    for (size_t i = 0; i < limit; i++) {
        bool diff = (i >= alen || i >= blen) ? true : (a[i] != b[i]);
        if (!diff) continue;
        if (!out->has_first) {
            out->has_first = true;
            out->first_off = i;
        }
        out->diffs++;
    }
}

static bool byte_differs(const td_buf_t *a, const td_buf_t *b, size_t off) {
    if (off >= a->len || off >= b->len) return true;
    return a->data[off] != b->data[off];
}

static void print_diff_side(FILE *out, const td_buf_t *buf, size_t row,
                            size_t cols, bool left, const td_buf_t *other,
                            const td_theme_t *t) {
    for (size_t j = 0; j < cols; j++) {
        size_t off = row + j;
        if (off < buf->len) {
            bool changed = byte_differs(buf, other, off);
            const char *color = changed ? (left ? t->c_err : t->c_sym)
                                        : td_byte_color(buf->data[off], t);
            fputs(color, out);
            fprintf(out, changed ? "%02X" : "%02x", buf->data[off]);
            fputs(t->c_reset, out);
        } else {
            fputs("  ", out);
        }
        if (j + 1 < cols) fputc(' ', out);
    }
}

static void print_diff_ascii(FILE *out, const td_buf_t *buf, size_t row,
                             size_t cols, bool left, const td_buf_t *other,
                             const td_theme_t *t) {
    for (size_t j = 0; j < cols; j++) {
        size_t off = row + j;
        if (off < buf->len) {
            uint8_t byte = buf->data[off];
            bool changed = byte_differs(buf, other, off);
            const char *color = changed ? (left ? t->c_err : t->c_sym)
                                        : td_byte_color(byte, t);
            fputs(color, out);
            fputc((byte >= 0x20 && byte <= 0x7e) ? (char)byte : '.', out);
            fputs(t->c_reset, out);
        } else {
            fputc(' ', out);
        }
    }
}

int td_diff_dump(const td_buf_t *a, const td_buf_t *b, const td_opts_t *o,
                 const td_theme_t *t, FILE *out) {
    if (!a || !b || !o || !t || !out) return -1;

    size_t cols = o->cols_set ? o->cols : TD_DIFF_DEFAULT_COLS;
    if (cols == 0) cols = TD_DIFF_DEFAULT_COLS;

    size_t maxlen = (a->len > b->len) ? a->len : b->len;
    size_t start = (o->skip < maxlen) ? (size_t)o->skip : maxlen;
    size_t avail = maxlen - start;
    size_t n = (o->has_length && o->length < avail) ? (size_t)o->length : avail;
    uint64_t base_off = o->skip + o->display_offset;

    fprintf(out, "%stam-dump diff:%s %s vs %s\n",
            t->c_bold, t->c_reset,
            a->path ? a->path : "<stdin>", b->path ? b->path : "<stdin>");

    size_t diffs = 0;
    size_t first = 0;
    bool has_first = false;
    for (size_t i = start; i < start + n; i++) {
        if (!byte_differs(a, b, i)) continue;
        if (!has_first) {
            has_first = true;
            first = i;
        }
        diffs++;
    }

    if (diffs == 0) {
        fprintf(out, "%ssummary: no differences in compared range (%zu byte%s)%s\n",
                t->c_dim, n, n == 1 ? "" : "s", t->c_reset);
    } else {
        for (size_t row = start; row < start + n; row += cols) {
            size_t chunk = (start + n - row < cols) ? (start + n - row) : cols;
            bool row_diff = false;
            for (size_t j = 0; j < chunk; j++) {
                if (byte_differs(a, b, row + j)) { row_diff = true; break; }
            }
            fprintf(out, "%s%08llx%s  ",
                    t->c_offset, (unsigned long long)(base_off + (row - start)),
                    t->c_reset);
            print_diff_side(out, a, row, cols, true, b, t);
            fputs(" |", out);
            print_diff_ascii(out, a, row, cols, true, b, t);
            fputs("| ", out);
            print_diff_side(out, b, row, cols, false, a, t);
            fputs(" |", out);
            print_diff_ascii(out, b, row, cols, false, a, t);
            fputc('|', out);
            if (row_diff) fputc('!', out);
            fputc('\n', out);
        }

        double pct = n > 0 ? (100.0 * (double)diffs / (double)n) : 0.0;
        fprintf(out, "%ssummary: %zu differing byte%s of %zu compared (%.1f%%), "
                "first at 0x%08llx%s\n",
                t->c_dim, diffs, diffs == 1 ? "" : "s", n, pct,
                (unsigned long long)(base_off + (first - start)), t->c_reset);
    }

    if (a->len == b->len) {
        fprintf(out, "%slengths: A %zu bytes, B %zu bytes%s\n",
                t->c_dim, a->len, b->len, t->c_reset);
    } else {
        size_t longer = (a->len > b->len) ? a->len - b->len : b->len - a->len;
        const char *which = (b->len > a->len) ? "B" : "A";
        fprintf(out, "%slengths: A %zu bytes, B %zu bytes (%s is %zu bytes longer)%s\n",
                t->c_dim, a->len, b->len, which, longer, t->c_reset);
    }

    if (diffs > 0) {
        fputs(t->c_dim, out);
        fputs("changes:", out);
        size_t listed = 0;
        for (size_t i = start; i < start + n && listed < TD_DIFF_CHANGE_LIST_MAX; i++) {
            if (!byte_differs(a, b, i)) continue;
            if (i < a->len) fprintf(out, " 0x%08llx:%02x", 
                                    (unsigned long long)(base_off + (i - start)),
                                    a->data[i]);
            else fprintf(out, " 0x%08llx:--",
                         (unsigned long long)(base_off + (i - start)));
            if (i < b->len) fprintf(out, "->%02x", b->data[i]);
            else fputs("->--", out);
            listed++;
        }
        if (diffs > listed) fprintf(out, " ... (%zu more)", diffs - listed);
        fputc('\n', out);
        fputs(t->c_reset, out);
    }

    return ferror(out) ? -1 : 0;
}
