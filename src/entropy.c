#include "tam_dump.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

double td_entropy_bits(const uint8_t *p, size_t n) {
    if (!p || n == 0) return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < n; i++) counts[p[i]]++;

    double total = (double)n;
    double h = 0.0;
    for (size_t i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;
        double prob = (double)counts[i] / total;
        h -= prob * log2(prob);
    }
    if (h < 0.0) return 0.0;
    if (h > 8.0) return 8.0;
    return h;
}

static const char *const bar_partial[8] = {
    "", "\xe2\x96\x8f", "\xe2\x96\x8e", "\xe2\x96\x8d",
    "\xe2\x96\x8c", "\xe2\x96\x8b", "\xe2\x96\x8a", "\xe2\x96\x89"
};

static const char *const bar_full = "\xe2\x96\x88"; /* U+2588 full block */

static void format_bar(double h, size_t width, bool unicode, char *buf, size_t cap) {
    if (cap == 0) return;
    if (width == 0) { buf[0] = '\0'; return; }

    size_t pos = 0;
    if (unicode) {
        size_t eighths = (size_t)((h / 8.0) * (double)width * 8.0 + 0.5);
        if (eighths > width * 8) eighths = width * 8;
        size_t full = eighths / 8;
        size_t part = eighths % 8;
        for (size_t i = 0; i < full && pos + 3 < cap; i++) {
            memcpy(buf + pos, bar_full, 3);
            pos += 3;
        }
        if (part > 0 && full < width && pos + 3 < cap) {
            memcpy(buf + pos, bar_partial[part], 3);
            pos += 3;
            full++;
        }
        for (size_t i = full; i < width && pos + 3 < cap; i++) {
            memcpy(buf + pos, "\xc2\xb7", 2); /* U+00B7 middle dot */
            pos += 2;
        }
    } else {
        double scaled = (h / 8.0) * (double)width;
        size_t full = (size_t)scaled;
        double frac = scaled - (double)full;
        if (full > width) full = width;
        for (size_t i = 0; i < full && pos + 1 < cap; i++) buf[pos++] = '#';
        if (full < width && frac >= 0.5 && pos + 1 < cap) {
            buf[pos++] = ':';
            full++;
        }
        for (size_t i = full; i < width && pos + 1 < cap; i++) buf[pos++] = '.';
    }
    buf[pos] = '\0';
}

int td_entropy_dump(const td_buf_t *b, const td_opts_t *o,
                    const td_theme_t *t, FILE *out) {
    if (!b || !o || !t || !out) return -1;

    size_t block = o->entropy_block ? o->entropy_block : TD_ENTROPY_DEFAULT_BLOCK;
    size_t start = (o->skip < b->len) ? (size_t)o->skip : b->len;
    size_t avail = b->len - start;
    size_t n = (o->has_length && o->length < avail) ? (size_t)o->length : avail;
    const uint8_t *p = (b->data && n > 0) ? b->data + start : NULL;
    uint64_t base_off = o->skip + o->display_offset;

    fprintf(out, "%sEntropy (Shannon, bits/byte, %zu-byte blocks)%s\n",
            t->c_bold, block, t->c_reset);
    if (n == 0) {
        fprintf(out, "%s  (no data)%s\n", t->c_dim, t->c_reset);
        return ferror(out) ? -1 : 0;
    }

    bool unicode = t->unicode_borders;
    double min_h = 8.0, max_h = 0.0, sum_h = 0.0;
    size_t blocks = 0;

    for (size_t i = 0; i < n; i += block) {
        size_t chunk = (n - i < block) ? (n - i) : block;
        double h = td_entropy_bits(p + i, chunk);
        char bar[TD_ENTROPY_BAR_CELLS * 3 + 4];
        format_bar(h, TD_ENTROPY_BAR_CELLS, unicode, bar, sizeof(bar));

        fprintf(out, "%s%08llx%s  %5.3f  %s%s%s  %zu\n",
                t->c_offset, (unsigned long long)(base_off + i), t->c_reset,
                h, t->c_sym, bar, t->c_reset, chunk);

        if (h < min_h) min_h = h;
        if (h > max_h) max_h = h;
        sum_h += h;
        blocks++;
    }

    fprintf(out, "%ssummary: %zu blocks, min %.3f, avg %.3f, max %.3f bits/byte%s\n",
            t->c_dim, blocks, min_h, sum_h / (double)blocks, max_h, t->c_reset);
    return ferror(out) ? -1 : 0;
}

static void spark_append(char *out, size_t out_size, size_t *pos, const char *s) {
    size_t len = strlen(s);
    if (*pos + len < out_size) {
        memcpy(out + *pos, s, len);
        *pos += len;
    }
}

int td_entropy_sparkline(const td_buf_t *b, size_t block, size_t cells,
                         bool unicode, char *out, size_t out_size,
                         double *min_out, double *avg_out, double *max_out) {
    if (min_out) *min_out = 0.0;
    if (avg_out) *avg_out = 0.0;
    if (max_out) *max_out = 0.0;
    if (!out || out_size == 0) return -1;
    out[0] = '\0';
    if (!b || b->len == 0 || cells == 0) return 0;

    if (block == 0) block = TD_ENTROPY_DEFAULT_BLOCK;
    size_t max_cells = unicode ? (out_size - 1) / 3 : out_size - 1;
    if (cells > max_cells) cells = max_cells;
    if (cells == 0) return 0;

    size_t nblocks = (b->len - 1) / block + 1;
    double *cell_max = calloc(cells, sizeof(*cell_max));
    if (!cell_max) return -1;

    double min_h = 8.0, max_h = 0.0, sum_h = 0.0;
    for (size_t i = 0; i < nblocks; i++) {
        size_t off = i * block;
        size_t chunk = (b->len - off < block) ? (b->len - off) : block;
        double h = td_entropy_bits(b->data + off, chunk);

        size_t cell = (size_t)((double)i * (double)cells / (double)nblocks);
        if (cell >= cells) cell = cells - 1;
        if (h > cell_max[cell]) cell_max[cell] = h;

        if (h < min_h) min_h = h;
        if (h > max_h) max_h = h;
        sum_h += h;
    }

    static const char *const uni[9] = {
        " ", "\xe2\x96\x81", "\xe2\x96\x82", "\xe2\x96\x83", "\xe2\x96\x84",
        "\xe2\x96\x85", "\xe2\x96\x86", "\xe2\x96\x87", "\xe2\x96\x88"
    };
    static const char ascii[10] = { ' ', '.', ':', '-', '=', '+', '*', '#', '%', '@' };

    size_t pos = 0;
    for (size_t i = 0; i < cells; i++) {
        double h = cell_max[i];
        if (unicode) {
            int idx = (int)(h / 8.0 * 8.0 + 0.5);
            if (idx < 0) idx = 0;
            if (idx > 8) idx = 8;
            spark_append(out, out_size, &pos, uni[idx]);
        } else {
            int idx = (int)(h / 8.0 * 9.0 + 0.5);
            if (idx < 0) idx = 0;
            if (idx > 9) idx = 9;
            spark_append(out, out_size, &pos, (char[]){ ascii[idx], '\0' });
        }
    }
    out[pos] = '\0';

    free(cell_max);
    if (min_out) *min_out = min_h;
    if (avg_out) *avg_out = sum_h / (double)nblocks;
    if (max_out) *max_out = max_h;
    return 0;
}
