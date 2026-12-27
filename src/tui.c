#include "tam_dump.h"

#include <tam_key.h>
#include <tam_tui.h>
#include <tam_pager.h>
#include <tam_tty.h>

#include <ctype.h>
#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef enum {
    TD_VIEW_OVERVIEW = 0,
    TD_VIEW_HEX,
    TD_VIEW_DISASM,
    TD_VIEW_STRUCT
} td_view_t;

typedef enum {
    TD_SUB_SECTIONS = 0,
    TD_SUB_SEGMENTS,
    TD_SUB_SYMBOLS,
    TD_SUB_MAPPINGS,
    TD_SUB_NOTES,
    TD_SUB_STRINGS,
    TD_SUB_COUNT
} td_subtab_t;

typedef struct {
    char   **lines;
    size_t   count;
    size_t   top;
    size_t   cursor;
} td_textview_t;

typedef struct {
    td_view_t view;
    size_t    hex_off;
    size_t    list_cursor;
} td_hist_t;

typedef struct {
    const td_buf_t  *buf;
    const td_elf_t  *elf;
    const td_core_t *core;
    td_opts_t       *opts;
    td_theme_t       theme;
    tam_tty_t        tty;

    td_view_t        view;
    td_subtab_t      subtab;
    bool             big_endian;
    bool             show_help;

    /* Hex view state */
    size_t           hex_cursor;
    size_t           hex_top_row;

    /* Text-backed views */
    td_textview_t    ov_tv;
    td_textview_t    dis_tv;

    /* Structure table cursor */
    size_t           struct_cursor;
    size_t           struct_top;

    /* Jump history */
    td_hist_t        hist[64];
    size_t           hist_len;

    /* Prompt & search */
    bool             in_prompt;
    char             prompt_kind; /* 'f' find, 'g' goto */
    char             prompt_buf[128];
    size_t           prompt_len;
    char             last_query[128];
    char             status_msg[160];
} td_tui_t;

static void tv_free(td_textview_t *tv) {
    for (size_t i = 0; i < tv->count; i++) free(tv->lines[i]);
    free(tv->lines);
    memset(tv, 0, sizeof(*tv));
}

static void tv_load_text(td_textview_t *tv, const char *text) {
    tv_free(tv);
    if (!text) return;
    size_t cap = 64;
    tv->lines = malloc(cap * sizeof(char *));
    if (!tv->lines) return;

    const char *p = text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (tv->count == cap) {
            cap *= 2;
            char **nlst = realloc(tv->lines, cap * sizeof(char *));
            if (!nlst) break;
            tv->lines = nlst;
        }
        char *line = malloc(len + 1);
        if (!line) break;
        memcpy(line, p, len);
        line[len] = '\0';
        tv->lines[tv->count++] = line;
        p = nl ? (nl + 1) : (p + len);
    }
}

static void tui_build_overview(td_tui_t *s) {
    char *mem = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&mem, &len);
    if (!f) return;

    if (s->buf->len > 0) {
        size_t block = s->opts->entropy_block ? s->opts->entropy_block
                                              : TD_ENTROPY_DEFAULT_BLOCK;
        int cols = s->tty.cols > 20 ? s->tty.cols : 80;
        size_t cells = cols > 50 ? (size_t)(cols - 39) : 10;
        if (cells > 64) cells = 64;
        char spark[192];
        double emin = 0.0, eavg = 0.0, emax = 0.0;
        if (td_entropy_sparkline(s->buf, block, cells, !s->theme.linux_vt,
                                 spark, sizeof(spark), &emin, &eavg, &emax) == 0) {
            fprintf(f, "%sEntropy:%s %s  %.1f-%.1f b/B, avg %.1f (%zu B)\n",
                    s->theme.c_bold, s->theme.c_reset, spark,
                    emin, emax, eavg, block);
        }
    }

    if (s->core && s->core->valid) {
        td_core_print_summary(s->buf, s->elf, s->core, s->opts, &s->theme, f);
    } else if (s->elf && s->elf->valid) {
        td_elf_print_header(s->elf, &s->theme, f);
        fputc('\n', f);
        td_elf_print_phdrs(s->elf, &s->theme, f);
        fputc('\n', f);
        td_elf_print_shdrs(s->elf, &s->theme, f);
        if (s->elf->dyn_count > 0) {
            fputc('\n', f);
            td_elf_print_dynamic(s->elf, &s->theme, f);
        }
    } else {
        fprintf(f, "%sBinary Blob Overview:%s\n", s->theme.c_bold, s->theme.c_reset);
        fprintf(f, "  File:     %s\n", s->buf->path ? s->buf->path : "<stdin>");
        fprintf(f, "  Size:     %zu bytes (0x%zx)\n", s->buf->len, s->buf->len);
        size_t nulls = 0, ascii = 0;
        for (size_t i = 0; i < s->buf->len; i++) {
            uint8_t b = s->buf->data[i];
            if (b == 0) nulls++;
            else if (b >= 0x20 && b <= 0x7e) ascii++;
        }
        fprintf(f, "  Bytes:    %zu NULL, %zu printable ASCII, %zu other\n",
                nulls, ascii, s->buf->len - nulls - ascii);
        fputs("\n  Press 2 for Hex + Live Data Inspector, 3 for raw x86_64 Disassembly, 4 for Strings.\n", f);
    }

    fclose(f);
    tv_load_text(&s->ov_tv, mem);
    free(mem);
}

static void tui_build_disasm(td_tui_t *s) {
    char *mem = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&mem, &len);
    if (!f) return;

    if (s->core && s->core->valid && s->core->thread_count > 0 && s->core->threads[0].has_regs) {
        uint64_t rip = s->core->threads[0].regs.rip;
        size_t rip_off = 0;
        if (td_elf_vaddr_to_offset(s->elf, rip, &rip_off)) {
            size_t back = rip_off >= 32 ? 32 : rip_off;
            size_t dlen = 256;
            if (rip_off - back + dlen > s->buf->len) dlen = s->buf->len - (rip_off - back);
            td_disasm_range(s->buf, s->elf, rip_off - back, dlen, rip - back,
                            s->opts, &s->theme, rip, true, f);
        } else {
            fprintf(f, "Crashing $rip 0x%llx is not mapped in core PT_LOAD segments.\n",
                    (unsigned long long)rip);
        }
    } else if (s->elf && s->elf->valid) {
        const td_shdr_t *text = td_elf_find_section(s->elf, ".text");
        if (text && text->size > 0) {
            size_t cap = text->size > 8192 ? 8192 : (size_t)text->size;
            fprintf(f, "%sDisassembly of .text (%zu of %llu bytes):%s\n",
                    s->theme.c_bold, cap, (unsigned long long)text->size, s->theme.c_reset);
            td_disasm_range(s->buf, s->elf, (size_t)text->offset, cap, text->addr,
                            s->opts, &s->theme, 0, false, f);
        } else {
            td_disasm_elf(s->buf, s->elf, s->opts, &s->theme, f);
        }
    } else {
        size_t cap = s->buf->len > 4096 ? 4096 : s->buf->len;
        td_disasm_range(s->buf, NULL, 0, cap, 0, s->opts, &s->theme, 0, false, f);
    }

    fclose(f);
    tv_load_text(&s->dis_tv, mem);
    free(mem);
}

static void push_hist(td_tui_t *s) {
    if (s->hist_len >= 64) {
        memmove(&s->hist[0], &s->hist[1], 63 * sizeof(s->hist[0]));
        s->hist_len = 63;
    }
    s->hist[s->hist_len++] = (td_hist_t){
        .view = s->view,
        .hex_off = s->hex_cursor,
        .list_cursor = (s->view == TD_VIEW_STRUCT) ? s->struct_cursor :
                       (s->view == TD_VIEW_DISASM ? s->dis_tv.cursor : s->ov_tv.cursor)
    };
}

static size_t struct_row_count(const td_tui_t *s) {
    switch (s->subtab) {
    case TD_SUB_SECTIONS: return (s->elf && s->elf->valid) ? s->elf->shdr_count : 0;
    case TD_SUB_SEGMENTS: return (s->elf && s->elf->valid) ? s->elf->phdr_count : 0;
    case TD_SUB_SYMBOLS:  return (s->elf && s->elf->valid) ? s->elf->sym_count  : 0;
    case TD_SUB_MAPPINGS: return (s->core && s->core->valid) ? s->core->mapping_count : 0;
    case TD_SUB_NOTES:    return (s->elf && s->elf->valid) ? s->elf->note_count : 0;
    default:              return 0;
    }
}

static void jump_to_hex(td_tui_t *s, size_t off) {
    if (s->buf->len == 0) return;
    if (off >= s->buf->len) off = s->buf->len - 1;
    push_hist(s);
    s->view = TD_VIEW_HEX;
    s->hex_cursor = off;
    s->hex_top_row = off / 16;
}

static void handle_follow(td_tui_t *s) {
    if (s->view == TD_VIEW_STRUCT) {
        size_t idx = s->struct_cursor;
        if (s->subtab == TD_SUB_SECTIONS && s->elf && idx < s->elf->shdr_count) {
            jump_to_hex(s, (size_t)s->elf->shdrs[idx].offset);
        } else if (s->subtab == TD_SUB_SEGMENTS && s->elf && idx < s->elf->phdr_count) {
            jump_to_hex(s, (size_t)s->elf->phdrs[idx].offset);
        } else if (s->subtab == TD_SUB_SYMBOLS && s->elf && idx < s->elf->sym_count) {
            size_t off = 0;
            if (td_elf_vaddr_to_offset(s->elf, s->elf->syms[idx].value, &off)) {
                jump_to_hex(s, off);
            } else {
                snprintf(s->status_msg, sizeof(s->status_msg), "Symbol has no file mapping");
            }
        } else if (s->subtab == TD_SUB_MAPPINGS && s->core && idx < s->core->mapping_count) {
            size_t off = 0;
            if (td_elf_vaddr_to_offset(s->elf, s->core->mappings[idx].start, &off)) {
                jump_to_hex(s, off);
            } else {
                snprintf(s->status_msg, sizeof(s->status_msg), "Mapping not present in core PT_LOAD");
            }
        } else if (s->subtab == TD_SUB_NOTES && s->elf && idx < s->elf->note_count) {
            jump_to_hex(s, s->elf->notes[idx].desc_off);
        }
    }
}

static bool search_hex_or_ascii(td_tui_t *s, const char *q, size_t start, bool backward, size_t *found_off) {
    if (!q || !*q || s->buf->len == 0) return false;
    uint8_t needle[64];
    size_t nlen = 0;

    if (strncmp(q, "0x", 2) == 0 || strncmp(q, "0X", 2) == 0) {
        const char *p = q + 2;
        int hi = -1;
        while (*p && nlen < sizeof(needle)) {
            int nib = -1;
            if (*p >= '0' && *p <= '9') nib = *p - '0';
            else if (*p >= 'a' && *p <= 'f') nib = 10 + (*p - 'a');
            else if (*p >= 'A' && *p <= 'F') nib = 10 + (*p - 'A');
            if (nib >= 0) {
                if (hi < 0) hi = nib;
                else { needle[nlen++] = (uint8_t)((hi << 4) | nib); hi = -1; }
            }
            p++;
        }
    } else {
        nlen = strlen(q);
        if (nlen > sizeof(needle)) nlen = sizeof(needle);
        memcpy(needle, q, nlen);
    }
    if (nlen == 0 || nlen > s->buf->len) return false;

    if (!backward) {
        for (size_t i = start; i + nlen <= s->buf->len; i++) {
            if (memcmp(s->buf->data + i, needle, nlen) == 0) { *found_off = i; return true; }
        }
    } else {
        size_t i = (start < s->buf->len - nlen) ? start : (s->buf->len - nlen);
        for (;;) {
            if (memcmp(s->buf->data + i, needle, nlen) == 0) { *found_off = i; return true; }
            if (i == 0) break;
            i--;
        }
    }
    return false;
}

static void execute_prompt(td_tui_t *s) {
    s->in_prompt = false;
    if (s->prompt_len == 0) return;

    if (s->prompt_kind == 'g') {
        if (s->prompt_buf[0] == '@' && s->elf && s->elf->valid) {
            uint64_t va = 0;
            size_t off = 0;
            if (td_parse_size(s->prompt_buf + 1, &va) && td_elf_vaddr_to_offset(s->elf, va, &off)) {
                jump_to_hex(s, off);
                snprintf(s->status_msg, sizeof(s->status_msg), "Jumped to @0x%llx (off 0x%zx)",
                         (unsigned long long)va, off);
            } else {
                snprintf(s->status_msg, sizeof(s->status_msg), "Virtual address not mapped: %s", s->prompt_buf);
            }
            return;
        }
        uint64_t off = 0;
        if (td_parse_size(s->prompt_buf, &off)) {
            jump_to_hex(s, (size_t)off);
            snprintf(s->status_msg, sizeof(s->status_msg), "Jumped to offset 0x%llx", (unsigned long long)off);
            return;
        }
        if (s->elf && s->elf->valid) {
            const td_sym_t *sym = td_elf_find_symbol_by_name(s->elf, s->prompt_buf);
            size_t soff = 0;
            if (sym && td_elf_vaddr_to_offset(s->elf, sym->value, &soff)) {
                jump_to_hex(s, soff);
                snprintf(s->status_msg, sizeof(s->status_msg), "Jumped to symbol %s", sym->name);
                return;
            }
        }
        snprintf(s->status_msg, sizeof(s->status_msg), "Not found: %s", s->prompt_buf);
    } else if (s->prompt_kind == 'f') {
        snprintf(s->last_query, sizeof(s->last_query), "%s", s->prompt_buf);
        size_t found = 0;
        if (search_hex_or_ascii(s, s->last_query, s->hex_cursor + 1, false, &found) ||
            search_hex_or_ascii(s, s->last_query, 0, false, &found)) {
            jump_to_hex(s, found);
            snprintf(s->status_msg, sizeof(s->status_msg), "Match at 0x%zx", found);
        } else {
            snprintf(s->status_msg, sizeof(s->status_msg), "Pattern not found: %s", s->last_query);
        }
    }
}

static void draw_header(const td_tui_t *s, FILE *f, int cols) {
    const td_theme_t *t = &s->theme;
    static const char *const tabs[4] = { "1:Overview", "2:Hex", "3:Disasm", "4:Structure" };
    fputs("\033[1;1H\033[2K", f);
    fprintf(f, "%s tam-dump %s ", t->c_bold, TAM_DUMP_VERSION);
    fputs(t->c_reset, f);
    for (int i = 0; i < 4; i++) {
        if ((int)s->view == i) {
            fprintf(f, "%s[%s]%s ", tam_pager_attention_sgr(t->linux_vt), tabs[i], t->c_reset);
        } else {
            fprintf(f, " %s  ", tabs[i]);
        }
    }
    if (cols > 65) {
        fprintf(f, "%s%s%s", t->c_dim, t->linux_vt ? "VT" : "ANSI", t->c_reset);
    }
}

static void draw_textview(td_tui_t *s, td_textview_t *tv, FILE *f, int rows, int cols) {
    int body_rows = rows - 2;
    if (body_rows < 1) return;
    if (tv->cursor < tv->top) tv->top = tv->cursor;
    if (tv->cursor >= tv->top + (size_t)body_rows) tv->top = tv->cursor - (size_t)body_rows + 1;

    for (int r = 0; r < body_rows; r++) {
        fprintf(f, "\033[%d;1H\033[2K", r + 2);
        size_t idx = tv->top + (size_t)r;
        if (idx >= tv->count) continue;
        bool attn = (idx == tv->cursor);
        if (attn) fputs(tam_pager_attention_sgr(s->theme.linux_vt), f);
        /* Write up to cols visible bytes (simple safe clip) */
        const char *line = tv->lines[idx];
        int vis = 0;
        for (size_t i = 0; line[i] && vis < cols; i++) {
            if (line[i] == '\033') {
                const char *e = line + i;
                while (*e && *e != 'm') e++;
                if (*e == 'm') {
                    if (!attn) fwrite(line + i, 1, (size_t)(e - (line + i) + 1), f);
                    i = (size_t)(e - line);
                    continue;
                }
            }
            fputc(line[i], f);
            vis++;
        }
        if (attn) fputs(s->theme.c_reset, f);
    }
}

static void draw_hex_view(td_tui_t *s, FILE *f, int rows, int cols) {
    const td_theme_t *t = &s->theme;
    /* Reserve 1 header + 1 footer + 3 inspector rows */
    int body_rows = rows - 5;
    if (body_rows < 1) body_rows = 1;

    size_t cur_row = s->hex_cursor / 16;
    if (cur_row < s->hex_top_row) s->hex_top_row = cur_row;
    if (cur_row >= s->hex_top_row + (size_t)body_rows) {
        s->hex_top_row = cur_row - (size_t)body_rows + 1;
    }

    const char *vbar = t->unicode_borders ? "│" : "|";
    const char *hbar = t->unicode_borders ? "─" : "-";
    const char *attn = tam_pager_attention_sgr(t->linux_vt);

    for (int r = 0; r < body_rows; r++) {
        fprintf(f, "\033[%d;1H\033[2K", r + 2);
        size_t off = (s->hex_top_row + (size_t)r) * 16;
        if (off >= s->buf->len) continue;
        size_t chunk = (s->buf->len - off < 16) ? (s->buf->len - off) : 16;

        fprintf(f, "%s%08zx%s %s%s%s ",
                t->c_offset, off, t->c_reset, t->c_border, vbar, t->c_reset);

        for (size_t j = 0; j < 16; j++) {
            if (j < chunk) {
                uint8_t byte = s->buf->data[off + j];
                bool is_cur = (off + j == s->hex_cursor);
                fputs(is_cur ? attn : td_byte_color(byte, t), f);
                fprintf(f, "%02x", byte);
                fputs(t->c_reset, f);
            } else {
                fputs("  ", f);
            }
            if (j < 15) {
                fputc(' ', f);
                if (j == 7) fputc(' ', f);
            }
        }

        fprintf(f, " %s%s%s ", t->c_border, vbar, t->c_reset);
        for (size_t j = 0; j < chunk; j++) {
            uint8_t byte = s->buf->data[off + j];
            bool is_cur = (off + j == s->hex_cursor);
            fputs(is_cur ? attn : td_byte_color(byte, t), f);
            fputc((byte >= 0x20 && byte <= 0x7e) ? (char)byte : '.', f);
            fputs(t->c_reset, f);
        }
    }

    /* Live Data Inspector panel (rows - 3 .. rows - 1) */
    int insp_row = rows - 3;
    fprintf(f, "\033[%d;1H\033[2K%s", insp_row, t->c_border);
    for (int i = 0; i < cols; i++) fputs(hbar, f);
    fputs(t->c_reset, f);

    uint8_t u8 = 0;
    uint16_t u16 = 0;
    uint32_t u32 = 0;
    uint64_t u64 = 0;
    bool ok8  = td_read_u8(s->buf, s->hex_cursor, &u8);
    bool ok16 = td_read_u16(s->buf, s->hex_cursor, s->big_endian, &u16);
    bool ok32 = td_read_u32(s->buf, s->hex_cursor, s->big_endian, &u32);
    bool ok64 = td_read_u64(s->buf, s->hex_cursor, s->big_endian, &u64);

    char bits[9] = "--------";
    if (ok8) {
        for (int b = 7; b >= 0; b--) bits[7 - b] = (u8 & (1u << b)) ? '1' : '0';
        bits[8] = '\0';
    }

    uint64_t va = 0;
    const char *sec = NULL;
    bool has_va = (s->elf && s->elf->valid &&
                   td_elf_offset_to_vaddr(s->elf, s->hex_cursor, &va, &sec));

    size_t eblock = s->opts->entropy_block ? s->opts->entropy_block
                                           : TD_ENTROPY_DEFAULT_BLOCK;
    size_t estart = (s->hex_cursor / eblock) * eblock;
    double entropy = 0.0;
    if (estart < s->buf->len) {
        size_t elen = (s->buf->len - estart < eblock) ? (s->buf->len - estart) : eblock;
        entropy = td_entropy_bits(s->buf->data + estart, elen);
    }

    fprintf(f, "\033[%d;1H\033[2K%sInspector [%s]%s  off=0x%zx  H=%.2f",
            insp_row + 1, t->c_bold, s->big_endian ? "BE" : "LE", t->c_reset,
            s->hex_cursor, entropy);
    if (has_va) {
        fprintf(f, "  vaddr=%s0x%llx%s", t->c_addr, (unsigned long long)va, t->c_reset);
        if (sec) fprintf(f, " (%s)", sec);
    }
    if (ok8) fprintf(f, "  bits=%s", bits);

    fprintf(f, "\033[%d;1H\033[2K", insp_row + 2);
    if (ok8)  fprintf(f, "u8=%-3u i8=%-4d ", u8, (int8_t)u8);
    if (ok16) fprintf(f, "u16=%-5u i16=%-6d ", u16, (int16_t)u16);
    if (ok32) {
        float flt = 0.0f;
        memcpy(&flt, &u32, sizeof(flt));
        fprintf(f, "u32=%-10u f32=%.4g ", u32, (double)flt);
    }
    if (ok64 && cols >= 90) fprintf(f, "u64=0x%llx", (unsigned long long)u64);
}

static void draw_struct_view(td_tui_t *s, FILE *f, int rows, int cols) {
    const td_theme_t *t = &s->theme;
    static const char *const names[TD_SUB_COUNT] = {
        "Sections", "Segments", "Symbols", "Mappings", "Notes", "Strings"
    };
    fprintf(f, "\033[2;1H\033[2K  Sub-table (Left/Right): ");
    for (int i = 0; i < TD_SUB_COUNT; i++) {
        if ((int)s->subtab == i) fprintf(f, "%s[%s]%s ", t->c_bold, names[i], t->c_reset);
        else fprintf(f, "%s ", names[i]);
    }

    int body_rows = rows - 3;
    if (body_rows < 1) return;
    size_t total = struct_row_count(s);
    if (s->struct_cursor >= total && total > 0) s->struct_cursor = total - 1;
    if (s->struct_cursor < s->struct_top) s->struct_top = s->struct_cursor;
    if (s->struct_cursor >= s->struct_top + (size_t)body_rows) {
        s->struct_top = s->struct_cursor - (size_t)body_rows + 1;
    }

    for (int r = 0; r < body_rows; r++) {
        fprintf(f, "\033[%d;1H\033[2K", r + 3);
        if (s->subtab == TD_SUB_STRINGS) {
            if (r == 0) fputs("  Use CLI '--strings' or press '/' in Hex view to search ASCII strings.", f);
            continue;
        }
        size_t idx = s->struct_top + (size_t)r;
        if (idx >= total) continue;
        bool attn = (idx == s->struct_cursor);
        if (attn) fputs(tam_pager_attention_sgr(t->linux_vt), f);

        char rowbuf[384] = "";
        if (s->subtab == TD_SUB_SECTIONS && s->elf) {
            const td_shdr_t *sh = &s->elf->shdrs[idx];
            snprintf(rowbuf, sizeof(rowbuf), "  [%2zu] %-20s %-10s addr=0x%012llx off=0x%08llx sz=0x%llx",
                     idx, sh->name[0] ? sh->name : "<null>", td_elf_sht_name(sh->type),
                     (unsigned long long)sh->addr, (unsigned long long)sh->offset, (unsigned long long)sh->size);
        } else if (s->subtab == TD_SUB_SEGMENTS && s->elf) {
            const td_phdr_t *ph = &s->elf->phdrs[idx];
            snprintf(rowbuf, sizeof(rowbuf), "  [%2zu] %-13s vaddr=0x%012llx off=0x%08llx filesz=0x%llx",
                     idx, td_elf_pt_name(ph->type), (unsigned long long)ph->vaddr,
                     (unsigned long long)ph->offset, (unsigned long long)ph->filesz);
        } else if (s->subtab == TD_SUB_SYMBOLS && s->elf) {
            const td_sym_t *sym = &s->elf->syms[idx];
            snprintf(rowbuf, sizeof(rowbuf), "  0x%014llx  sz=%-6llu  %s",
                     (unsigned long long)sym->value, (unsigned long long)sym->size,
                     sym->name[0] ? sym->name : "<unnamed>");
        } else if (s->subtab == TD_SUB_MAPPINGS && s->core) {
            const td_core_mapping_t *m = &s->core->mappings[idx];
            snprintf(rowbuf, sizeof(rowbuf), "  0x%012llx-0x%012llx  off=0x%08llx  %s",
                     (unsigned long long)m->start, (unsigned long long)m->end,
                     (unsigned long long)m->file_ofs, m->path);
        } else if (s->subtab == TD_SUB_NOTES && s->elf) {
            const td_note_t *n = &s->elf->notes[idx];
            snprintf(rowbuf, sizeof(rowbuf), "  %-10s type=0x%x  off=0x%zx  len=%zu",
                     n->name[0] ? n->name : "<none>", n->type, n->desc_off, n->desc_len);
        }
        fprintf(f, "%.*s", cols, rowbuf);
        if (attn) fputs(t->c_reset, f);
    }
}

static void draw_help_overlay(const td_tui_t *s, FILE *f, int rows) {
    static const char *const lines[] = {
        "tam-dump keybindings (follows tam-idol 1.5.0)",
        "",
        "  1 / 2 / 3 / 4 / Tab    Switch view (Overview, Hex, Disasm, Structure)",
        "  Arrows / PgUp / PgDn   Move cursor / scroll (Space / b also page)",
        "  Ctrl+Home / Ctrl+End   Top / bottom (Alt+< / Alt+> on TERM=linux)",
        "  Enter / Backspace      Follow section/symbol/mapping; return in history",
        "  Ctrl+F or / , n / N    Find hex (0x...) or ASCII text; next / prev",
        "  j                      Jump to offset (0x100), @vaddr, or symbol name",
        "  e / M / R              Toggle LE/BE (Hex), Intel/AT&T & raw bytes (Disasm)",
        "  Ctrl+C                 Copy current offset/line via OSC 52",
        "  g / Ctrl+G             This guide; g, Escape or q closes it",
        "  Ctrl+L / Ctrl+P        Redraw screen / Pause (suspend)",
        "  Ctrl+Q or q            Quit tam-dump"
    };
    int n = (int)(sizeof(lines) / sizeof(lines[0]));
    for (int r = 2; r < rows; r++) {
        fprintf(f, "\033[%d;1H\033[2K", r);
        int idx = r - 3;
        if (idx >= 0 && idx < n) {
            fprintf(f, "  %s%s%s", idx == 0 ? s->theme.c_bold : "", lines[idx], s->theme.c_reset);
        }
    }
}

static void draw_footer(const td_tui_t *s, FILE *f, int rows, int cols) {
    fprintf(f, "\033[%d;1H\033[2K", rows);
    if (s->in_prompt) {
        const char *label = (s->prompt_kind == 'g') ? "Jump to (0xOff | @vaddr | sym): "
                                                    : "Find (ASCII or 0xHEX): ";
        fprintf(f, "%s%s%s%s", s->theme.c_bold, label, s->theme.c_reset, s->prompt_buf);
        return;
    }

    struct { size_t attn_line, top_line, bot_line, total_lines; } pf = {0};
    if (s->view == TD_VIEW_HEX) {
        pf.attn_line = (s->hex_cursor / 16) + 1;
        pf.top_line = s->hex_top_row + 1;
        pf.total_lines = (s->buf->len + 15) / 16;
        pf.bot_line = pf.top_line + (size_t)(rows > 5 ? rows - 6 : 0);
        if (pf.bot_line > pf.total_lines) pf.bot_line = pf.total_lines;
    } else if (s->view == TD_VIEW_OVERVIEW) {
        pf.attn_line = s->ov_tv.cursor + 1;
        pf.top_line = s->ov_tv.top + 1;
        pf.total_lines = s->ov_tv.count;
        pf.bot_line = pf.top_line + (size_t)(rows > 2 ? rows - 3 : 0);
        if (pf.bot_line > pf.total_lines) pf.bot_line = pf.total_lines;
    } else if (s->view == TD_VIEW_DISASM) {
        pf.attn_line = s->dis_tv.cursor + 1;
        pf.top_line = s->dis_tv.top + 1;
        pf.total_lines = s->dis_tv.count;
        pf.bot_line = pf.top_line + (size_t)(rows > 2 ? rows - 3 : 0);
        if (pf.bot_line > pf.total_lines) pf.bot_line = pf.total_lines;
    } else {
        pf.attn_line = s->struct_cursor + 1;
        pf.top_line = s->struct_top + 1;
        pf.total_lines = struct_row_count(s);
        pf.bot_line = pf.top_line + (size_t)(rows > 3 ? rows - 4 : 0);
        if (pf.bot_line > pf.total_lines) pf.bot_line = pf.total_lines;
    }
    char state[1200];
    snprintf(state, sizeof(state), "L%zu %zu-%zu/%zu  %s",
             pf.attn_line, pf.top_line, pf.bot_line, pf.total_lines,
             s->status_msg[0] ? s->status_msg : (s->buf->path ? s->buf->path : "<stdin>"));
    const tam_tui_status_t status = {
        .left = state,
        .hints = "g Guide  q Quit  / find  j jump",
        .name = "tam-dump",
        .version = TAM_DUMP_VERSION,
    };
    char footer[4096];
    if (tam_tui_status_format(footer, sizeof(footer), cols, &status,
            s->theme.linux_vt ? TAM_TUI_CHARS_ASCII : TAM_TUI_CHARS_AUTO) == 0)
        footer[0] = '\0';
    fprintf(f, "%s%s%s", tam_pager_attention_sgr(s->theme.linux_vt), footer, s->theme.c_reset);
}

static void tui_render(td_tui_t *s) {
    char *frame = NULL;
    size_t flen = 0;
    FILE *f = open_memstream(&frame, &flen);
    if (!f) return;

    int rows = s->tty.rows > 6 ? s->tty.rows : 24;
    int cols = s->tty.cols > 20 ? s->tty.cols : 80;

    draw_header(s, f, cols);
    if (s->show_help) {
        draw_help_overlay(s, f, rows);
    } else if (s->view == TD_VIEW_OVERVIEW) {
        draw_textview(s, &s->ov_tv, f, rows, cols);
    } else if (s->view == TD_VIEW_HEX) {
        draw_hex_view(s, f, rows, cols);
    } else if (s->view == TD_VIEW_DISASM) {
        draw_textview(s, &s->dis_tv, f, rows, cols);
    } else {
        draw_struct_view(s, f, rows, cols);
    }
    draw_footer(s, f, rows, cols);
    fclose(f);

    tam_tty_frame_begin(&s->tty);
    tam_tty_write(&s->tty, frame, flen);
    tam_tty_frame_end(&s->tty);
    free(frame);
}

static void move_list(size_t *cur, size_t total, int delta) {
    if (total == 0) { *cur = 0; return; }
    if (delta < 0) {
        size_t d = (size_t)(-delta);
        *cur = (*cur > d) ? (*cur - d) : 0;
    } else {
        size_t d = (size_t)delta;
        *cur = (*cur + d < total) ? (*cur + d) : (total - 1);
    }
}

static bool handle_key(td_tui_t *s, const tam_key_event_t *ev) {
    if (s->in_prompt) {
        if (ev->type == TAM_KEY_ESC) {
            s->in_prompt = false;
            return true;
        }
        if (ev->type == TAM_KEY_ENTER) {
            execute_prompt(s);
            return true;
        }
        if (ev->type == TAM_KEY_BACKSPACE && s->prompt_len > 0) {
            s->prompt_buf[--s->prompt_len] = '\0';
            return true;
        }
        if (ev->type == TAM_KEY_CHAR && ev->mods == 0 && ev->codepoint >= 0x20 && ev->codepoint <= 0x7e &&
            s->prompt_len + 1 < sizeof(s->prompt_buf)) {
            s->prompt_buf[s->prompt_len++] = (char)ev->codepoint;
            s->prompt_buf[s->prompt_len] = '\0';
        }
        return true;
    }

    s->status_msg[0] = '\0';

    if (s->show_help && ev->type == TAM_KEY_CHAR && ev->mods == 0 && ev->codepoint == 'q') {
        s->show_help = false;
        return true;
    }

    /* Quit: Ctrl+Q or q */
    if ((ev->type == TAM_KEY_CHAR && (ev->mods & TAM_MOD_CTRL) && (ev->codepoint == 'q' || ev->codepoint == 'Q')) ||
        (ev->type == TAM_KEY_CHAR && ev->mods == 0 && ev->codepoint == 'q')) {
        return false;
    }

    /* Guidance: g or Ctrl+G */
    if (ev->type == TAM_KEY_CHAR &&
        (((ev->mods & TAM_MOD_CTRL) && (ev->codepoint == 'g' || ev->codepoint == 'G')) ||
         (ev->mods == 0 && ev->codepoint == 'g'))) {
        s->show_help = !s->show_help;
        return true;
    }
    if (ev->type == TAM_KEY_ESC && s->show_help) {
        s->show_help = false;
        return true;
    }
    if (s->show_help) return true;

    /* Pause: Ctrl+P */
    if (ev->type == TAM_KEY_CHAR && (ev->mods & TAM_MOD_CTRL) && (ev->codepoint == 'p' || ev->codepoint == 'P')) {
        tam_tty_job_stop(&s->tty);
        return true;
    }
    /* Copy: Ctrl+C (OSC 52) */
    if (ev->type == TAM_KEY_CHAR && (ev->mods & TAM_MOD_CTRL) && (ev->codepoint == 'c' || ev->codepoint == 'C')) {
        char clip[64];
        snprintf(clip, sizeof(clip), "0x%zx", s->hex_cursor);
        tam_tty_osc52_copy(&s->tty, clip, strlen(clip));
        snprintf(s->status_msg, sizeof(s->status_msg), "Copied %s", clip);
        return true;
    }
    /* Find: Ctrl+F or / */
    if ((ev->type == TAM_KEY_CHAR && (ev->mods & TAM_MOD_CTRL) && (ev->codepoint == 'f' || ev->codepoint == 'F')) ||
        (ev->type == TAM_KEY_CHAR && ev->mods == 0 && ev->codepoint == '/')) {
        s->in_prompt = true;
        s->prompt_kind = 'f';
        s->prompt_len = 0;
        s->prompt_buf[0] = '\0';
        return true;
    }
    /* Jump to: j */
    if (ev->type == TAM_KEY_CHAR && ev->mods == 0 && ev->codepoint == 'j') {
        s->in_prompt = true;
        s->prompt_kind = 'g';
        s->prompt_len = 0;
        s->prompt_buf[0] = '\0';
        return true;
    }

    /* View switching: 1..4 or Tab */
    if (ev->type == TAM_KEY_CHAR && ev->mods == 0) {
        if (ev->codepoint == '1') { s->view = TD_VIEW_OVERVIEW; return true; }
        if (ev->codepoint == '2') { s->view = TD_VIEW_HEX; return true; }
        if (ev->codepoint == '3') { s->view = TD_VIEW_DISASM; return true; }
        if (ev->codepoint == '4') { s->view = TD_VIEW_STRUCT; return true; }
        if (ev->codepoint == 'e') { s->big_endian = !s->big_endian; return true; }
        if (ev->codepoint == 'M') {
            s->opts->asm_syntax = (s->opts->asm_syntax == TD_SYNTAX_INTEL) ? TD_SYNTAX_ATT : TD_SYNTAX_INTEL;
            tui_build_disasm(s);
            return true;
        }
        if (ev->codepoint == 'R') {
            s->opts->show_raw_insn = !s->opts->show_raw_insn;
            tui_build_disasm(s);
            return true;
        }
        if ((ev->codepoint == 'n' || ev->codepoint == 'N') && s->last_query[0]) {
            bool back = (ev->codepoint == 'N');
            size_t found = 0;
            size_t start = back ? (s->hex_cursor > 0 ? s->hex_cursor - 1 : 0) : (s->hex_cursor + 1);
            if (search_hex_or_ascii(s, s->last_query, start, back, &found)) {
                jump_to_hex(s, found);
                snprintf(s->status_msg, sizeof(s->status_msg), "Match at 0x%zx", found);
            }
            return true;
        }
    }
    if (ev->type == TAM_KEY_TAB) {
        s->view = (td_view_t)(((int)s->view + 1) % 4);
        return true;
    }
    if (ev->type == TAM_KEY_ENTER) {
        handle_follow(s);
        return true;
    }
    if (ev->type == TAM_KEY_BACKSPACE && s->hist_len > 0) {
        td_hist_t h = s->hist[--s->hist_len];
        s->view = h.view;
        s->hex_cursor = h.hex_off;
        if (s->view == TD_VIEW_STRUCT) s->struct_cursor = h.list_cursor;
        else if (s->view == TD_VIEW_DISASM) s->dis_tv.cursor = h.list_cursor;
        else if (s->view == TD_VIEW_OVERVIEW) s->ov_tv.cursor = h.list_cursor;
        return true;
    }

    int page = s->tty.rows > 6 ? s->tty.rows - 5 : 16;
    int dy = 0;
    if (ev->type == TAM_KEY_UP) dy = -1;
    else if (ev->type == TAM_KEY_DOWN) dy = 1;
    else if (ev->type == TAM_KEY_PAGE_UP || (ev->type == TAM_KEY_CHAR && ev->mods == 0 && ev->codepoint == 'b')) dy = -page;
    else if (ev->type == TAM_KEY_PAGE_DOWN || (ev->type == TAM_KEY_CHAR && ev->mods == 0 && ev->codepoint == ' ')) dy = page;

    bool to_start = (ev->type == TAM_KEY_HOME && (ev->mods & TAM_MOD_CTRL)) ||
                    (ev->type == TAM_KEY_CHAR && (ev->mods & TAM_MOD_ALT) && ev->codepoint == '<');
    bool to_end   = (ev->type == TAM_KEY_END && (ev->mods & TAM_MOD_CTRL)) ||
                    (ev->type == TAM_KEY_CHAR && (ev->mods & TAM_MOD_ALT) && ev->codepoint == '>');

    if (s->view == TD_VIEW_HEX) {
        if (dy != 0 && s->buf->len > 0) {
            move_list(&s->hex_cursor, s->buf->len, dy * 16);
        } else if (ev->type == TAM_KEY_LEFT && s->hex_cursor > 0) {
            s->hex_cursor--;
        } else if (ev->type == TAM_KEY_RIGHT && s->hex_cursor + 1 < s->buf->len) {
            s->hex_cursor++;
        } else if (to_start) {
            s->hex_cursor = 0;
        } else if (to_end && s->buf->len > 0) {
            s->hex_cursor = s->buf->len - 1;
        }
    } else if (s->view == TD_VIEW_OVERVIEW) {
        if (dy != 0) move_list(&s->ov_tv.cursor, s->ov_tv.count, dy);
        else if (to_start) s->ov_tv.cursor = 0;
        else if (to_end && s->ov_tv.count > 0) s->ov_tv.cursor = s->ov_tv.count - 1;
    } else if (s->view == TD_VIEW_DISASM) {
        if (dy != 0) move_list(&s->dis_tv.cursor, s->dis_tv.count, dy);
        else if (to_start) s->dis_tv.cursor = 0;
        else if (to_end && s->dis_tv.count > 0) s->dis_tv.cursor = s->dis_tv.count - 1;
    } else if (s->view == TD_VIEW_STRUCT) {
        if (ev->type == TAM_KEY_LEFT) {
            s->subtab = (td_subtab_t)(((int)s->subtab + TD_SUB_COUNT - 1) % TD_SUB_COUNT);
            s->struct_cursor = 0; s->struct_top = 0;
        } else if (ev->type == TAM_KEY_RIGHT) {
            s->subtab = (td_subtab_t)(((int)s->subtab + 1) % TD_SUB_COUNT);
            s->struct_cursor = 0; s->struct_top = 0;
        } else if (dy != 0) {
            move_list(&s->struct_cursor, struct_row_count(s), dy);
        } else if (to_start) {
            s->struct_cursor = 0;
        } else if (to_end && struct_row_count(s) > 0) {
            s->struct_cursor = struct_row_count(s) - 1;
        }
    }

    return true;
}

int td_tui_run(const td_buf_t *b, const td_elf_t *e, const td_core_t *c, td_opts_t *o) {
    td_tui_t s;
    memset(&s, 0, sizeof(s));
    s.buf = b;
    s.elf = e;
    s.core = c;
    s.opts = o;
    td_theme_init(&s.theme, o->color_mode, o->border_mode, true);

    /* Default view: Overview for ELF/Core, Hex for raw binary blobs */
    s.view = (e && e->valid) ? TD_VIEW_OVERVIEW : TD_VIEW_HEX;
    s.big_endian = (e && e->valid) ? e->big_endian : false;

    if (tam_tty_open(&s.tty, STDIN_FILENO, STDOUT_FILENO) != 0) return -1;
    tam_tty_install_restore(&s.tty);
    tam_tty_watch_resize(&s.tty);
    tam_tty_raw(&s.tty, true);
    tam_tty_alt_screen(&s.tty, true);
    tam_tty_cursor_visible(&s.tty, false);

    tui_build_overview(&s);
    tui_build_disasm(&s);

    tam_key_parser_t kp;
    tam_key_init(&kp);

    bool running = true;
    while (running) {
        tui_render(&s);
        uint8_t inbuf[64];
        int timeout = tam_key_pending(&kp) ? 50 : -1;
        int n = tam_tty_read(&s.tty, inbuf, sizeof(inbuf), timeout);
        if (n == TAM_TTY_EOF || n < 0) {
            if (n == TAM_TTY_RESIZED) continue;
            break;
        }
        if (n == 0) {
            tam_key_event_t ev;
            while (tam_key_timeout(&kp, &ev) == 1) {
                if (!handle_key(&s, &ev)) { running = false; break; }
            }
            continue;
        }
        size_t off = 0;
        while (off < (size_t)n && running) {
            int took = tam_key_feed(&kp, inbuf + off, (size_t)n - off);
            if (took <= 0) break;
            off += (size_t)took;
            tam_key_event_t ev;
            while (tam_key_next(&kp, &ev) == 1) {
                if (!handle_key(&s, &ev)) { running = false; break; }
            }
        }
    }

    tam_tty_close(&s.tty);
    tv_free(&s.ov_tv);
    tv_free(&s.dis_tv);
    return 0;
}
