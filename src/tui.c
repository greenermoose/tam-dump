/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tam-dump: interactive read-only TUI built on the shared libtam-tui
 * interface (screen, tabs, splits, lists, views, prompts, menus, help,
 * status line, and mouse).
 */
#include "tam_dump.h"

#include <tam.h>
#include <tam_tty.h>
#include <tam_tui.h>

#include <ctype.h>
#include <elf.h>
#include <errno.h>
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

typedef enum {
    TD_PROMPT_NONE = 0,
    TD_PROMPT_FIND,
    TD_PROMPT_GOTO,
    TD_PROMPT_OPEN
} td_prompt_t;

enum {
    TD_ROLE_OFFSET = TAM_TUI_ROLE_PROGRAM,
    TD_ROLE_NULL,
    TD_ROLE_ASCII,
    TD_ROLE_SPACE,
    TD_ROLE_CTRL,
    TD_ROLE_HIGH
};

typedef struct {
    char  **lines;
    size_t  count;
} td_lines_t;

typedef struct {
    td_view_t view;
    size_t    hex_off;
    size_t    list_cursor;
} td_hist_t;

typedef struct {
    td_buf_t          *buf;
    td_elf_t          *elf;
    td_core_t         *core;
    td_opts_t         *opts;
    td_theme_t         plain_theme;
    bool               ascii_mode;

    tam_tty_t          tty;
    tam_tui_t         *tui;
    tam_tui_actions_t *actions;
    int                keys_fd;

    td_view_t          view;
    td_subtab_t        subtab;
    bool               big_endian;

    /* List and view states owned by libtam-tui */
    tam_tui_list_t     ov_list;
    tam_tui_list_t     dis_list;
    tam_tui_list_t     struct_list;
    tam_tui_view_t     hex_view;
    size_t             hex_cursor;

    /* Text-backed lines (plain, no raw ANSI escapes) */
    td_lines_t         ov_lines;
    td_lines_t         dis_lines;

    /* Jump history */
    td_hist_t          hist[64];
    size_t             hist_len;

    /* Prompt, search, and status */
    td_prompt_t        prompt_kind;
    char               last_query[128];
    char               status_msg[192];
    bool               status_err;

    /* Scratch buffers valid until the next model callback */
    char               row_scratch[512];
    tam_tui_span_t     hex_spans[40];
} td_tui_t;

static void lines_free(td_lines_t *tl) {
    for (size_t i = 0; i < tl->count; i++) free(tl->lines[i]);
    free(tl->lines);
    memset(tl, 0, sizeof(*tl));
}

static void lines_load(td_lines_t *tl, const char *text) {
    lines_free(tl);
    if (!text) return;
    size_t cap = 64;
    tl->lines = malloc(cap * sizeof(char *));
    if (!tl->lines) return;

    const char *p = text;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (tl->count == cap) {
            cap *= 2;
            char **nlst = realloc(tl->lines, cap * sizeof(char *));
            if (!nlst) break;
            tl->lines = nlst;
        }
        char *line = malloc(len + 1);
        if (!line) break;
        memcpy(line, p, len);
        line[len] = '\0';
        tl->lines[tl->count++] = line;
        p = nl ? (nl + 1) : (p + len);
    }
}

static void set_status(td_tui_t *s, bool err, const char *msg) {
    s->status_err = err;
    snprintf(s->status_msg, sizeof(s->status_msg), "%s", msg ? msg : "");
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
        if (td_entropy_sparkline(s->buf, block, cells, !s->ascii_mode,
                                 spark, sizeof(spark), &emin, &eavg, &emax) == 0) {
            fprintf(f, "Entropy: %s  %.1f-%.1f b/B, avg %.1f (%zu B)\n",
                    spark, emin, emax, eavg, block);
        }
    }

    if (s->core && s->core->valid) {
        td_core_print_summary(s->buf, s->elf, s->core, s->opts, &s->plain_theme, f);
    } else if (s->elf && s->elf->valid) {
        td_elf_print_header(s->elf, &s->plain_theme, f);
        fputc('\n', f);
        td_elf_print_phdrs(s->elf, &s->plain_theme, f);
        fputc('\n', f);
        td_elf_print_shdrs(s->elf, &s->plain_theme, f);
        if (s->elf->dyn_count > 0) {
            fputc('\n', f);
            td_elf_print_dynamic(s->elf, &s->plain_theme, f);
        }
    } else {
        fprintf(f, "Binary Blob Overview:\n");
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
        fputs("\n  Press 2 for Hex + Live Data Inspector, 3 for raw x86_64 Disassembly, 4 for Structure.\n", f);
    }

    fclose(f);
    lines_load(&s->ov_lines, mem);
    free(mem);
    tam_tui_list_set(&s->ov_list, s->ov_lines.count, s->ov_list.current);
}

static void tui_build_disasm(td_tui_t *s) {
    char *mem = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&mem, &len);
    if (!f) return;

    if (s->core && s->core->valid && s->core->thread_count > 0 &&
        s->core->threads[0].has_regs) {
        uint64_t rip = s->core->threads[0].regs.rip;
        size_t rip_off = 0;
        if (td_elf_vaddr_to_offset(s->elf, rip, &rip_off)) {
            size_t back = rip_off >= 32 ? 32 : rip_off;
            size_t dlen = 256;
            if (rip_off - back + dlen > s->buf->len)
                dlen = s->buf->len - (rip_off - back);
            td_disasm_range(s->buf, s->elf, rip_off - back, dlen, rip - back,
                            s->opts, &s->plain_theme, rip, true, f);
        } else {
            fprintf(f, "Crashing $rip 0x%llx is not mapped in core PT_LOAD segments.\n",
                    (unsigned long long)rip);
        }
    } else if (s->elf && s->elf->valid) {
        const td_shdr_t *text = td_elf_find_section(s->elf, ".text");
        if (text && text->size > 0) {
            size_t cap = text->size > 8192 ? 8192 : (size_t)text->size;
            fprintf(f, "Disassembly of .text (%zu of %llu bytes):\n",
                    cap, (unsigned long long)text->size);
            td_disasm_range(s->buf, s->elf, (size_t)text->offset, cap, text->addr,
                            s->opts, &s->plain_theme, 0, false, f);
        } else {
            td_disasm_elf(s->buf, s->elf, s->opts, &s->plain_theme, f);
        }
    } else {
        size_t cap = s->buf->len > 4096 ? 4096 : s->buf->len;
        td_disasm_range(s->buf, NULL, 0, cap, 0, s->opts, &s->plain_theme, 0, false, f);
    }

    fclose(f);
    lines_load(&s->dis_lines, mem);
    free(mem);
    tam_tui_list_set(&s->dis_list, s->dis_lines.count, s->dis_list.current);
}

static size_t hex_row_count(const td_tui_t *s) {
    return (s->buf->len + 15) / 16;
}

static void hex_reveal_cursor(td_tui_t *s) {
    size_t rows = hex_row_count(s);
    if (rows == 0) {
        s->hex_view.top = 0;
        return;
    }
    size_t cur_row = s->hex_cursor / 16;
    size_t page = s->hex_view.page > 0 ? (size_t)s->hex_view.page : 1;
    if (cur_row < s->hex_view.top)
        tam_tui_view_set(&s->hex_view, rows, cur_row);
    else if (cur_row >= s->hex_view.top + page)
        tam_tui_view_set(&s->hex_view, rows, cur_row - page + 1);
}

static size_t struct_row_count(const td_tui_t *s) {
    switch (s->subtab) {
    case TD_SUB_SECTIONS: return (s->elf && s->elf->valid) ? s->elf->shdr_count : 0;
    case TD_SUB_SEGMENTS: return (s->elf && s->elf->valid) ? s->elf->phdr_count : 0;
    case TD_SUB_SYMBOLS:  return (s->elf && s->elf->valid) ? s->elf->sym_count  : 0;
    case TD_SUB_MAPPINGS: return (s->core && s->core->valid) ? s->core->mapping_count : 0;
    case TD_SUB_NOTES:    return (s->elf && s->elf->valid) ? s->elf->note_count : 0;
    case TD_SUB_STRINGS:  return 1;
    default:              return 0;
    }
}

static void push_hist(td_tui_t *s) {
    if (s->hist_len >= 64) {
        memmove(&s->hist[0], &s->hist[1], 63 * sizeof(s->hist[0]));
        s->hist_len = 63;
    }
    size_t cur = 0;
    if (s->view == TD_VIEW_STRUCT) cur = s->struct_list.current;
    else if (s->view == TD_VIEW_DISASM) cur = s->dis_list.current;
    else if (s->view == TD_VIEW_OVERVIEW) cur = s->ov_list.current;
    s->hist[s->hist_len++] = (td_hist_t){
        .view = s->view,
        .hex_off = s->hex_cursor,
        .list_cursor = cur
    };
}

static void jump_to_hex(td_tui_t *s, size_t off) {
    if (s->buf->len == 0) return;
    if (off >= s->buf->len) off = s->buf->len - 1;
    push_hist(s);
    s->view = TD_VIEW_HEX;
    s->hex_cursor = off;
    tam_tui_view_set(&s->hex_view, hex_row_count(s), off / 16);
}

static void handle_follow(td_tui_t *s) {
    if (s->view != TD_VIEW_STRUCT) return;
    size_t idx = s->struct_list.current;
    if (s->subtab == TD_SUB_SECTIONS && s->elf && s->elf->valid &&
        idx < s->elf->shdr_count) {
        jump_to_hex(s, (size_t)s->elf->shdrs[idx].offset);
    } else if (s->subtab == TD_SUB_SEGMENTS && s->elf && s->elf->valid &&
               idx < s->elf->phdr_count) {
        jump_to_hex(s, (size_t)s->elf->phdrs[idx].offset);
    } else if (s->subtab == TD_SUB_SYMBOLS && s->elf && s->elf->valid &&
               idx < s->elf->sym_count) {
        size_t off = 0;
        if (td_elf_vaddr_to_offset(s->elf, s->elf->syms[idx].value, &off)) {
            jump_to_hex(s, off);
        } else {
            set_status(s, false, "Symbol has no file mapping");
        }
    } else if (s->subtab == TD_SUB_MAPPINGS && s->core && s->core->valid &&
               idx < s->core->mapping_count) {
        size_t off = 0;
        if (td_elf_vaddr_to_offset(s->elf, s->core->mappings[idx].start, &off)) {
            jump_to_hex(s, off);
        } else {
            set_status(s, false, "Mapping not present in core PT_LOAD");
        }
    } else if (s->subtab == TD_SUB_NOTES && s->elf && s->elf->valid &&
               idx < s->elf->note_count) {
        jump_to_hex(s, s->elf->notes[idx].desc_off);
    }
}

static bool search_hex_or_ascii(td_tui_t *s, const char *q, size_t start,
                                bool backward, size_t *found_off) {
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
                else {
                    needle[nlen++] = (uint8_t)((hi << 4) | nib);
                    hi = -1;
                }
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
            if (memcmp(s->buf->data + i, needle, nlen) == 0) {
                *found_off = i;
                return true;
            }
        }
    } else {
        size_t i = (start < s->buf->len - nlen) ? start : (s->buf->len - nlen);
        for (;;) {
            if (memcmp(s->buf->data + i, needle, nlen) == 0) {
                *found_off = i;
                return true;
            }
            if (i == 0) break;
            i--;
        }
    }
    return false;
}

static void open_external_file(td_tui_t *s, const char *path) {
    if (!path || !*path) return;
    static const char *const env[] = { "TAM_OPEN_HOLD=1", NULL };
    const tam_proc_opts_t opts = { .stdin_fd = s->tty.in_fd, .env = env };
    const char *const argv[] = { "tam-open", "--", path, NULL };
    int status = 0;
    int err = 0;

    if (tam_tui_suspend(s->tui) < 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Cannot hand over terminal: %s", strerror(errno));
        set_status(s, true, msg);
        (void)tam_tui_resume(s->tui);
        return;
    }
    if (tam_run_foreground_opts(argv, &opts, &status) < 0) err = errno;
    if (tam_tui_resume(s->tui) < 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Cannot restore terminal: %s", strerror(errno));
        set_status(s, true, msg);
        return;
    }
    if (err == ENOENT) {
        set_status(s, true, "Cannot open file: tam-open is not installed");
    } else if (err != 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Cannot start tam-open: %s", strerror(err));
        set_status(s, true, msg);
    } else if (status != 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "tam-open failed (status %d)", status);
        set_status(s, true, msg);
    } else {
        set_status(s, false, "");
    }
}

static void reload_file(td_tui_t *s) {
    if (s->buf->is_stdin || !s->buf->path) {
        set_status(s, false, "Cannot reload stdin");
        return;
    }
    char *path_copy = strdup(s->buf->path);
    if (!path_copy) {
        set_status(s, true, "Out of memory");
        return;
    }
    td_buf_t fresh;
    if (td_buf_open(&fresh, path_copy) != 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Reload failed: %s", strerror(errno));
        set_status(s, true, msg);
        free(path_copy);
        return;
    }

    td_core_free(s->core);
    td_elf_free(s->elf);
    td_buf_close(s->buf);
    *s->buf = fresh;

    memset(s->elf, 0, sizeof(*s->elf));
    memset(s->core, 0, sizeof(*s->core));
    if (td_elf_parse(s->buf, s->elf)) (void)td_core_parse(s->buf, s->elf, s->core);

    if (s->buf->len == 0) s->hex_cursor = 0;
    else if (s->hex_cursor >= s->buf->len) s->hex_cursor = s->buf->len - 1;

    tui_build_overview(s);
    tui_build_disasm(s);
    tam_tui_list_set(&s->struct_list, struct_row_count(s), s->struct_list.current);
    hex_reveal_cursor(s);

    char msg[192];
    snprintf(msg, sizeof(msg), "Reloaded %s", path_copy);
    set_status(s, false, msg);
    free(path_copy);
}

static void submit_prompt(td_tui_t *s, const char *text) {
    td_prompt_t kind = s->prompt_kind;
    s->prompt_kind = TD_PROMPT_NONE;
    if (!text || !*text) return;

    if (kind == TD_PROMPT_OPEN) {
        open_external_file(s, text);
        return;
    }
    if (kind == TD_PROMPT_GOTO) {
        if (text[0] == '@' && s->elf && s->elf->valid) {
            uint64_t va = 0;
            size_t off = 0;
            if (td_parse_size(text + 1, &va) &&
                td_elf_vaddr_to_offset(s->elf, va, &off)) {
                jump_to_hex(s, off);
                char msg[192];
                snprintf(msg, sizeof(msg), "Jumped to @0x%llx (off 0x%zx)",
                         (unsigned long long)va, off);
                set_status(s, false, msg);
            } else {
                char msg[192];
                snprintf(msg, sizeof(msg), "Virtual address not mapped: %s", text);
                set_status(s, true, msg);
            }
            return;
        }
        uint64_t off = 0;
        if (td_parse_size(text, &off)) {
            jump_to_hex(s, (size_t)off);
            char msg[192];
            snprintf(msg, sizeof(msg), "Jumped to offset 0x%llx",
                     (unsigned long long)off);
            set_status(s, false, msg);
            return;
        }
        if (s->elf && s->elf->valid) {
            const td_sym_t *sym = td_elf_find_symbol_by_name(s->elf, text);
            size_t soff = 0;
            if (sym && td_elf_vaddr_to_offset(s->elf, sym->value, &soff)) {
                jump_to_hex(s, soff);
                char msg[192];
                snprintf(msg, sizeof(msg), "Jumped to symbol %s", sym->name);
                set_status(s, false, msg);
                return;
            }
        }
        char msg[192];
        snprintf(msg, sizeof(msg), "Not found: %s", text);
        set_status(s, true, msg);
    } else if (kind == TD_PROMPT_FIND) {
        snprintf(s->last_query, sizeof(s->last_query), "%s", text);
        size_t found = 0;
        if (search_hex_or_ascii(s, s->last_query, s->hex_cursor + 1, false, &found) ||
            search_hex_or_ascii(s, s->last_query, 0, false, &found)) {
            jump_to_hex(s, found);
            char msg[192];
            snprintf(msg, sizeof(msg), "Match at 0x%zx", found);
            set_status(s, false, msg);
        } else {
            char msg[192];
            snprintf(msg, sizeof(msg), "Pattern not found: %s", s->last_query);
            set_status(s, false, msg);
        }
    }
}

/* ---- List & view models --------------------------------------------- */

static size_t lines_count_cb(void *ctx) {
    const td_lines_t *tl = ctx;
    return tl->count;
}

static void lines_row_cb(void *ctx, size_t index, tam_tui_row_t *out) {
    const td_lines_t *tl = ctx;
    if (index < tl->count) out->cells[0] = tl->lines[index];
}

static size_t struct_count_cb(void *ctx) {
    return struct_row_count(ctx);
}

static void struct_row_cb(void *ctx, size_t idx, tam_tui_row_t *out) {
    td_tui_t *s = ctx;
    if (s->subtab == TD_SUB_STRINGS) {
        out->cells[0] = "Use CLI '--strings' or press '/' in Hex view to search ASCII strings.";
        out->role = TAM_TUI_ROLE_DIM;
        return;
    }
    s->row_scratch[0] = '\0';
    if (s->subtab == TD_SUB_SECTIONS && s->elf && s->elf->valid && idx < s->elf->shdr_count) {
        const td_shdr_t *sh = &s->elf->shdrs[idx];
        snprintf(s->row_scratch, sizeof(s->row_scratch),
                 "[%2zu] %-20s %-10s addr=0x%012llx off=0x%08llx sz=0x%llx",
                 idx, sh->name[0] ? sh->name : "<null>", td_elf_sht_name(sh->type),
                 (unsigned long long)sh->addr, (unsigned long long)sh->offset,
                 (unsigned long long)sh->size);
    } else if (s->subtab == TD_SUB_SEGMENTS && s->elf && s->elf->valid && idx < s->elf->phdr_count) {
        const td_phdr_t *ph = &s->elf->phdrs[idx];
        snprintf(s->row_scratch, sizeof(s->row_scratch),
                 "[%2zu] %-13s vaddr=0x%012llx off=0x%08llx filesz=0x%llx",
                 idx, td_elf_pt_name(ph->type), (unsigned long long)ph->vaddr,
                 (unsigned long long)ph->offset, (unsigned long long)ph->filesz);
    } else if (s->subtab == TD_SUB_SYMBOLS && s->elf && s->elf->valid && idx < s->elf->sym_count) {
        const td_sym_t *sym = &s->elf->syms[idx];
        snprintf(s->row_scratch, sizeof(s->row_scratch),
                 "0x%014llx  sz=%-6llu  %s",
                 (unsigned long long)sym->value, (unsigned long long)sym->size,
                 sym->name[0] ? sym->name : "<unnamed>");
    } else if (s->subtab == TD_SUB_MAPPINGS && s->core && s->core->valid && idx < s->core->mapping_count) {
        const td_core_mapping_t *m = &s->core->mappings[idx];
        snprintf(s->row_scratch, sizeof(s->row_scratch),
                 "0x%012llx-0x%012llx  off=0x%08llx  %s",
                 (unsigned long long)m->start, (unsigned long long)m->end,
                 (unsigned long long)m->file_ofs, m->path);
    } else if (s->subtab == TD_SUB_NOTES && s->elf && s->elf->valid && idx < s->elf->note_count) {
        const td_note_t *n = &s->elf->notes[idx];
        snprintf(s->row_scratch, sizeof(s->row_scratch),
                 "%-10s type=0x%x  off=0x%zx  len=%zu",
                 n->name[0] ? n->name : "<none>", n->type, n->desc_off, n->desc_len);
    }
    out->cells[0] = s->row_scratch;
}

static int byte_role(uint8_t byte) {
    if (byte == 0x00) return TD_ROLE_NULL;
    if (byte == 0x20 || byte == '\t' || byte == '\n' || byte == '\r') return TD_ROLE_SPACE;
    if (byte >= 0x21 && byte <= 0x7e) return TD_ROLE_ASCII;
    if (byte < 0x20 || byte == 0x7f) return TD_ROLE_CTRL;
    return TD_ROLE_HIGH;
}

static size_t hex_count_cb(void *ctx) {
    return hex_row_count(ctx);
}

static void hex_line_cb(void *ctx, size_t row_idx, tam_tui_line_t *out) {
    td_tui_t *s = ctx;
    size_t off = row_idx * 16;
    if (off >= s->buf->len) {
        out->text = "";
        out->len = 0;
        return;
    }
    size_t chunk = (s->buf->len - off < 16) ? (s->buf->len - off) : 16;
    const char *vbar = s->ascii_mode ? "|" : "│";
    size_t vlen = strlen(vbar);

    char *p = s->row_scratch;
    size_t pos = 0;
    size_t nspans = 0;

    int n = snprintf(p + pos, sizeof(s->row_scratch) - pos, "%08zx", off);
    if (n > 0) {
        s->hex_spans[nspans++] = (tam_tui_span_t){ pos, (size_t)n, TD_ROLE_OFFSET };
        pos += (size_t)n;
    }
    p[pos++] = ' ';
    memcpy(p + pos, vbar, vlen);
    s->hex_spans[nspans++] = (tam_tui_span_t){ pos, vlen, TAM_TUI_ROLE_BORDER };
    pos += vlen;
    p[pos++] = ' ';

    for (size_t j = 0; j < 16; j++) {
        if (j < chunk) {
            uint8_t byte = s->buf->data[off + j];
            bool is_cur = (off + j == s->hex_cursor);
            static const char hex[] = "0123456789abcdef";
            size_t bstart = pos;
            p[pos++] = hex[byte >> 4];
            p[pos++] = hex[byte & 0xf];
            s->hex_spans[nspans++] = (tam_tui_span_t){
                bstart, 2, is_cur ? TAM_TUI_ROLE_CURRENT : byte_role(byte)
            };
        } else {
            p[pos++] = ' ';
            p[pos++] = ' ';
        }
        if (j < 15) {
            p[pos++] = ' ';
            if (j == 7) p[pos++] = ' ';
        }
    }

    p[pos++] = ' ';
    memcpy(p + pos, vbar, vlen);
    s->hex_spans[nspans++] = (tam_tui_span_t){ pos, vlen, TAM_TUI_ROLE_BORDER };
    pos += vlen;
    p[pos++] = ' ';

    for (size_t j = 0; j < chunk; j++) {
        uint8_t byte = s->buf->data[off + j];
        bool is_cur = (off + j == s->hex_cursor);
        size_t astart = pos;
        p[pos++] = (byte >= 0x20 && byte <= 0x7e) ? (char)byte : '.';
        s->hex_spans[nspans++] = (tam_tui_span_t){
            astart, 1, is_cur ? TAM_TUI_ROLE_CURRENT : byte_role(byte)
        };
    }
    p[pos] = '\0';

    out->text = s->row_scratch;
    out->len = pos;
    out->role = TAM_TUI_ROLE_TEXT;
    out->spans = s->hex_spans;
    out->nspans = nspans;
}

/* ---- Drawing -------------------------------------------------------- */

static void draw_hex_pane(td_tui_t *s, tam_tui_rect_t body) {
    const tam_tui_pane_t panes[2] = {
        { .min = 3, .weight = 100, .keep = 2 },
        { .min = 2, .weight = 0,   .keep = 1 }
    };
    tam_tui_rect_t rects[2];
    int open = tam_tui_split(s->tui, body, TAM_TUI_STACKED, panes, 2, rects);
    if (open <= 0) return;

    const tam_tui_view_model_t model = {
        .count = hex_count_cb,
        .line = hex_line_cb,
        .ctx = s
    };
    tam_tui_view_draw(s->tui, rects[0], &s->hex_view, &model);

    if (rects[1].rows < 2 || rects[1].cols <= 0) return;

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

    int col = tam_tui_put(s->tui, rects[1], 0, 0, "Inspector ", TAM_TUI_NUL,
                          TAM_TUI_ROLE_TITLE);
    const tam_tui_button_t endian_btn = {
        .label = s->big_endian ? "BE" : "LE",
        .action = "toggle-endian"
    };
    tam_tui_rect_t btn_area = rects[1];
    btn_area.col += col;
    btn_area.cols -= col;
    if (btn_area.cols > 0) {
        col += tam_tui_buttons(s->tui, btn_area, 0, &endian_btn, 1, SIZE_MAX);
    }

    char line1[256];
    int n1 = snprintf(line1, sizeof(line1), "  off=0x%zx  H=%.2f",
                      s->hex_cursor, entropy);
    if (has_va && n1 > 0 && (size_t)n1 < sizeof(line1)) {
        n1 += snprintf(line1 + n1, sizeof(line1) - (size_t)n1,
                       "  vaddr=0x%llx%s%s%s",
                       (unsigned long long)va,
                       sec ? " (" : "", sec ? sec : "", sec ? ")" : "");
    }
    if (ok8 && n1 > 0 && (size_t)n1 < sizeof(line1)) {
        snprintf(line1 + n1, sizeof(line1) - (size_t)n1, "  bits=%s", bits);
    }
    tam_tui_put(s->tui, rects[1], 0, col, line1, TAM_TUI_NUL, TAM_TUI_ROLE_TEXT);

    char line2[256] = "";
    int n2 = 0;
    if (ok8)
        n2 += snprintf(line2 + n2, sizeof(line2) - (size_t)n2,
                       "u8=%-3u i8=%-4d ", u8, (int8_t)u8);
    if (ok16 && n2 > 0 && (size_t)n2 < sizeof(line2))
        n2 += snprintf(line2 + n2, sizeof(line2) - (size_t)n2,
                       "u16=%-5u i16=%-6d ", u16, (int16_t)u16);
    if (ok32 && n2 > 0 && (size_t)n2 < sizeof(line2)) {
        float flt = 0.0f;
        memcpy(&flt, &u32, sizeof(flt));
        n2 += snprintf(line2 + n2, sizeof(line2) - (size_t)n2,
                       "u32=%-10u f32=%.4g ", u32, (double)flt);
    }
    if (ok64 && rects[1].cols >= 90 && n2 > 0 && (size_t)n2 < sizeof(line2)) {
        snprintf(line2 + n2, sizeof(line2) - (size_t)n2,
                 "u64=0x%llx", (unsigned long long)u64);
    }
    tam_tui_put(s->tui, rects[1], 1, 0, line2, TAM_TUI_NUL, TAM_TUI_ROLE_DIM);
}

static void draw_struct_pane(td_tui_t *s, tam_tui_rect_t body) {
    static const tam_tui_button_t subtabs[TD_SUB_COUNT] = {
        { "Sections", "subtab-sections" },
        { "Segments", "subtab-segments" },
        { "Symbols",  "subtab-symbols" },
        { "Mappings", "subtab-mappings" },
        { "Notes",    "subtab-notes" },
        { "Strings",  "subtab-strings" }
    };
    tam_tui_buttons(s->tui, body, 0, subtabs, TD_SUB_COUNT, (size_t)s->subtab);
    if (body.rows <= 1) return;

    tam_tui_rect_t list_area = {
        .row = body.row + 1,
        .col = body.col,
        .rows = body.rows - 1,
        .cols = body.cols
    };
    const tam_tui_list_model_t model = {
        .count = struct_count_cb,
        .row = struct_row_cb,
        .ctx = s
    };
    tam_tui_list_draw(s->tui, list_area, &s->struct_list, &model, true);
}

static void tui_render(td_tui_t *s) {
    static const char *const view_tabs[4] = {
        "1:Overview", "2:Hex", "3:Disasm", "4:Structure"
    };

    tam_tui_frame_begin(s->tui);

    tam_tui_rect_t tab_area = tam_tui_title(s->tui, "tam-dump", NULL);
    tam_tui_tabs(s->tui, tab_area, view_tabs, 4, (size_t)s->view);

    tam_tui_rect_t body = tam_tui_body(s->tui);
    if (s->view == TD_VIEW_OVERVIEW) {
        const tam_tui_list_model_t model = {
            .count = lines_count_cb,
            .row = lines_row_cb,
            .ctx = &s->ov_lines
        };
        tam_tui_list_draw(s->tui, body, &s->ov_list, &model, true);
    } else if (s->view == TD_VIEW_HEX) {
        draw_hex_pane(s, body);
    } else if (s->view == TD_VIEW_DISASM) {
        const tam_tui_list_model_t model = {
            .count = lines_count_cb,
            .row = lines_row_cb,
            .ctx = &s->dis_lines
        };
        tam_tui_list_draw(s->tui, body, &s->dis_list, &model, true);
    } else {
        draw_struct_pane(s, body);
    }

    size_t attn_line = 0, top_line = 0, bot_line = 0, total_lines = 0;
    if (s->view == TD_VIEW_HEX) {
        total_lines = hex_row_count(s);
        attn_line = total_lines ? (s->hex_cursor / 16) + 1 : 0;
        top_line = total_lines ? s->hex_view.top + 1 : 0;
        size_t page = s->hex_view.page > 0 ? (size_t)s->hex_view.page : 1;
        bot_line = total_lines ? (s->hex_view.top + page) : 0;
        if (bot_line > total_lines) bot_line = total_lines;
    } else if (s->view == TD_VIEW_OVERVIEW) {
        total_lines = s->ov_lines.count;
        attn_line = total_lines ? s->ov_list.current + 1 : 0;
        top_line = total_lines ? s->ov_list.top + 1 : 0;
        size_t page = s->ov_list.page > 0 ? (size_t)s->ov_list.page : 1;
        bot_line = total_lines ? (s->ov_list.top + page) : 0;
        if (bot_line > total_lines) bot_line = total_lines;
    } else if (s->view == TD_VIEW_DISASM) {
        total_lines = s->dis_lines.count;
        attn_line = total_lines ? s->dis_list.current + 1 : 0;
        top_line = total_lines ? s->dis_list.top + 1 : 0;
        size_t page = s->dis_list.page > 0 ? (size_t)s->dis_list.page : 1;
        bot_line = total_lines ? (s->dis_list.top + page) : 0;
        if (bot_line > total_lines) bot_line = total_lines;
    } else {
        total_lines = struct_row_count(s);
        attn_line = total_lines ? s->struct_list.current + 1 : 0;
        top_line = total_lines ? s->struct_list.top + 1 : 0;
        size_t page = s->struct_list.page > 0 ? (size_t)s->struct_list.page : 1;
        bot_line = total_lines ? (s->struct_list.top + page) : 0;
        if (bot_line > total_lines) bot_line = total_lines;
    }

    char state[512];
    snprintf(state, sizeof(state), "L%zu %zu-%zu/%zu  %s",
             attn_line, top_line, bot_line, total_lines,
             s->status_msg[0] ? s->status_msg : (s->buf->path ? s->buf->path : "<stdin>"));

    const tam_tui_status_t status = {
        .left = state,
        .left_role = s->status_err ? TAM_TUI_ROLE_ERROR : 0,
        .hints = tam_tui_hints(s->tui),
        .name = "tam-dump",
        .version = TAM_DUMP_VERSION
    };
    tam_tui_status(s->tui, &status);

    (void)tam_tui_frame_end(s->tui);
}

/* ---- Event handling ------------------------------------------------- */

static void move_hex(td_tui_t *s, long delta) {
    if (s->buf->len == 0) {
        s->hex_cursor = 0;
        return;
    }
    if (delta < 0) {
        size_t d = (size_t)(-delta);
        s->hex_cursor = (s->hex_cursor > d) ? (s->hex_cursor - d) : 0;
    } else {
        size_t d = (size_t)delta;
        s->hex_cursor = (s->hex_cursor + d < s->buf->len)
                            ? (s->hex_cursor + d)
                            : (s->buf->len - 1);
    }
    hex_reveal_cursor(s);
}

static bool handle_action(td_tui_t *s, const tam_tui_event_t *ev) {
    const char *act = ev->action;
    if (!act) return true;

    s->status_msg[0] = '\0';
    s->status_err = false;

    if (strcmp(act, "quit") == 0) return false;
    if (strcmp(act, "guidance") == 0) {
        (void)tam_tui_help(s->tui);
        return true;
    }
    if (strcmp(act, "execute") == 0) {
        tam_tui_menu_title(s->tui, "tam-dump commands");
        (void)tam_tui_menu(s->tui, true);
        return true;
    }
    if (strcmp(act, "cancel") == 0) return true;
    if (strcmp(act, "clear-screen") == 0) {
        (void)tam_tui_resize(s->tui, s->tty.rows, s->tty.cols);
        return true;
    }
    if (strcmp(act, "pause") == 0) {
        (void)tam_tui_suspend(s->tui);
        (void)tam_tty_job_stop(&s->tty);
        (void)tam_tui_resume(s->tui);
        return true;
    }
    if (strcmp(act, "reload-keys") == 0) {
        char err[160] = "";
        if (tam_tui_actions_reload(s->actions, err, sizeof(err)) < 0)
            set_status(s, true, err[0] ? err : "Key reload failed");
        else
            set_status(s, false, "Keys reloaded");
        return true;
    }
    if (strcmp(act, "open") == 0) {
        if (ev->clicked && s->view == TD_VIEW_STRUCT) {
            handle_follow(s);
            return true;
        }
        const tam_tui_prompt_options_t po = {
            .label = "Open file",
            .submit = "Open"
        };
        if (tam_tui_prompt(s->tui, &po) == 0) s->prompt_kind = TD_PROMPT_OPEN;
        return true;
    }
    if (strcmp(act, "find") == 0) {
        const tam_tui_prompt_options_t po = {
            .label = "Find (ASCII or 0xHEX)",
            .initial = s->last_query[0] ? s->last_query : NULL,
            .submit = "Find"
        };
        if (tam_tui_prompt(s->tui, &po) == 0) s->prompt_kind = TD_PROMPT_FIND;
        return true;
    }
    if (strcmp(act, "goto") == 0) {
        const tam_tui_prompt_options_t po = {
            .label = "Jump to (0xOff | @vaddr | sym)",
            .submit = "Jump"
        };
        if (tam_tui_prompt(s->tui, &po) == 0) s->prompt_kind = TD_PROMPT_GOTO;
        return true;
    }
    if (strcmp(act, "copy") == 0) {
        char clip[256] = "";
        if (s->view == TD_VIEW_OVERVIEW && s->ov_list.current < s->ov_lines.count)
            snprintf(clip, sizeof(clip), "%s", s->ov_lines.lines[s->ov_list.current]);
        else if (s->view == TD_VIEW_DISASM && s->dis_list.current < s->dis_lines.count)
            snprintf(clip, sizeof(clip), "%s", s->dis_lines.lines[s->dis_list.current]);
        else
            snprintf(clip, sizeof(clip), "0x%zx", s->hex_cursor);
        (void)tam_tty_osc52_copy(&s->tty, clip, strlen(clip));
        char msg[192];
        snprintf(msg, sizeof(msg), "Copied %.120s", clip);
        set_status(s, false, msg);
        return true;
    }
    if (strcmp(act, "update") == 0) {
        reload_file(s);
        return true;
    }
    if (strcmp(act, "view-overview") == 0) { s->view = TD_VIEW_OVERVIEW; return true; }
    if (strcmp(act, "view-hex") == 0)      { s->view = TD_VIEW_HEX; return true; }
    if (strcmp(act, "view-disasm") == 0)   { s->view = TD_VIEW_DISASM; return true; }
    if (strcmp(act, "view-struct") == 0)   { s->view = TD_VIEW_STRUCT; return true; }
    if (strcmp(act, "view-next") == 0) {
        s->view = (td_view_t)(((int)s->view + 1) % 4);
        return true;
    }
    if (strcmp(act, "view-prev") == 0) {
        s->view = (td_view_t)(((int)s->view + 3) % 4);
        return true;
    }
    if (strcmp(act, "toggle-endian") == 0) {
        s->big_endian = !s->big_endian;
        return true;
    }
    if (strcmp(act, "toggle-syntax") == 0) {
        s->opts->asm_syntax = (s->opts->asm_syntax == TD_SYNTAX_INTEL)
                                  ? TD_SYNTAX_ATT
                                  : TD_SYNTAX_INTEL;
        tui_build_disasm(s);
        return true;
    }
    if (strcmp(act, "toggle-raw-insn") == 0) {
        s->opts->show_raw_insn = !s->opts->show_raw_insn;
        tui_build_disasm(s);
        return true;
    }
    if (strcmp(act, "toggle-squeeze") == 0) {
        s->opts->squeeze = !s->opts->squeeze;
        set_status(s, false, s->opts->squeeze ? "Duplicate squeezing on"
                                              : "Duplicate squeezing off");
        return true;
    }
    if (strcmp(act, "follow") == 0) {
        handle_follow(s);
        return true;
    }
    if (strcmp(act, "jump-back") == 0) {
        if (s->hist_len > 0) {
            td_hist_t h = s->hist[--s->hist_len];
            s->view = h.view;
            s->hex_cursor = h.hex_off;
            hex_reveal_cursor(s);
            if (s->view == TD_VIEW_STRUCT)
                tam_tui_list_set(&s->struct_list, struct_row_count(s), h.list_cursor);
            else if (s->view == TD_VIEW_DISASM)
                tam_tui_list_set(&s->dis_list, s->dis_lines.count, h.list_cursor);
            else if (s->view == TD_VIEW_OVERVIEW)
                tam_tui_list_set(&s->ov_list, s->ov_lines.count, h.list_cursor);
        }
        return true;
    }
    if ((strcmp(act, "find-next") == 0 || strcmp(act, "find-prev") == 0) &&
        s->last_query[0]) {
        bool back = (strcmp(act, "find-prev") == 0);
        size_t found = 0;
        size_t start = back ? (s->hex_cursor > 0 ? s->hex_cursor - 1 : 0)
                            : (s->hex_cursor + 1);
        if (search_hex_or_ascii(s, s->last_query, start, back, &found)) {
            jump_to_hex(s, found);
            char msg[192];
            snprintf(msg, sizeof(msg), "Match at 0x%zx", found);
            set_status(s, false, msg);
        } else {
            set_status(s, false, "No more matches");
        }
        return true;
    }

    /* Structure sub-table clickable buttons */
    static const char *const sub_acts[TD_SUB_COUNT] = {
        "subtab-sections", "subtab-segments", "subtab-symbols",
        "subtab-mappings", "subtab-notes", "subtab-strings"
    };
    for (int i = 0; i < TD_SUB_COUNT; i++) {
        if (strcmp(act, sub_acts[i]) == 0) {
            s->subtab = (td_subtab_t)i;
            s->struct_list.current = 0;
            s->struct_list.top = 0;
            return true;
        }
    }

    /* View-specific navigation */
    if (s->view == TD_VIEW_HEX) {
        long page = s->hex_view.page > 1 ? (long)(s->hex_view.page - 1) : 1;
        if (strcmp(act, "up") == 0) move_hex(s, -16);
        else if (strcmp(act, "down") == 0) move_hex(s, 16);
        else if (strcmp(act, "left") == 0) move_hex(s, -1);
        else if (strcmp(act, "right") == 0) move_hex(s, 1);
        else if (strcmp(act, "page-up") == 0) move_hex(s, -page * 16);
        else if (strcmp(act, "page-down") == 0) move_hex(s, page * 16);
        else if (strcmp(act, "first") == 0) {
            s->hex_cursor = 0;
            hex_reveal_cursor(s);
        } else if (strcmp(act, "last") == 0) {
            s->hex_cursor = s->buf->len ? s->buf->len - 1 : 0;
            hex_reveal_cursor(s);
        }
    } else if (s->view == TD_VIEW_OVERVIEW) {
        (void)tam_tui_list_action(&s->ov_list, s->ov_lines.count, act);
    } else if (s->view == TD_VIEW_DISASM) {
        (void)tam_tui_list_action(&s->dis_list, s->dis_lines.count, act);
    } else if (s->view == TD_VIEW_STRUCT) {
        if (strcmp(act, "left") == 0) {
            s->subtab = (td_subtab_t)(((int)s->subtab + TD_SUB_COUNT - 1) % TD_SUB_COUNT);
            s->struct_list.current = 0;
            s->struct_list.top = 0;
        } else if (strcmp(act, "right") == 0) {
            s->subtab = (td_subtab_t)(((int)s->subtab + 1) % TD_SUB_COUNT);
            s->struct_list.current = 0;
            s->struct_list.top = 0;
        } else {
            (void)tam_tui_list_action(&s->struct_list, struct_row_count(s), act);
        }
    }

    return true;
}

static bool handle_event(td_tui_t *s, const tam_tui_event_t *ev) {
    switch (ev->type) {
    case TAM_TUI_EVENT_ACTION:
        return handle_action(s, ev);
    case TAM_TUI_EVENT_TAB:
        if (ev->index < 4) s->view = (td_view_t)ev->index;
        return true;
    case TAM_TUI_EVENT_SCROLL:
        if (ev->target == &s->hex_view && s->buf->len > 0) {
            size_t top_off = s->hex_view.top * 16;
            size_t page = s->hex_view.page > 0 ? (size_t)s->hex_view.page : 1;
            size_t bot_off = (s->hex_view.top + page) * 16;
            if (s->hex_cursor < top_off)
                s->hex_cursor = top_off < s->buf->len ? top_off : s->buf->len - 1;
            else if (s->hex_cursor >= bot_off) {
                size_t last = bot_off > 0 ? bot_off - 1 : 0;
                s->hex_cursor = last < s->buf->len ? last : s->buf->len - 1;
            }
        }
        return true;
    case TAM_TUI_EVENT_SUBMIT:
        submit_prompt(s, ev->text);
        return true;
    case TAM_TUI_EVENT_CANCEL:
        s->prompt_kind = TD_PROMPT_NONE;
        return true;
    case TAM_TUI_EVENT_FOCUS:
    case TAM_TUI_EVENT_REDRAW:
    case TAM_TUI_EVENT_CHANGE:
    case TAM_TUI_EVENT_ANSWER:
    case TAM_TUI_EVENT_HOVER:
    case TAM_TUI_EVENT_TEXT:
    case TAM_TUI_EVENT_PASTE:
    case TAM_TUI_EVENT_NONE:
    default:
        return true;
    }
}

static void init_byte_styles(tam_tui_t *tui) {
    /* 256-color palette */
    (void)tam_tui_style(tui, TAM_TUI_COLORS_256, TD_ROLE_OFFSET, (tam_tui_style_t){ 244, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_256, TD_ROLE_NULL,   (tam_tui_style_t){ 240, -1, TAM_TUI_DIM });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_256, TD_ROLE_ASCII,  (tam_tui_style_t){ 37,  -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_256, TD_ROLE_SPACE,  (tam_tui_style_t){ 34,  -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_256, TD_ROLE_CTRL,   (tam_tui_style_t){ 133, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_256, TD_ROLE_HIGH,   (tam_tui_style_t){ 178, -1, 0 });

    /* 8-color Linux kernel console palette */
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_OFFSET, (tam_tui_style_t){ 4, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_NULL,   (tam_tui_style_t){ 7, -1, TAM_TUI_DIM });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_ASCII,  (tam_tui_style_t){ 6, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_SPACE,  (tam_tui_style_t){ 2, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_CTRL,   (tam_tui_style_t){ 5, -1, 0 });
    (void)tam_tui_style(tui, TAM_TUI_COLORS_8, TD_ROLE_HIGH,   (tam_tui_style_t){ 3, -1, 0 });
}

int td_tui_run(td_buf_t *b, td_elf_t *e, td_core_t *c, td_opts_t *o) {
    td_tui_t s;
    memset(&s, 0, sizeof(s));
    s.buf = b;
    s.elf = e;
    s.core = c;
    s.opts = o;
    s.keys_fd = -1;

    const char *term = getenv("TERM");
    bool linux_vt = (term != NULL && strcmp(term, "linux") == 0);
    s.ascii_mode = linux_vt || (o->border_mode == TD_BORDER_ASCII);

    /* Plain theme for generating Overview and Disassembly text lines without
     * raw ANSI escapes (libtam-tui applies safe roles on draw). */
    td_theme_init(&s.plain_theme, TD_COLOR_NEVER,
                  s.ascii_mode ? TD_BORDER_ASCII : o->border_mode, false);

    s.view = (e && e->valid) ? TD_VIEW_OVERVIEW : TD_VIEW_HEX;
    s.big_endian = (e && e->valid) ? e->big_endian : false;

    if (tam_tty_open(&s.tty, STDIN_FILENO, STDOUT_FILENO) != 0) return -1;
    (void)tam_tty_watch_resize(&s.tty);

    tam_tui_colors_t colors = TAM_TUI_COLORS_AUTO;
    if (o->color_mode == TD_COLOR_NEVER) colors = TAM_TUI_COLORS_NONE;
    else if (linux_vt) colors = TAM_TUI_COLORS_8;

    tam_tui_chars_t chars = TAM_TUI_CHARS_AUTO;
    if (s.ascii_mode) chars = TAM_TUI_CHARS_ASCII;
    else if (o->border_mode == TD_BORDER_UNICODE) chars = TAM_TUI_CHARS_UNICODE;

    const tam_tui_options_t topt = {
        .tty = &s.tty,
        .colors = colors,
        .chars = chars
    };
    s.tui = tam_tui_open(&topt);
    if (!s.tui) {
        tam_tty_close(&s.tty);
        return -1;
    }
    init_byte_styles(s.tui);

    char key_err[160] = "";
    s.actions = td_actions_new(true, key_err, sizeof(key_err));
    if (!s.actions) {
        tam_tui_close(s.tui);
        return -1;
    }
    if (key_err[0]) set_status(&s, true, key_err);

    tam_tui_use(s.tui, s.actions, TD_TUI_VIEW);
    tam_tui_guide_context(s.tui, "Reading files as bytes",
        "Move through the bytes. Ctrl+E lists every command.");
    s.keys_fd = tam_tui_keys_watch(s.actions);
    if (s.keys_fd >= 0) tam_tty_watch_fd(&s.tty, s.keys_fd);

    tui_build_overview(&s);
    tui_build_disasm(&s);

    bool running = true;
    while (running) {
        tui_render(&s);
        uint8_t inbuf[64];
        int timeout = tam_tui_waiting(s.tui) ? 50 : -1;
        int n = tam_tty_read(&s.tty, inbuf, sizeof(inbuf), timeout);
        if (n == TAM_TTY_RESIZED) {
            (void)tam_tui_resize(s.tui, s.tty.rows, s.tty.cols);
            tui_build_overview(&s);
            continue;
        }
        if (n == TAM_TTY_WOKEN) {
            if (s.keys_fd >= 0 && tam_tui_keys_signaled(s.actions, s.keys_fd)) {
                char err[160] = "";
                if (tam_tui_actions_reload(s.actions, err, sizeof(err)) < 0)
                    set_status(&s, true, err[0] ? err : "Key reload failed");
            }
            continue;
        }
        if (n == TAM_TTY_EOF || n < 0) break;
        if (n == 0) {
            tam_tui_event_t ev;
            while (tam_tui_timeout(s.tui, &ev) == 1) {
                if (!handle_event(&s, &ev)) { running = false; break; }
            }
            continue;
        }
        size_t off = 0;
        while (off < (size_t)n && running) {
            int took = tam_tui_feed(s.tui, inbuf + off, (size_t)n - off);
            if (took <= 0) break;
            off += (size_t)took;
            tam_tui_event_t ev;
            while (tam_tui_next(s.tui, &ev) == 1) {
                if (!handle_event(&s, &ev)) { running = false; break; }
            }
        }
    }

    if (s.keys_fd >= 0) {
        tam_tty_watch_fd(&s.tty, -1);
        close(s.keys_fd);
    }
    tam_tui_actions_free(s.actions);
    tam_tui_close(s.tui);
    lines_free(&s.ov_lines);
    lines_free(&s.dis_lines);
    return 0;
}
