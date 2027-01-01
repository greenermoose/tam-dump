/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tam-dump viewer core: state, overview/disasm builders, navigation, search,
 * jump history, file reload/open, and shared cell painting.
 */
#include "view.h"

#include <tam.h>
#include <tam_uni.h>

#include <ctype.h>
#include <elf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *const td_view_tab_names[4] = {
    "Overview", "Hex", "Disasm", "Structure"
};

const tam_tui_button_t td_view_subtabs[TD_SUB_COUNT] = {
    { "Sections", "subtab-sections" },
    { "Segments", "subtab-segments" },
    { "Symbols",  "subtab-symbols" },
    { "Mappings", "subtab-mappings" },
    { "Notes",    "subtab-notes" },
    { "Strings",  "subtab-strings" }
};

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

void td_view_set_status(td_viewer_t *s, bool err, const char *msg) {
    s->status_err = err;
    snprintf(s->status_msg, sizeof(s->status_msg), "%s", msg ? msg : "");
}

void td_view_build_overview(td_viewer_t *s) {
    char *mem = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&mem, &len);
    if (!f) return;

    int cols = s->cols > 20 ? s->cols : 80;
    if (s->buf->len > 0) {
        size_t block = s->opts->entropy_block ? s->opts->entropy_block
                                              : TD_ENTROPY_DEFAULT_BLOCK;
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

    if (s->no_file) {
        fprintf(f, "No file open.\n");
        fprintf(f, "\n  Press Ctrl+O or enter a path to inspect a binary, ELF, or core dump.\n");
    } else if (s->core && s->core->valid) {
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
    s->ov_cols = cols;
    tam_tui_list_set(&s->ov_list, s->ov_lines.count, s->ov_list.current);
}

void td_view_build_disasm(td_viewer_t *s) {
    char *mem = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&mem, &len);
    if (!f) return;

    if (s->no_file) {
        fprintf(f, "No file open.\n");
    } else if (s->core && s->core->valid && s->core->thread_count > 0 &&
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

static size_t hex_row_count(const td_viewer_t *s) {
    return (s->buf->len + 15) / 16;
}

static void hex_reveal_cursor(td_viewer_t *s) {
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

static size_t struct_row_count(const td_viewer_t *s) {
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

static void push_hist(td_viewer_t *s) {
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

static void jump_to_hex(td_viewer_t *s, size_t off) {
    if (s->buf->len == 0) return;
    if (off >= s->buf->len) off = s->buf->len - 1;
    push_hist(s);
    s->view = TD_VIEW_HEX;
    s->hex_cursor = off;
    tam_tui_view_set(&s->hex_view, hex_row_count(s), off / 16);
}

static void handle_follow(td_viewer_t *s) {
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
            td_view_set_status(s, false, "Symbol has no file mapping");
        }
    } else if (s->subtab == TD_SUB_MAPPINGS && s->core && s->core->valid &&
               idx < s->core->mapping_count) {
        size_t off = 0;
        if (td_elf_vaddr_to_offset(s->elf, s->core->mappings[idx].start, &off)) {
            jump_to_hex(s, off);
        } else {
            td_view_set_status(s, false, "Mapping not present in core PT_LOAD");
        }
    } else if (s->subtab == TD_SUB_NOTES && s->elf && s->elf->valid &&
               idx < s->elf->note_count) {
        jump_to_hex(s, s->elf->notes[idx].desc_off);
    }
}

static bool search_hex_or_ascii(td_viewer_t *s, const char *q, size_t start,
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

void td_view_reload(td_viewer_t *s) {
    if (s->no_file) {
        td_view_set_status(s, false, "No file open");
        return;
    }
    if (s->buf->is_stdin || !s->buf->path) {
        td_view_set_status(s, false, "Cannot reload stdin");
        return;
    }
    char *path_copy = strdup(s->buf->path);
    if (!path_copy) {
        td_view_set_status(s, true, "Out of memory");
        return;
    }
    td_buf_t fresh;
    if (td_buf_open(&fresh, path_copy) != 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Reload failed: %s", strerror(errno));
        td_view_set_status(s, true, msg);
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

    td_view_build_overview(s);
    td_view_build_disasm(s);
    tam_tui_list_set(&s->struct_list, struct_row_count(s), s->struct_list.current);
    hex_reveal_cursor(s);

    char msg[192];
    snprintf(msg, sizeof(msg), "Reloaded %s", path_copy);
    td_view_set_status(s, false, msg);
    free(path_copy);
}

bool td_view_open_in_place(td_viewer_t *s, const char *path) {
    if (!path || !*path) return false;
    td_buf_t fresh;
    memset(&fresh, 0, sizeof(fresh));
    if (td_buf_open(&fresh, path) != 0) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Open failed: %s", strerror(errno));
        td_view_set_status(s, true, msg);
        return false;
    }
    td_core_free(s->core);
    td_elf_free(s->elf);
    td_buf_close(s->buf);
    *s->buf = fresh;
    memset(s->elf, 0, sizeof(*s->elf));
    memset(s->core, 0, sizeof(*s->core));
    if (td_elf_parse(s->buf, s->elf)) (void)td_core_parse(s->buf, s->elf, s->core);

    s->no_file = false;
    s->hex_cursor = 0;
    s->big_endian = s->elf->valid ? s->elf->big_endian : false;
    s->view = s->elf->valid ? TD_VIEW_OVERVIEW : TD_VIEW_HEX;
    s->ov_list.current = s->ov_list.top = 0;
    s->dis_list.current = s->dis_list.top = 0;
    s->struct_list.current = s->struct_list.top = 0;
    s->hex_view.top = 0;
    s->hex_view.left = 0;
    s->hist_len = 0;
    td_view_build_overview(s);
    td_view_build_disasm(s);
    tam_tui_list_set(&s->struct_list, struct_row_count(s), 0);

    char msg[192];
    snprintf(msg, sizeof(msg), "Opened %s", path);
    td_view_set_status(s, false, msg);
    return true;
}

bool td_view_find_step(td_viewer_t *s, const char *query, bool backward) {
    if (!query || !*query) return false;
    snprintf(s->last_query, sizeof(s->last_query), "%s", query);
    size_t found = 0;
    if (!backward) {
        size_t start = s->buf->len > 0 ? s->hex_cursor + 1 : 0;
        if (search_hex_or_ascii(s, s->last_query, start, false, &found) ||
            search_hex_or_ascii(s, s->last_query, 0, false, &found)) {
            jump_to_hex(s, found);
            char msg[192];
            snprintf(msg, sizeof(msg), "Match at 0x%zx", found);
            td_view_set_status(s, false, msg);
            return true;
        }
    } else {
        size_t start = s->hex_cursor > 0 ? s->hex_cursor - 1 : 0;
        if ((s->hex_cursor > 0 &&
             search_hex_or_ascii(s, s->last_query, start, true, &found)) ||
            (s->buf->len > 0 &&
             search_hex_or_ascii(s, s->last_query, s->buf->len - 1, true, &found))) {
            jump_to_hex(s, found);
            char msg[192];
            snprintf(msg, sizeof(msg), "Match at 0x%zx", found);
            td_view_set_status(s, false, msg);
            return true;
        }
    }
    char msg[192];
    snprintf(msg, sizeof(msg), "Pattern not found: %s", s->last_query);
    td_view_set_status(s, false, msg);
    return false;
}

static void submit_prompt(td_viewer_t *s, const char *text) {
    td_prompt_t kind = s->prompt_kind;
    s->prompt_kind = TD_PROMPT_NONE;
    if (!text || !*text) return;

    if (kind == TD_PROMPT_OPEN) {
        if (s->no_file) {
            (void)td_view_open_in_place(s, text);
        } else if (s->open_external) {
            s->open_external(s, text);
        } else {
            (void)td_view_open_in_place(s, text);
        }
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
                td_view_set_status(s, false, msg);
            } else {
                char msg[192];
                snprintf(msg, sizeof(msg), "Virtual address not mapped: %s", text);
                td_view_set_status(s, true, msg);
            }
            return;
        }
        uint64_t off = 0;
        if (td_parse_size(text, &off)) {
            jump_to_hex(s, (size_t)off);
            char msg[192];
            snprintf(msg, sizeof(msg), "Jumped to offset 0x%llx",
                     (unsigned long long)off);
            td_view_set_status(s, false, msg);
            return;
        }
        if (s->elf && s->elf->valid) {
            const td_sym_t *sym = td_elf_find_symbol_by_name(s->elf, text);
            size_t soff = 0;
            if (sym && td_elf_vaddr_to_offset(s->elf, sym->value, &soff)) {
                jump_to_hex(s, soff);
                char msg[192];
                snprintf(msg, sizeof(msg), "Jumped to symbol %s", sym->name);
                td_view_set_status(s, false, msg);
                return;
            }
        }
        char msg[192];
        snprintf(msg, sizeof(msg), "Not found: %s", text);
        td_view_set_status(s, true, msg);
    } else if (kind == TD_PROMPT_FIND) {
        (void)td_view_find_step(s, text, false);
    }
}

void td_viewer_init(td_viewer_t *s, td_buf_t *b, td_elf_t *e, td_core_t *c,
                    td_opts_t *o) {
    memset(s, 0, sizeof(*s));
    s->buf = b;
    s->elf = e;
    s->core = c;
    s->opts = o;
    s->cols = 80;
    const char *term = getenv("TERM");
    bool linux_vt = (term != NULL && strcmp(term, "linux") == 0);
    s->ascii_mode = linux_vt || (o->border_mode == TD_BORDER_ASCII);
    /* Plain theme for generating Overview and Disassembly text lines without
     * raw ANSI escapes (libtam-tui / atom_grid apply safe roles on draw). */
    td_theme_init(&s->plain_theme, TD_COLOR_NEVER,
                  s->ascii_mode ? TD_BORDER_ASCII : o->border_mode, false);
    s->view = (e && e->valid) ? TD_VIEW_OVERVIEW : TD_VIEW_HEX;
    s->big_endian = (e && e->valid) ? e->big_endian : false;
    td_view_build_overview(s);
    td_view_build_disasm(s);
}

void td_viewer_free(td_viewer_t *s) {
    if (!s) return;
    lines_free(&s->ov_lines);
    lines_free(&s->dis_lines);
}

/* ---- List & view models --------------------------------------------- */

size_t td_view_lines_count(void *ctx) {
    const td_lines_t *tl = ctx;
    return tl->count;
}

void td_view_lines_row(void *ctx, size_t index, tam_tui_row_t *out) {
    const td_lines_t *tl = ctx;
    if (index < tl->count) out->cells[0] = tl->lines[index];
}

size_t td_view_struct_count(void *ctx) {
    return struct_row_count(ctx);
}

void td_view_struct_row(void *ctx, size_t idx, tam_tui_row_t *out) {
    td_viewer_t *s = ctx;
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

size_t td_view_hex_count(void *ctx) {
    return hex_row_count(ctx);
}

void td_view_hex_line(void *ctx, size_t row_idx, tam_tui_line_t *out) {
    td_viewer_t *s = ctx;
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

void td_view_hex_rects(tam_tui_rect_t body, tam_tui_rect_t rects[2]) {
    const tam_tui_pane_t panes[2] = {
        { .min = 3, .weight = 100, .keep = 2 },
        { .min = 2, .weight = 0,   .keep = 1 }
    };
    (void)tam_tui_split_layout(body, TAM_TUI_STACKED, panes, 2, rects);
}

void td_view_inspector_lines(const td_viewer_t *s, int cols,
                             char *out1, size_t cap1,
                             char *out2, size_t cap2) {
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
    if (out1 && cap1 > 0) snprintf(out1, cap1, "%s", line1);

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
    if (ok64 && cols >= 90 && n2 > 0 && (size_t)n2 < sizeof(line2)) {
        snprintf(line2 + n2, sizeof(line2) - (size_t)n2,
                 "u64=0x%llx", (unsigned long long)u64);
    }
    if (out2 && cap2 > 0) snprintf(out2, cap2, "%s", line2);
}

void td_view_status_state(const td_viewer_t *s, char *out, size_t cap) {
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

    const char *label = s->status_msg[0]
                            ? s->status_msg
                            : (s->no_file ? "No file open"
                                          : (s->buf->path ? s->buf->path : "<stdin>"));
    snprintf(out, cap, "L%zu %zu-%zu/%zu  %s",
             attn_line, top_line, bot_line, total_lines, label);
}

/* ---- Event handling ------------------------------------------------- */

static void move_hex(td_viewer_t *s, long delta) {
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

static bool handle_action(td_viewer_t *s, const tam_tui_event_t *ev) {
    const char *act = ev->action;
    if (!act) return true;

    s->status_msg[0] = '\0';
    s->status_err = false;

    if (strcmp(act, "quit") == 0) return false;
    if (strcmp(act, "guidance") == 0) {
        if (s->guide) s->guide(s);
        return true;
    }
    if (strcmp(act, "execute") == 0) {
        if (s->commands) s->commands(s);
        return true;
    }
    if (strcmp(act, "cancel") == 0) return true;
    if (strcmp(act, "clear-screen") == 0) {
        if (s->clear_screen) s->clear_screen(s);
        return true;
    }
    if (strcmp(act, "pause") == 0) {
        if (s->pause) s->pause(s);
        return true;
    }
    if (strcmp(act, "reload-keys") == 0) {
        if (s->actions) {
            char err[160] = "";
            if (tam_tui_actions_reload(s->actions, err, sizeof(err)) < 0)
                td_view_set_status(s, true, err[0] ? err : "Key reload failed");
            else
                td_view_set_status(s, false, "Keys reloaded");
        }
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
        if (s->prompt && s->prompt(s, &po) == 0) s->prompt_kind = TD_PROMPT_OPEN;
        return true;
    }
    if (strcmp(act, "find") == 0) {
        const tam_tui_prompt_options_t po = {
            .label = "Find (ASCII or 0xHEX)",
            .initial = s->last_query[0] ? s->last_query : NULL,
            .submit = "Find"
        };
        if (s->prompt && s->prompt(s, &po) == 0) s->prompt_kind = TD_PROMPT_FIND;
        return true;
    }
    if (strcmp(act, "goto") == 0) {
        const tam_tui_prompt_options_t po = {
            .label = "Jump to (0xOff | @vaddr | sym)",
            .submit = "Jump"
        };
        if (s->prompt && s->prompt(s, &po) == 0) s->prompt_kind = TD_PROMPT_GOTO;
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
        if (s->copy) s->copy(s, clip, strlen(clip));
        char msg[192];
        snprintf(msg, sizeof(msg), "Copied %.120s", clip);
        td_view_set_status(s, false, msg);
        return true;
    }
    if (strcmp(act, "update") == 0) {
        td_view_reload(s);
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
        td_view_build_disasm(s);
        return true;
    }
    if (strcmp(act, "toggle-raw-insn") == 0) {
        s->opts->show_raw_insn = !s->opts->show_raw_insn;
        td_view_build_disasm(s);
        return true;
    }
    if (strcmp(act, "toggle-squeeze") == 0) {
        s->opts->squeeze = !s->opts->squeeze;
        td_view_set_status(s, false, s->opts->squeeze ? "Duplicate squeezing on"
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
            td_view_set_status(s, false, msg);
        } else {
            td_view_set_status(s, false, "No more matches");
        }
        return true;
    }

    /* Structure sub-table clickable buttons */
    for (int i = 0; i < TD_SUB_COUNT; i++) {
        if (strcmp(act, td_view_subtabs[i].action) == 0) {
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

static void clamp_hex_cursor_to_view(td_viewer_t *s) {
    if (s->buf->len == 0) return;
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

bool td_view_handle_event(td_viewer_t *s, const tam_tui_event_t *ev) {
    switch (ev->type) {
    case TAM_TUI_EVENT_ACTION:
        return handle_action(s, ev);
    case TAM_TUI_EVENT_TAB:
        if (ev->index < 4) s->view = (td_view_t)ev->index;
        return true;
    case TAM_TUI_EVENT_SCROLL:
        if (ev->target == &s->hex_view) clamp_hex_cursor_to_view(s);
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

void td_view_scroll_active(td_viewer_t *s, long delta) {
    if (s->view == TD_VIEW_HEX) {
        tam_tui_view_scroll(&s->hex_view, hex_row_count(s), delta);
        clamp_hex_cursor_to_view(s);
    } else if (s->view == TD_VIEW_OVERVIEW) {
        tam_tui_list_scroll(&s->ov_list, s->ov_lines.count, delta);
    } else if (s->view == TD_VIEW_DISASM) {
        tam_tui_list_scroll(&s->dis_list, s->dis_lines.count, delta);
    } else {
        tam_tui_list_scroll(&s->struct_list, struct_row_count(s), delta);
    }
}

void td_view_scroll_to(td_viewer_t *s, size_t first) {
    if (s->view == TD_VIEW_HEX) {
        tam_tui_view_set(&s->hex_view, hex_row_count(s), first);
        clamp_hex_cursor_to_view(s);
    } else {
        tam_tui_list_t *list = s->view == TD_VIEW_OVERVIEW ? &s->ov_list
                             : s->view == TD_VIEW_DISASM   ? &s->dis_list
                                                           : &s->struct_list;
        size_t count = s->view == TD_VIEW_OVERVIEW ? s->ov_lines.count
                     : s->view == TD_VIEW_DISASM   ? s->dis_lines.count
                                                   : struct_row_count(s);
        size_t rows = list->page > 0 ? (size_t)list->page : 1;
        size_t max_top = count > rows ? count - rows : 0;
        if (first > max_top) first = max_top;
        list->top = first;
        if (count > 0) {
            if (list->current < list->top) list->current = list->top;
            if (list->current - list->top >= rows) list->current = list->top + rows - 1;
            tam_tui_list_set(list, count, list->current);
        }
    }
}

/* ---- Shared styles & cell painting ---------------------------------- */

tam_tui_style_t td_view_role_style_256(int role) {
    switch (role) {
    case TAM_TUI_ROLE_TEXT:    return (tam_tui_style_t){ -1, -1, 0 };
    case TAM_TUI_ROLE_DIM:     return (tam_tui_style_t){ 245, -1, 0 };
    case TAM_TUI_ROLE_TITLE:   return (tam_tui_style_t){ -1, -1, TAM_TUI_BOLD };
    case TAM_TUI_ROLE_CURRENT: return (tam_tui_style_t){ -1, -1, TAM_TUI_REVERSE };
    case TAM_TUI_ROLE_MARKED:  return (tam_tui_style_t){ 220, -1, 0 };
    case TAM_TUI_ROLE_ACCENT:  return (tam_tui_style_t){ 75, -1, 0 };
    case TAM_TUI_ROLE_WARNING: return (tam_tui_style_t){ 214, -1, TAM_TUI_BOLD };
    case TAM_TUI_ROLE_ERROR:   return (tam_tui_style_t){ 203, -1, TAM_TUI_BOLD };
    case TAM_TUI_ROLE_MATCH:   return (tam_tui_style_t){ 16, 220, 0 };
    case TAM_TUI_ROLE_BORDER:  return (tam_tui_style_t){ 240, -1, 0 };
    case TD_ROLE_OFFSET:       return (tam_tui_style_t){ 244, -1, 0 };
    case TD_ROLE_NULL:         return (tam_tui_style_t){ 240, -1, TAM_TUI_DIM };
    case TD_ROLE_ASCII:        return (tam_tui_style_t){ 37, -1, 0 };
    case TD_ROLE_SPACE:        return (tam_tui_style_t){ 34, -1, 0 };
    case TD_ROLE_CTRL:         return (tam_tui_style_t){ 133, -1, 0 };
    case TD_ROLE_HIGH:         return (tam_tui_style_t){ 178, -1, 0 };
    default:                   return (tam_tui_style_t){ -1, -1, 0 };
    }
}

#define TD_CELL_TEXT 32

typedef struct {
    char text[TD_CELL_TEXT];
    int  role;
    int  width;
} td_paint_cell_t;

typedef int (*td_role_fn)(const void *ctx, size_t offset);

static int safe_role(int role) {
    return role >= 0 && role < TAM_TUI_ROLES ? role : TAM_TUI_ROLE_TEXT;
}

static bool hostile_cp(uint32_t cp) {
    return cp < 0x20 || (cp >= 0x7F && cp <= 0x9F) || cp == 0x061C ||
           cp == 0x200E || cp == 0x200F || (cp >= 0x2028 && cp <= 0x202E) ||
           (cp >= 0x2066 && cp <= 0x2069);
}

static size_t td_cluster(const char *s, size_t len, bool ascii,
                         char out[TD_CELL_TEXT], int *width) {
    out[0] = '\0';
    *width = 0;
    if (len == 0) return 0;

    unsigned char first = (unsigned char)s[0];
    if (first >= 0x20 && first < 0x7F &&
        (len == 1 || (unsigned char)s[1] < 0x80)) {
        out[0] = (char)first;
        out[1] = '\0';
        *width = 1;
        return 1;
    }

    size_t n = tam_uni_grapheme_next(s, len);
    if (n == 0) n = 1;
    bool bad = false, wide_text = false;
    for (size_t i = 0; i < n;) {
        uint32_t cp = 0;
        size_t used = tam_utf8_decode(s + i, n - i, &cp);
        if (used == 0) used = 1;
        if (hostile_cp(cp) || (used == 1 && (unsigned char)s[i] >= 0x80)) bad = true;
        if (cp >= 0x80) wide_text = true;
        i += used;
    }
    int w = bad ? 1 : tam_uni_cluster_width(s, n);

    if (bad || w == 0 || (ascii && wide_text)) {
        memcpy(out, "?", 2);
        *width = 1;
    } else if (n >= TD_CELL_TEXT) {
        memcpy(out, w == 2 ? "\xef\xbf\xbd " : "\xef\xbf\xbd", w == 2 ? 5 : 4);
        *width = w;
    } else {
        memcpy(out, s, n);
        out[n] = '\0';
        *width = w;
    }
    return n;
}

static void cell_blank(td_paint_cell_t *c, int role) {
    c->text[0] = ' ';
    c->text[1] = '\0';
    c->role = role;
    c->width = 1;
}

static void row_set_cell(td_paint_cell_t *row, int outer_cols, int idx,
                         const char *text, int width, int role) {
    if (idx < 0 || idx >= outer_cols) return;
    td_paint_cell_t *c = &row[idx];
    if (c->text[0] == '\0' && idx > 0) cell_blank(c - 1, c[-1].role);
    if (idx + width < outer_cols && row[idx + width].text[0] == '\0')
        cell_blank(&row[idx + width], row[idx + width].role);
    size_t n = strlen(text);
    if (n >= TD_CELL_TEXT) n = TD_CELL_TEXT - 1;
    memcpy(c->text, text, n);
    c->text[n] = '\0';
    c->role = safe_role(role);
    c->width = width;
    if (width == 2 && idx + 1 < outer_cols) {
        row[idx + 1].text[0] = '\0';
        row[idx + 1].role = safe_role(role);
        row[idx + 1].width = 0;
    }
}

static void draw_cells(td_paint_cell_t *row_cells, int outer_col, int outer_cols,
                       tam_tui_rect_t area, int row, int col,
                       const char *s, size_t len, int skip, int role,
                       td_role_fn role_at, const void *rctx,
                       bool mark, bool ascii) {
    if (s == NULL || row < 0 || row >= area.rows || col >= area.cols) return;
    if (len == TAM_TUI_NUL) len = strlen(s);

    int left = area.col;
    int right = area.col + area.cols;
    if (left < outer_col) left = outer_col;
    if (right > outer_col + outer_cols) right = outer_col + outer_cols;
    int origin = area.col + col - skip;

    int x = 0;
    bool cut = false;
    size_t i = 0;
    while (i < len) {
        char text[TD_CELL_TEXT] = " ";
        int w = 1, count = 1;
        int r = safe_role(role_at != NULL ? role_at(rctx, i) : role);
        if (s[i] == '\t') {
            count = 8 - x % 8;
            i++;
        } else {
            i += td_cluster(s + i, len - i, ascii, text, &w);
        }
        for (int k = 0; k < count; k++, x += w) {
            int sx = origin + x;
            if (sx >= right || (sx + w > right && sx >= left)) {
                cut = true;
                goto done;
            }
            if (sx + w <= left) continue;
            if (sx < left) {
                row_set_cell(row_cells, outer_cols, left - outer_col, " ", 1, r);
                continue;
            }
            row_set_cell(row_cells, outer_cols, sx - outer_col, text, w, r);
        }
    }
done:
    if (cut && mark && right - left > 0) {
        int sx = right - 1;
        if (sx >= area.col + col) {
            row_set_cell(row_cells, outer_cols, sx - outer_col,
                         ascii ? "~" : "\xe2\x80\xa6", 1, safe_role(role));
        }
    }
}

typedef struct {
    const tam_tui_line_t *line;
} hex_roles_t;

static int hex_role_at(const void *ctx, size_t offset) {
    const hex_roles_t *r = ctx;
    for (size_t i = 0; i < r->line->nspans; i++) {
        const tam_tui_span_t *sp = &r->line->spans[i];
        if (offset >= sp->start && offset - sp->start < sp->len) return sp->role;
    }
    return r->line->role;
}

static size_t list_last_top(size_t count, int page) {
    size_t rows = page > 0 ? (size_t)page : 1;
    return count > rows ? count - rows : 0;
}

static bool prepare_list(tam_tui_list_t *list, size_t count, int area_rows,
                         size_t *fixed_out) {
    if (area_rows <= 0) return false;
    size_t fixed = list->fixed < count ? list->fixed : count;
    if (fixed >= (size_t)area_rows) fixed = (size_t)area_rows - 1;
    size_t rows = (size_t)area_rows - fixed;
    list->page = (int)rows;
    tam_tui_list_set(list, count, list->current);
    if (list->top < fixed) list->top = fixed;
    if (list->current >= fixed) {
        if (list->current < list->top) list->top = list->current;
        if (list->current - list->top >= rows) list->top = list->current - rows + 1;
    }
    size_t last_t = list_last_top(count - fixed, list->page);
    if (list->top > fixed + last_t) list->top = fixed + last_t;
    *fixed_out = fixed;
    return true;
}

static void emit_row(td_paint_cell_t *cells, tam_tui_rect_t area, int y,
                     td_view_emit_fn emit, void *ctx) {
    for (int x = 0; x < area.cols; x++) {
        if (cells[x].text[0] == '\0') continue;
        emit(ctx, area.col + x, area.row + y, cells[x].width,
             cells[x].text, cells[x].role);
    }
}

bool td_view_paint_into(td_viewer_t *s, tam_tui_rect_t area,
                        td_view_emit_fn emit, void *ctx) {
    if (!s || !emit || area.rows <= 0 || area.cols <= 0) return false;
    if (s->cols != area.cols) {
        s->cols = area.cols;
        if (s->ov_cols != area.cols) td_view_build_overview(s);
    }

    td_paint_cell_t *cells = malloc((size_t)area.cols * sizeof(*cells));
    if (!cells) return false;

    if (s->view == TD_VIEW_HEX) {
        size_t count = hex_row_count(s);
        s->hex_view.page = area.rows;
        tam_tui_view_set(&s->hex_view, count, s->hex_view.top);
        for (size_t y = 0; y < (size_t)area.rows && s->hex_view.top + y < count; y++) {
            for (int x = 0; x < area.cols; x++) cell_blank(&cells[x], TAM_TUI_ROLE_TEXT);
            tam_tui_line_t line;
            memset(&line, 0, sizeof(line));
            td_view_hex_line(s, s->hex_view.top + y, &line);
            hex_roles_t hr = { &line };
            tam_tui_rect_t row_area = { area.row + (int)y, area.col, 1, area.cols };
            draw_cells(cells, area.col, area.cols, row_area, 0, 0,
                       line.text, line.len, s->hex_view.left,
                       line.role, hex_role_at, &hr, false, s->ascii_mode);
            emit_row(cells, area, (int)y, emit, ctx);
        }
        free(cells);
        return true;
    }

    tam_tui_list_t *list = s->view == TD_VIEW_OVERVIEW ? &s->ov_list
                         : s->view == TD_VIEW_DISASM   ? &s->dis_list
                                                       : &s->struct_list;
    size_t (*count_fn)(void *) = s->view == TD_VIEW_STRUCT ? td_view_struct_count
                                                           : td_view_lines_count;
    void (*row_fn)(void *, size_t, tam_tui_row_t *) =
        s->view == TD_VIEW_STRUCT ? td_view_struct_row : td_view_lines_row;
    void *mctx = s->view == TD_VIEW_OVERVIEW ? (void *)&s->ov_lines
               : s->view == TD_VIEW_DISASM   ? (void *)&s->dis_lines
                                             : (void *)s;

    size_t count = count_fn(mctx);
    size_t fixed = 0;
    if (!prepare_list(list, count, area.rows, &fixed)) {
        free(cells);
        return false;
    }

    for (size_t y = 0; y < (size_t)area.rows; y++) {
        size_t index = y < fixed ? y : list->top + y - fixed;
        if (index >= count) break;
        tam_tui_row_t row;
        memset(&row, 0, sizeof(row));
        row_fn(mctx, index, &row);

        bool current = (index == list->current);
        int role = row.role;
        if (current) role = TAM_TUI_ROLE_CURRENT;
        else if (row.marked) role = TAM_TUI_ROLE_MARKED;
        role = safe_role(role);

        for (int x = 0; x < area.cols; x++) cell_blank(&cells[x], role);

        tam_tui_rect_t line_area = { area.row + (int)y, area.col, 1, area.cols };
        const char *first = current ? ">" : row.marked ? "*" : " ";
        draw_cells(cells, area.col, area.cols, line_area, 0, 0,
                   first, 1, 0, role, NULL, NULL, false, s->ascii_mode);
        if (current && row.marked) {
            draw_cells(cells, area.col, area.cols, line_area, 0, 1,
                       "*", 1, 0, role, NULL, NULL, false, s->ascii_mode);
        }

        int x = 2;
        int cw = area.cols - x;
        if (cw < 0) cw = 0;
        if (cw > 0 && row.cells[0] != NULL) {
            tam_tui_rect_t cell = { line_area.row, line_area.col + x, 1, cw };
            draw_cells(cells, area.col, area.cols, cell, 0, 0,
                       row.cells[0], TAM_TUI_NUL, 0, role, NULL, NULL,
                       true, s->ascii_mode);
        }
        emit_row(cells, area, (int)y, emit, ctx);
    }

    free(cells);
    return true;
}

void td_view_bar_range(const td_viewer_t *s, size_t *first, size_t *last) {
    size_t count = 0, top = 0;
    int page = 1;
    if (s->view == TD_VIEW_HEX) {
        count = hex_row_count(s);
        top = s->hex_view.top;
        page = s->hex_view.page;
    } else if (s->view == TD_VIEW_OVERVIEW) {
        count = s->ov_lines.count;
        top = s->ov_list.top;
        page = s->ov_list.page;
    } else if (s->view == TD_VIEW_DISASM) {
        count = s->dis_lines.count;
        top = s->dis_list.top;
        page = s->dis_list.page;
    } else {
        count = struct_row_count(s);
        top = s->struct_list.top;
        page = s->struct_list.page;
    }
    *first = top;
    *last = list_last_top(count, page);
}

bool td_view_hex_cursor_cell(const td_viewer_t *s, tam_tui_rect_t area,
                             int *row, int *col) {
    if (!s || s->view != TD_VIEW_HEX || s->buf->len == 0 ||
        area.rows <= 0 || area.cols <= 0) {
        return false;
    }
    size_t cur_row = s->hex_cursor / 16;
    if (cur_row < s->hex_view.top) return false;
    size_t rel_row = cur_row - s->hex_view.top;
    if (rel_row >= (size_t)area.rows) return false;
    size_t j = s->hex_cursor % 16;
    int c = 11 + (int)(j * 3 + (j > 7 ? 1 : 0)) - s->hex_view.left;
    if (c < 0 || c >= area.cols) return false;
    *row = area.row + (int)rel_row;
    *col = area.col + c;
    return true;
}
