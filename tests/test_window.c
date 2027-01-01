/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Cross-face parity and window tests for tam-dump: sends identical key
 * sequences to the terminal face and the offscreen tam-atom window at two
 * scales, comparing view, subtab, cursor/top position, status message,
 * copied text, and rendered cells (text and style). Also checks window-only
 * controls and large/empty/damaged/core files.
 */
#include "private_home.h"
#include "tam_dump.h"
#include "../src/view.h"
#include "../src/window.h"

#include <tam_loop.h>
#include <tam_uni.h>

#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void atom__test_pointer(atom_widget *root, double x, double y);
void atom__test_button(atom_widget *root, bool pressed);
void atom__test_key(atom_widget *root, uint32_t code, bool pressed);
void atom__test_axis(atom_widget *root, uint32_t axis, double value, int32_t v120);

static int checks, failed;
#define CHECK(c) do { checks++; if (!(c)) { failed++; \
    fprintf(stderr, "test_window.c:%d: %s\n", __LINE__, #c); } } while (0)

typedef struct {
    td_buf_t    buf;
    td_elf_t    elf;
    td_core_t   core;
    td_opts_t   opts;
    td_viewer_t v;
    bool        running;
    char        copied[256];
} term_face_t;

static term_face_t tf;
static struct td_window win;
static td_buf_t g_buf;
static td_elf_t g_elf;
static td_core_t g_core;
static td_opts_t g_opts;
static char gui_copied[256];

static void put_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static void term_test_copy(td_viewer_t *s, const char *text, size_t len) {
    (void)s;
    size_t n = len < sizeof(tf.copied) - 1 ? len : sizeof(tf.copied) - 1;
    memcpy(tf.copied, text, n);
    tf.copied[n] = '\0';
}

static void gui_test_copy(void *ctx, const char *text, size_t len) {
    (void)ctx;
    size_t n = len < sizeof(gui_copied) - 1 ? len : sizeof(gui_copied) - 1;
    memcpy(gui_copied, text, n);
    gui_copied[n] = '\0';
}

static void settle(void) {
    for (int i = 0; i < 4; i++) {
        if (!win.over && win.win) atom_win_render(win.win);
        tam_loop_iterate(atom_main_loop(), 0);
    }
}

static int term_rows_for_grid(td_view_t view, int grows) {
    if (view == TD_VIEW_HEX) return grows + 5;
    if (view == TD_VIEW_STRUCT) return grows + 3;
    return grows + 2;
}

static int term_content_row(td_view_t view) {
    return view == TD_VIEW_STRUCT ? 2 : 1;
}

static void text_show(void) {
    if (!tf.running) return;
    int grows = 20, gcols = 80;
    atom_grid_size_get(win.grid, &grows, &gcols);
    int want_rows = term_rows_for_grid(win.s.view, grows);
    tam_tui_rect_t scr = tam_tui_screen(tf.v.tui);
    if (scr.rows != want_rows || scr.cols != gcols) {
        CHECK(tam_tui_resize(tf.v.tui, want_rows, gcols) == 0);
        tf.v.cols = gcols;
        td_view_build_overview(&tf.v);
    }
    td_tui_render(&tf.v);
}

static void load_into(const char *path, td_buf_t *b, td_elf_t *e, td_core_t *c,
                      td_opts_t *o, bool *have_file) {
    td_opts_default(o);
    memset(b, 0, sizeof(*b));
    memset(e, 0, sizeof(*e));
    memset(c, 0, sizeof(*c));
    if (path) {
        if (td_buf_open(b, path) != 0) exit(2);
        if (td_elf_parse(b, e)) (void)td_core_parse(b, e, c);
        *have_file = true;
    } else {
        if (td_buf_from_mem(b, NULL, 0, NULL) != 0) exit(2);
        *have_file = false;
    }
}

static void open_window(const char *path, int w, int h, unsigned scale) {
    bool have_file = false;
    load_into(path, &g_buf, &g_elf, &g_core, &g_opts, &have_file);
    gui_copied[0] = '\0';
    atom_widget *to = atom_win_offscreen(w, h, scale);
    if (!to || !td_window_open(&win, to, &g_buf, &g_elf, &g_core, &g_opts, have_file)) {
        fprintf(stderr, "open_window failed: %s\n", atom_error());
        exit(2);
    }
    win.test_copy = gui_test_copy;
    settle();
}

static void close_window(void) {
    td_window_close(&win);
    td_core_free(&g_core);
    td_elf_free(&g_elf);
    td_buf_close(&g_buf);
    tam_loop_iterate(atom_main_loop(), 0);
}

static void open_both(const char *path, int w, int h, unsigned scale) {
    open_window(path, w, h, scale);

    bool have_file = false;
    memset(&tf, 0, sizeof(tf));
    load_into(path, &tf.buf, &tf.elf, &tf.core, &tf.opts, &have_file);
    tf.running = true;
    td_viewer_init(&tf.v, &tf.buf, &tf.elf, &tf.core, &tf.opts);
    tf.v.tui = tam_tui_open(&(tam_tui_options_t){
        .rows = 24,
        .cols = 80,
        .colors = TAM_TUI_COLORS_256,
        .chars = TAM_TUI_CHARS_UNICODE
    });
    if (!tf.v.tui) exit(2);
    td_tui_init_styles(tf.v.tui);
    td_tui_init_hooks(&tf.v);
    tf.v.copy = term_test_copy;
    tf.v.actions = td_actions_new(true, NULL, 0);
    if (!tf.v.actions) exit(2);
    tam_tui_use(tf.v.tui, tf.v.actions, TD_TUI_VIEW);
    tam_tui_guide_context(tf.v.tui, "Reading files as bytes",
        "Move through the bytes. Ctrl+E lists every command.");
    text_show();
}

static void close_both(void) {
    if (tf.v.actions) tam_tui_actions_free(tf.v.actions);
    if (tf.v.tui) tam_tui_close(tf.v.tui);
    td_viewer_free(&tf.v);
    td_core_free(&tf.core);
    td_elf_free(&tf.elf);
    td_buf_close(&tf.buf);
    close_window();
}

static bool same_cells(int *bad_row, int *bad_col) {
    int grows = 0, gcols = 0;
    atom_grid_size_get(win.grid, &grows, &gcols);
    int base_row = term_content_row(win.s.view);
    for (int r = 0; r < grows; r++) {
        for (int c = 0; c < gcols; c++) {
            tam_tui_cell_t tc;
            const char *gc = NULL;
            struct atom_grid_style gs;
            if (!tam_tui_cell(tf.v.tui, base_row + r, c, &tc) ||
                !atom_grid_cell_get(win.grid, r, c, &gc, &gs)) {
                *bad_row = r;
                *bad_col = c;
                return false;
            }
            const char *a = tc.text[0] ? tc.text : " ";
            const char *b = gc[0] ? gc : " ";
            if (strcmp(a, b) != 0) {
                *bad_row = r;
                *bad_col = c;
                return false;
            }
            tam_tui_style_t es = td_view_role_style_256(tc.role);
            if (es.fg != gs.fg || es.bg != gs.bg || es.attrs != gs.attrs) {
                *bad_row = r;
                *bad_col = c;
                return false;
            }
        }
    }
    return true;
}

static void agree(const char *what) {
    int row = -1, col = -1;
    const td_viewer_t *a = &tf.v;
    const td_viewer_t *b = &win.s;
    const char *wrong =
        tf.running != !win.over ? "running state" :
        a->view != b->view ? "view" :
        a->subtab != b->subtab ? "subtab" :
        a->big_endian != b->big_endian ? "endianness" :
        a->hex_cursor != b->hex_cursor ? "hex_cursor" :
        a->hex_view.top != b->hex_view.top ? "hex top" :
        a->ov_list.current != b->ov_list.current || a->ov_list.top != b->ov_list.top ? "overview pos" :
        a->dis_list.current != b->dis_list.current || a->dis_list.top != b->dis_list.top ? "disasm pos" :
        a->struct_list.current != b->struct_list.current || a->struct_list.top != b->struct_list.top ? "struct pos" :
        a->hist_len != b->hist_len ? "jump history" :
        strcmp(a->status_msg, b->status_msg) != 0 ? "status message" :
        strcmp(tf.copied, gui_copied) != 0 ? "copied text" :
        (tf.running && !win.over && !same_cells(&row, &col)) ? "cells" : NULL;

    checks++;
    if (wrong) {
        failed++;
        fprintf(stderr, "after %s, %s differs (cell %d:%d):\n"
                "  term: view=%d sub=%d hex=0x%zx ov=%zu dis=%zu st=%zu msg='%s' copy='%s'\n"
                "  win : view=%d sub=%d hex=0x%zx ov=%zu dis=%zu st=%zu msg='%s' copy='%s'\n",
                what, wrong, row, col,
                (int)a->view, (int)a->subtab, a->hex_cursor, a->ov_list.current,
                a->dis_list.current, a->struct_list.current, a->status_msg, tf.copied,
                (int)b->view, (int)b->subtab, b->hex_cursor, b->ov_list.current,
                b->dis_list.current, b->struct_list.current, b->status_msg, gui_copied);
    }
}

/* ---- Key dispatch --------------------------------------------------- */

static const struct { char name[12]; uint32_t code; char csi; int number; } named[] = {
    { "Up", 103, 'A', 1 }, { "Down", 108, 'B', 1 }, { "Right", 106, 'C', 1 },
    { "Left", 105, 'D', 1 }, { "Home", 102, 'H', 1 }, { "End", 107, 'F', 1 },
    { "PageUp", 104, '~', 5 }, { "PageDown", 109, '~', 6 },
    { "Enter", 28, 0, '\r' }, { "Tab", 15, 0, '\t' },
    { "Escape", 1, 0, 27 }, { "Backspace", 14, 0, 127 },
};

static uint32_t code_of(char c, bool *shift) {
    static const struct { uint32_t first; const char *plain, *shifted; } rows[] = {
        { 2, "1234567890-=", "!@#$%^&*()_+" },
        { 16, "qwertyuiop[]", "QWERTYUIOP{}" },
        { 30, "asdfghjkl;'`", "ASDFGHJKL:\"~" },
        { 43, "\\zxcvbnm,./", "|ZXCVBNM<>?" },
        { 57, " ", "" },
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        const char *at = strchr(rows[i].plain, c);
        *shift = (at == NULL);
        if (at) return rows[i].first + (uint32_t)(at - rows[i].plain);
        at = strchr(rows[i].shifted, c);
        if (at) return rows[i].first + (uint32_t)(at - rows[i].shifted);
    }
    fprintf(stderr, "no key for '%c'\n", c);
    exit(2);
}

static void win_code(uint32_t code, bool ctrl, bool alt, bool shift) {
    if (win.over) return;
    if (ctrl) atom__test_key(win.win, 29, true);
    if (alt) atom__test_key(win.win, 56, true);
    if (shift) atom__test_key(win.win, 42, true);
    atom__test_key(win.win, code, true);
    atom__test_key(win.win, code, false);
    if (shift) atom__test_key(win.win, 42, false);
    if (alt) atom__test_key(win.win, 56, false);
    if (ctrl) atom__test_key(win.win, 29, false);
    settle();
}

static void text_bytes(const char *bytes, size_t len) {
    size_t off = 0;
    while (off < len && tf.running) {
        int took = tam_tui_feed(tf.v.tui, bytes + off, len - off);
        if (took <= 0) break;
        off += (size_t)took;
        tam_tui_event_t ev;
        while (tam_tui_next(tf.v.tui, &ev) == 1) {
            if (!td_view_handle_event(&tf.v, &ev)) { tf.running = false; break; }
        }
    }
    if (tf.running && tam_tui_waiting(tf.v.tui)) {
        tam_tui_event_t ev;
        while (tam_tui_timeout(tf.v.tui, &ev) == 1) {
            if (!td_view_handle_event(&tf.v, &ev)) { tf.running = false; break; }
        }
    }
}

static void press(const char *name, bool to_text) {
    bool ctrl = false, alt = false, shift = false;
    const char *key = name;
    for (;;) {
        if (strncmp(key, "Ctrl+", 5) == 0) { ctrl = true; key += 5; }
        else if (strncmp(key, "Alt+", 4) == 0) { alt = true; key += 4; }
        else if (strncmp(key, "Shift+", 6) == 0) { shift = true; key += 6; }
        else break;
    }
    char bytes[32];
    int len = 0;
    uint32_t code = 0;
    if (key[1] == '\0') {
        bool upper = false;
        code = code_of(*key, &upper);
        shift |= upper;
        char c = *key;
        if (shift && c >= 'a' && c <= 'z') c = (char)(c - 32);
        len = snprintf(bytes, sizeof(bytes), "%s%c", alt ? "\033" : "",
                       ctrl ? (char)(c & 0x1f) : c);
    } else {
        for (size_t i = 0; i < sizeof(named) / sizeof(named[0]); i++) {
            if (strcmp(named[i].name, key) != 0) continue;
            code = named[i].code;
            int mods = 1 + (shift ? 1 : 0) + (alt ? 2 : 0) + (ctrl ? 4 : 0);
            if (named[i].csi == 0) {
                if (named[i].number == '\t' && shift && !ctrl && !alt) {
                    len = snprintf(bytes, sizeof(bytes), "\033[Z");
                } else {
                    len = snprintf(bytes, sizeof(bytes), "%s%c",
                                   alt ? "\033" : "", named[i].number);
                }
            } else if (mods > 1) {
                len = snprintf(bytes, sizeof(bytes), "\033[%d;%d%c",
                               named[i].number, mods, named[i].csi);
            } else if (named[i].csi == '~') {
                len = snprintf(bytes, sizeof(bytes), "\033[%d~", named[i].number);
            } else {
                len = snprintf(bytes, sizeof(bytes), "\033[%c", named[i].csi);
            }
            break;
        }
        if (code == 0) {
            fprintf(stderr, "no key %s\n", name);
            exit(2);
        }
    }
    win_code(code, ctrl, alt, shift);
    if (!to_text) return;
    text_bytes(bytes, (size_t)len);
    text_show();
}

static void type_str(const char *s, bool to_text) {
    for (; *s != '\0'; s++) press((char[]){ *s, '\0' }, to_text);
}

static void keys(const char *all, bool to_text, bool check_each) {
    char one[256];
    while (*all != '\0') {
        bool quoted = (*all == '\'');
        if (quoted) all++;
        size_t len = strcspn(all, quoted ? "'" : " ");
        snprintf(one, sizeof(one), "%.*s", (int)len, all);
        all += len + (all[len] != '\0' ? 1 : 0);
        if (quoted && *all == ' ') all++;
        if (quoted) type_str(one, to_text);
        else press(one, to_text);
        if (to_text && check_each) agree(one);
    }
}

#define BOTH(all) keys(all, true, true)
#define BOTH_PROMPT(all) keys(all, true, false)
#define ONLY(all) keys(all, false, false)

/* ---- Fixtures ------------------------------------------------------- */

static void make_elf64_fixture(const char *path) {
    uint8_t img[8192];
    memset(img, 0, sizeof(img));

    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0; eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2; eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_EXEC;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_entry = 0x401000ULL;
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = 1;
    eh.e_shoff = 4096;
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum = 4;
    eh.e_shstrndx = 3;
    memcpy(img, &eh, sizeof(eh));

    Elf64_Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type = PT_LOAD;
    ph.p_flags = PF_R | PF_X;
    ph.p_offset = 0;
    ph.p_vaddr = 0x400000ULL;
    ph.p_filesz = 2048;
    ph.p_memsz = 2048;
    ph.p_align = 4096;
    memcpy(img + sizeof(Elf64_Ehdr), &ph, sizeof(ph));

    /* .text at 0x1000 (vaddr 0x401000): push rbp; mov rbp,rsp; nop; pop rbp; ret */
    const uint8_t code[] = { 0x55, 0x48, 0x89, 0xe5, 0x90, 0x5d, 0xc3 };
    memcpy(img + 0x400, code, sizeof(code));
    memcpy(img + 0x500, "TamDumpMarker\0", 14);

    /* .shstrtab at 0x600 */
    const char shstr[] = "\0.text\0.rodata\0.shstrtab";
    memcpy(img + 0x600, shstr, sizeof(shstr));

    Elf64_Shdr sh[4];
    memset(sh, 0, sizeof(sh));
    sh[1].sh_name = 1; sh[1].sh_type = SHT_PROGBITS;
    sh[1].sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    sh[1].sh_addr = 0x401000ULL; sh[1].sh_offset = 0x400; sh[1].sh_size = sizeof(code);
    sh[2].sh_name = 7; sh[2].sh_type = SHT_PROGBITS; sh[2].sh_flags = SHF_ALLOC;
    sh[2].sh_addr = 0x400500ULL; sh[2].sh_offset = 0x500; sh[2].sh_size = 64;
    sh[3].sh_name = 15; sh[3].sh_type = SHT_STRTAB;
    sh[3].sh_offset = 0x600; sh[3].sh_size = sizeof(shstr);
    memcpy(img + 4096, sh, sizeof(sh));

    FILE *f = fopen(path, "wb");
    if (!f || fwrite(img, 1, sizeof(img), f) != sizeof(img) || fclose(f) != 0) exit(2);
}

static size_t append_note(uint8_t *buf, size_t off, const char *name,
                          uint32_t type, const void *desc, size_t desc_len) {
    size_t nlen = strlen(name) + 1;
    size_t nalign = (nlen + 3u) & ~(size_t)3u;
    size_t dalign = (desc_len + 3u) & ~(size_t)3u;
    put_u32(buf + off, (uint32_t)nlen);
    put_u32(buf + off + 4, (uint32_t)desc_len);
    put_u32(buf + off + 8, type);
    memcpy(buf + off + 12, name, nlen);
    memcpy(buf + off + 12 + nalign, desc, desc_len);
    return off + 12 + nalign + dalign;
}

static void make_core_fixture(const char *path) {
    uint8_t img[8192];
    memset(img, 0, sizeof(img));

    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0; eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2; eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64; eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_CORE; eh.e_machine = EM_X86_64; eh.e_version = EV_CURRENT;
    eh.e_phoff = sizeof(Elf64_Ehdr); eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr); eh.e_phnum = 3;
    memcpy(img, &eh, sizeof(eh));

    size_t notes_off = 512, p = notes_off;
    uint8_t prps[136] = {0};
    prps[1] = 'R';
    put_u32(prps + 24, 4242);
    memcpy(prps + 40, "crashdemo", 9);
    p = append_note(img, p, "CORE", NT_PRPSINFO, prps, sizeof(prps));

    uint8_t sig[128] = {0};
    put_u32(sig, SIGSEGV);
    p = append_note(img, p, "CORE", NT_SIGINFO, sig, sizeof(sig));

    uint8_t prst[336] = {0};
    put_u16(prst + 12, SIGSEGV);
    put_u32(prst + 32, 4242);
    put_u64(prst + 112 + 4 * 8, 0x7fffffffe020ULL);
    put_u64(prst + 112 + 16 * 8, 0x401004ULL);
    put_u64(prst + 112 + 19 * 8, 0x7fffffffe000ULL);
    p = append_note(img, p, "CORE", NT_PRSTATUS, prst, sizeof(prst));

    uint8_t ntfile[64] = {0};
    put_u64(ntfile + 0, 1); put_u64(ntfile + 8, 4096);
    put_u64(ntfile + 16, 0x401000ULL); put_u64(ntfile + 24, 0x402000ULL);
    memcpy(ntfile + 40, "/usr/bin/crashdemo", 19);
    p = append_note(img, p, "CORE", NT_FILE, ntfile, 59);

    const uint8_t code[] = { 0x55, 0x48, 0x89, 0xe5, 0x0f, 0x0b, 0x5d, 0xc3 };
    memcpy(img + 2048, code, sizeof(code));

    Elf64_Phdr ph[3];
    memset(ph, 0, sizeof(ph));
    ph[0].p_type = PT_NOTE; ph[0].p_offset = notes_off; ph[0].p_filesz = p - notes_off;
    ph[1].p_type = PT_LOAD; ph[1].p_flags = PF_R | PF_X;
    ph[1].p_offset = 2048; ph[1].p_vaddr = 0x401000ULL; ph[1].p_filesz = 256; ph[1].p_memsz = 256;
    ph[2].p_type = PT_LOAD; ph[2].p_flags = PF_R | PF_W;
    ph[2].p_offset = 4096; ph[2].p_vaddr = 0x7fffffffe000ULL; ph[2].p_filesz = 256; ph[2].p_memsz = 256;
    memcpy(img + sizeof(Elf64_Ehdr), ph, sizeof(ph));

    FILE *f = fopen(path, "wb");
    if (!f || fwrite(img, 1, sizeof(img), f) != sizeof(img) || fclose(f) != 0) exit(2);
}

/* ---- Tests ---------------------------------------------------------- */

static void test_agree_at_scale(int w, int h, unsigned scale) {
    make_elf64_fixture("sample.elf");
    open_both("sample.elf", w, h, scale);
    agree("opening");

    BOTH("Down Down PageDown PageUp Up Home End");
    BOTH("2 Right Right Down Down e PageDown PageUp Ctrl+c");
    BOTH_PROMPT("Ctrl+f 'TamDumpMarker' Enter");
    agree("find");
    BOTH("n N");
    BOTH_PROMPT("j '0x400' Enter");
    agree("goto");
    BOTH("3 Down M R Ctrl+c");
    BOTH("4 Down Enter Backspace Right Down Enter Backspace Right Right Right Right Left");
    BOTH("Tab Shift+Tab s");

    /* Reload on disk change */
    FILE *f = fopen("sample.elf", "r+b");
    if (!f) exit(2);
    if (fseek(f, 0x500, SEEK_SET) != 0 || fwrite("UpdatedMarker", 1, 13, f) != 13 ||
        fclose(f) != 0) exit(2);
    BOTH("Ctrl+u");
    BOTH("q");
    close_both();
}

static void click(double x, double y) {
    atom__test_pointer(win.win, x, y);
    atom__test_button(win.win, true);
    atom__test_button(win.win, false);
    settle();
}

static void click_on(atom_widget *widget) {
    struct atom_rect r = atom_geometry(widget);
    CHECK(r.w > 0 && r.h > 0);
    click(r.x + r.w / 2.0, r.y + r.h / 2.0);
}

static void test_window_controls(void) {
    make_elf64_fixture("controls.elf");
    open_window("controls.elf", 860, 620, 120);

    CHECK(win.header != NULL && atom_win_header_close_get(win.header) != NULL);
    CHECK(!atom_visible_get(win.subtabs));
    CHECK(!atom_visible_get(win.inspector));
    CHECK(strstr(win.hints, "Commands") != NULL && strstr(win.hints, "Quit") != NULL);

    /* Tab buttons */
    click_on(win.tab_btns[1]);
    CHECK(win.s.view == TD_VIEW_HEX && atom_visible_get(win.inspector));
    CHECK(!atom_visible_get(win.subtabs));
    int crow = -1, ccol = -1;
    CHECK(atom_grid_cursor_get(win.grid, &crow, &ccol));

    /* LE/BE inspector button */
    CHECK(!win.s.big_endian);
    click_on(win.endian_btn);
    CHECK(win.s.big_endian);

    /* Structure tab + 6 subtab buttons */
    click_on(win.tab_btns[3]);
    CHECK(win.s.view == TD_VIEW_STRUCT && atom_visible_get(win.subtabs));
    CHECK(!atom_visible_get(win.inspector));
    for (size_t i = 0; i < TD_SUB_COUNT; i++) {
        click_on(win.sub_btns[i]);
        CHECK(win.s.subtab == (td_subtab_t)i);
    }
    click_on(win.sub_btns[0]);

    /* Mouse wheel on grid */
    for (int i = 0; i < 3; i++) atom__test_axis(win.win, 0, 0, 120);
    settle();

    /* Find bar open/cancel */
    ONLY("Ctrl+f 'ELF'");
    CHECK(atom_find_bar_is_open(win.bar));
    ONLY("Escape");
    CHECK(!atom_find_bar_is_open(win.bar));

    /* Guide opens on g and closes on Escape without quitting */
    ONLY("g Escape");
    CHECK(!win.over);

    /* Commands menu opens on Ctrl+E and closes on Escape */
    ONLY("Ctrl+e Escape");
    CHECK(!win.over);

    /* Close X closes cleanly */
    atom_emit(win.win, ATOM_CLOSE);
    settle();
    CHECK(win.over);
    close_window();

    /* No-file startup asks for a file, keeps bar open on missing path, loads valid */
    open_window(NULL, 860, 620, 120);
    CHECK(win.s.no_file && atom_find_bar_is_open(win.bar));
    ONLY("'missing-file.bin' Enter");
    CHECK(win.s.no_file && win.s.status_err && atom_find_bar_is_open(win.bar));
    ONLY("Escape Ctrl+o 'controls.elf' Enter");
    CHECK(!win.s.no_file && !atom_find_bar_is_open(win.bar));
    CHECK(win.s.view == TD_VIEW_OVERVIEW);
    close_window();
}

static void test_edge_files(void) {
    /* 1. Empty 0-byte file */
    FILE *ef = fopen("empty.bin", "wb");
    if (!ef || fclose(ef) != 0) exit(2);
    open_both("empty.bin", 720, 520, 120);
    agree("empty open");
    BOTH("Down Right 1 2 3 4 Enter Backspace Ctrl+f 'x' Enter q");
    close_both();

    /* 2. Damaged/truncated ELF */
    uint8_t bad[32];
    memset(bad, 0, sizeof(bad));
    bad[0] = 0x7f; bad[1] = 'E'; bad[2] = 'L'; bad[3] = 'F';
    bad[4] = ELFCLASS64; bad[5] = ELFDATA2LSB; bad[6] = EV_CURRENT;
    FILE *bf = fopen("bad.elf", "wb");
    if (!bf || fwrite(bad, 1, sizeof(bad), bf) != sizeof(bad) || fclose(bf) != 0) exit(2);
    open_both("bad.elf", 720, 520, 120);
    agree("bad elf open");
    CHECK(win.s.view == TD_VIEW_HEX);
    BOTH("1 3 4 Right Enter 2 Right Ctrl+u q");
    close_both();

    /* 3. Large sparse file (256 MiB) */
    int fd = open("large.bin", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || ftruncate(fd, (off_t)(256ULL * 1024ULL * 1024ULL)) != 0 ||
        pwrite(fd, "TAIL", 4, (off_t)(256ULL * 1024ULL * 1024ULL - 16)) != 4 ||
        close(fd) != 0) {
        exit(2);
    }
    open_both("large.bin", 800, 560, 120);
    agree("large open");
    BOTH("End Home PageDown 1 Down q");
    close_both();

    /* 4. Core dump (ET_CORE) */
    make_core_fixture("demo.core");
    open_both("demo.core", 860, 620, 120);
    agree("core open");
    BOTH("Down 3 Down 4");
    /* Mappings subtab follow jumps to mapped code offset */
    BOTH("Right Right Right Enter Backspace 2 q");
    close_both();
}

int main(void) {
    private_home();
    tam_locale_init();
    if (chdir(getenv("HOME")) != 0 || atom_init() != 0) return 2;
    test_agree_at_scale(720, 520, 120);
    test_agree_at_scale(1040, 720, 180);
    test_window_controls();
    test_edge_files();
    atom_shutdown();
    printf("test_window: %d checks, %d failed\n", checks, failed);
    return failed > 0 ? 1 : 0;
}
