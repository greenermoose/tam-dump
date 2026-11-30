#ifndef TAM_DUMP_H
#define TAM_DUMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* -------------------------------------------------------------------------
 * Binary input buffer (mmap for regular files, heap buffer for stdin/pipes)
 * ------------------------------------------------------------------------- */
typedef struct {
    const uint8_t *data;
    size_t         len;
    bool           is_mmap;
    bool           is_stdin;
    char          *path;
} td_buf_t;

int  td_buf_open(td_buf_t *b, const char *path);
int  td_buf_from_mem(td_buf_t *b, const uint8_t *data, size_t len, const char *name);
void td_buf_close(td_buf_t *b);

/* Bounds-checked integer readers */
bool td_read_u8(const td_buf_t *b, size_t off, uint8_t *out);
bool td_read_u16(const td_buf_t *b, size_t off, bool big_endian, uint16_t *out);
bool td_read_u32(const td_buf_t *b, size_t off, bool big_endian, uint32_t *out);
bool td_read_u64(const td_buf_t *b, size_t off, bool big_endian, uint64_t *out);

/* Parse offset/length with 0x hex or K/M/G suffixes */
bool td_parse_size(const char *s, uint64_t *out);

/* -------------------------------------------------------------------------
 * Terminal theme, color, and border modes
 * ------------------------------------------------------------------------- */
typedef enum {
    TD_COLOR_AUTO = 0,
    TD_COLOR_ALWAYS,
    TD_COLOR_NEVER
} td_color_mode_t;

typedef enum {
    TD_BORDER_AUTO = 0,
    TD_BORDER_UNICODE,
    TD_BORDER_ASCII,
    TD_BORDER_NONE
} td_border_mode_t;

typedef struct {
    bool use_color;
    bool linux_vt;
    bool unicode_borders;
    bool show_borders;

    const char *c_reset;
    const char *c_dim;
    const char *c_bold;
    const char *c_offset;
    const char *c_null;
    const char *c_ascii;
    const char *c_space;
    const char *c_ctrl;
    const char *c_high;
    const char *c_border;
    const char *c_sym;
    const char *c_addr;
    const char *c_mnem;
    const char *c_reg;
    const char *c_err;
    const char *c_warn;
} td_theme_t;

void td_theme_init(td_theme_t *t, td_color_mode_t cm, td_border_mode_t bm, bool is_tty);

/* -------------------------------------------------------------------------
 * CLI options
 * ------------------------------------------------------------------------- */
typedef enum {
    TD_HEX_CANONICAL = 0,
    TD_HEX_BITS,
    TD_HEX_PLAIN,
    TD_HEX_C_INCLUDE
} td_hex_style_t;

typedef enum {
    TD_SYNTAX_INTEL = 0,
    TD_SYNTAX_ATT
} td_asm_syntax_t;

typedef struct {
    const char      *path;
    td_color_mode_t  color_mode;
    td_border_mode_t border_mode;

    /* Hex / xxd / hexdump options */
    td_hex_style_t   hex_style;
    bool             reverse;
    bool             squeeze;
    bool             uppercase;
    size_t           cols;        /* bytes per line (default 16, or 6 for -b) */
    bool             cols_set;
    size_t           group;       /* bytes per group (default 1 in -C, 2 in xxd) */
    uint64_t         skip;
    uint64_t         length;
    bool             has_length;
    uint64_t         display_offset;

    /* Strings mode */
    bool             want_strings;
    size_t           strings_min;

    /* ELF / Disasm / Core flags (wired in PH02-PH03) */
    bool             want_elf_hdr;
    bool             want_phdrs;
    bool             want_shdrs;
    bool             want_syms;
    bool             want_notes;
    bool             want_dynamic;
    bool             want_relocs;
    bool             want_core;
    bool             want_disasm;
    bool             want_disasm_all;
    const char      *section_filter;
    const char      *sym_filter;
    const char      *hex_section;
    td_asm_syntax_t  asm_syntax;
    bool             show_raw_insn;
    bool             visualize_jumps;

    /* TUI control */
    bool             force_tui;
    bool             no_tui;
} td_opts_t;

void td_opts_default(td_opts_t *o);

/* -------------------------------------------------------------------------
 * Hex / xxd / hexdump / strings API (src/hex.c)
 * ------------------------------------------------------------------------- */
int td_hex_dump(const td_buf_t *b, const td_opts_t *o, const td_theme_t *t, FILE *out);
int td_hex_reverse(const td_buf_t *b, bool plain, FILE *out);
int td_strings_dump(const td_buf_t *b, size_t min_len, const td_theme_t *t, FILE *out);
const char *td_byte_color(uint8_t byte, const td_theme_t *t);

#endif
