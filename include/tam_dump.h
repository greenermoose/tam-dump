#ifndef TAM_DUMP_H
#define TAM_DUMP_H

#include <tam_ui.h>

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

/* Disassembly target architecture; AUTO follows the ELF machine (x86_64
 * for raw blobs) and is what td_opts_default leaves via memset to 0. */
typedef enum {
    TD_ARCH_AUTO = 0,
    TD_ARCH_X86_64,
    TD_ARCH_AARCH64
} td_arch_t;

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

    /* Analysis modes (PH05) */
    bool             diff_mode;
    const char      *diff_path_b;
    bool             want_entropy;
    size_t           entropy_block;

    /* ELF / Disasm / Core flags (wired in PH02-PH03) */
    bool             want_elf_hdr;
    bool             want_phdrs;
    bool             want_shdrs;
    bool             want_syms;
    bool             want_lines;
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
    td_arch_t        arch;
    bool             show_raw_insn;
    bool             visualize_jumps;

    /* TUI / Window control */
    bool             force_tui;
    bool             no_tui;
    tam_ui_t         ui_ask;
} td_opts_t;

void td_opts_default(td_opts_t *o);

/* -------------------------------------------------------------------------
 * Hex / xxd / hexdump / strings API (src/hex.c)
 * ------------------------------------------------------------------------- */
int td_hex_dump(const td_buf_t *b, const td_opts_t *o, const td_theme_t *t, FILE *out);
int td_hex_reverse(const td_buf_t *b, bool plain, FILE *out);
int td_strings_dump(const td_buf_t *b, size_t min_len, const td_theme_t *t, FILE *out);
const char *td_byte_color(uint8_t byte, const td_theme_t *t);

/* -------------------------------------------------------------------------
 * Side-by-side binary comparison (src/diff.c)
 * ------------------------------------------------------------------------- */
typedef struct {
    size_t compared;
    size_t diffs;
    bool   has_first;
    size_t first_off;
} td_diff_stats_t;

#define TD_DIFF_DEFAULT_COLS 8
#define TD_DIFF_CHANGE_LIST_MAX 32

/* Compare up to max_compare bytes (SIZE_MAX for all). A missing byte on
 * either side counts as a difference. */
void td_diff_analyze(const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen,
                     size_t max_compare, td_diff_stats_t *out);

int td_diff_dump(const td_buf_t *a, const td_buf_t *b, const td_opts_t *o,
                 const td_theme_t *t, FILE *out);

/* -------------------------------------------------------------------------
 * Shannon entropy analysis (src/entropy.c)
 * ------------------------------------------------------------------------- */
#define TD_ENTROPY_DEFAULT_BLOCK 256
#define TD_ENTROPY_BAR_CELLS 32

double td_entropy_bits(const uint8_t *p, size_t n);

int td_entropy_dump(const td_buf_t *b, const td_opts_t *o,
                    const td_theme_t *t, FILE *out);

/* Build a sparkline of at most `cells` characters. Each cell shows the
 * highest block entropy it covers, so hot regions survive downsampling.
 * Returns 0 on success; writes an empty string for empty input. */
int td_entropy_sparkline(const td_buf_t *b, size_t block, size_t cells,
                         bool unicode, char *out, size_t out_size,
                         double *min_out, double *avg_out, double *max_out);

/* -------------------------------------------------------------------------
 * Self-contained ELF32/ELF64 parser (src/elf.c)
 * ------------------------------------------------------------------------- */
typedef struct {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
} td_phdr_t;

typedef struct {
    char     name[64];
    uint32_t type;
    uint64_t flags;
    uint64_t addr;
    uint64_t offset;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t addralign;
    uint64_t entsize;
} td_shdr_t;

typedef struct {
    char     name[128];
    uint64_t value;
    uint64_t size;
    uint8_t  info;
    uint8_t  other;
    uint16_t shndx;
    bool     is_dynamic;
} td_sym_t;

typedef struct {
    int64_t  tag;
    uint64_t val;
    char     str[128];
} td_dyn_t;

typedef struct {
    char     name[32];
    uint32_t type;
    size_t   desc_off;
    size_t   desc_len;
} td_note_t;

typedef struct {
    bool       valid;
    bool       is_64;
    bool       big_endian;
    uint8_t    osabi;
    uint16_t   e_type;
    uint16_t   e_machine;
    uint32_t   e_version;
    uint64_t   e_entry;
    uint64_t   e_phoff;
    uint64_t   e_shoff;
    uint32_t   e_flags;
    uint16_t   e_phnum;
    uint16_t   e_shnum;
    uint16_t   e_shstrndx;

    bool       has_pie;
    bool       has_nx;
    bool       has_relro;
    bool       has_full_relro;
    bool       has_build_id;
    uint8_t    build_id[64];
    size_t     build_id_len;
    char       interp[256];

    td_phdr_t *phdrs;
    size_t     phdr_count;
    td_shdr_t *shdrs;
    size_t     shdr_count;
    td_sym_t  *syms;
    size_t     sym_count;
    td_dyn_t  *dyns;
    size_t     dyn_count;
    td_note_t *notes;
    size_t     note_count;
} td_elf_t;

bool td_is_elf(const td_buf_t *b);
bool td_elf_parse(const td_buf_t *b, td_elf_t *e);
void td_elf_free(td_elf_t *e);

const char *td_elf_type_name(uint16_t t);
const char *td_elf_machine_name(uint16_t m);
const char *td_elf_pt_name(uint32_t p);
const char *td_elf_sht_name(uint32_t s);

bool td_elf_vaddr_to_offset(const td_elf_t *e, uint64_t vaddr, size_t *off_out);
bool td_elf_offset_to_vaddr(const td_elf_t *e, size_t off, uint64_t *vaddr_out,
                            const char **sec_name_out);
bool td_elf_find_symbol(const td_elf_t *e, uint64_t addr,
                        const char **name_out, uint64_t *delta_out);
const td_shdr_t *td_elf_find_section(const td_elf_t *e, const char *name);
const td_sym_t  *td_elf_find_symbol_by_name(const td_elf_t *e, const char *name);

void td_elf_print_header(const td_elf_t *e, const td_theme_t *t, FILE *out);
void td_elf_print_phdrs(const td_elf_t *e, const td_theme_t *t, FILE *out);
void td_elf_print_shdrs(const td_elf_t *e, const td_theme_t *t, FILE *out);
void td_elf_print_syms(const td_elf_t *e, const td_theme_t *t, FILE *out);
void td_elf_print_dynamic(const td_elf_t *e, const td_theme_t *t, FILE *out);
void td_elf_print_notes(const td_buf_t *b, const td_elf_t *e, const td_theme_t *t, FILE *out);

/* -------------------------------------------------------------------------
 * Self-contained DWARF .debug_line decoder (src/dwarf.c)
 * ------------------------------------------------------------------------- */
typedef struct {
    uint64_t addr;
    uint64_t end_addr;   /* first address past this row's sequence */
    bool     has_end;
    uint32_t line;
    uint32_t column;
    char     file[256];  /* directory joined to the file name */
} td_dwarf_row_t;

typedef struct {
    td_dwarf_row_t *rows;
    size_t          row_count;
} td_dwarf_t;

/* Decode the .debug_line section named in e. Returns false when the
 * ELF has no such section (or it does not fit in the buffer). */
bool td_dwarf_parse(const td_buf_t *b, const td_elf_t *e, td_dwarf_t *out);
/* Decode raw .debug_line bytes; strtab/line_strtab back DW_FORM_strp
 * and DW_FORM_line_strp in DWARF v5 headers (NULL when absent). */
bool td_dwarf_parse_line(const uint8_t *data, size_t len, bool big_endian,
                         const uint8_t *strtab, size_t strtab_len,
                         const uint8_t *line_strtab, size_t line_strtab_len,
                         td_dwarf_t *out);
void td_dwarf_free(td_dwarf_t *d);
bool td_dwarf_lookup(const td_dwarf_t *d, uint64_t addr,
                     const td_dwarf_row_t **row_out);
int  td_dwarf_dump(const td_buf_t *b, const td_elf_t *e,
                   const td_theme_t *t, FILE *out);

/* -------------------------------------------------------------------------
 * Self-contained x86_64 disassembler & jump visualizer (src/disasm.c)
 * ------------------------------------------------------------------------- */
typedef struct {
    uint64_t addr;
    size_t   file_off;
    uint8_t  len;
    uint8_t  bytes[15];
    char     mnemonic[24];
    char     operands[144];
    bool     is_branch;
    bool     is_call;
    bool     has_target;
    uint64_t target_addr;
} td_insn_t;

size_t td_disasm_x86_64_one(const uint8_t *code, size_t max_len, uint64_t addr,
                            td_asm_syntax_t syntax, td_insn_t *out);

/* AArch64: fixed 4-byte instructions; always returns 4 (unknown words
 * come back as .inst), 1 for a trailing partial word (.byte), 0 only
 * when max_len is 0. */
size_t td_disasm_aarch64_one(const uint8_t *code, size_t max_len, uint64_t addr,
                             bool big_endian, td_insn_t *out);

int td_disasm_range(const td_buf_t *b, const td_elf_t *e,
                    size_t file_off, size_t len, uint64_t base_addr,
                    const td_opts_t *o, const td_theme_t *t,
                    uint64_t highlight_addr, bool has_highlight, FILE *out);

int td_disasm_elf(const td_buf_t *b, const td_elf_t *e,
                  const td_opts_t *o, const td_theme_t *t, FILE *out);

/* -------------------------------------------------------------------------
 * Self-contained Linux ET_CORE analyzer (src/core.c)
 * ------------------------------------------------------------------------- */
typedef struct {
    uint64_t r15, r14, r13, r12, rbp, rbx, r11, r10;
    uint64_t r9, r8, rax, rcx, rdx, rsi, rdi, orig_rax;
    uint64_t rip, cs, eflags, rsp, ss;
    uint64_t fs_base, gs_base, ds, es, fs, gs;
} td_x86_64_regs_t;

typedef struct {
    int32_t          lwp;
    int16_t          cursig;
    bool             has_regs;
    td_x86_64_regs_t regs;
} td_core_thread_t;

typedef struct {
    uint64_t start;
    uint64_t end;
    uint64_t file_ofs;
    char     path[256];
} td_core_mapping_t;

typedef struct {
    uint64_t type;
    uint64_t val;
} td_core_auxv_t;

typedef struct {
    uint64_t ip;
    uint64_t sp;
    uint64_t bp;
    char     module[128];
} td_core_frame_t;

typedef struct {
    bool               valid;
    bool               has_prpsinfo;
    char               state;
    int32_t            pid;
    int32_t            ppid;
    uint32_t           uid;
    uint32_t           gid;
    char               fname[32];
    char               psargs[96];

    bool               has_siginfo;
    int32_t            signo;
    int32_t            sigerrno;
    int32_t            sigcode;
    uint64_t           fault_addr;

    td_core_thread_t  *threads;
    size_t             thread_count;
    td_core_mapping_t *mappings;
    size_t             mapping_count;
    td_core_auxv_t    *auxv;
    size_t             auxv_count;
    td_core_frame_t    frames[32];
    size_t             frame_count;
} td_core_t;

bool td_core_parse(const td_buf_t *b, const td_elf_t *e, td_core_t *c);
void td_core_free(td_core_t *c);
const char *td_signal_name(int signo);
const char *td_core_find_mapping(const td_core_t *c, uint64_t vaddr, uint64_t *offset_in_map);
void td_core_print_summary(const td_buf_t *b, const td_elf_t *e, const td_core_t *c,
                           const td_opts_t *o, const td_theme_t *t, FILE *out);

/* -------------------------------------------------------------------------
 * Interactive read-only TUI via libtam-tui (src/tui.c, src/binds.c)
 * ------------------------------------------------------------------------- */
struct tam_tui_actions;
#define TD_TUI_VIEW "default"

struct tam_tui_actions *td_actions_new(bool user, char *err, size_t cap);
int td_binds_print(FILE *out);

int td_tui_run(td_buf_t *b, td_elf_t *e, td_core_t *c, td_opts_t *o);

#define TD_WINDOW_NONE (-2)
int td_window_run(td_buf_t *b, td_elf_t *e, td_core_t *c, td_opts_t *o,
                  bool have_file, char *why, size_t why_cap);

#endif
