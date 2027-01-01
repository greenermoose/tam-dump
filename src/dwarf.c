/* Self-contained DWARF .debug_line decoder (DWARF v2-v5, 32-bit format).
 *
 * Decodes every compilation unit's line program in .debug_line into
 * address rows (address, directory/file name, line, column) so the
 * disassembler can annotate instructions with file:line. All reads are
 * bounds-checked against the section; a truncated or unknown unit stops
 * that unit and keeps the rows decoded so far. DWARF64 units and
 * compressed (.zdebug_line) sections are skipped, not decoded.
 */
#include "tam_dump.h"

#include <stdlib.h>
#include <string.h>

#define TD_DWARF_MAX_ROWS  1000000u
#define TD_DWARF_MAX_FILES 10000u
#define TD_DWARF_MAX_DIRS  10000u

/* DWARF form codes used in v5 line headers (DWARF 5, Table 7.6). */
enum {
    TD_FORM_addr = 0x01,
    TD_FORM_block2 = 0x03,
    TD_FORM_block4 = 0x04,
    TD_FORM_data2 = 0x05,
    TD_FORM_data4 = 0x06,
    TD_FORM_data8 = 0x07,
    TD_FORM_string = 0x08,
    TD_FORM_block = 0x09,
    TD_FORM_block1 = 0x0a,
    TD_FORM_data1 = 0x0b,
    TD_FORM_flag = 0x0c,
    TD_FORM_sdata = 0x0d,
    TD_FORM_strp = 0x0e,
    TD_FORM_udata = 0x0f,
    TD_FORM_ref_addr = 0x10,
    TD_FORM_ref1 = 0x11,
    TD_FORM_ref2 = 0x12,
    TD_FORM_ref4 = 0x13,
    TD_FORM_ref8 = 0x14,
    TD_FORM_ref_udata = 0x15,
    TD_FORM_indirect = 0x16,
    TD_FORM_sec_offset = 0x17,
    TD_FORM_exprloc = 0x18,
    TD_FORM_flag_present = 0x19,
    TD_FORM_strx = 0x1a,
    TD_FORM_addrx = 0x1b,
    TD_FORM_ref_sup4 = 0x1c,
    TD_FORM_strp_sup = 0x1d,
    TD_FORM_data16 = 0x1e,
    TD_FORM_line_strp = 0x1f,
    TD_FORM_ref_sig8 = 0x20,
    TD_FORM_implicit_const = 0x21,
    TD_FORM_loclistx = 0x22,
    TD_FORM_rnglistx = 0x23,
    TD_FORM_ref_sup8 = 0x24,
    TD_FORM_strx1 = 0x25,
    TD_FORM_strx2 = 0x26,
    TD_FORM_strx3 = 0x27,
    TD_FORM_strx4 = 0x28,
    TD_FORM_addrx1 = 0x29,
    TD_FORM_addrx2 = 0x2a,
    TD_FORM_addrx3 = 0x2b,
    TD_FORM_addrx4 = 0x2c
};

/* DW_LNCT content types in v5 line headers. */
enum { TD_LNCT_path = 0x1, TD_LNCT_directory_index = 0x2 };

typedef struct {
    const uint8_t *p;
    const uint8_t *end;
    bool           big_endian;
} td_cur_t;

static bool cur_bytes(td_cur_t *c, size_t n, const uint8_t **out) {
    if ((size_t)(c->end - c->p) < n) return false;
    if (out) *out = c->p;
    c->p += n;
    return true;
}

static bool cur_u8(td_cur_t *c, uint8_t *out) {
    return cur_bytes(c, 1, NULL) ? (*out = c->p[-1], true) : false;
}

static bool cur_u16(td_cur_t *c, uint16_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, 2, &p)) return false;
    *out = c->big_endian ? (uint16_t)((p[0] << 8) | p[1])
                         : (uint16_t)(p[0] | (p[1] << 8));
    return true;
}

static bool cur_u32(td_cur_t *c, uint32_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, 4, &p)) return false;
    if (c->big_endian) {
        *out = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    } else {
        *out = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }
    return true;
}

static bool cur_u64(td_cur_t *c, uint64_t *out) {
    const uint8_t *p = NULL;
    if (!cur_bytes(c, 8, &p)) return false;
    *out = 0;
    if (c->big_endian) {
        for (int i = 0; i < 8; i++) *out = (*out << 8) | p[i];
    } else {
        for (int i = 7; i >= 0; i--) *out = (*out << 8) | p[i];
    }
    return true;
}

static bool cur_uleb(td_cur_t *c, uint64_t *out) {
    uint64_t v = 0;
    for (int shift = 0; shift < 64; shift += 7) {
        uint8_t byte = 0;
        if (!cur_u8(c, &byte)) return false;
        if (shift == 63 && (byte & 0x7e)) return false;
        v |= (uint64_t)(byte & 0x7f) << shift;
        if (!(byte & 0x80)) { *out = v; return true; }
    }
    return false;
}

static bool cur_sleb(td_cur_t *c, int64_t *out) {
    uint64_t v = 0;
    int shift = 0;
    for (;;) {
        uint8_t byte = 0;
        if (!cur_u8(c, &byte)) return false;
        if (shift < 64) v |= (uint64_t)(byte & 0x7f) << shift;
        shift += 7;
        if (!(byte & 0x80)) {
            if (shift < 64 && (byte & 0x40)) v |= ~0ULL << shift;
            *out = (int64_t)v;
            return true;
        }
        if (shift >= 70) return false;
    }
}

static bool cur_addr(td_cur_t *c, unsigned addr_size, uint64_t *out) {
    if (addr_size == 4) {
        uint32_t v32 = 0;
        if (!cur_u32(c, &v32)) return false;
        *out = v32;
        return true;
    }
    if (addr_size == 8) return cur_u64(c, out);
    return false;
}

/* Copy a printable copy of a raw string, '?' for non-printables. */
static void copy_str(char *dst, size_t cap, const char *src) {
    size_t i = 0;
    if (!cap) return;
    while (src && src[i] && i + 1 < cap) {
        uint8_t ch = (uint8_t)src[i];
        dst[i] = (ch >= 0x20 && ch <= 0x7e) ? (char)ch : '?';
        i++;
    }
    dst[i] = '\0';
}

static bool cur_cstr(td_cur_t *c, char *dst, size_t cap) {
    const uint8_t *start = c->p;
    while (c->p < c->end && *c->p != '\0') c->p++;
    if (c->p >= c->end) return false;
    size_t n = (size_t)(c->p - start);
    c->p++;   /* the terminator */
    if (dst && cap) {
        size_t m = n < cap - 1 ? n : cap - 1;
        for (size_t i = 0; i < m; i++) {
            uint8_t ch = start[i];
            dst[i] = (ch >= 0x20 && ch <= 0x7e) ? (char)ch : '?';
        }
        dst[m] = '\0';
    }
    return true;
}

typedef struct {
    char     name[256];
    uint64_t dir_index;
} td_dwarf_file_t;

typedef struct {
    td_dwarf_t      *out;
    size_t           rows_cap;
    char (*dirs)[256];
    size_t           dir_count, dir_cap;
    td_dwarf_file_t *files;
    size_t           file_count, file_cap;
    const uint8_t   *strtab;
    size_t           strtab_len;
    const uint8_t   *line_strtab;
    size_t           line_strtab_len;
    unsigned         addr_size_unit;   /* for v2-v4 headers */
} td_dwarf_ctx_t;

static bool ctx_add_dir(td_dwarf_ctx_t *x, const char *name) {
    if (x->dir_count >= TD_DWARF_MAX_DIRS) return false;
    if (x->dir_count == x->dir_cap) {
        size_t nc = x->dir_cap ? x->dir_cap * 2 : 16;
        char (*nd)[256] = realloc(x->dirs, nc * sizeof(*nd));
        if (!nd) return false;
        x->dirs = nd;
        x->dir_cap = nc;
    }
    copy_str(x->dirs[x->dir_count++], 256, name);
    return true;
}

static bool ctx_add_file(td_dwarf_ctx_t *x, const char *name, uint64_t dir_index) {
    if (x->file_count >= TD_DWARF_MAX_FILES) return false;
    if (x->file_count == x->file_cap) {
        size_t nc = x->file_cap ? x->file_cap * 2 : 16;
        td_dwarf_file_t *nf = realloc(x->files, nc * sizeof(*nf));
        if (!nf) return false;
        x->files = nf;
        x->file_cap = nc;
    }
    td_dwarf_file_t *f = &x->files[x->file_count++];
    copy_str(f->name, sizeof(f->name), name);
    f->dir_index = dir_index;
    return true;
}

static void join_path(char *dst, size_t cap, const char *dir, const char *name) {
    if (!cap) return;
    dst[0] = '\0';
    if (!name || !name[0]) return;
    if (name[0] == '/' || !dir || !dir[0] || strcmp(dir, ".") == 0) {
        copy_str(dst, cap, name);
        return;
    }
    copy_str(dst, cap, dir);
    size_t len = strlen(dst);
    if (len + 1 < cap) {
        dst[len++] = '/';
        dst[len] = '\0';
        copy_str(dst + len, cap - len, name);
    }
}

/* Read one v5 header value by form, keeping strings and numbers. */
static bool read_form(td_dwarf_ctx_t *x, td_cur_t *c, uint64_t form,
                      unsigned addr_size, char *str, size_t str_cap,
                      uint64_t *num) {
    uint16_t v16 = 0;
    uint32_t v32 = 0;
    uint64_t v64 = 0;
    uint8_t v8 = 0;
    const uint8_t *blk = NULL;
    if (str && str_cap) str[0] = '\0';
    if (num) *num = 0;
    switch (form) {
    case TD_FORM_addr:
        return cur_addr(c, addr_size, num ? num : &v64);
    case TD_FORM_data1:
    case TD_FORM_flag:
        if (!cur_u8(c, &v8)) return false;
        if (num) *num = v8;
        return true;
    case TD_FORM_data2:
        if (!cur_u16(c, &v16)) return false;
        if (num) *num = v16;
        return true;
    case TD_FORM_data4:
    case TD_FORM_sec_offset:
    case TD_FORM_ref4:
    case TD_FORM_ref_sup4:
        if (!cur_u32(c, &v32)) return false;
        if (num) *num = v32;
        return true;
    case TD_FORM_data8:
    case TD_FORM_ref8:
    case TD_FORM_ref_sup8:
    case TD_FORM_ref_sig8:
        if (!cur_u64(c, &v64)) return false;
        if (num) *num = v64;
        return true;
    case TD_FORM_string:
        return cur_cstr(c, str, str_cap);
    case TD_FORM_strp:
    case TD_FORM_line_strp: {
        if (!cur_u32(c, &v32)) return false;
        const uint8_t *tab = form == TD_FORM_strp ? x->strtab : x->line_strtab;
        size_t tablen = form == TD_FORM_strp ? x->strtab_len : x->line_strtab_len;
        if (str && str_cap && tab && v32 < tablen) {
            copy_str(str, str_cap, (const char *)tab + v32);
        }
        return true;
    }
    case TD_FORM_udata:
    case TD_FORM_ref_udata:
    case TD_FORM_strx:
    case TD_FORM_addrx:
    case TD_FORM_loclistx:
    case TD_FORM_rnglistx:
        return cur_uleb(c, num ? num : &v64);
    case TD_FORM_sdata: {
        int64_t sv = 0;
        if (!cur_sleb(c, &sv)) return false;
        if (num) *num = (uint64_t)sv;
        return true;
    }
    case TD_FORM_flag_present:
    case TD_FORM_implicit_const:
        return true;
    case TD_FORM_strx1:
    case TD_FORM_addrx1:
    case TD_FORM_ref1:
        if (!cur_u8(c, &v8)) return false;
        if (num) *num = v8;
        return true;
    case TD_FORM_strx2:
    case TD_FORM_addrx2:
    case TD_FORM_ref2:
        if (!cur_u16(c, &v16)) return false;
        if (num) *num = v16;
        return true;
    case TD_FORM_strx3:
    case TD_FORM_addrx3:
        if ((size_t)(c->end - c->p) < 3) return false;
        if (num) {
            *num = c->big_endian
                ? ((uint64_t)c->p[0] << 16) | ((uint64_t)c->p[1] << 8) | c->p[2]
                : (uint64_t)c->p[0] | ((uint64_t)c->p[1] << 8) | ((uint64_t)c->p[2] << 16);
        }
        c->p += 3;
        return true;
    case TD_FORM_strx4:
    case TD_FORM_addrx4:
        if (!cur_u32(c, &v32)) return false;
        if (num) *num = v32;
        return true;
    case TD_FORM_data16:
        return cur_bytes(c, 16, NULL);
    case TD_FORM_block1:
        if (!cur_u8(c, &v8) || !cur_bytes(c, v8, &blk)) return false;
        (void)blk;
        return true;
    case TD_FORM_block2:
        if (!cur_u16(c, &v16) || !cur_bytes(c, v16, &blk)) return false;
        (void)blk;
        return true;
    case TD_FORM_block4:
        if (!cur_u32(c, &v32) || !cur_bytes(c, v32, &blk)) return false;
        (void)blk;
        return true;
    case TD_FORM_block:
    case TD_FORM_exprloc:
        if (!cur_uleb(c, &v64) || v64 > (uint64_t)(c->end - c->p)) return false;
        return cur_bytes(c, (size_t)v64, &blk);
    case TD_FORM_ref_addr:
        return cur_addr(c, addr_size == 8 ? 8 : 4, num ? num : &v64);
    case TD_FORM_indirect: {
        uint64_t inner = 0;
        if (!cur_uleb(c, &inner)) return false;
        return read_form(x, c, inner, addr_size, str, str_cap, num);
    }
    default:
        return false;
    }
}

typedef struct {
    uint8_t  min_inst_len;
    uint8_t  max_ops_per_inst;
    int8_t   line_base;
    uint8_t  line_range;
    uint8_t  opcode_base;
    unsigned addr_size;
    uint16_t version;
} td_line_hdr_t;

/* Read a v5 format list and its entries. is_file selects the table:
 * directories keep LNCT_path; files keep LNCT_path and
 * LNCT_directory_index. Other content types are read and dropped. */
static bool parse_v5_table(td_dwarf_ctx_t *x, td_cur_t *c,
                           const td_line_hdr_t *hdr, bool is_file) {
    uint8_t fmt_count = 0;
    if (!cur_u8(c, &fmt_count)) return false;
    uint64_t types[32];
    uint64_t forms[32];
    if (fmt_count > 32) return false;
    for (int i = 0; i < fmt_count; i++) {
        if (!cur_uleb(c, &types[i]) || !cur_uleb(c, &forms[i])) return false;
        if (forms[i] == TD_FORM_implicit_const) {
            int64_t sv = 0;
            if (!cur_sleb(c, &sv)) return false;
        }
    }
    uint64_t count = 0;
    if (!cur_uleb(c, &count)) return false;
    if (count > TD_DWARF_MAX_FILES) return false;
    for (uint64_t i = 0; i < count; i++) {
        char path[256] = "";
        uint64_t dir_index = 0;
        for (int k = 0; k < fmt_count; k++) {
            char sval[256] = "";
            uint64_t nval = 0;
            if (!read_form(x, c, forms[k], hdr->addr_size,
                           sval, sizeof(sval), &nval)) return false;
            if (types[k] == TD_LNCT_path) copy_str(path, sizeof(path), sval);
            else if (types[k] == TD_LNCT_directory_index) dir_index = nval;
        }
        if (is_file) {
            if (!ctx_add_file(x, path, dir_index)) return false;
        } else {
            if (!ctx_add_dir(x, path)) return false;
        }
    }
    return true;
}

static bool parse_header(td_dwarf_ctx_t *x, td_cur_t *c, td_line_hdr_t *hdr) {
    uint32_t header_length = 0;
    uint8_t default_is_stmt = 0;
    memset(hdr, 0, sizeof(*hdr));
    hdr->max_ops_per_inst = 1;
    if (!cur_u16(c, &hdr->version)) return false;
    if (hdr->version >= 5) {
        uint8_t addr_size = 0, seg_size = 0;
        if (!cur_u8(c, &addr_size) || !cur_u8(c, &seg_size)) return false;
        (void)seg_size;
        hdr->addr_size = addr_size;
        if (!cur_u32(c, &header_length)) return false;
    } else {
        hdr->addr_size = x->addr_size_unit;
        if (!cur_u32(c, &header_length)) return false;
    }
    if (hdr->version < 2 || hdr->version > 5) return false;
    const uint8_t *hdr_end = c->p + header_length;
    if (hdr_end > c->end) return false;
    if (!cur_u8(c, &hdr->min_inst_len)) return false;
    if (hdr->version >= 4) {
        if (!cur_u8(c, &hdr->max_ops_per_inst)) return false;
    }
    if (!cur_u8(c, &default_is_stmt)) return false;
    (void)default_is_stmt;
    uint8_t line_base = 0;
    if (!cur_u8(c, &line_base) || !cur_u8(c, &hdr->line_range) ||
        !cur_u8(c, &hdr->opcode_base)) return false;
    hdr->line_base = (int8_t)line_base;
    if (hdr->opcode_base < 1 || hdr->line_range == 0) return false;
    if (!cur_bytes(c, (size_t)hdr->opcode_base - 1, NULL)) return false;
    if (hdr->version >= 5) {
        if (!parse_v5_table(x, c, hdr, false)) return false;
        if (!parse_v5_table(x, c, hdr, true)) return false;
    } else {
        char name[256];
        do {
            if (!cur_cstr(c, name, sizeof(name))) return false;
            if (name[0] && !ctx_add_dir(x, name)) return false;
        } while (name[0] != '\0');
        for (;;) {
            uint64_t dir_index = 0, mtime = 0, size = 0;
            if (!cur_cstr(c, name, sizeof(name))) return false;
            if (name[0] == '\0') break;
            if (!cur_uleb(c, &dir_index) || !cur_uleb(c, &mtime) ||
                !cur_uleb(c, &size)) return false;
            (void)mtime;
            (void)size;
            if (!ctx_add_file(x, name, dir_index)) return false;
        }
    }
    c->p = hdr_end;
    return true;
}

typedef struct {
    uint64_t addr;
    uint64_t file;
    int64_t  line;
    uint64_t column;
    uint64_t op_index;
    bool     end_sequence;
} td_line_regs_t;

static void regs_reset(td_line_regs_t *r, const td_line_hdr_t *hdr) {
    memset(r, 0, sizeof(*r));
    r->line = 1;
    /* DWARF v5 numbers files from 0; earlier versions from 1. */
    r->file = hdr->version >= 5 ? 0 : 1;
}

static void regs_advance_pc(td_line_regs_t *r, const td_line_hdr_t *hdr,
                            uint64_t advance) {
    if (hdr->max_ops_per_inst <= 1) {
        r->addr += advance * hdr->min_inst_len;
        return;
    }
    uint64_t total = r->op_index + advance;
    r->addr += (uint64_t)hdr->min_inst_len * (total / hdr->max_ops_per_inst);
    r->op_index = total % hdr->max_ops_per_inst;
}

static bool ctx_append_row(td_dwarf_ctx_t *x, const td_line_regs_t *r,
                           const td_line_hdr_t *hdr) {
    td_dwarf_t *out = x->out;
    if (out->row_count >= TD_DWARF_MAX_ROWS) return false;
    if (out->row_count == x->rows_cap) {
        size_t nc = x->rows_cap ? x->rows_cap * 2 : 256;
        td_dwarf_row_t *nr = realloc(out->rows, nc * sizeof(*nr));
        if (!nr) return false;
        out->rows = nr;
        x->rows_cap = nc;
    }
    td_dwarf_row_t *row = &out->rows[out->row_count++];
    memset(row, 0, sizeof(*row));
    row->addr = r->addr;
    row->column = (uint32_t)r->column;
    row->line = r->line > 0 ? (uint32_t)r->line : 0;
    /* File register is 1-based before v5 and 0-based in v5. */
    uint64_t idx = hdr->version >= 5 ? r->file : r->file - 1;
    if (hdr->version >= 5 ? idx < x->file_count
                         : (r->file > 0 && idx < x->file_count)) {
        const td_dwarf_file_t *f = &x->files[idx];
        /* Directory indices are 1-based before v5, 0-based in v5;
         * index 0 before v5 names the compilation directory. */
        uint64_t didx = hdr->version >= 5 ? f->dir_index
                                           : f->dir_index - 1;
        const char *dir = (hdr->version >= 5 || f->dir_index > 0) &&
                          didx < x->dir_count ? x->dirs[didx] : "";
        join_path(row->file, sizeof(row->file), dir, f->name);
    }
    return true;
}

static void ctx_close_sequence(td_dwarf_ctx_t *x, size_t seq_start, uint64_t end) {
    for (size_t i = seq_start; i < x->out->row_count; i++) {
        if (!x->out->rows[i].has_end) {
            x->out->rows[i].has_end = true;
            x->out->rows[i].end_addr = end;
        }
    }
}

static bool run_program(td_dwarf_ctx_t *x, td_cur_t *c,
                        const td_line_hdr_t *hdr, const uint8_t *unit_end) {
    td_line_regs_t r;
    regs_reset(&r, hdr);
    size_t seq_start = x->out->row_count;
    while (c->p < unit_end) {
        uint8_t opcode = 0;
        if (!cur_u8(c, &opcode)) return false;
        if (opcode == 0) {
            uint64_t ext_len = 0, sub = 0;
            if (!cur_uleb(c, &ext_len) || ext_len == 0) return false;
            const uint8_t *ext_start = c->p;
            const uint8_t *ext_end = ext_start + (size_t)ext_len;
            if (ext_end > unit_end) return false;
            if (!cur_uleb(c, &sub)) return false;
            if (sub == 1) {   /* DW_LNE_end_sequence */
                ctx_close_sequence(x, seq_start, r.addr);
                regs_reset(&r, hdr);
                seq_start = x->out->row_count;
            } else if (sub == 2) {   /* DW_LNE_set_address */
                if (!cur_addr(c, hdr->addr_size, &r.addr)) return false;
                r.op_index = 0;
            } else if (sub == 3 && hdr->version < 5) {   /* DW_LNE_define_file */
                char name[256];
                uint64_t dir_index = 0, mtime = 0, size = 0;
                if (!cur_cstr(c, name, sizeof(name)) ||
                    !cur_uleb(c, &dir_index) || !cur_uleb(c, &mtime) ||
                    !cur_uleb(c, &size)) return false;
                (void)mtime;
                (void)size;
                if (!ctx_add_file(x, name, dir_index)) return false;
            } else if (sub == 4) {   /* DW_LNE_set_discriminator */
                uint64_t disc = 0;
                if (!cur_uleb(c, &disc)) return false;
                (void)disc;
            }
            c->p = ext_end;
        } else if (opcode >= hdr->opcode_base) {
            uint64_t adjusted = opcode - hdr->opcode_base;
            uint64_t op_advance = adjusted / hdr->line_range;
            r.line += hdr->line_base + (int64_t)(adjusted % hdr->line_range);
            regs_advance_pc(&r, hdr, op_advance);
            if (!ctx_append_row(x, &r, hdr)) return false;
        } else {
            switch (opcode) {
            case 1:   /* DW_LNS_copy */
                if (!ctx_append_row(x, &r, hdr)) return false;
                break;
            case 2: {   /* DW_LNS_advance_pc */
                uint64_t adv = 0;
                if (!cur_uleb(c, &adv)) return false;
                regs_advance_pc(&r, hdr, adv);
                break;
            }
            case 3: {   /* DW_LNS_advance_line */
                int64_t delta = 0;
                if (!cur_sleb(c, &delta)) return false;
                r.line += delta;
                break;
            }
            case 4:   /* DW_LNS_set_file */
                if (!cur_uleb(c, &r.file)) return false;
                break;
            case 5:   /* DW_LNS_set_column */
                if (!cur_uleb(c, &r.column)) return false;
                break;
            case 6:   /* DW_LNS_negate_stmt */
            case 7:   /* DW_LNS_set_basic_block */
            case 10:  /* DW_LNS_set_prologue_end */
            case 11:  /* DW_LNS_set_epilogue_begin */
                break;
            case 8: {   /* DW_LNS_const_add_pc */
                uint64_t adv = (255u - hdr->opcode_base) / hdr->line_range;
                regs_advance_pc(&r, hdr, adv);
                break;
            }
            case 9: {   /* DW_LNS_fixed_advance_pc */
                uint16_t adv = 0;
                if (!cur_u16(c, &adv)) return false;
                r.addr += adv;
                r.op_index = 0;
                break;
            }
            case 12: {  /* DW_LNS_set_discriminator / set_isa */
                uint64_t v = 0;
                if (!cur_uleb(c, &v)) return false;
                (void)v;
                break;
            }
            default:
                return false;
            }
        }
    }
    return true;
}

static bool td_dwarf_parse_line_ex(const uint8_t *data, size_t len, bool big_endian,
                                   const uint8_t *strtab, size_t strtab_len,
                                   const uint8_t *line_strtab, size_t line_strtab_len,
                                   unsigned addr_size_unit, td_dwarf_t *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!data || len == 0) return false;
    td_dwarf_ctx_t x;
    memset(&x, 0, sizeof(x));
    x.out = out;
    x.strtab = strtab;
    x.strtab_len = strtab_len;
    x.line_strtab = line_strtab;
    x.line_strtab_len = line_strtab_len;
    x.addr_size_unit = addr_size_unit;
    td_cur_t c = { .p = data, .end = data + len, .big_endian = big_endian };
    bool ok = false;
    while (c.p < c.end) {
        const uint8_t *unit_start = c.p;
        uint32_t unit_length = 0;
        if (!cur_u32(&c, &unit_length)) break;
        const uint8_t *unit_end = NULL;
        uint64_t total = 0;
        if (unit_length == 0xffffffffu) {
            uint64_t len64 = 0;
            if (!cur_u64(&c, &len64)) break;
            total = 12 + len64;
            if (total > (uint64_t)(c.end - unit_start)) break;
            unit_end = unit_start + (size_t)total;
            c.p = unit_end;   /* DWARF64 units are skipped whole */
            continue;
        }
        total = 4u + unit_length;
        if (total > (uint64_t)(c.end - unit_start)) break;
        unit_end = unit_start + (size_t)total;
        td_cur_t uc = c;
        uc.end = unit_end;
        x.dir_count = 0;
        x.file_count = 0;
        td_line_hdr_t hdr;
        if (!parse_header(&x, &uc, &hdr)) { c.p = unit_end; continue; }
        if (run_program(&x, &uc, &hdr, unit_end)) ok = true;
        c.p = unit_end;
    }
    free(x.dirs);
    free(x.files);
    return ok && out->row_count > 0;
}

bool td_dwarf_parse_line(const uint8_t *data, size_t len, bool big_endian,
                         const uint8_t *strtab, size_t strtab_len,
                         const uint8_t *line_strtab, size_t line_strtab_len,
                         td_dwarf_t *out) {
    return td_dwarf_parse_line_ex(data, len, big_endian, strtab, strtab_len,
                                  line_strtab, line_strtab_len, 8, out);
}

static const td_shdr_t *section_slice(const td_buf_t *b, const td_elf_t *e,
                                      const char *name, size_t *len_out) {
    const td_shdr_t *s = td_elf_find_section(e, name);
    if (!s || s->type == 8 /* SHT_NOBITS */) return NULL;
    if (s->offset > b->len || s->size > b->len - s->offset) return NULL;
    *len_out = (size_t)s->size;
    return s;
}

bool td_dwarf_parse(const td_buf_t *b, const td_elf_t *e, td_dwarf_t *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!b || !e || !e->valid) return false;
    size_t len = 0;
    const td_shdr_t *sec = section_slice(b, e, ".debug_line", &len);
    if (!sec) return false;
    size_t slen = 0, llen = 0;
    const td_shdr_t *strsec = section_slice(b, e, ".debug_str", &slen);
    const td_shdr_t *lstrsec = section_slice(b, e, ".debug_line_str", &llen);
    bool ok = td_dwarf_parse_line_ex(b->data + sec->offset, len, e->big_endian,
                                     strsec ? b->data + strsec->offset : NULL, slen,
                                     lstrsec ? b->data + lstrsec->offset : NULL, llen,
                                     e->is_64 ? 8 : 4, out);
    if (!ok) {
        /* Keep no partial rows when the section could not be decoded. */
        free(out->rows);
        memset(out, 0, sizeof(*out));
    }
    return ok;
}

void td_dwarf_free(td_dwarf_t *d) {
    if (!d) return;
    free(d->rows);
    memset(d, 0, sizeof(*d));
}

static bool row_covers(const td_dwarf_row_t *row, uint64_t addr) {
    return addr >= row->addr && (!row->has_end || addr < row->end_addr);
}

bool td_dwarf_lookup(const td_dwarf_t *d, uint64_t addr,
                     const td_dwarf_row_t **row_out) {
    if (row_out) *row_out = NULL;
    if (!d || d->row_count == 0) return false;
    /* Fast path: rows are usually in address order within a unit. */
    size_t lo = 0, hi = d->row_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (d->rows[mid].addr < addr) lo = mid + 1;
        else if (d->rows[mid].addr > addr) hi = mid;
        else { lo = mid; break; }
    }
    for (size_t i = lo; i < d->row_count && d->rows[i].addr <= addr; i++) {
        if (row_covers(&d->rows[i], addr)) {
            if (row_out) *row_out = &d->rows[i];
            return true;
        }
    }
    for (size_t i = lo; i-- > 0;) {
        if (row_covers(&d->rows[i], addr)) {
            if (row_out) *row_out = &d->rows[i];
            return true;
        }
        if (d->rows[i].addr < addr && d->rows[i].has_end &&
            d->rows[i].end_addr <= addr && i + 1 < lo) {
            break;
        }
    }
    /* Exact fallback for units whose rows are not in address order. */
    const td_dwarf_row_t *best = NULL;
    for (size_t i = 0; i < d->row_count; i++) {
        const td_dwarf_row_t *row = &d->rows[i];
        if (row_covers(row, addr) && (!best || row->addr >= best->addr)) best = row;
    }
    if (best) {
        if (row_out) *row_out = best;
        return true;
    }
    return false;
}

int td_dwarf_dump(const td_buf_t *b, const td_elf_t *e,
                  const td_theme_t *t, FILE *out) {
    (void)t;
    if (!b || !e || !out) return -1;
    td_dwarf_t d;
    if (!td_dwarf_parse(b, e, &d)) {
        fprintf(stderr, "tam-dump: no DWARF .debug_line section\n");
        return -1;
    }
    for (size_t i = 0; i < d.row_count; i++) {
        const td_dwarf_row_t *row = &d.rows[i];
        fprintf(out, "%016llx  %s:%u:%u\n",
                (unsigned long long)row->addr, row->file,
                row->line, row->column);
    }
    td_dwarf_free(&d);
    return ferror(out) ? -1 : 0;
}

