#include "tam_dump.h"

#include <assert.h>
#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Small byte builder for synthetic DWARF line programs (little-endian). */
typedef struct {
    uint8_t data[8192];
    size_t  len;
} buf_t;

static void b_u8(buf_t *b, uint8_t v) { b->data[b->len++] = v; }

static void b_u16(buf_t *b, uint16_t v) {
    b_u8(b, (uint8_t)v);
    b_u8(b, (uint8_t)(v >> 8));
}

static void b_u32(buf_t *b, uint32_t v) {
    b_u16(b, (uint16_t)v);
    b_u16(b, (uint16_t)(v >> 16));
}

static void b_u64(buf_t *b, uint64_t v) {
    b_u32(b, (uint32_t)v);
    b_u32(b, (uint32_t)(v >> 32));
}

static void b_uleb(buf_t *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) byte |= 0x80;
        b_u8(b, byte);
    } while (v);
}

static void b_sleb(buf_t *b, int64_t v) {
    bool more = true;
    while (more) {
        uint8_t byte = (uint8_t)(v & 0x7f);
        v >>= 7;
        if ((v == 0 && !(byte & 0x40)) || (v == -1 && (byte & 0x40))) {
            more = false;
        } else {
            byte |= 0x80;
        }
        b_u8(b, byte);
    }
}

static void b_str(buf_t *b, const char *s) {
    while (*s) b_u8(b, (uint8_t)*s++);
    b_u8(b, 0);
}

static void b_patch32(buf_t *b, size_t off, uint32_t v) {
    b->data[off] = (uint8_t)v;
    b->data[off + 1] = (uint8_t)(v >> 8);
    b->data[off + 2] = (uint8_t)(v >> 16);
    b->data[off + 3] = (uint8_t)(v >> 24);
}

static void b_std_opcodes(buf_t *b) {
    /* opcode_base 13 needs 12 standard-length bytes. */
    static const uint8_t lens[12] = {0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1};
    for (size_t i = 0; i < sizeof(lens); i++) b_u8(b, lens[i]);
}

static void b_set_address(buf_t *b, uint64_t addr) {
    b_u8(b, 0);
    b_uleb(b, 9);       /* length includes the sub-opcode byte */
    b_u8(b, 2);         /* DW_LNE_set_address */
    b_u64(b, addr);
}

static void b_end_sequence(buf_t *b) {
    b_u8(b, 0);
    b_uleb(b, 1);
    b_u8(b, 1);         /* DW_LNE_end_sequence */
}

/* DWARF v4 unit: dirs ["/src"], files hello.c/other.c in dir 1. */
static size_t build_v4(buf_t *b) {
    memset(b, 0, sizeof(*b));
    size_t len_off = b->len;
    b_u32(b, 0);                /* unit_length, patched below */
    b_u16(b, 4);                /* version */
    size_t hdrlen_off = b->len;
    b_u32(b, 0);                /* header_length, patched below */
    b_u8(b, 1);                 /* min_inst_len */
    b_u8(b, 1);                 /* max_ops_per_inst */
    b_u8(b, 1);                 /* default_is_stmt */
    b_u8(b, (uint8_t)-5);       /* line_base */
    b_u8(b, 14);                /* line_range */
    b_u8(b, 13);                /* opcode_base */
    b_std_opcodes(b);
    b_str(b, "/src");
    b_str(b, "");
    b_str(b, "hello.c");
    b_uleb(b, 1);
    b_uleb(b, 0);
    b_uleb(b, 0);
    b_str(b, "other.c");
    b_uleb(b, 1);
    b_uleb(b, 0);
    b_uleb(b, 0);
    b_str(b, "");
    b_patch32(b, hdrlen_off, (uint32_t)(b->len - (hdrlen_off + 4)));
    /* Program: rows at 0x401000, 0x401003, 0x401005, 0x401016. */
    b_set_address(b, 0x401000);
    b_u8(b, 5);
    b_uleb(b, 7);               /* set_column 7 */
    b_u8(b, 1);                 /* copy: hello.c:1:7 */
    b_u8(b, 2);
    b_uleb(b, 3);               /* advance_pc 3 */
    b_u8(b, 3);
    b_sleb(b, 2);               /* advance_line +2 */
    b_u8(b, 4);
    b_uleb(b, 2);               /* set_file 2 */
    b_u8(b, 1);                 /* copy: other.c:3:7 */
    b_u8(b, 13 + 34);           /* special: +2 pc, +1 line -> other.c:4:7 */
    b_u8(b, 8);                 /* const_add_pc: +17 */
    b_u8(b, 1);                 /* copy: other.c:4:7 at 0x401016 */
    b_end_sequence(b);
    /* Second sequence in the same unit. */
    b_set_address(b, 0x402000);
    b_u8(b, 1);                 /* copy: hello.c:1:0 */
    b_u8(b, 2);
    b_uleb(b, 4);               /* advance_pc 4 */
    b_end_sequence(b);
    b_patch32(b, len_off, (uint32_t)(b->len - 4));
    return b->len;
}

static void test_v4(void) {
    buf_t b;
    size_t n = build_v4(&b);
    td_dwarf_t d;
    assert(td_dwarf_parse_line(b.data, n, false, NULL, 0, NULL, 0, &d));
    assert(d.row_count == 5);
    assert(d.rows[0].addr == 0x401000 && d.rows[0].line == 1 &&
           d.rows[0].column == 7 && strcmp(d.rows[0].file, "/src/hello.c") == 0);
    assert(d.rows[1].addr == 0x401003 && d.rows[1].line == 3 &&
           strcmp(d.rows[1].file, "/src/other.c") == 0);
    assert(d.rows[2].addr == 0x401005 && d.rows[2].line == 4);
    assert(d.rows[3].addr == 0x401016 && d.rows[3].line == 4);
    assert(d.rows[4].addr == 0x402000 && d.rows[4].line == 1 &&
           d.rows[4].column == 0 && strcmp(d.rows[4].file, "/src/hello.c") == 0);
    assert(d.rows[0].has_end && d.rows[0].end_addr == 0x401016);
    assert(d.rows[4].has_end && d.rows[4].end_addr == 0x402004);

    const td_dwarf_row_t *row = NULL;
    assert(td_dwarf_lookup(&d, 0x401000, &row) && row->line == 1);
    assert(td_dwarf_lookup(&d, 0x401002, &row) && row->line == 1);
    assert(td_dwarf_lookup(&d, 0x401003, &row) && row->line == 3);
    assert(td_dwarf_lookup(&d, 0x401015, &row) && row->line == 4);
    assert(!td_dwarf_lookup(&d, 0x401016, &row));   /* sequence end */
    assert(!td_dwarf_lookup(&d, 0x400fff, &row));   /* before first row */
    assert(td_dwarf_lookup(&d, 0x402003, &row) && row->line == 1);
    assert(!td_dwarf_lookup(&d, 0x402004, &row));
    td_dwarf_free(&d);
}

/* DWARF v5 unit: line_strp directory and file tables. */
static void test_v5(void) {
    static const char line_str[] = "/work\0main.c\0";
    buf_t b;
    memset(&b, 0, sizeof(b));
    size_t len_off = b.len;
    b_u32(&b, 0);
    b_u16(&b, 5);               /* version */
    b_u8(&b, 8);                /* address_size */
    b_u8(&b, 0);                /* segment_selector_size */
    size_t hdrlen_off = b.len;
    b_u32(&b, 0);
    b_u8(&b, 1);                /* min_inst_len */
    b_u8(&b, 1);                /* max_ops_per_inst */
    b_u8(&b, 1);                /* default_is_stmt */
    b_u8(&b, (uint8_t)-5);      /* line_base */
    b_u8(&b, 14);               /* line_range */
    b_u8(&b, 13);               /* opcode_base */
    b_std_opcodes(&b);
    /* Directory table: one LNCT_path column of DW_FORM_line_strp. */
    b_u8(&b, 1);
    b_uleb(&b, 1);              /* LNCT_path */
    b_uleb(&b, 0x1f);           /* DW_FORM_line_strp */
    b_uleb(&b, 1);              /* one directory */
    b_u32(&b, 0);               /* "/work" */
    /* File table: path (line_strp), directory_index (udata), timestamp. */
    b_u8(&b, 3);
    b_uleb(&b, 1);
    b_uleb(&b, 0x1f);
    b_uleb(&b, 2);              /* LNCT_directory_index */
    b_uleb(&b, 0x0f);           /* DW_FORM_udata */
    b_uleb(&b, 3);              /* LNCT_timestamp */
    b_uleb(&b, 0x0f);
    b_uleb(&b, 1);              /* one file */
    b_u32(&b, 6);               /* "main.c" */
    b_uleb(&b, 0);              /* directory 0 */
    b_uleb(&b, 12345);          /* timestamp */
    b_patch32(&b, hdrlen_off, (uint32_t)(b.len - (hdrlen_off + 4)));
    b_set_address(&b, 0x500000);
    b_u8(&b, 1);                /* copy: file 0, line 1 */
    b_u8(&b, 3);
    b_sleb(&b, 9);              /* advance_line +9 */
    b_u8(&b, 2);
    b_uleb(&b, 1);              /* advance_pc 1 */
    b_u8(&b, 1);                /* copy: line 10 */
    b_end_sequence(&b);
    b_patch32(&b, len_off, (uint32_t)(b.len - 4));

    td_dwarf_t d;
    assert(td_dwarf_parse_line(b.data, b.len, false, NULL, 0,
                               (const uint8_t *)line_str, sizeof(line_str), &d));
    assert(d.row_count == 2);
    assert(strcmp(d.rows[0].file, "/work/main.c") == 0);
    assert(d.rows[0].addr == 0x500000 && d.rows[0].line == 1);
    assert(d.rows[1].addr == 0x500001 && d.rows[1].line == 10);
    const td_dwarf_row_t *row = NULL;
    assert(td_dwarf_lookup(&d, 0x500000, &row) && row->line == 1);
    assert(!td_dwarf_lookup(&d, 0x500001 + 1, &row));
    td_dwarf_free(&d);
}

static void test_truncated_and_empty(void) {
    buf_t b;
    size_t n = build_v4(&b);
    td_dwarf_t d;
    assert(!td_dwarf_parse_line(b.data, 5, false, NULL, 0, NULL, 0, &d));
    assert(d.row_count == 0);
    td_dwarf_free(&d);
    assert(!td_dwarf_parse_line(b.data, n / 2, false, NULL, 0, NULL, 0, &d));
    td_dwarf_free(&d);
    assert(!td_dwarf_parse_line(NULL, 0, false, NULL, 0, NULL, 0, &d));
    td_dwarf_free(&d);
    static const uint8_t junk[] = {0xff, 0xff, 0xff, 0xff, 1, 2, 3};
    assert(!td_dwarf_parse_line(junk, sizeof(junk), false, NULL, 0, NULL, 0, &d));
    td_dwarf_free(&d);
}

/* Minimal ELF64 (LE) with .text, the v4 unit as .debug_line, .shstrtab. */
static void put16(uint8_t *p, size_t off, uint16_t v) {
    p[off] = (uint8_t)v;
    p[off + 1] = (uint8_t)(v >> 8);
}
static void put32(uint8_t *p, size_t off, uint32_t v) {
    put16(p, off, (uint16_t)v);
    put16(p, off + 2, (uint16_t)(v >> 16));
}
static void put64(uint8_t *p, size_t off, uint64_t v) {
    put32(p, off, (uint32_t)v);
    put32(p, off + 4, (uint32_t)(v >> 32));
}

static void test_elf_wrapper_and_annotation(void) {
    buf_t dw;
    size_t dwlen = build_v4(&dw);
    static const uint8_t code[] = {
        0x55,                   /* push rbp        @ 0x401000 */
        0x48, 0x89, 0xe5,       /* mov rbp, rsp    @ 0x401001 */
        0x31, 0xc0,             /* xor eax, eax    @ 0x401004 */
        0x5d,                   /* pop rbp         @ 0x401006 */
        0xc3                    /* ret             @ 0x401007 */
    };
    static const char shstr[] = "\0.text\0.debug_line\0.shstrtab\0";
    enum { TEXT_OFF = 0x100, LINE_OFF = 0x200, SHSTR_OFF = 0x400,
           SHOFF = 0x480, TOTAL = 0x480 + 4 * 64 };
    uint8_t *img = calloc(1, TOTAL);
    assert(img != NULL);
    memcpy(img + TEXT_OFF, code, sizeof(code));
    memcpy(img + LINE_OFF, dw.data, dwlen);
    memcpy(img + SHSTR_OFF, shstr, sizeof(shstr) - 1);
    img[0] = 0x7f; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
    img[4] = 2;                 /* ELFCLASS64 */
    img[5] = 1;                 /* ELFDATA2LSB */
    img[6] = 1;                 /* EV_CURRENT */
    put16(img, 16, ET_EXEC);
    put16(img, 18, EM_X86_64);
    put32(img, 20, 1);
    put64(img, 40, SHOFF);      /* e_shoff */
    put16(img, 52, 64);         /* e_ehsize */
    put16(img, 54, 56);         /* e_phentsize */
    put16(img, 58, 64);         /* e_shentsize */
    put16(img, 60, 4);          /* e_shnum */
    put16(img, 62, 3);          /* e_shstrndx */
    /* Section 1: .text */
    uint8_t *s1 = img + SHOFF + 64;
    put32(s1, 0, 1);
    put32(s1, 4, 1);            /* SHT_PROGBITS */
    put64(s1, 8, 0x6);          /* SHF_ALLOC | SHF_EXECINSTR */
    put64(s1, 16, 0x401000);
    put64(s1, 24, TEXT_OFF);
    put64(s1, 32, sizeof(code));
    /* Section 2: .debug_line */
    uint8_t *s2 = img + SHOFF + 128;
    put32(s2, 0, 7);
    put32(s2, 4, 1);
    put64(s2, 24, LINE_OFF);
    put64(s2, 32, dwlen);
    /* Section 3: .shstrtab */
    uint8_t *s3 = img + SHOFF + 192;
    put32(s3, 0, 20);
    put32(s3, 4, 3);            /* SHT_STRTAB */
    put64(s3, 24, SHSTR_OFF);
    put64(s3, 32, sizeof(shstr) - 1);

    td_buf_t b;
    assert(td_buf_from_mem(&b, img, TOTAL, "synthetic.elf") == 0);
    td_elf_t e;
    assert(td_elf_parse(&b, &e));
    td_dwarf_t d;
    assert(td_dwarf_parse(&b, &e, &d));
    assert(d.row_count == 5);
    assert(strcmp(d.rows[0].file, "/src/hello.c") == 0);
    td_dwarf_free(&d);

    /* Disassembly of .text carries the file:line annotation. */
    td_opts_t o;
    td_opts_default(&o);
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_ASCII, false);
    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    assert(td_disasm_range(&b, &e, TEXT_OFF, sizeof(code), 0x401000,
                           &o, &t, 0, false, f) == 0);
    fclose(f);
    assert(strstr(out, "; /src/hello.c:1") != NULL);
    free(out);

    /* --lines dump prints the same rows. */
    out = NULL;
    out_len = 0;
    f = open_memstream(&out, &out_len);
    assert(td_dwarf_dump(&b, &e, &t, f) == 0);
    fclose(f);
    assert(strstr(out, "0000000000401000  /src/hello.c:1:7") != NULL);
    assert(strstr(out, "/src/other.c:4:7") != NULL);
    free(out);

    td_elf_free(&e);
    td_buf_close(&b);
    free(img);
}

int main(void) {
    test_v4();
    test_v5();
    test_truncated_and_empty();
    test_elf_wrapper_and_annotation();
    puts("test_dwarf: all passed");
    return 0;
}
