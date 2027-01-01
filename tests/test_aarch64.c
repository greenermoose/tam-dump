#include "tam_dump.h"

#include <assert.h>
#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Words below are little-endian encodings verified against
 * llvm-objdump (clang --target=aarch64, llvm-mc) during 0.6.2. */
static void check_word(uint32_t word, uint64_t addr, bool big_endian,
                       const char *mnem, const char *ops) {
    uint8_t code[4];
    if (big_endian) {
        code[0] = (uint8_t)(word >> 24); code[1] = (uint8_t)(word >> 16);
        code[2] = (uint8_t)(word >> 8);  code[3] = (uint8_t)word;
    } else {
        code[0] = (uint8_t)word;         code[1] = (uint8_t)(word >> 8);
        code[2] = (uint8_t)(word >> 16); code[3] = (uint8_t)(word >> 24);
    }
    td_insn_t in;
    size_t n = td_disasm_aarch64_one(code, sizeof(code), addr, big_endian, &in);
    assert(n == 4);
    assert(in.len == 4);
    if (strcmp(in.mnemonic, mnem) != 0 || strcmp(in.operands, ops) != 0) {
        fprintf(stderr, "word %08x: got '%s %s', want '%s %s'\n",
                word, in.mnemonic, in.operands, mnem, ops);
        assert(0);
    }
}

static void test_words(void) {
    /* Integer immediate and moves. */
    check_word(0xd10043ffu, 0x1000, false, "sub", "sp, sp, #0x10");
    check_word(0x910043ffu, 0x1000, false, "add", "sp, sp, #0x10");
    check_word(0x1100a900u, 0x1000, false, "add", "w0, w8, #0x2a");
    check_word(0x71000508u, 0x1000, false, "subs", "w8, w8, #0x1");
    check_word(0x52800548u, 0x1000, false, "mov", "w8, #0x2a");
    check_word(0xd2800069u, 0x1000, false, "mov", "x9, #0x3");
    check_word(0xf2a24689u, 0x1000, false, "movk", "x9, #0x1234, lsl #16");
    check_word(0x92800000u, 0x1000, false, "mov", "x0, #-0x1");
    check_word(0x121c0d08u, 0x1000, false, "and", "w8, w8, #0xf0");
    check_word(0x52001d29u, 0x1000, false, "eor", "w9, w9, #0xff");
    check_word(0x9100001fu, 0x1000, false, "mov", "sp, x0");
    check_word(0x910003fdu, 0x1000, false, "mov", "x29, sp");

    /* Register data-processing and aliases. */
    check_word(0x0a807c09u, 0x1000, false, "and", "w9, w0, w0, asr #31");
    check_word(0x6b01001fu, 0x1000, false, "cmp", "w0, w1");
    check_word(0x2a810529u, 0x1000, false, "orr", "w9, w9, w1, asr #1");
    check_word(0xaa0103e0u, 0x1000, false, "mov", "x0, x1");
    check_word(0xcb0103e0u, 0x1000, false, "neg", "x0, x1");
    check_word(0xaa2103e0u, 0x1000, false, "mvn", "x0, x1");
    check_word(0x0b080120u, 0x1000, false, "add", "w0, w9, w8");
    check_word(0x0b200100u, 0x1000, false, "add", "w0, w8, w0, uxtb");
    check_word(0x9b097d08u, 0x1000, false, "mul", "x8, x8, x9");
    check_word(0x9b02fc20u, 0x1000, false, "mneg", "x0, x1, x2");
    check_word(0x9ba27c20u, 0x1000, false, "umull", "x0, w1, w2");
    check_word(0x9b227c20u, 0x1000, false, "smull", "x0, w1, w2");
    check_word(0x9ac20820u, 0x1000, false, "udiv", "x0, x1, x2");
    check_word(0x9ac22020u, 0x1000, false, "lsl", "x0, x1, x2");
    check_word(0x1a88a120u, 0x1000, false, "csel", "w0, w9, w8, ge");
    check_word(0x9a820420u, 0x1000, false, "csinc", "x0, x1, x2, eq");
    check_word(0x9a811420u, 0x1000, false, "cinc", "x0, x1, eq");
    check_word(0xfa420020u, 0x1000, false, "ccmp", "x1, x2, #0x0, eq");
    check_word(0xfa45182eu, 0x1000, false, "ccmp", "x1, #0x5, #0xe, ne");

    /* Bitfield and extract aliases. */
    check_word(0x93401c20u, 0x1000, false, "sxtb", "x0, w1");
    check_word(0x53001c20u, 0x1000, false, "uxtb", "w0, w1");
    check_word(0x9343fc20u, 0x1000, false, "asr", "x0, x1, #3");
    check_word(0x53037c08u, 0x1000, false, "lsr", "w8, w0, #3");
    check_word(0xd37df020u, 0x1000, false, "lsl", "x0, x1, #3");
    check_word(0x531e7529u, 0x1000, false, "lsl", "w9, w9, #2");
    check_word(0x93c21c20u, 0x1000, false, "extr", "x0, x1, x2, #0x7");

    /* Loads and stores. */
    check_word(0xb9000fe0u, 0x1000, false, "str", "w0, [sp, #0xc]");
    check_word(0xb9400fe8u, 0x1000, false, "ldr", "w8, [sp, #0xc]");
    check_word(0xf90007e0u, 0x1000, false, "str", "x0, [sp, #0x8]");
    check_word(0xb9400009u, 0x1000, false, "ldr", "w9, [x0]");
    check_word(0xb81fc3a0u, 0x1000, false, "stur", "w0, [x29, #-0x4]");
    check_word(0xb89fc3aau, 0x1000, false, "ldursw", "x10, [x29, #-0x4]");
    check_word(0xf8400020u, 0x1000, false, "ldur", "x0, [x1]");
    check_word(0xf8400820u, 0x1000, false, "ldtr", "x0, [x1]");
    check_word(0xb861d808u, 0x1000, false, "ldr", "w8, [x0, w1, sxtw #2]");
    check_word(0xb82a7900u, 0x1000, false, "str", "w0, [x8, x10, lsl #2]");
    check_word(0x38226820u, 0x1000, false, "strb", "w0, [x1, x2]");
    check_word(0x38e2c820u, 0x1000, false, "ldrsb", "w0, [x1, w2, sxtw]");
    check_word(0xa9017bfdu, 0x1000, false, "stp", "x29, x30, [sp, #0x10]");
    check_word(0xa9417bfdu, 0x1000, false, "ldp", "x29, x30, [sp, #0x10]");

    /* Branches, system, and PC-relative. */
    check_word(0xd65f03c0u, 0x1000, false, "ret", "");
    check_word(0xd65f0020u, 0x1000, false, "ret", "x1");
    check_word(0xd503201fu, 0x1000, false, "nop", "");
    check_word(0xd5033f9fu, 0x1000, false, "dsb", "sy");
    check_word(0xd5033bbfu, 0x1000, false, "dmb", "ish");
    check_word(0xd4000841u, 0x1000, false, "svc", "#0x42");
    check_word(0xd53b4200u, 0x1000, false, "mrs", "x0, NZCV");
    check_word(0x90000009u, 0x20, false, "adrp", "x9, 0x0");
    check_word(0x10000000u, 0x60, false, "adr", "x0, 0x60");
    check_word(0x14000001u, 0xdc, false, "b", "0xe0");
    check_word(0x54000120u, 0xe8, false, "b.eq", "0x10c");
    check_word(0x34000148u, 0xd8, false, "cbz", "w8, 0x100");

    /* Big-endian word assembly. */
    check_word(0xd65f03c0u, 0x1000, true, "ret", "");
}

static void test_branch_flags_and_fallback(void) {
    uint8_t code[4];
    td_insn_t in;
    /* bl +0x18 (self) at 0x18: call with an exact target. */
    uint32_t w = 0x94000000u;
    for (int i = 0; i < 4; i++) code[i] = (uint8_t)(w >> (8 * i));
    assert(td_disasm_aarch64_one(code, 4, 0x18, false, &in) == 4);
    assert(in.is_branch && in.is_call && in.has_target && in.target_addr == 0x18);

    /* cbnz carries its target too. */
    w = 0x34000148u;
    for (int i = 0; i < 4; i++) code[i] = (uint8_t)(w >> (8 * i));
    assert(td_disasm_aarch64_one(code, 4, 0xd8, false, &in) == 4);
    assert(in.is_branch && !in.is_call && in.has_target && in.target_addr == 0x100);

    /* A SIMD word is outside the subset: .inst, still length 4. */
    check_word(0x4e000000u, 0x1000, false, ".inst", "0x4e000000");

    /* A trailing partial word becomes one .byte row per byte. */
    const uint8_t tail[2] = { 0xc0, 0x03 };
    assert(td_disasm_aarch64_one(tail, sizeof(tail), 0x1000, false, &in) == 1);
    assert(in.len == 1 && strcmp(in.mnemonic, ".byte") == 0);
    assert(strcmp(in.operands, "#0xc0") == 0);
    assert(td_disasm_aarch64_one(tail, 0, 0x1000, false, &in) == 0);
}

static void put16(uint8_t *p, size_t off, uint16_t v) {
    p[off] = (uint8_t)v; p[off + 1] = (uint8_t)(v >> 8);
}
static void put32(uint8_t *p, size_t off, uint32_t v) {
    for (int i = 0; i < 4; i++) p[off + i] = (uint8_t)(v >> (8 * i));
}
static void put64(uint8_t *p, size_t off, uint64_t v) {
    for (int i = 0; i < 8; i++) p[off + i] = (uint8_t)(v >> (8 * i));
}

/* AUTO arch follows e_machine: an EM_AARCH64 synthetic ELF disassembles
 * as AArch64 through td_disasm_elf with default options. */
static void test_elf_auto_arch(void) {
    static const uint8_t code[] = {
        0xff, 0x43, 0x00, 0xd1, /* sub sp, sp, #0x10 */
        0xe0, 0x0f, 0x00, 0xb9, /* str w0, [sp, #0xc] */
        0xe8, 0x0f, 0x40, 0xb9, /* ldr w8, [sp, #0xc] */
        0x00, 0xa9, 0x00, 0x11, /* add w0, w8, #0x2a */
        0xff, 0x43, 0x00, 0x91, /* add sp, sp, #0x10 */
        0xc0, 0x03, 0x5f, 0xd6, /* ret */
    };
    static const char shstr[] = "\0.text\0.shstrtab\0";
    enum { TEXT_OFF = 0x100, SHSTR_OFF = 0x200, SHOFF = 0x280,
           TOTAL = 0x280 + 3 * 64 };
    uint8_t *img = calloc(1, TOTAL);
    assert(img != NULL);
    memcpy(img + TEXT_OFF, code, sizeof(code));
    memcpy(img + SHSTR_OFF, shstr, sizeof(shstr) - 1);
    img[0] = 0x7f; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
    img[4] = 2; img[5] = 1; img[6] = 1;
    put16(img, 16, ET_EXEC);
    put16(img, 18, EM_AARCH64);
    put32(img, 20, 1);
    put64(img, 40, SHOFF);
    put16(img, 52, 64);
    put16(img, 58, 64);
    put16(img, 60, 3);
    put16(img, 62, 2);
    uint8_t *s1 = img + SHOFF + 64;
    put32(s1, 0, 1);
    put32(s1, 4, 1);            /* SHT_PROGBITS */
    put64(s1, 8, 0x6);          /* SHF_ALLOC | SHF_EXECINSTR */
    put64(s1, 16, 0x400000);
    put64(s1, 24, TEXT_OFF);
    put64(s1, 32, sizeof(code));
    uint8_t *s2 = img + SHOFF + 128;
    put32(s2, 0, 7);
    put32(s2, 4, 3);            /* SHT_STRTAB */
    put64(s2, 24, SHSTR_OFF);
    put64(s2, 32, sizeof(shstr) - 1);

    td_buf_t b;
    assert(td_buf_from_mem(&b, img, TOTAL, "synthetic-aarch64.elf") == 0);
    td_elf_t e;
    assert(td_elf_parse(&b, &e));
    assert(e.valid && e.e_machine == EM_AARCH64);

    td_opts_t o;
    td_opts_default(&o);
    assert(o.arch == TD_ARCH_AUTO);
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_ASCII, false);
    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    assert(td_disasm_elf(&b, &e, &o, &t, f) == 0);
    fclose(f);
    if (!strstr(out, "sp, sp, #0x10")) {
        fprintf(stderr, "auto-arch output:\n%s\n", out ? out : "(null)");
    }
    assert(strstr(out, "sp, sp, #0x10") != NULL);
    assert(strstr(out, "w0, w8, #0x2a") != NULL);
    assert(strstr(out, "ret") != NULL);
    free(out);
    td_elf_free(&e);
    td_buf_close(&b);
    free(img);
}

/* Jump lanes work for AArch64 branches through td_disasm_range. */
static void test_range_jump_lanes(void) {
    static const uint8_t code[] = {
        0x02, 0x00, 0x00, 0x14, /* b +8        @ 0x1000 */
        0x1f, 0x20, 0x03, 0xd5, /* nop         @ 0x1004 */
        0xc0, 0x03, 0x5f, 0xd6, /* ret         @ 0x1008 */
    };
    td_buf_t b;
    assert(td_buf_from_mem(&b, code, sizeof(code), "code") == 0);
    td_opts_t o;
    td_opts_default(&o);
    o.arch = TD_ARCH_AARCH64;
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_ASCII, false);
    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    assert(td_disasm_range(&b, NULL, 0, sizeof(code), 0x1000,
                           &o, &t, 0x1008, true, f) == 0);
    fclose(f);
    assert(strstr(out, "=>    1008:") != NULL);
    assert(strstr(out, "/-") != NULL);
    assert(strstr(out, "\\>") != NULL);
    assert(strstr(out, "nop") != NULL);
    free(out);
    td_buf_close(&b);
}

int main(void) {
    test_words();
    test_branch_flags_and_fallback();
    test_elf_auto_arch();
    test_range_jump_lanes();
    puts("test_aarch64: all passed");
    return 0;
}
