#include "tam_dump.h"

#include <assert.h>
#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_disasm_x86_64(void) {
    /*
     * 0x1000: endbr64            (f3 0f 1e fa)
     * 0x1004: push rbp           (55)
     * 0x1005: mov rbp, rsp       (48 89 e5)
     * 0x1008: xor eax, eax       (31 c0)
     * 0x100a: test edi, edi      (85 ff)
     * 0x100c: je 0x1011          (74 03)
     * 0x100e: add eax, 1         (83 c0 01)
     * 0x1011: pop rbp            (5d)
     * 0x1012: ret                (c3)
     */
    const uint8_t code[] = {
        0xf3, 0x0f, 0x1e, 0xfa,
        0x55,
        0x48, 0x89, 0xe5,
        0x31, 0xc0,
        0x85, 0xff,
        0x74, 0x03,
        0x83, 0xc0, 0x01,
        0x5d,
        0xc3
    };

    td_insn_t in;
    size_t n = td_disasm_x86_64_one(code, sizeof(code), 0x1000, TD_SYNTAX_INTEL, &in);
    assert(n == 4 && strcmp(in.mnemonic, "endbr64") == 0);

    n = td_disasm_x86_64_one(code + 5, sizeof(code) - 5, 0x1005, TD_SYNTAX_INTEL, &in);
    assert(n == 3 && strcmp(in.mnemonic, "mov") == 0 && strcmp(in.operands, "rbp, rsp") == 0);

    n = td_disasm_x86_64_one(code + 5, sizeof(code) - 5, 0x1005, TD_SYNTAX_ATT, &in);
    assert(n == 3 && strcmp(in.mnemonic, "mov") == 0 && strcmp(in.operands, "%rsp, %rbp") == 0);

    n = td_disasm_x86_64_one(code + 12, sizeof(code) - 12, 0x100c, TD_SYNTAX_INTEL, &in);
    assert(n == 2 && strcmp(in.mnemonic, "je") == 0 && in.is_branch && in.has_target && in.target_addr == 0x1011);

    /* Test jump arrow visualization output */
    td_buf_t b;
    assert(td_buf_from_mem(&b, code, sizeof(code), "code") == 0);
    td_opts_t o;
    td_opts_default(&o);
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_ASCII, false);

    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    assert(td_disasm_range(&b, NULL, 0, sizeof(code), 0x1000, &o, &t, 0x100c, true, f) == 0);
    fclose(f);
    assert(strstr(out, "=>    100c:") != NULL);
    assert(strstr(out, "/-") != NULL);
    assert(strstr(out, "\\>") != NULL);
    assert(strstr(out, "ret") != NULL);
    free(out);
    td_buf_close(&b);
}

static void test_parse_self_elf(void) {
    /* Parse our own compiled test binary! */
    td_buf_t b;
    assert(td_buf_open(&b, "/proc/self/exe") == 0);
    assert(td_is_elf(&b));

    td_elf_t e;
    assert(td_elf_parse(&b, &e));
    assert(e.valid && e.is_64);
    assert(e.e_machine == EM_X86_64);
    assert(e.phdr_count > 0);
    assert(e.shdr_count > 0);

    const td_shdr_t *text = td_elf_find_section(&e, ".text");
    assert(text != NULL && text->size > 0);

    size_t off = 0;
    assert(td_elf_vaddr_to_offset(&e, text->addr, &off));
    assert(off == text->offset);

    uint64_t va = 0;
    const char *sec_name = NULL;
    assert(td_elf_offset_to_vaddr(&e, (size_t)text->offset, &va, &sec_name));
    assert(va == text->addr && sec_name && strcmp(sec_name, ".text") == 0);

    td_elf_free(&e);
    td_buf_close(&b);
}

static void test_truncated_elf_safety(void) {
    const uint8_t junk[20] = {0x7f, 'E', 'L', 'F', 2, 1, 1, 0};
    td_buf_t b;
    assert(td_buf_from_mem(&b, junk, sizeof(junk), "trunc") == 0);
    td_elf_t e;
    assert(!td_elf_parse(&b, &e));
    td_elf_free(&e);
    td_buf_close(&b);
}

int main(void) {
    test_disasm_x86_64();
    test_parse_self_elf();
    test_truncated_elf_safety();
    puts("test_elf: all passed");
    return 0;
}
