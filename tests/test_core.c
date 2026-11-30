#include "tam_dump.h"

#include <assert.h>
#include <elf.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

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

static void test_synthetic_core(void) {
    uint8_t *img = calloc(1, 8192);
    assert(img != NULL);

    /* ELF64 header: ET_CORE, EM_X86_64, 3 program headers (PT_NOTE, code PT_LOAD, stack PT_LOAD) */
    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0; eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2; eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_CORE;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = 3;
    memcpy(img, &eh, sizeof(eh));

    size_t notes_off = 512;
    size_t p = notes_off;

    /* NT_PRPSINFO (136 bytes) */
    uint8_t prps[136] = {0};
    prps[1] = 'R';
    put_u32(prps + 16, 1000);
    put_u32(prps + 20, 1000);
    put_u32(prps + 24, 4242);
    put_u32(prps + 28, 1001);
    memcpy(prps + 40, "crashdemo", 9);
    memcpy(prps + 56, "./crashdemo --boom", 18);
    p = append_note(img, p, "CORE", NT_PRPSINFO, prps, sizeof(prps));

    /* NT_SIGINFO (128 bytes) */
    uint8_t sig[128] = {0};
    put_u32(sig + 0, SIGSEGV);
    put_u32(sig + 8, 1); /* SEGV_MAPERR */
    put_u64(sig + 16, 0x0000000000000008ULL);
    p = append_note(img, p, "CORE", NT_SIGINFO, sig, sizeof(sig));

    /* NT_PRSTATUS (336 bytes) */
    uint8_t prst[336] = {0};
    put_u16(prst + 12, SIGSEGV);
    put_u32(prst + 32, 4242);
    /* regs[4]=rbp, regs[16]=rip, regs[19]=rsp */
    put_u64(prst + 112 + 4 * 8,  0x7fffffffe020ULL); /* rbp */
    put_u64(prst + 112 + 16 * 8, 0x401004ULL);       /* rip */
    put_u64(prst + 112 + 19 * 8, 0x7fffffffe000ULL); /* rsp */
    p = append_note(img, p, "CORE", NT_PRSTATUS, prst, sizeof(prst));

    /* NT_FILE (1 mapping: 0x401000..0x402000 -> /usr/bin/crashdemo) */
    uint8_t ntfile[64] = {0};
    put_u64(ntfile + 0, 1);
    put_u64(ntfile + 8, 4096);
    put_u64(ntfile + 16, 0x401000ULL);
    put_u64(ntfile + 24, 0x402000ULL);
    put_u64(ntfile + 32, 0);
    memcpy(ntfile + 40, "/usr/bin/crashdemo", 19);
    p = append_note(img, p, "CORE", NT_FILE, ntfile, 59);

    /* NT_AUXV */
    uint8_t auxv[32] = {0};
    put_u64(auxv + 0, AT_ENTRY);
    put_u64(auxv + 8, 0x401000ULL);
    put_u64(auxv + 16, AT_NULL);
    p = append_note(img, p, "CORE", NT_AUXV, auxv, sizeof(auxv));

    size_t notes_len = p - notes_off;

    /* Code PT_LOAD at offset 2048, vaddr 0x401000 */
    size_t code_off = 2048;
    const uint8_t code[] = { 0x55, 0x48, 0x89, 0xe5, 0x0f, 0x0b, 0x5d, 0xc3 };
    memcpy(img + code_off, code, sizeof(code));

    /* Stack PT_LOAD at offset 4096, vaddr 0x7fffffffe000 */
    size_t stack_off = 4096;
    /* Frame 0 bp at 0x7fffffffe020 -> next_bp=0x7fffffffe040, ret=0x401006 */
    put_u64(img + stack_off + 0x20, 0x7fffffffe040ULL);
    put_u64(img + stack_off + 0x28, 0x401006ULL);
    /* Frame 1 bp at 0x7fffffffe040 -> next_bp=0, ret=0x401000 */
    put_u64(img + stack_off + 0x40, 0);
    put_u64(img + stack_off + 0x48, 0x401000ULL);

    Elf64_Phdr ph[3];
    memset(ph, 0, sizeof(ph));
    ph[0].p_type = PT_NOTE; ph[0].p_offset = notes_off; ph[0].p_filesz = notes_len; ph[0].p_align = 4;
    ph[1].p_type = PT_LOAD; ph[1].p_flags = PF_R | PF_X; ph[1].p_offset = code_off;
    ph[1].p_vaddr = 0x401000ULL; ph[1].p_filesz = 256; ph[1].p_memsz = 256; ph[1].p_align = 4096;
    ph[2].p_type = PT_LOAD; ph[2].p_flags = PF_R | PF_W; ph[2].p_offset = stack_off;
    ph[2].p_vaddr = 0x7fffffffe000ULL; ph[2].p_filesz = 256; ph[2].p_memsz = 256; ph[2].p_align = 4096;
    memcpy(img + sizeof(Elf64_Ehdr), ph, sizeof(ph));

    td_buf_t b;
    assert(td_buf_from_mem(&b, img, 8192, "synthetic.core") == 0);
    free(img);

    td_elf_t e;
    assert(td_elf_parse(&b, &e) && e.e_type == ET_CORE);

    td_core_t c;
    assert(td_core_parse(&b, &e, &c) && c.valid);
    assert(c.has_prpsinfo && c.pid == 4242 && strcmp(c.fname, "crashdemo") == 0);
    assert(c.has_siginfo && c.signo == SIGSEGV && c.fault_addr == 0x8);
    assert(c.thread_count == 1 && c.threads[0].has_regs && c.threads[0].regs.rip == 0x401004ULL);
    assert(c.mapping_count == 1 && strcmp(c.mappings[0].path, "/usr/bin/crashdemo") == 0);
    assert(c.frame_count == 3);
    assert(c.frames[0].ip == 0x401004ULL);
    assert(c.frames[1].ip == 0x401006ULL);
    assert(c.frames[2].ip == 0x401000ULL);

    /* Print full core summary and verify key sections */
    td_opts_t o;
    td_opts_default(&o);
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_ASCII, false);
    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    td_core_print_summary(&b, &e, &c, &o, &t, f);
    fclose(f);
    assert(strstr(out, "SIGSEGV") != NULL);
    assert(strstr(out, "crashdemo") != NULL);
    assert(strstr(out, "ud2") != NULL);
    assert(strstr(out, "=>  401004:") != NULL);
    assert(strstr(out, "crashdemo+0x4") != NULL);
    free(out);

    td_core_free(&c);
    td_elf_free(&e);
    td_buf_close(&b);
}

int main(void) {
    test_synthetic_core();
    puts("test_core: all passed");
    return 0;
}
