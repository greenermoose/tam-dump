#include "tam_dump.h"

#include <elf.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

const char *td_signal_name(int signo) {
    switch (signo) {
    case SIGHUP:  return "SIGHUP";
    case SIGINT:  return "SIGINT";
    case SIGQUIT: return "SIGQUIT";
    case SIGILL:  return "SIGILL";
    case SIGTRAP: return "SIGTRAP";
    case SIGABRT: return "SIGABRT";
    case SIGBUS:  return "SIGBUS";
    case SIGFPE:  return "SIGFPE";
    case SIGKILL: return "SIGKILL";
    case SIGSEGV: return "SIGSEGV";
    case SIGPIPE: return "SIGPIPE";
    case SIGALRM: return "SIGALRM";
    case SIGTERM: return "SIGTERM";
    case SIGSYS:  return "SIGSYS";
    default:      return "SIG?";
    }
}

static const char *auxv_name(uint64_t type) {
    switch (type) {
    case AT_PHDR:   return "AT_PHDR";
    case AT_PHENT:  return "AT_PHENT";
    case AT_PHNUM:  return "AT_PHNUM";
    case AT_PAGESZ: return "AT_PAGESZ";
    case AT_BASE:   return "AT_BASE";
    case AT_ENTRY:  return "AT_ENTRY";
    case AT_UID:    return "AT_UID";
    case AT_EUID:   return "AT_EUID";
    case AT_GID:    return "AT_GID";
    case AT_EGID:   return "AT_EGID";
    case AT_EXECFN: return "AT_EXECFN";
    case AT_RANDOM: return "AT_RANDOM";
    default:        return NULL;
    }
}

static void copy_fixed_str(const uint8_t *src, size_t max_in, char *dst, size_t cap) {
    if (!cap) return;
    size_t i = 0;
    while (i < max_in && i + 1 < cap && src[i] != '\0') {
        uint8_t c = src[i];
        dst[i] = (c >= 0x20 && c <= 0x7e) ? (char)c : ' ';
        i++;
    }
    while (i > 0 && dst[i - 1] == ' ') i--;
    dst[i] = '\0';
}

/* Linux x86_64 elf_prpsinfo layout (136 bytes):
 * 0: pr_state (1), 1: pr_sname (1), 2: pr_zomb (1), 3: pr_nice (1),
 * 8: pr_flag (8), 16: pr_uid (4), 20: pr_gid (4),
 * 24: pr_pid (4), 28: pr_ppid (4), 32: pr_pgrp (4), 36: pr_sid (4),
 * 40: pr_fname[16], 56: pr_psargs[80] */
static void parse_prpsinfo64(const td_buf_t *b, size_t off, size_t len, bool be, td_core_t *c) {
    if (len < 136 || off > b->len || len > b->len - off) return;
    c->has_prpsinfo = true;
    c->state = (char)b->data[off + 1];
    uint32_t uid = 0, gid = 0, pid = 0, ppid = 0;
    td_read_u32(b, off + 16, be, &uid);
    td_read_u32(b, off + 20, be, &gid);
    td_read_u32(b, off + 24, be, &pid);
    td_read_u32(b, off + 28, be, &ppid);
    c->uid = uid;
    c->gid = gid;
    c->pid = (int32_t)pid;
    c->ppid = (int32_t)ppid;
    copy_fixed_str(b->data + off + 40, 16, c->fname, sizeof(c->fname));
    copy_fixed_str(b->data + off + 56, 80, c->psargs, sizeof(c->psargs));
}

/* Linux x86_64 siginfo_t:
 * 0: si_signo (4), 4: si_errno (4), 8: si_code (4), 16: si_addr (8) */
static void parse_siginfo64(const td_buf_t *b, size_t off, size_t len, bool be, td_core_t *c) {
    if (len < 24 || off > b->len || len > b->len - off) return;
    uint32_t signo = 0, err = 0, code = 0;
    uint64_t addr = 0;
    td_read_u32(b, off, be, &signo);
    td_read_u32(b, off + 4, be, &err);
    td_read_u32(b, off + 8, be, &code);
    td_read_u64(b, off + 16, be, &addr);
    c->has_siginfo = true;
    c->signo = (int32_t)signo;
    c->sigerrno = (int32_t)err;
    c->sigcode = (int32_t)code;
    c->fault_addr = addr;
}

/* Linux x86_64 elf_prstatus layout (336 bytes):
 * 12: pr_cursig (2), 32: pr_pid (4), 112: pr_reg (27 * 8 = 216 bytes) */
static void parse_prstatus64(const td_buf_t *b, size_t off, size_t len, bool be,
                             uint16_t machine, td_core_t *c) {
    if (len < 112 || off > b->len || len > b->len - off) return;
    td_core_thread_t *nt = realloc(c->threads, (c->thread_count + 1) * sizeof(*nt));
    if (!nt) return;
    c->threads = nt;
    td_core_thread_t *th = &c->threads[c->thread_count++];
    memset(th, 0, sizeof(*th));

    uint16_t cursig = 0;
    uint32_t pid = 0;
    td_read_u16(b, off + 12, be, &cursig);
    td_read_u32(b, off + 32, be, &pid);
    th->cursig = (int16_t)cursig;
    th->lwp = (int32_t)pid;

    if (machine == EM_X86_64 && len >= 112 + 27 * 8) {
        uint64_t r[27];
        for (size_t i = 0; i < 27; i++) {
            td_read_u64(b, off + 112 + i * 8, be, &r[i]);
        }
        th->has_regs = true;
        th->regs.r15      = r[0];  th->regs.r14      = r[1];
        th->regs.r13      = r[2];  th->regs.r12      = r[3];
        th->regs.rbp      = r[4];  th->regs.rbx      = r[5];
        th->regs.r11      = r[6];  th->regs.r10      = r[7];
        th->regs.r9       = r[8];  th->regs.r8       = r[9];
        th->regs.rax      = r[10]; th->regs.rcx      = r[11];
        th->regs.rdx      = r[12]; th->regs.rsi      = r[13];
        th->regs.rdi      = r[14]; th->regs.orig_rax = r[15];
        th->regs.rip      = r[16]; th->regs.cs       = r[17];
        th->regs.eflags   = r[18]; th->regs.rsp      = r[19];
        th->regs.ss       = r[20]; th->regs.fs_base  = r[21];
        th->regs.gs_base  = r[22]; th->regs.ds       = r[23];
        th->regs.es       = r[24]; th->regs.fs       = r[25];
        th->regs.gs       = r[26];
    }
}

/* NT_FILE (64-bit): count (8), page_size (8), count * (start, end, file_ofs), then NUL strings */
static void parse_nt_file64(const td_buf_t *b, size_t off, size_t len, bool be, td_core_t *c) {
    if (len < 16 || off > b->len || len > b->len - off) return;
    uint64_t count = 0, page_size = 0;
    td_read_u64(b, off, be, &count);
    td_read_u64(b, off + 8, be, &page_size);
    if (count == 0 || count > 8192) return;
    if (16 + count * 24 > len) return;

    c->mappings = calloc((size_t)count, sizeof(*c->mappings));
    if (!c->mappings) return;

    size_t str_pos = off + 16 + (size_t)count * 24;
    size_t end_pos = off + len;
    for (size_t i = 0; i < (size_t)count; i++) {
        size_t eoff = off + 16 + i * 24;
        td_core_mapping_t *m = &c->mappings[i];
        td_read_u64(b, eoff,      be, &m->start);
        td_read_u64(b, eoff + 8,  be, &m->end);
        td_read_u64(b, eoff + 16, be, &m->file_ofs);
        m->file_ofs *= (page_size ? page_size : 4096);
        size_t j = 0;
        while (str_pos < end_pos && b->data[str_pos] != '\0') {
            if (j + 1 < sizeof(m->path)) {
                uint8_t ch = b->data[str_pos];
                m->path[j++] = (ch >= 0x20 && ch <= 0x7e) ? (char)ch : '?';
            }
            str_pos++;
        }
        m->path[j] = '\0';
        if (str_pos < end_pos && b->data[str_pos] == '\0') str_pos++;
    }
    c->mapping_count = (size_t)count;
}

static void parse_auxv64(const td_buf_t *b, size_t off, size_t len, bool be, td_core_t *c) {
    if (len < 16 || off > b->len || len > b->len - off) return;
    size_t max_entries = len / 16;
    if (max_entries > 256) max_entries = 256;
    c->auxv = calloc(max_entries, sizeof(*c->auxv));
    if (!c->auxv) return;
    for (size_t i = 0; i < max_entries; i++) {
        uint64_t type = 0, val = 0;
        td_read_u64(b, off + i * 16, be, &type);
        td_read_u64(b, off + i * 16 + 8, be, &val);
        if (type == AT_NULL) break;
        c->auxv[c->auxv_count++] = (td_core_auxv_t){ .type = type, .val = val };
    }
}

const char *td_core_find_mapping(const td_core_t *c, uint64_t vaddr, uint64_t *offset_in_map) {
    if (!c || !c->valid) return NULL;
    for (size_t i = 0; i < c->mapping_count; i++) {
        const td_core_mapping_t *m = &c->mappings[i];
        if (vaddr >= m->start && vaddr < m->end) {
            if (offset_in_map) *offset_in_map = (vaddr - m->start) + m->file_ofs;
            return m->path;
        }
    }
    return NULL;
}

static void walk_stack_x86_64(const td_buf_t *b, const td_elf_t *e, td_core_t *c) {
    if (c->thread_count == 0 || !c->threads[0].has_regs) return;
    const td_x86_64_regs_t *r = &c->threads[0].regs;

    uint64_t ip = r->rip;
    uint64_t bp = r->rbp;
    uint64_t sp = r->rsp;

    for (size_t depth = 0; depth < 32 && ip != 0; depth++) {
        td_core_frame_t *fr = &c->frames[c->frame_count++];
        memset(fr, 0, sizeof(*fr));
        fr->ip = ip;
        fr->sp = sp;
        fr->bp = bp;
        uint64_t moff = 0;
        const char *mpath = td_core_find_mapping(c, ip, &moff);
        if (mpath && mpath[0]) {
            const char *base = strrchr(mpath, '/');
            snprintf(fr->module, sizeof(fr->module), "%s+0x%llx",
                     base ? base + 1 : mpath, (unsigned long long)moff);
        }

        if (bp == 0 || (bp & 7u) != 0) break;
        size_t foff = 0;
        if (!td_elf_vaddr_to_offset(e, bp, &foff)) break;
        uint64_t next_bp = 0, ret_ip = 0;
        if (!td_read_u64(b, foff, e->big_endian, &next_bp) ||
            !td_read_u64(b, foff + 8, e->big_endian, &ret_ip)) break;
        if (ret_ip == 0) break;
        if (next_bp != 0 && next_bp <= bp) break; /* guard against cycles */
        sp = bp + 16;
        bp = next_bp;
        ip = ret_ip;
    }
}

bool td_core_parse(const td_buf_t *b, const td_elf_t *e, td_core_t *c) {
    memset(c, 0, sizeof(*c));
    if (!b || !e || !e->valid || e->e_type != ET_CORE) return false;
    c->valid = true;

    for (size_t i = 0; i < e->note_count; i++) {
        const td_note_t *n = &e->notes[i];
        if (!e->is_64) continue;
        if (n->type == NT_PRPSINFO) {
            parse_prpsinfo64(b, n->desc_off, n->desc_len, e->big_endian, c);
        } else if (n->type == NT_SIGINFO) {
            parse_siginfo64(b, n->desc_off, n->desc_len, e->big_endian, c);
        } else if (n->type == NT_PRSTATUS) {
            parse_prstatus64(b, n->desc_off, n->desc_len, e->big_endian, e->e_machine, c);
        } else if (n->type == NT_FILE) {
            parse_nt_file64(b, n->desc_off, n->desc_len, e->big_endian, c);
        } else if (n->type == NT_AUXV) {
            parse_auxv64(b, n->desc_off, n->desc_len, e->big_endian, c);
        }
    }

    if (e->is_64 && e->e_machine == EM_X86_64) {
        walk_stack_x86_64(b, e, c);
    }
    return true;
}

void td_core_free(td_core_t *c) {
    if (!c) return;
    free(c->threads);
    free(c->mappings);
    free(c->auxv);
    memset(c, 0, sizeof(*c));
}

void td_core_print_summary(const td_buf_t *b, const td_elf_t *e, const td_core_t *c,
                           const td_opts_t *o, const td_theme_t *t, FILE *out) {
    if (!c || !c->valid) return;

    fprintf(out, "%sCore Dump Triage:%s\n", t->c_bold, t->c_reset);
    if (c->has_prpsinfo) {
        fprintf(out, "  Process:     %s%s%s (PID %d, PPID %d, UID %u, state %c)\n",
                t->c_sym, c->fname, t->c_reset, c->pid, c->ppid, c->uid,
                c->state ? c->state : '?');
        if (c->psargs[0]) fprintf(out, "  Command:     %s\n", c->psargs);
    }
    if (c->has_siginfo) {
        fprintf(out, "  Signal:      %s%s (%d)%s  si_code=%d  fault_addr=%s0x%016llx%s\n",
                t->c_err, td_signal_name(c->signo), c->signo, t->c_reset,
                c->sigcode, t->c_addr, (unsigned long long)c->fault_addr, t->c_reset);
    } else if (c->thread_count > 0 && c->threads[0].cursig > 0) {
        int sig = c->threads[0].cursig;
        fprintf(out, "  Signal:      %s%s (%d)%s\n",
                t->c_err, td_signal_name(sig), sig, t->c_reset);
    }
    fprintf(out, "  Threads:     %zu   Mappings: %zu   PT_LOAD segments: %zu\n",
            c->thread_count, c->mapping_count, e->phdr_count);

    if (c->thread_count > 0 && c->threads[0].has_regs) {
        const td_x86_64_regs_t *r = &c->threads[0].regs;
        fprintf(out, "\n%sCrashing Thread Registers (LWP %d, x86_64):%s\n",
                t->c_bold, c->threads[0].lwp, t->c_reset);
        fprintf(out, "  %srip%s=%016llx  %srsp%s=%016llx  %srbp%s=%016llx  %sefl%s=%08llx\n",
                t->c_err, t->c_reset, (unsigned long long)r->rip,
                t->c_reg, t->c_reset, (unsigned long long)r->rsp,
                t->c_reg, t->c_reset, (unsigned long long)r->rbp,
                t->c_reg, t->c_reset, (unsigned long long)r->eflags);
        fprintf(out, "  %srax%s=%016llx  %srbx%s=%016llx  %srcx%s=%016llx  %srdx%s=%016llx\n",
                t->c_reg, t->c_reset, (unsigned long long)r->rax,
                t->c_reg, t->c_reset, (unsigned long long)r->rbx,
                t->c_reg, t->c_reset, (unsigned long long)r->rcx,
                t->c_reg, t->c_reset, (unsigned long long)r->rdx);
        fprintf(out, "  %srsi%s=%016llx  %srdi%s=%016llx  %sr8 %s=%016llx  %sr9 %s=%016llx\n",
                t->c_reg, t->c_reset, (unsigned long long)r->rsi,
                t->c_reg, t->c_reset, (unsigned long long)r->rdi,
                t->c_reg, t->c_reset, (unsigned long long)r->r8,
                t->c_reg, t->c_reset, (unsigned long long)r->r9);
        fprintf(out, "  %sr10%s=%016llx  %sr11%s=%016llx  %sr12%s=%016llx  %sr13%s=%016llx\n",
                t->c_reg, t->c_reset, (unsigned long long)r->r10,
                t->c_reg, t->c_reset, (unsigned long long)r->r11,
                t->c_reg, t->c_reset, (unsigned long long)r->r12,
                t->c_reg, t->c_reset, (unsigned long long)r->r13);
        fprintf(out, "  %sr14%s=%016llx  %sr15%s=%016llx  %sfsb%s=%016llx  %sgsb%s=%016llx\n",
                t->c_reg, t->c_reset, (unsigned long long)r->r14,
                t->c_reg, t->c_reset, (unsigned long long)r->r15,
                t->c_reg, t->c_reset, (unsigned long long)r->fs_base,
                t->c_reg, t->c_reset, (unsigned long long)r->gs_base);
    }

    if (c->frame_count > 0) {
        fprintf(out, "\n%sStack Backtrace (frame-pointer walk, %zu frames):%s\n",
                t->c_bold, c->frame_count, t->c_reset);
        for (size_t i = 0; i < c->frame_count; i++) {
            const td_core_frame_t *fr = &c->frames[i];
            fprintf(out, "  #%2zu  %s0x%016llx%s  bp=0x%016llx  %s%s%s\n",
                    i, t->c_addr, (unsigned long long)fr->ip, t->c_reset,
                    (unsigned long long)fr->bp,
                    t->c_sym, fr->module[0] ? fr->module : "<unmapped>", t->c_reset);
        }
    }

    /* Disassembly around $rip if mapped in PT_LOAD */
    if (c->thread_count > 0 && c->threads[0].has_regs) {
        uint64_t rip = c->threads[0].regs.rip;
        size_t rip_off = 0;
        if (td_elf_vaddr_to_offset(e, rip, &rip_off)) {
            size_t back = rip_off >= 16 ? 16 : rip_off;
            size_t start_off = rip_off - back;
            uint64_t start_va = rip - back;
            size_t dis_len = 64;
            if (start_off + dis_len > b->len) dis_len = b->len - start_off;
            fprintf(out, "\n%sDisassembly around $rip (0x%llx):%s\n",
                    t->c_bold, (unsigned long long)rip, t->c_reset);
            td_disasm_range(b, e, start_off, dis_len, start_va, o, t, rip, true, out);
        }

        uint64_t rsp = c->threads[0].regs.rsp;
        size_t rsp_off = 0;
        if (td_elf_vaddr_to_offset(e, rsp, &rsp_off)) {
            fprintf(out, "\n%sStack memory around $rsp (0x%llx):%s\n",
                    t->c_bold, (unsigned long long)rsp, t->c_reset);
            td_opts_t ho = *o;
            ho.hex_style = TD_HEX_CANONICAL;
            ho.skip = rsp_off;
            ho.length = 64;
            ho.has_length = true;
            ho.display_offset = rsp - rsp_off;
            ho.squeeze = false;
            td_hex_dump(b, &ho, t, out);
        }
    }

    if (c->mapping_count > 0) {
        fprintf(out, "\n%sMapped Files (NT_FILE, %zu):%s\n", t->c_bold, c->mapping_count, t->c_reset);
        size_t show = c->mapping_count < 32 ? c->mapping_count : 32;
        for (size_t i = 0; i < show; i++) {
            const td_core_mapping_t *m = &c->mappings[i];
            fprintf(out, "  %s0x%012llx-0x%012llx%s  off=0x%08llx  %s\n",
                    t->c_addr, (unsigned long long)m->start, (unsigned long long)m->end,
                    t->c_reset, (unsigned long long)m->file_ofs, m->path);
        }
        if (c->mapping_count > show) {
            fprintf(out, "  ... (%zu more mappings)\n", c->mapping_count - show);
        }
    }

    if (c->auxv_count > 0) {
        fprintf(out, "\n%sAuxiliary Vector (NT_AUXV):%s\n", t->c_bold, t->c_reset);
        for (size_t i = 0; i < c->auxv_count; i++) {
            const char *an = auxv_name(c->auxv[i].type);
            if (an) {
                fprintf(out, "  %-12s 0x%llx\n", an, (unsigned long long)c->auxv[i].val);
            }
        }
    }
}
