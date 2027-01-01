#include "tam_dump.h"

#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Self-contained x86_64 instruction decoder supporting Intel & AT&T syntax
 * and intra-function jump-arrow visualization. Zero external dependencies. */

static const char *const R64[16] = {
    "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
    "r8","r9","r10","r11","r12","r13","r14","r15"
};
static const char *const R32[16] = {
    "eax","ecx","edx","ebx","esp","ebp","esi","edi",
    "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
};
static const char *const R16[16] = {
    "ax","cx","dx","bx","sp","bp","si","di",
    "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"
};
static const char *const R8_REX[16] = {
    "al","cl","dl","bl","spl","bpl","sil","dil",
    "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"
};
static const char *const R8_NOREX[8] = {
    "al","cl","dl","bl","ah","ch","dh","bh"
};
static const char *const CC_NAME[16] = {
    "o","no","b","ae","e","ne","be","a",
    "s","ns","p","np","l","ge","le","g"
};
static const char *const ALU_OP[8] = {
    "add","or","adc","sbb","and","sub","xor","cmp"
};
static const char *const SHIFT_OP[8] = {
    "rol","ror","rcl","rcr","shl","shr","sal","sar"
};

static const char *reg_name(int idx, int bits, bool has_rex) {
    idx &= 15;
    if (bits == 64) return R64[idx];
    if (bits == 32) return R32[idx];
    if (bits == 16) return R16[idx];
    if (has_rex) return R8_REX[idx];
    return R8_NOREX[idx & 7];
}

static void fmt_reg(char *buf, size_t cap, int idx, int bits, bool has_rex, td_asm_syntax_t syn) {
    const char *r = reg_name(idx, bits, has_rex);
    if (syn == TD_SYNTAX_ATT) snprintf(buf, cap, "%%%s", r);
    else snprintf(buf, cap, "%s", r);
}

static int64_t read_le_signed(const uint8_t *p, int nbytes) {
    uint64_t v = 0;
    for (int i = 0; i < nbytes; i++) v |= ((uint64_t)p[i]) << (8 * i);
    if (nbytes == 1) return (int8_t)v;
    if (nbytes == 2) return (int16_t)v;
    if (nbytes == 4) return (int32_t)v;
    return (int64_t)v;
}

static uint64_t read_le_unsigned(const uint8_t *p, int nbytes) {
    uint64_t v = 0;
    for (int i = 0; i < nbytes; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static const char *size_ptr_intel(int bits) {
    switch (bits) {
    case 8:  return "BYTE PTR ";
    case 16: return "WORD PTR ";
    case 32: return "DWORD PTR ";
    default: return "QWORD PTR ";
    }
}

typedef struct {
    bool rex;
    bool rex_w, rex_r, rex_x, rex_b;
    bool pfx66, pfx67, rep, repne, lock;
} x86_pfx_t;

static bool decode_modrm(const uint8_t *code, size_t max_len, size_t *pos,
                         uint64_t insn_addr, const x86_pfx_t *p, int op_bits,
                         td_asm_syntax_t syn, bool show_size,
                         int *reg_out, char *rm_out, size_t rm_cap,
                         bool *rip_rel_out, int32_t *rip_disp_out) {
    if (*pos >= max_len) return false;
    uint8_t modrm = code[(*pos)++];
    int mod = (modrm >> 6) & 3;
    int reg = ((modrm >> 3) & 7) | (p->rex_r ? 8 : 0);
    int rm  = (modrm & 7) | (p->rex_b ? 8 : 0);
    *reg_out = reg;
    *rip_rel_out = false;
    *rip_disp_out = 0;

    if (mod == 3) {
        fmt_reg(rm_out, rm_cap, rm, op_bits, p->rex, syn);
        return true;
    }

    char expr[96] = "";
    int addr_bits = p->pfx67 ? 32 : 64;
    bool has_disp = false;
    int64_t disp = 0;

    if ((modrm & 7) == 4) {
        /* SIB byte */
        if (*pos >= max_len) return false;
        uint8_t sib = code[(*pos)++];
        int scale = 1 << ((sib >> 6) & 3);
        int index = ((sib >> 3) & 7) | (p->rex_x ? 8 : 0);
        int base  = (sib & 7) | (p->rex_b ? 8 : 0);

        bool no_base = (mod == 0 && (sib & 7) == 5);
        bool has_index = (index != 4);

        if (no_base) {
            if (*pos + 4 > max_len) return false;
            disp = read_le_signed(code + *pos, 4);
            *pos += 4;
            has_disp = true;
        } else if (mod == 1) {
            if (*pos + 1 > max_len) return false;
            disp = read_le_signed(code + *pos, 1);
            *pos += 1;
            has_disp = true;
        } else if (mod == 2) {
            if (*pos + 4 > max_len) return false;
            disp = read_le_signed(code + *pos, 4);
            *pos += 4;
            has_disp = true;
        }

        if (syn == TD_SYNTAX_INTEL) {
            char inner[48] = "";
            if (!no_base) snprintf(inner, sizeof(inner), "%s", reg_name(base, addr_bits, true));
            if (has_index) {
                char idxbuf[32];
                if (scale > 1) snprintf(idxbuf, sizeof(idxbuf), "%s%s*%d", inner[0] ? "+" : "", reg_name(index, addr_bits, true), scale);
                else snprintf(idxbuf, sizeof(idxbuf), "%s%s", inner[0] ? "+" : "", reg_name(index, addr_bits, true));
                strncat(inner, idxbuf, sizeof(inner) - strlen(inner) - 1);
            }
            if (has_disp && (disp != 0 || !inner[0])) {
                char dbuf[32];
                if (inner[0]) {
                    if (disp < 0) snprintf(dbuf, sizeof(dbuf), "-0x%llx", (unsigned long long)(-disp));
                    else snprintf(dbuf, sizeof(dbuf), "+0x%llx", (unsigned long long)disp);
                } else {
                    snprintf(dbuf, sizeof(dbuf), "0x%llx", (unsigned long long)disp);
                }
                strncat(inner, dbuf, sizeof(inner) - strlen(inner) - 1);
            }
            snprintf(expr, sizeof(expr), "%s[%s]", show_size ? size_ptr_intel(op_bits) : "", inner);
        } else {
            char dbuf[24] = "";
            if (has_disp && disp != 0) {
                if (disp < 0) snprintf(dbuf, sizeof(dbuf), "-0x%llx", (unsigned long long)(-disp));
                else snprintf(dbuf, sizeof(dbuf), "0x%llx", (unsigned long long)disp);
            }
            if (!no_base && has_index) {
                snprintf(expr, sizeof(expr), "%s(%%%s,%%%s,%d)", dbuf,
                         reg_name(base, addr_bits, true), reg_name(index, addr_bits, true), scale);
            } else if (!no_base) {
                snprintf(expr, sizeof(expr), "%s(%%%s)", dbuf, reg_name(base, addr_bits, true));
            } else if (has_index) {
                snprintf(expr, sizeof(expr), "%s(,%%%s,%d)", dbuf, reg_name(index, addr_bits, true), scale);
            } else {
                snprintf(expr, sizeof(expr), "0x%llx", (unsigned long long)disp);
            }
        }
    } else if (mod == 0 && (modrm & 7) == 5) {
        /* RIP-relative disp32 */
        if (*pos + 4 > max_len) return false;
        int32_t d32 = (int32_t)read_le_signed(code + *pos, 4);
        *pos += 4;
        *rip_rel_out = true;
        *rip_disp_out = d32;
        (void)insn_addr;
        if (syn == TD_SYNTAX_INTEL) {
            if (d32 < 0) snprintf(expr, sizeof(expr), "%s[rip-0x%x]", show_size ? size_ptr_intel(op_bits) : "", (unsigned)(-d32));
            else snprintf(expr, sizeof(expr), "%s[rip+0x%x]", show_size ? size_ptr_intel(op_bits) : "", (unsigned)d32);
        } else {
            if (d32 < 0) snprintf(expr, sizeof(expr), "-0x%x(%%rip)", (unsigned)(-d32));
            else snprintf(expr, sizeof(expr), "0x%x(%%rip)", (unsigned)d32);
        }
    } else {
        if (mod == 1) {
            if (*pos + 1 > max_len) return false;
            disp = read_le_signed(code + *pos, 1);
            *pos += 1;
            has_disp = true;
        } else if (mod == 2) {
            if (*pos + 4 > max_len) return false;
            disp = read_le_signed(code + *pos, 4);
            *pos += 4;
            has_disp = true;
        }
        const char *breg = reg_name(rm, addr_bits, true);
        if (syn == TD_SYNTAX_INTEL) {
            if (has_disp && disp < 0)
                snprintf(expr, sizeof(expr), "%s[%s-0x%llx]", show_size ? size_ptr_intel(op_bits) : "", breg, (unsigned long long)(-disp));
            else if (has_disp && disp > 0)
                snprintf(expr, sizeof(expr), "%s[%s+0x%llx]", show_size ? size_ptr_intel(op_bits) : "", breg, (unsigned long long)disp);
            else
                snprintf(expr, sizeof(expr), "%s[%s]", show_size ? size_ptr_intel(op_bits) : "", breg);
        } else {
            if (has_disp && disp < 0)
                snprintf(expr, sizeof(expr), "-0x%llx(%%%s)", (unsigned long long)(-disp), breg);
            else if (has_disp && disp > 0)
                snprintf(expr, sizeof(expr), "0x%llx(%%%s)", (unsigned long long)disp, breg);
            else
                snprintf(expr, sizeof(expr), "(%%%s)", breg);
        }
    }

    snprintf(rm_out, rm_cap, "%s", expr);
    return true;
}

static void fmt_two_ops(char *out, size_t cap, const char *dst, const char *src, td_asm_syntax_t syn) {
    if (syn == TD_SYNTAX_ATT) snprintf(out, cap, "%s, %s", src, dst);
    else snprintf(out, cap, "%s, %s", dst, src);
}

static void fmt_imm(char *out, size_t cap, uint64_t val, td_asm_syntax_t syn) {
    if (syn == TD_SYNTAX_ATT) snprintf(out, cap, "$0x%llx", (unsigned long long)val);
    else snprintf(out, cap, "0x%llx", (unsigned long long)val);
}

size_t td_disasm_x86_64_one(const uint8_t *code, size_t max_len, uint64_t addr,
                            td_asm_syntax_t syntax, td_insn_t *out) {
    memset(out, 0, sizeof(*out));
    out->addr = addr;
    if (!code || max_len == 0) return 0;

    size_t pos = 0;
    x86_pfx_t p;
    memset(&p, 0, sizeof(p));

    /* Special 4-byte CET endbr64 / endbr32 */
    if (max_len >= 4 && code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e &&
        (code[3] == 0xfa || code[3] == 0xfb)) {
        out->len = 4;
        memcpy(out->bytes, code, 4);
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", code[3] == 0xfa ? "endbr64" : "endbr32");
        return 4;
    }

    /* Legacy prefixes */
    while (pos < max_len && pos < 6) {
        uint8_t b = code[pos];
        if (b == 0x66) { p.pfx66 = true; pos++; }
        else if (b == 0x67) { p.pfx67 = true; pos++; }
        else if (b == 0xf3) { p.rep = true; pos++; }
        else if (b == 0xf2) { p.repne = true; pos++; }
        else if (b == 0xf0) { p.lock = true; pos++; }
        else if (b == 0x2e || b == 0x3e || b == 0x26 || b == 0x36 || b == 0x64 || b == 0x65) { pos++; }
        else break;
    }

    /* REX prefix */
    if (pos < max_len && (code[pos] & 0xf0) == 0x40) {
        uint8_t r = code[pos++];
        p.rex = true;
        p.rex_w = (r & 8) != 0;
        p.rex_r = (r & 4) != 0;
        p.rex_x = (r & 2) != 0;
        p.rex_b = (r & 1) != 0;
    }

    if (pos >= max_len) goto fallback;
    uint8_t op = code[pos++];
    int op_bits = p.rex_w ? 64 : (p.pfx66 ? 16 : 32);
    char op1[64], op2[64], immbuf[32];
    int reg = 0;
    bool rip_rel = false;
    int32_t rip_disp = 0;

    /* Single-byte common instructions */
    if (op == 0x90) {
        snprintf(out->mnemonic, sizeof(out->mnemonic), "nop");
        goto done;
    }
    if (op == 0xc3) { snprintf(out->mnemonic, sizeof(out->mnemonic), "ret"); goto done; }
    if (op == 0xc9) { snprintf(out->mnemonic, sizeof(out->mnemonic), "leave"); goto done; }
    if (op == 0xcc) { snprintf(out->mnemonic, sizeof(out->mnemonic), "int3"); goto done; }
    if (op == 0xf4) { snprintf(out->mnemonic, sizeof(out->mnemonic), "hlt"); goto done; }
    if (op == 0x99) { snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", p.rex_w ? "cqo" : "cdq"); goto done; }
    if (op == 0x98) { snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", p.rex_w ? "cdqe" : "cwde"); goto done; }

    /* push / pop r64 (50..5F) */
    if (op >= 0x50 && op <= 0x5f) {
        int r = (op & 7) | (p.rex_b ? 8 : 0);
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", (op < 0x58) ? "push" : "pop");
        fmt_reg(out->operands, sizeof(out->operands), r, 64, true, syntax);
        goto done;
    }

    /* mov r, imm (B0..BF) */
    if (op >= 0xb0 && op <= 0xbf) {
        int r = (op & 7) | (p.rex_b ? 8 : 0);
        int bits = (op < 0xb8) ? 8 : (p.rex_w ? 64 : (p.pfx66 ? 16 : 32));
        int ibytes = bits / 8;
        if (pos + (size_t)ibytes > max_len) goto fallback;
        uint64_t imm = read_le_unsigned(code + pos, ibytes);
        pos += (size_t)ibytes;
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", bits == 64 ? "movabs" : "mov");
        fmt_reg(op1, sizeof(op1), r, bits, p.rex, syntax);
        fmt_imm(immbuf, sizeof(immbuf), imm, syntax);
        fmt_two_ops(out->operands, sizeof(out->operands), op1, immbuf, syntax);
        goto done;
    }

    /* Short conditional jumps (70..7F) */
    if (op >= 0x70 && op <= 0x7f) {
        if (pos + 1 > max_len) goto fallback;
        int8_t rel = (int8_t)code[pos++];
        uint64_t target = addr + pos + (int64_t)rel;
        snprintf(out->mnemonic, sizeof(out->mnemonic), "j%s", CC_NAME[op & 0xf]);
        snprintf(out->operands, sizeof(out->operands), "0x%llx", (unsigned long long)target);
        out->is_branch = true;
        out->has_target = true;
        out->target_addr = target;
        goto done;
    }

    /* call rel32 (E8), jmp rel32 (E9), jmp rel8 (EB) */
    if (op == 0xe8 || op == 0xe9 || op == 0xeb) {
        int n = (op == 0xeb) ? 1 : 4;
        if (pos + (size_t)n > max_len) goto fallback;
        int64_t rel = read_le_signed(code + pos, n);
        pos += (size_t)n;
        uint64_t target = addr + pos + rel;
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", op == 0xe8 ? "call" : "jmp");
        snprintf(out->operands, sizeof(out->operands), "0x%llx", (unsigned long long)target);
        out->is_call = (op == 0xe8);
        out->is_branch = (op != 0xe8);
        out->has_target = true;
        out->target_addr = target;
        goto done;
    }

    /* push imm8 (6A) / push imm32 (68) */
    if (op == 0x6a || op == 0x68) {
        int n = (op == 0x6a) ? 1 : 4;
        if (pos + (size_t)n > max_len) goto fallback;
        int64_t imm = read_le_signed(code + pos, n);
        pos += (size_t)n;
        snprintf(out->mnemonic, sizeof(out->mnemonic), "push");
        fmt_imm(out->operands, sizeof(out->operands), (uint64_t)imm, syntax);
        goto done;
    }

    /* ALU r/m, r and r, r/m and al/rax, imm (00..3D) */
    if (op < 0x40 && (op & 7) < 6) {
        int alu = (op >> 3) & 7;
        int kind = op & 7;
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", ALU_OP[alu]);
        if (kind == 4 || kind == 5) {
            int bits = (kind == 4) ? 8 : op_bits;
            int ibytes = (kind == 4) ? 1 : (bits == 16 ? 2 : 4);
            if (pos + (size_t)ibytes > max_len) goto fallback;
            int64_t imm = read_le_signed(code + pos, ibytes);
            pos += (size_t)ibytes;
            fmt_reg(op1, sizeof(op1), 0, bits, p.rex, syntax);
            fmt_imm(immbuf, sizeof(immbuf), (uint64_t)imm, syntax);
            fmt_two_ops(out->operands, sizeof(out->operands), op1, immbuf, syntax);
            goto done;
        }
        int bits = (kind == 0 || kind == 2) ? 8 : op_bits;
        if (!decode_modrm(code, max_len, &pos, addr, &p, bits, syntax, false,
                          &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
        fmt_reg(op2, sizeof(op2), reg, bits, p.rex, syntax);
        if (kind == 0 || kind == 1) fmt_two_ops(out->operands, sizeof(out->operands), op1, op2, syntax);
        else fmt_two_ops(out->operands, sizeof(out->operands), op2, op1, syntax);
        goto done;
    }

    /* Group 1 ALU r/m, imm (80, 81, 83) */
    if (op == 0x80 || op == 0x81 || op == 0x83) {
        int bits = (op == 0x80) ? 8 : op_bits;
        int ibytes = (op == 0x81) ? (bits == 16 ? 2 : 4) : 1;
        if (!decode_modrm(code, max_len, &pos, addr, &p, bits, syntax, true,
                          &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
        if (pos + (size_t)ibytes > max_len) goto fallback;
        int64_t imm = read_le_signed(code + pos, ibytes);
        pos += (size_t)ibytes;
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", ALU_OP[reg & 7]);
        fmt_imm(immbuf, sizeof(immbuf), (uint64_t)imm, syntax);
        fmt_two_ops(out->operands, sizeof(out->operands), op1, immbuf, syntax);
        goto done;
    }

    /* test r/m, r (84, 85), xchg (86, 87), mov (88..8B), lea (8D), movsxd (63) */
    if ((op >= 0x84 && op <= 0x8b) || op == 0x8d || op == 0x63) {
        int bits = (op == 0x84 || op == 0x86 || op == 0x88 || op == 0x8a) ? 8 : op_bits;
        if (!decode_modrm(code, max_len, &pos, addr, &p, op == 0x63 ? 32 : bits, syntax, false,
                          &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
        fmt_reg(op2, sizeof(op2), reg, bits, p.rex, syntax);
        if (op == 0x84 || op == 0x85) {
            snprintf(out->mnemonic, sizeof(out->mnemonic), "test");
            fmt_two_ops(out->operands, sizeof(out->operands), op1, op2, syntax);
        } else if (op == 0x86 || op == 0x87) {
            snprintf(out->mnemonic, sizeof(out->mnemonic), "xchg");
            fmt_two_ops(out->operands, sizeof(out->operands), op1, op2, syntax);
        } else if (op == 0x88 || op == 0x89) {
            snprintf(out->mnemonic, sizeof(out->mnemonic), "mov");
            fmt_two_ops(out->operands, sizeof(out->operands), op1, op2, syntax);
        } else if (op == 0x8a || op == 0x8b) {
            snprintf(out->mnemonic, sizeof(out->mnemonic), "mov");
            fmt_two_ops(out->operands, sizeof(out->operands), op2, op1, syntax);
        } else if (op == 0x8d) {
            snprintf(out->mnemonic, sizeof(out->mnemonic), "lea");
            fmt_two_ops(out->operands, sizeof(out->operands), op2, op1, syntax);
        } else {
            snprintf(out->mnemonic, sizeof(out->mnemonic), "movsxd");
            fmt_two_ops(out->operands, sizeof(out->operands), op2, op1, syntax);
        }
        if (rip_rel) {
            out->has_target = true;
            out->target_addr = addr + pos + (int64_t)rip_disp;
        }
        goto done;
    }

    /* mov r/m, imm (C6, C7) */
    if (op == 0xc6 || op == 0xc7) {
        int bits = (op == 0xc6) ? 8 : op_bits;
        int ibytes = (op == 0xc6) ? 1 : (bits == 16 ? 2 : 4);
        if (!decode_modrm(code, max_len, &pos, addr, &p, bits, syntax, true,
                          &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
        if (pos + (size_t)ibytes > max_len) goto fallback;
        int64_t imm = read_le_signed(code + pos, ibytes);
        pos += (size_t)ibytes;
        snprintf(out->mnemonic, sizeof(out->mnemonic), "mov");
        fmt_imm(immbuf, sizeof(immbuf), (uint64_t)imm, syntax);
        fmt_two_ops(out->operands, sizeof(out->operands), op1, immbuf, syntax);
        goto done;
    }

    /* Shifts (C0, C1, D0..D3) */
    if (op == 0xc0 || op == 0xc1 || (op >= 0xd0 && op <= 0xd3)) {
        int bits = (op == 0xc0 || op == 0xd0 || op == 0xd2) ? 8 : op_bits;
        if (!decode_modrm(code, max_len, &pos, addr, &p, bits, syntax, true,
                          &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", SHIFT_OP[reg & 7]);
        if (op == 0xc0 || op == 0xc1) {
            if (pos + 1 > max_len) goto fallback;
            fmt_imm(immbuf, sizeof(immbuf), code[pos++], syntax);
        } else if (op == 0xd0 || op == 0xd1) {
            fmt_imm(immbuf, sizeof(immbuf), 1, syntax);
        } else {
            fmt_reg(immbuf, sizeof(immbuf), 1, 8, false, syntax);
        }
        fmt_two_ops(out->operands, sizeof(out->operands), op1, immbuf, syntax);
        goto done;
    }

    /* Group 3 (F6, F7): test/not/neg/mul/imul/div/idiv */
    if (op == 0xf6 || op == 0xf7) {
        int bits = (op == 0xf6) ? 8 : op_bits;
        if (!decode_modrm(code, max_len, &pos, addr, &p, bits, syntax, true,
                          &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
        static const char *const g3[8] = {"test","test","not","neg","mul","imul","div","idiv"};
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", g3[reg & 7]);
        if ((reg & 7) == 0 || (reg & 7) == 1) {
            int ibytes = (op == 0xf6) ? 1 : (bits == 16 ? 2 : 4);
            if (pos + (size_t)ibytes > max_len) goto fallback;
            int64_t imm = read_le_signed(code + pos, ibytes);
            pos += (size_t)ibytes;
            fmt_imm(immbuf, sizeof(immbuf), (uint64_t)imm, syntax);
            fmt_two_ops(out->operands, sizeof(out->operands), op1, immbuf, syntax);
        } else {
            snprintf(out->operands, sizeof(out->operands), "%s", op1);
        }
        goto done;
    }

    /* Group 5 (FF): inc/dec/call/jmp/push r/m */
    if (op == 0xff) {
        if (!decode_modrm(code, max_len, &pos, addr, &p, 64, syntax, true,
                          &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
        static const char *const g5[8] = {"inc","dec","call","callf","jmp","jmpf","push","??"};
        snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", g5[reg & 7]);
        snprintf(out->operands, sizeof(out->operands), "%s", op1);
        if ((reg & 7) == 2) out->is_call = true;
        if ((reg & 7) == 4) out->is_branch = true;
        if (rip_rel) {
            out->has_target = true;
            out->target_addr = addr + pos + (int64_t)rip_disp;
        }
        goto done;
    }

    /* Two-byte 0F opcodes */
    if (op == 0x0f && pos < max_len) {
        uint8_t op2b = code[pos++];
        if (op2b == 0x05) { snprintf(out->mnemonic, sizeof(out->mnemonic), "syscall"); goto done; }
        if (op2b == 0x0b) { snprintf(out->mnemonic, sizeof(out->mnemonic), "ud2"); goto done; }
        if (op2b == 0x1f) {
            if (!decode_modrm(code, max_len, &pos, addr, &p, op_bits, syntax, true,
                              &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
            snprintf(out->mnemonic, sizeof(out->mnemonic), "nop");
            snprintf(out->operands, sizeof(out->operands), "%s", op1);
            goto done;
        }
        if (op2b >= 0x80 && op2b <= 0x8f) {
            if (pos + 4 > max_len) goto fallback;
            int32_t rel = (int32_t)read_le_signed(code + pos, 4);
            pos += 4;
            uint64_t target = addr + pos + (int64_t)rel;
            snprintf(out->mnemonic, sizeof(out->mnemonic), "j%s", CC_NAME[op2b & 0xf]);
            snprintf(out->operands, sizeof(out->operands), "0x%llx", (unsigned long long)target);
            out->is_branch = true;
            out->has_target = true;
            out->target_addr = target;
            goto done;
        }
        if (op2b >= 0x40 && op2b <= 0x4f) {
            if (!decode_modrm(code, max_len, &pos, addr, &p, op_bits, syntax, false,
                              &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
            fmt_reg(op2, sizeof(op2), reg, op_bits, p.rex, syntax);
            snprintf(out->mnemonic, sizeof(out->mnemonic), "cmov%s", CC_NAME[op2b & 0xf]);
            fmt_two_ops(out->operands, sizeof(out->operands), op2, op1, syntax);
            goto done;
        }
        if (op2b >= 0x90 && op2b <= 0x9f) {
            if (!decode_modrm(code, max_len, &pos, addr, &p, 8, syntax, true,
                              &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
            snprintf(out->mnemonic, sizeof(out->mnemonic), "set%s", CC_NAME[op2b & 0xf]);
            snprintf(out->operands, sizeof(out->operands), "%s", op1);
            goto done;
        }
        if (op2b == 0xaf) {
            if (!decode_modrm(code, max_len, &pos, addr, &p, op_bits, syntax, false,
                              &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
            fmt_reg(op2, sizeof(op2), reg, op_bits, p.rex, syntax);
            snprintf(out->mnemonic, sizeof(out->mnemonic), "imul");
            fmt_two_ops(out->operands, sizeof(out->operands), op2, op1, syntax);
            goto done;
        }
        if (op2b == 0xb6 || op2b == 0xb7 || op2b == 0xbe || op2b == 0xbf) {
            int sbits = (op2b == 0xb6 || op2b == 0xbe) ? 8 : 16;
            if (!decode_modrm(code, max_len, &pos, addr, &p, sbits, syntax, true,
                              &reg, op1, sizeof(op1), &rip_rel, &rip_disp)) goto fallback;
            fmt_reg(op2, sizeof(op2), reg, op_bits, p.rex, syntax);
            snprintf(out->mnemonic, sizeof(out->mnemonic), "%s",
                     (op2b == 0xb6 || op2b == 0xb7) ? "movzx" : "movsx");
            fmt_two_ops(out->operands, sizeof(out->operands), op2, op1, syntax);
            goto done;
        }
    }

fallback:
    pos = 1;
    out->len = 1;
    out->bytes[0] = code[0];
    snprintf(out->mnemonic, sizeof(out->mnemonic), ".byte");
    snprintf(out->operands, sizeof(out->operands), "0x%02x", code[0]);
    return 1;

done:
    if (pos > 15) pos = 15;
    out->len = (uint8_t)pos;
    memcpy(out->bytes, code, pos);
    return pos;
}

/* Jump-arrow lane assignment for --visualize-jumps */
#define MAX_JUMP_LANES 6

typedef struct {
    size_t src_idx;
    size_t dst_idx;
    size_t lo;
    size_t hi;
    int    lane;
} td_jump_t;

static void render_jump_prefix(FILE *out, size_t idx, const td_jump_t *jumps, size_t njumps,
                               int max_lane, const td_theme_t *t) {
    if (max_lane < 0) return;
    int cols = max_lane + 1;
    for (int lane = cols - 1; lane >= 0; lane--) {
        const char *glyph = "  ";
        for (size_t j = 0; j < njumps; j++) {
            if (jumps[j].lane != lane) continue;
            if (idx == jumps[j].src_idx) {
                glyph = t->unicode_borders
                    ? ((jumps[j].dst_idx > jumps[j].src_idx) ? "┌─" : "└─")
                    : ((jumps[j].dst_idx > jumps[j].src_idx) ? "/-" : "\\-");
                break;
            } else if (idx == jumps[j].dst_idx) {
                glyph = t->unicode_borders
                    ? ((jumps[j].dst_idx > jumps[j].src_idx) ? "└►" : "┌►")
                    : ((jumps[j].dst_idx > jumps[j].src_idx) ? "\\>" : "/>");
                break;
            } else if (idx > jumps[j].lo && idx < jumps[j].hi) {
                glyph = t->unicode_borders ? "│ " : "| ";
                break;
            }
        }
        if (t->use_color && glyph[0] != ' ') {
            static const char *const lane_colors[6] = {
                "\033[36m", "\033[33m", "\033[32m", "\033[35m", "\033[34m", "\033[31m"
            };
            fputs(lane_colors[lane % 6], out);
            fputs(glyph, out);
            fputs(t->c_reset, out);
        } else {
            fputs(glyph, out);
        }
    }
    fputc(' ', out);
}

int td_disasm_range(const td_buf_t *b, const td_elf_t *e,
                    size_t file_off, size_t len, uint64_t base_addr,
                    const td_opts_t *o, const td_theme_t *t,
                    uint64_t highlight_addr, bool has_highlight, FILE *out) {
    if (!b || !o || !t || !out || file_off > b->len) return -1;
    if (len > b->len - file_off) len = b->len - file_off;

    td_arch_t arch = o->arch;
    if (arch == TD_ARCH_AUTO) {
        arch = (e && e->valid && e->e_machine == EM_AARCH64)
               ? TD_ARCH_AARCH64 : TD_ARCH_X86_64;
    }
    bool big_endian = e && e->valid && e->big_endian;

    td_dwarf_t dwarf;
    bool have_dwarf = e && e->valid && td_dwarf_parse(b, e, &dwarf);
    if (!have_dwarf) memset(&dwarf, 0, sizeof(dwarf));

    size_t cap = 256, ninsns = 0;
    td_insn_t *insns = malloc(cap * sizeof(*insns));
    if (!insns) { td_dwarf_free(&dwarf); return -1; }

    size_t pos = 0;
    while (pos < len) {
        if (ninsns == cap) {
            cap *= 2;
            td_insn_t *ni = realloc(insns, cap * sizeof(*ni));
            if (!ni) { free(insns); td_dwarf_free(&dwarf); return -1; }
            insns = ni;
        }
        td_insn_t insn;
        size_t step;
        if (arch == TD_ARCH_AARCH64) {
            step = td_disasm_aarch64_one(b->data + file_off + pos, len - pos,
                                         base_addr + pos, big_endian, &insn);
        } else {
            step = td_disasm_x86_64_one(b->data + file_off + pos, len - pos,
                                        base_addr + pos, o->asm_syntax, &insn);
        }
        if (step == 0) break;
        insn.file_off = file_off + pos;
        insns[ninsns++] = insn;
        pos += step;
    }

    /* Compute intra-block jump lanes */
    td_jump_t *jumps = NULL;
    size_t njumps = 0;
    int max_lane = -1;
    if (o->visualize_jumps && ninsns > 1) {
        jumps = calloc(ninsns, sizeof(*jumps));
        if (jumps) {
            for (size_t i = 0; i < ninsns; i++) {
                if (!insns[i].is_branch || !insns[i].has_target) continue;
                /* Binary search for target address */
                size_t lo = 0, hi = ninsns;
                while (lo < hi) {
                    size_t mid = lo + (hi - lo) / 2;
                    if (insns[mid].addr < insns[i].target_addr) lo = mid + 1;
                    else hi = mid;
                }
                if (lo < ninsns && insns[lo].addr == insns[i].target_addr && lo != i) {
                    size_t a = i < lo ? i : lo;
                    size_t z = i < lo ? lo : i;
                    int lane = 0;
                    for (; lane < MAX_JUMP_LANES; lane++) {
                        bool conflict = false;
                        for (size_t k = 0; k < njumps; k++) {
                            if (jumps[k].lane == lane && !(z < jumps[k].lo || a > jumps[k].hi)) {
                                conflict = true;
                                break;
                            }
                        }
                        if (!conflict) break;
                    }
                    if (lane < MAX_JUMP_LANES) {
                        jumps[njumps++] = (td_jump_t){ .src_idx = i, .dst_idx = lo, .lo = a, .hi = z, .lane = lane };
                        if (lane > max_lane) max_lane = lane;
                    }
                }
            }
        }
    }

    for (size_t i = 0; i < ninsns; i++) {
        const td_insn_t *in = &insns[i];
        const char *sym_name = NULL;
        uint64_t sym_delta = 0;
        if (e && e->valid && td_elf_find_symbol(e, in->addr, &sym_name, &sym_delta) && sym_delta == 0) {
            fprintf(out, "\n%s%016llx <%s>:%s\n", t->c_sym, (unsigned long long)in->addr, sym_name, t->c_reset);
        }

        bool is_hl = has_highlight && in->addr == highlight_addr;
        fprintf(out, "%s%s%8llx:%s ",
                is_hl ? t->c_err : t->c_addr,
                is_hl ? "=>" : "  ",
                (unsigned long long)in->addr, t->c_reset);

        if (o->show_raw_insn) {
            fputs(t->c_dim, out);
            for (size_t k = 0; k < 8; k++) {
                if (k < in->len) fprintf(out, "%02x ", in->bytes[k]);
                else fputs("   ", out);
            }
            fputs(t->c_reset, out);
        }

        if (o->visualize_jumps && max_lane >= 0) {
            render_jump_prefix(out, i, jumps, njumps, max_lane, t);
        }

        fprintf(out, "%s%-7s%s %s", t->c_mnem, in->mnemonic, t->c_reset, in->operands);
        if (in->has_target && e && e->valid) {
            const char *tname = NULL;
            uint64_t tdelta = 0;
            if (td_elf_find_symbol(e, in->target_addr, &tname, &tdelta)) {
                if (tdelta == 0) fprintf(out, "  %s<%s>%s", t->c_sym, tname, t->c_reset);
                else fprintf(out, "  %s<%s+0x%llx>%s", t->c_sym, tname, (unsigned long long)tdelta, t->c_reset);
            }
        }
        if (have_dwarf) {
            const td_dwarf_row_t *drow = NULL;
            if (td_dwarf_lookup(&dwarf, in->addr, &drow) && drow->file[0] && drow->line) {
                fprintf(out, "  %s; %s:%u%s", t->c_dim, drow->file, drow->line, t->c_reset);
            }
        }
        fputc('\n', out);
    }

    free(jumps);
    free(insns);
    td_dwarf_free(&dwarf);
    return ferror(out) ? -1 : 0;
}

int td_disasm_elf(const td_buf_t *b, const td_elf_t *e,
                  const td_opts_t *o, const td_theme_t *t, FILE *out) {
    if (!e || !e->valid) {
        /* Raw blob disassembly with -D */
        size_t start = (o->skip < b->len) ? (size_t)o->skip : b->len;
        size_t avail = b->len - start;
        size_t len = (o->has_length && o->length < avail) ? (size_t)o->length : avail;
        return td_disasm_range(b, NULL, start, len, o->skip + o->display_offset, o, t, 0, false, out);
    }

    if (o->sym_filter) {
        const td_sym_t *sym = td_elf_find_symbol_by_name(e, o->sym_filter);
        if (!sym) {
            fprintf(stderr, "tam-dump: symbol not found: %s\n", o->sym_filter);
            return -1;
        }
        size_t off = 0;
        if (!td_elf_vaddr_to_offset(e, sym->value, &off)) {
            fprintf(stderr, "tam-dump: symbol %s has no file mapping\n", o->sym_filter);
            return -1;
        }
        size_t slen = sym->size ? (size_t)sym->size : 128;
        return td_disasm_range(b, e, off, slen, sym->value, o, t, 0, false, out);
    }

    bool any = false;
    for (size_t i = 0; i < e->shdr_count; i++) {
        const td_shdr_t *s = &e->shdrs[i];
        if (s->type == SHT_NOBITS || s->size == 0) continue;
        if (o->section_filter) {
            if (strcmp(s->name, o->section_filter) != 0) continue;
        } else if (!o->want_disasm_all) {
            if (!(s->flags & SHF_EXECINSTR)) continue;
        }
        any = true;
        fprintf(out, "\n%sDisassembly of section %s:%s\n", t->c_bold, s->name, t->c_reset);
        if (td_disasm_range(b, e, (size_t)s->offset, (size_t)s->size, s->addr, o, t, 0, false, out) != 0) {
            return -1;
        }
    }
    if (!any && o->section_filter) {
        fprintf(stderr, "tam-dump: section not found: %s\n", o->section_filter);
        return -1;
    }
    return 0;
}
