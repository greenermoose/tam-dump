#include "tam_dump.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Self-contained AArch64 (A64) instruction decoder, core integer subset:
 * data-processing immediate and register, branches, loads and stores.
 * Words outside the subset decode as .inst so a range never desyncs.
 * Zero third-party dependencies; all decoding is bounds-checked. */

static const char *const COND_NAME[16] = {
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
};

static const char *const SHIFT_NAME[4] = { "lsl", "lsr", "asr", "ror" };

static const char *const EXT_NAME[8] = {
    "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"
};

static const char *const BARRIER_NAME[16] = {
    "#0x0", "oshld", "oshst", "osh", "#0x4", "nshld", "nshst", "nsh",
    "#0x8", "ishld", "ishst", "ish", "#0xc", "ld", "st", "sy"
};

/* Register 31 is the zero register unless sp_ok (home of SP/WSP). */
static const char *reg_name(char *buf, size_t cap, int sf, unsigned idx, bool sp_ok) {
    idx &= 31;
    if (idx == 31) {
        snprintf(buf, cap, "%s", sp_ok ? (sf ? "sp" : "wsp") : (sf ? "xzr" : "wzr"));
    } else {
        snprintf(buf, cap, "%c%u", sf ? 'x' : 'w', idx);
    }
    return buf;
}

static int64_t sign_extend(uint64_t v, int bits) {
    int shift = 64 - bits;
    return (int64_t)(v << shift) >> shift;
}

static void put_insn(td_insn_t *out, const uint8_t *code, size_t len,
                     const char *mnem, const char *ops) {
    out->len = (uint8_t)len;
    memcpy(out->bytes, code, len);
    snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", mnem);
    snprintf(out->operands, sizeof(out->operands), "%s", ops);
}

static void fmt_imm(char *buf, size_t cap, int64_t v) {
    if (v >= 0) snprintf(buf, cap, "#0x%llx", (unsigned long long)v);
    else snprintf(buf, cap, "#-0x%llx", (unsigned long long)(-v));
}

static void fmt_shifted(char *buf, size_t cap, const char *reg,
                        unsigned shift_type, unsigned amount, bool force) {
    if (!force && shift_type == 0 && amount == 0) {
        snprintf(buf, cap, "%s", reg);
    } else {
        snprintf(buf, cap, "%s, %s #%u", reg, SHIFT_NAME[shift_type & 3], amount);
    }
}

/* RD/RN/RM fields of a typical data-processing word. */
#define RD(w) ((w) & 31u)
#define RN(w) (((w) >> 5) & 31u)
#define RM(w) (((w) >> 16) & 31u)
#define SF(w) (int)(((w) >> 31) & 1u)

static void put_branch(td_insn_t *out, const uint8_t *code, const char *mnem,
                       uint64_t target, const char *ops) {
    put_insn(out, code, 4, mnem, ops);
    out->is_branch = true;
    out->has_target = target != UINT64_MAX;
    out->target_addr = target;
}

static bool dec_branch_sys(uint32_t w, uint64_t addr, const uint8_t *code,
                           td_insn_t *out) {
    char ops[144];
    char r1[16];

    /* Exception generation: svc/hvc/smc/brk/hlt. */
    {
        static const struct { uint32_t match; const char *name; } exc[] = {
            { 0xd4000001u, "svc" }, { 0xd4000002u, "hvc" },
            { 0xd4000003u, "smc" }, { 0xd4200000u, "brk" },
            { 0xd4400000u, "hlt" },
        };
        for (size_t i = 0; i < sizeof(exc) / sizeof(exc[0]); i++) {
            if ((w & 0xffe0001fu) == exc[i].match) {
                if (strcmp(exc[i].name, "hlt") == 0)
                    snprintf(ops, sizeof(ops), "#%u", (w >> 5) & 0xffffu);
                else
                    snprintf(ops, sizeof(ops), "#0x%x", (w >> 5) & 0xffffu);
                put_insn(out, code, 4, exc[i].name, ops);
                return true;
            }
        }
    }

    /* Hints (nop/yield/wfe/wfi/sev/sevl/dgh/xpaclri are imm values 0-7). */
    if ((w & 0xfffff01fu) == 0xd503201fu) {
        static const char *const hint_name[8] = {
            "nop", "yield", "wfe", "wfi", "sev", "sevl", "dgh", "xpaclri"
        };
        unsigned imm = (w >> 5) & 0x7fu;
        if (imm < 8) {
            put_insn(out, code, 4, hint_name[imm], "");
        } else {
            snprintf(ops, sizeof(ops), "#%u", imm);
            put_insn(out, code, 4, "hint", ops);
        }
        return true;
    }

    /* Barriers: dsb/dmb/isb with a CRm operand. */
    if ((w & 0xfffff01fu) == 0xd503301fu) {
        unsigned crm = (w >> 8) & 15u;
        unsigned op2 = (w >> 5) & 7u;
        const char *mnem = NULL;
        if (op2 == 4) mnem = "dsb";
        else if (op2 == 5) mnem = "dmb";
        else if (op2 == 6 && crm == 15) mnem = "isb";
        if (mnem) {
            snprintf(ops, sizeof(ops), "%s",
                     op2 == 6 ? "" : BARRIER_NAME[crm]);
            put_insn(out, code, 4, mnem, ops);
            return true;
        }
        return false;
    }

    /* MSR/MRS register; common system registers by name, else S-form. */
    if (((w & 0xffe00000u) == 0xd5000000u || (w & 0xffe00000u) == 0xd5200000u) &&
        ((w >> 19) & 3u) >= 2u) {
        bool is_mrs = (w & 0xffe00000u) == 0xd5200000u;
        unsigned op0 = (w >> 19) & 3u;
        unsigned op1 = (w >> 16) & 7u;
        unsigned crn = (w >> 12) & 15u;
        unsigned crm = (w >> 8) & 15u;
        unsigned op2 = (w >> 5) & 7u;
        char sys[32];
        const char *sysname = NULL;
        if (op0 == 3 && op1 == 3 && crn == 4 && crm == 2 && op2 == 0) sysname = "NZCV";
        else if (op0 == 3 && op1 == 3 && crn == 4 && crm == 2 && op2 == 1) sysname = "DAIF";
        else if (op0 == 3 && op1 == 3 && crn == 4 && crm == 2 && op2 == 2) sysname = "CurrentEL";
        else if (op0 == 3 && op1 == 0 && crn == 4 && crm == 0 && op2 == 0) sysname = "SPSR_EL1";
        else if (op0 == 3 && op1 == 0 && crn == 4 && crm == 0 && op2 == 1) sysname = "ELR_EL1";
        else if (op0 == 3 && op1 == 0 && crn == 4 && crm == 1 && op2 == 0) sysname = "SP_EL0";
        if (!sysname) {
            snprintf(sys, sizeof(sys), "s%u_%u_c%u_c%u_%u", op0, op1, crn, crm, op2);
            sysname = sys;
        }
        reg_name(r1, sizeof(r1), 1, RD(w), false);
        if (is_mrs) snprintf(ops, sizeof(ops), "%s, %s", r1, sysname);
        else snprintf(ops, sizeof(ops), "%s, %s", sysname, r1);
        put_insn(out, code, 4, is_mrs ? "mrs" : "msr", ops);
        return true;
    }

    /* Unconditional branch register: br/blr/ret (bits 10-5 zero). */
    if ((w & 0xfffffc1fu) == 0xd61f0000u || (w & 0xfffffc1fu) == 0xd63f0000u ||
        (w & 0xfffffc1fu) == 0xd65f0000u) {
        const char *mnem = (w & 0xfffffc1fu) == 0xd61f0000u ? "br"
                         : (w & 0xfffffc1fu) == 0xd63f0000u ? "blr" : "ret";
        reg_name(r1, sizeof(r1), 1, RN(w), false);
        bool plain_ret = strcmp(mnem, "ret") == 0 && RN(w) == 30;
        snprintf(ops, sizeof(ops), "%s", plain_ret ? "" : r1);
        put_branch(out, code, mnem, UINT64_MAX, ops);
        out->is_call = strcmp(mnem, "blr") == 0;
        return true;
    }
    if (w == 0xd69f03e0u) { put_insn(out, code, 4, "eret", ""); return true; }
    if (w == 0xd6bf03e0u) { put_insn(out, code, 4, "drps", ""); return true; }

    /* B/BL immediate. */
    if ((w & 0x7c000000u) == 0x14000000u) {
        uint64_t target = addr + (uint64_t)(sign_extend(w & 0x3ffffffu, 26) * 4);
        snprintf(ops, sizeof(ops), "0x%llx", (unsigned long long)target);
        put_branch(out, code, (w >> 31) & 1u ? "bl" : "b", target, ops);
        out->is_call = ((w >> 31) & 1u) != 0;
        return true;
    }

    /* B.cond. */
    if ((w & 0xff000010u) == 0x54000000u) {
        uint64_t target = addr + (uint64_t)(sign_extend((w >> 5) & 0x7ffffu, 19) * 4);
        char mnem[8];
        snprintf(mnem, sizeof(mnem), "b.%s", COND_NAME[w & 15u]);
        snprintf(ops, sizeof(ops), "0x%llx", (unsigned long long)target);
        put_branch(out, code, mnem, target, ops);
        return true;
    }

    /* CBZ/CBNZ. */
    if ((w & 0x7e000000u) == 0x34000000u) {
        uint64_t target = addr + (uint64_t)(sign_extend((w >> 5) & 0x7ffffu, 19) * 4);
        reg_name(r1, sizeof(r1), SF(w), RD(w), false);
        snprintf(ops, sizeof(ops), "%s, 0x%llx", r1, (unsigned long long)target);
        put_branch(out, code, ((w >> 24) & 1u) ? "cbnz" : "cbz", target, ops);
        return true;
    }

    /* TBZ/TBNZ. */
    if ((w & 0x7e000000u) == 0x36000000u) {
        unsigned bitpos = (((w >> 31) & 1u) << 5) | ((w >> 19) & 31u);
        uint64_t target = addr + (uint64_t)(sign_extend((w >> 5) & 0x3fffu, 14) * 4);
        reg_name(r1, sizeof(r1), bitpos >= 32 ? 1 : SF(w), RD(w), false);
        snprintf(ops, sizeof(ops), "%s, #%u, 0x%llx", r1, bitpos,
                 (unsigned long long)target);
        put_branch(out, code, ((w >> 24) & 1u) ? "tbnz" : "tbz", target, ops);
        return true;
    }

    /* ADR/ADRP: op/immlo vary, bits 28-24 are 10000. */
    if ((w & 0x1f000000u) == 0x10000000u) {
        bool page = ((w >> 31) & 1u) != 0;
        int64_t imm = sign_extend((((w >> 29) & 3u) << 19) | ((w >> 5) & 0x7ffffu), 21);
        uint64_t target = page ? (addr & ~0xfffull) + (uint64_t)(imm * 4096)
                               : addr + (uint64_t)imm;
        reg_name(r1, sizeof(r1), 1, RD(w), false);
        snprintf(ops, sizeof(ops), "%s, 0x%llx", r1, (unsigned long long)target);
        put_insn(out, code, 4, page ? "adrp" : "adr", ops);
        return true;
    }
    return false;
}

/* Decode a logical bitmask immediate; returns false when the encoding
 * is reserved (element size above the register width, or N set on a
 * 32-bit form). */
static bool decode_bitmask_imm(uint32_t w, int sf, uint64_t *value_out) {
    unsigned n = (w >> 22) & 1u;
    unsigned immr = (w >> 16) & 63u;
    unsigned imms = (w >> 10) & 63u;
    if (!sf && n) return false;
    unsigned x = (n << 6) | (~imms & 63u);
    int len = -1;
    for (int i = 6; i >= 0; i--) {
        if (x & (1u << i)) { len = i; break; }
    }
    if (len < 1) return false;
    unsigned levels = (1u << len) - 1u;
    unsigned s = imms & levels;
    unsigned r = immr & levels;
    unsigned esize = 1u << len;
    if (!sf && esize > 32) return false;
    uint64_t welem = (esize == 64) ? (~0ull >> (63 - s)) : ((1ull << (s + 1)) - 1ull);
    /* Rotate right by r within the element (r < esize <= 64). */
    if (r) welem = (welem >> r) | (welem << (esize - r));
    uint64_t value = 0;
    unsigned width = sf ? 64 : 32;
    for (unsigned off = 0; off < width; off += esize) value |= welem << off;
    *value_out = value;
    return true;
}

static bool dec_dp_imm(uint32_t w, const uint8_t *code, td_insn_t *out) {
    char ops[144];
    char rd[16], rn[16], imm[32];
    int sf = SF(w);

    /* Add/subtract immediate: sf op S 100010 sh imm12 Rn Rd. */
    if ((w & 0x1f000000u) == 0x11000000u) {
        bool sub = ((w >> 30) & 1u) != 0;
        bool setflags = ((w >> 29) & 1u) != 0;
        bool sh = ((w >> 22) & 1u) != 0;
        uint64_t immv = ((uint64_t)((w >> 10) & 0xfffu)) << (sh ? 12 : 0);
        fmt_imm(imm, sizeof(imm), (int64_t)immv);
        reg_name(rn, sizeof(rn), sf, RN(w), true);
        if (!setflags && immv == 0 && (RD(w) == 31) != (RN(w) == 31)) {
            reg_name(rd, sizeof(rd), sf, RN(w), true);
            snprintf(ops, sizeof(ops), "%s, %s", reg_name(rn, sizeof(rn), sf, RD(w), true), rd);
            put_insn(out, code, 4, "mov", ops);
            return true;
        }
        if (setflags && RD(w) == 31) {
            snprintf(ops, sizeof(ops), "%s, %s", rn, imm);
            put_insn(out, code, 4, sub ? "cmp" : "cmn", ops);
            return true;
        }
        reg_name(rd, sizeof(rd), sf, RD(w), !setflags);
        snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, imm);
        char mnem[8];
        snprintf(mnem, sizeof(mnem), "%s%s", sub ? "sub" : "add", setflags ? "s" : "");
        put_insn(out, code, 4, mnem, ops);
        return true;
    }

    /* Logical immediate: sf opc 100100 N immr imms Rn Rd. */
    if ((w & 0x1f800000u) == 0x12000000u) {
        static const char *const logic_name[4] = { "and", "orr", "eor", "ands" };
        unsigned opc = (w >> 29) & 3u;
        uint64_t value = 0;
        if (!decode_bitmask_imm(w, sf, &value)) return false;
        snprintf(imm, sizeof(imm), "#0x%llx", (unsigned long long)value);
        reg_name(rn, sizeof(rn), sf, RN(w), false);
        if (opc == 3 && RD(w) == 31) {
            snprintf(ops, sizeof(ops), "%s, %s", rn, imm);
            put_insn(out, code, 4, "tst", ops);
            return true;
        }
        if (opc == 1 && RN(w) == 31) {
            reg_name(rd, sizeof(rd), sf, RD(w), false);
            snprintf(ops, sizeof(ops), "%s, %s", rd, imm);
            put_insn(out, code, 4, "mov", ops);
            return true;
        }
        reg_name(rd, sizeof(rd), sf, RD(w), false);
        snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, imm);
        put_insn(out, code, 4, logic_name[opc], ops);
        return true;
    }

    /* Move wide immediate: sf opc 100101 hw imm16 Rd. */
    if ((w & 0x1f800000u) == 0x12800000u) {
        unsigned opc = (w >> 29) & 3u;
        unsigned hw = (w >> 21) & 3u;
        uint64_t imm16 = (w >> 5) & 0xffffu;
        if (!sf && hw > 1) return false;
        reg_name(rd, sizeof(rd), sf, RD(w), false);
        if (opc == 2) { /* movz */
            uint64_t v = imm16 << (hw * 16u);
            snprintf(imm, sizeof(imm), "#0x%llx", (unsigned long long)v);
            snprintf(ops, sizeof(ops), "%s, %s", rd, imm);
            put_insn(out, code, 4, "mov", ops);
            return true;
        }
        if (opc == 0) { /* movn */
            uint64_t mask = sf ? ~0ull : 0xffffffffull;
            uint64_t v = ~(imm16 << (hw * 16u)) & mask;
            int64_t mag = (int64_t)(~v + 1ull);
            snprintf(imm, sizeof(imm), "#-0x%llx", (unsigned long long)mag);
            snprintf(ops, sizeof(ops), "%s, %s", rd, imm);
            put_insn(out, code, 4, "mov", ops);
            return true;
        }
        if (opc == 3) { /* movk */
            if (hw) snprintf(imm, sizeof(imm), "#0x%llx, lsl #%u",
                             (unsigned long long)imm16, hw * 16u);
            else snprintf(imm, sizeof(imm), "#0x%llx", (unsigned long long)imm16);
            snprintf(ops, sizeof(ops), "%s, %s", rd, imm);
            put_insn(out, code, 4, "movk", ops);
            return true;
        }
        return false; /* opc 01 is reserved */
    }

    /* Bitfield: sf opc 100110 N immr imms Rn Rd (SBFM/BFM/UBFM). */
    if ((w & 0x1f800000u) == 0x13000000u) {
        unsigned opc = (w >> 29) & 3u;
        unsigned n = (w >> 22) & 1u;
        unsigned immr = (w >> 16) & 63u;
        unsigned imms = (w >> 10) & 63u;
        unsigned size = sf ? 64 : 32;
        if (opc == 3 || (sf && !n) || (!sf && n)) return false;
        if (immr >= size || imms >= size) return false;
        reg_name(rd, sizeof(rd), sf, RD(w), false);
        reg_name(rn, sizeof(rn), sf, RN(w), false);
        if (opc == 0) { /* SBFM */
            char src[16];
            reg_name(src, sizeof(src), 0, RN(w), false);
            if (immr == 0 && (imms == 7 || imms == 15 || (sf && imms == 31))) {
                const char *mnem = imms == 7 ? "sxtb" : imms == 15 ? "sxth" : "sxtw";
                snprintf(ops, sizeof(ops), "%s, %s", rd, src);
                put_insn(out, code, 4, mnem, ops); return true;
            }
            if (imms == size - 1) {
                snprintf(ops, sizeof(ops), "%s, %s, #%u", rd, rn, immr);
                put_insn(out, code, 4, "asr", ops); return true;
            }
            snprintf(ops, sizeof(ops), "%s, %s, #%u, #%u", rd, rn, immr, imms);
            put_insn(out, code, 4, "sbfm", ops); return true;
        }
        if (opc == 2) { /* UBFM */
            char src[16];
            reg_name(src, sizeof(src), 0, RN(w), false);
            if (immr == 0 && (imms == 7 || imms == 15)) {
                snprintf(ops, sizeof(ops), "%s, %s", rd, src);
                put_insn(out, code, 4, imms == 7 ? "uxtb" : "uxth", ops);
                return true;
            }
            if (imms == size - 1) {
                snprintf(ops, sizeof(ops), "%s, %s, #%u", rd, rn, immr);
                put_insn(out, code, 4, "lsr", ops); return true;
            }
            if (immr == imms + 1) {
                snprintf(ops, sizeof(ops), "%s, %s, #%u", rd, rn, size - immr);
                put_insn(out, code, 4, "lsl", ops); return true;
            }
            snprintf(ops, sizeof(ops), "%s, %s, #%u, #%u", rd, rn, immr, imms);
            put_insn(out, code, 4, "ubfm", ops); return true;
        }
        /* BFM: bfi when inserting (immr > imms), bfxil otherwise. */
        if (immr > imms) {
            snprintf(ops, sizeof(ops), "%s, %s, #%u, #%u",
                     rd, rn, size - immr, imms + 1);
            put_insn(out, code, 4, "bfi", ops); return true;
        }
        snprintf(ops, sizeof(ops), "%s, %s, #%u, #%u",
                 rd, rn, immr, imms - immr + 1);
        put_insn(out, code, 4, "bfxil", ops); return true;
    }

    /* Extract: sf 00 100111 N 0 Rm imms Rn Rd; ror when Rn == Rm. */
    if ((w & 0x1f800000u) == 0x13800000u) {
        unsigned n = (w >> 22) & 1u;
        unsigned imms = (w >> 10) & 63u;
        unsigned size = sf ? 64 : 32;
        if (((w >> 21) & 1u) || (sf && !n) || (!sf && n) || imms >= size) return false;
        char rm[16];
        reg_name(rd, sizeof(rd), sf, RD(w), false);
        reg_name(rn, sizeof(rn), sf, RN(w), false);
        reg_name(rm, sizeof(rm), sf, RM(w), false);
        snprintf(imm, sizeof(imm), "#0x%x", imms);
        if (RN(w) == RM(w)) {
            snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, imm);
            put_insn(out, code, 4, "ror", ops); return true;
        }
        snprintf(ops, sizeof(ops), "%s, %s, %s, %s", rd, rn, rm, imm);
        put_insn(out, code, 4, "extr", ops); return true;
    }
    return false;
}

static bool dec_dp_reg(uint32_t w, const uint8_t *code, td_insn_t *out) {
    char ops[144];
    char rd[16], rn[16], rm[16], operand[64], imm[32];
    int sf = SF(w);
    unsigned group = (w >> 24) & 31u;

    /* Multiply: sf 00 11011 op54 Rm o0 Ra Rn Rd (MADD/MSUB and long). */
    if (group == 0x1bu) {
        unsigned sub = (w >> 21) & 7u;
        bool neg = ((w >> 15) & 1u) != 0;
        reg_name(rn, sizeof(rn), sf, RN(w), false);
        reg_name(rm, sizeof(rm), sf, RM(w), false);
        reg_name(rd, sizeof(rd), sf, RD(w), false);
        if (sub == 0) {
            unsigned ra = (w >> 10) & 31u;
            if (ra == 31) {
                snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, rm);
                put_insn(out, code, 4, neg ? "mneg" : "mul", ops);
            } else {
                reg_name(operand, sizeof(operand), sf, ra, false);
                snprintf(ops, sizeof(ops), "%s, %s, %s, %s", rd, rn, rm, operand);
                put_insn(out, code, 4, neg ? "msub" : "madd", ops);
            }
            return true;
        }
        if ((sub & 3u) == 1u) { /* long multiply: dest x, sources w */
            unsigned ra = (w >> 10) & 31u;
            bool unsig = (sub & 4u) != 0;
            reg_name(rn, sizeof(rn), 0, RN(w), false);
            reg_name(rm, sizeof(rm), 0, RM(w), false);
            reg_name(rd, sizeof(rd), 1, RD(w), false);
            const char *base = unsig ? (neg ? "umsubl" : "umaddl")
                                   : (neg ? "smsubl" : "smaddl");
            const char *alias = unsig ? (neg ? "umnegl" : "umull")
                                      : (neg ? "smnegl" : "smull");
            if (ra == 31) {
                snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, rm);
                put_insn(out, code, 4, alias, ops);
            } else {
                reg_name(operand, sizeof(operand), 1, ra, false);
                snprintf(ops, sizeof(ops), "%s, %s, %s, %s", rd, rn, rm, operand);
                put_insn(out, code, 4, base, ops);
            }
            return true;
        }
        return false;
    }

    /* Add/subtract and logical, shifted register. */
    if (group == 0x0bu && ((w >> 21) & 1u) == 0) {
        bool sub = ((w >> 30) & 1u) != 0;
        bool setflags = ((w >> 29) & 1u) != 0;
        unsigned amount = (w >> 10) & 63u;
        if (!sf && amount >= 32) return false;
        reg_name(rn, sizeof(rn), sf, RN(w), false);
        reg_name(rm, sizeof(rm), sf, RM(w), false);
        fmt_shifted(operand, sizeof(operand), rm, (w >> 22) & 3u, amount, false);
        if (setflags && RD(w) == 31) {
            snprintf(ops, sizeof(ops), "%s, %s", rn, operand);
            put_insn(out, code, 4, sub ? "cmp" : "cmn", ops); return true;
        }
        if (!setflags && sub && RN(w) == 31 && ((w >> 22) & 3u) == 0 && amount == 0) {
            reg_name(rd, sizeof(rd), sf, RD(w), false);
            snprintf(ops, sizeof(ops), "%s, %s", rd, rm);
            put_insn(out, code, 4, "neg", ops); return true;
        }
        if (setflags && sub && RN(w) == 31 && ((w >> 22) & 3u) == 0 && amount == 0) {
            reg_name(rd, sizeof(rd), sf, RD(w), false);
            snprintf(ops, sizeof(ops), "%s, %s", rd, rm);
            put_insn(out, code, 4, "negs", ops); return true;
        }
        reg_name(rd, sizeof(rd), sf, RD(w), false);
        snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, operand);
        char mnem[8];
        snprintf(mnem, sizeof(mnem), "%s%s", sub ? "sub" : "add", setflags ? "s" : "");
        put_insn(out, code, 4, mnem, ops); return true;
    }
    if (group == 0x0au) {
        static const char *const logic_name[4] = { "and", "orr", "eor", "ands" };
        unsigned opc = (w >> 29) & 3u;
        bool invert = ((w >> 21) & 1u) != 0;
        unsigned amount = (w >> 10) & 63u;
        if (!sf && amount >= 32) return false;
        reg_name(rn, sizeof(rn), sf, RN(w), false);
        reg_name(rm, sizeof(rm), sf, RM(w), false);
        fmt_shifted(operand, sizeof(operand), rm, (w >> 22) & 3u, amount, false);
        if (opc == 3 && RD(w) == 31) {
            snprintf(ops, sizeof(ops), "%s, %s", rn, operand);
            put_insn(out, code, 4, "tst", ops); return true;
        }
        if (opc == 1 && RN(w) == 31 && !invert) {
            reg_name(rd, sizeof(rd), sf, RD(w), false);
            snprintf(ops, sizeof(ops), "%s, %s", rd, operand);
            put_insn(out, code, 4, "mov", ops); return true;
        }
        if (opc == 1 && RN(w) == 31 && invert &&
            ((w >> 22) & 3u) == 0 && amount == 0) {
            reg_name(rd, sizeof(rd), sf, RD(w), false);
            snprintf(ops, sizeof(ops), "%s, %s", rd, rm);
            put_insn(out, code, 4, "mvn", ops); return true;
        }
        reg_name(rd, sizeof(rd), sf, RD(w), false);
        snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, operand);
        put_insn(out, code, 4, logic_name[opc], ops); return true;
    }

    /* Add/subtract extended register (sp-aware, extension by option). */
    if (group == 0x0bu && ((w >> 21) & 1u) == 1) {
        bool sub = ((w >> 30) & 1u) != 0;
        bool setflags = ((w >> 29) & 1u) != 0;
        unsigned opt = (w >> 13) & 7u;
        unsigned amount = (w >> 10) & 7u;
        if (((w >> 22) & 3u) != 0) return false;
        reg_name(rn, sizeof(rn), sf, RN(w), true);
        reg_name(rm, sizeof(rm), (opt == 3 || opt == 7) ? 1 : 0, RM(w), false);
        snprintf(operand, sizeof(operand), "%s, %s #%u", rm, EXT_NAME[opt], amount);
        if (amount == 0 && opt == 3) snprintf(operand, sizeof(operand), "%s", rm);
        else if (amount == 0) snprintf(operand, sizeof(operand), "%s, %s", rm, EXT_NAME[opt]);
        if (setflags && RD(w) == 31) {
            snprintf(ops, sizeof(ops), "%s, %s", rn, operand);
            put_insn(out, code, 4, sub ? "cmp" : "cmn", ops); return true;
        }
        reg_name(rd, sizeof(rd), sf, RD(w), !setflags);
        snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, operand);
        char mnem[8];
        snprintf(mnem, sizeof(mnem), "%s%s", sub ? "sub" : "add", setflags ? "s" : "");
        put_insn(out, code, 4, mnem, ops); return true;
    }

    /* Data-processing register, miscellaneous group: sf op S 11010 …. */
    if (group == 0x1au) {
        unsigned sub_ = (w >> 21) & 7u;
        bool op = ((w >> 30) & 1u) != 0;
        bool setflags = ((w >> 29) & 1u) != 0;
        if (sub_ == 0) { /* adc/sbc (with carry) */
            if (((w >> 10) & 63u) != 0) return false;
            reg_name(rn, sizeof(rn), sf, RN(w), false);
            reg_name(rm, sizeof(rm), sf, RM(w), false);
            if (op && setflags && RN(w) == 31) {
                snprintf(ops, sizeof(ops), "%s, %s", reg_name(rd, sizeof(rd), sf, RD(w), false), rm);
                put_insn(out, code, 4, "ngc", ops); return true;
            }
            reg_name(rd, sizeof(rd), sf, RD(w), false);
            snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, rm);
            char mnem[8];
            snprintf(mnem, sizeof(mnem), "%s%s", op ? "sbc" : "adc", setflags ? "s" : "");
            put_insn(out, code, 4, mnem, ops); return true;
        }
        if (sub_ == 2) { /* conditional compare, register or immediate */
            unsigned cond = (w >> 12) & 15u;
            unsigned nzcv = w & 15u;
            bool imm_form = ((w >> 11) & 1u) != 0;
            if (((w >> 29) & 1u) == 0) return false;
            reg_name(rn, sizeof(rn), sf, RN(w), false);
            if (imm_form) {
                snprintf(imm, sizeof(imm), "#0x%x", RM(w));
            } else {
                if (((w >> 10) & 1u) != 0) return false;
                reg_name(imm, sizeof(imm), sf, RM(w), false);
            }
            snprintf(ops, sizeof(ops), "%s, %s, #0x%x, %s",
                     rn, imm, nzcv, COND_NAME[cond]);
            put_insn(out, code, 4, op ? "ccmp" : "ccmn", ops); return true;
        }
        if (sub_ == 4) { /* conditional select: op/bit10 pick the form */
            unsigned cond = (w >> 12) & 15u;
            if (((w >> 11) & 1u) == 0) {
                bool o2 = ((w >> 10) & 1u) != 0;
                reg_name(rd, sizeof(rd), sf, RD(w), false);
                reg_name(rn, sizeof(rn), sf, RN(w), false);
                reg_name(rm, sizeof(rm), sf, RM(w), false);
                if (RN(w) == RM(w)) {
                    /* Alias forms encode the inverted condition. */
                    if (!op && o2) {
                        snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, COND_NAME[cond ^ 1u]);
                        put_insn(out, code, 4, "cinc", ops); return true;
                    }
                    if (op && !o2) {
                        snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, COND_NAME[cond ^ 1u]);
                        put_insn(out, code, 4, "cinv", ops); return true;
                    }
                    if (op && o2) {
                        snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, COND_NAME[cond ^ 1u]);
                        put_insn(out, code, 4, "cneg", ops); return true;
                    }
                }
                if (RN(w) == 31 && RM(w) == 31 && !op && o2) {
                    snprintf(ops, sizeof(ops), "%s, %s", rd, COND_NAME[cond ^ 1u]);
                    put_insn(out, code, 4, "cset", ops); return true;
                }
                if (RN(w) == 31 && RM(w) == 31 && op && !o2) {
                    snprintf(ops, sizeof(ops), "%s, %s", rd, COND_NAME[cond ^ 1u]);
                    put_insn(out, code, 4, "csetm", ops); return true;
                }
                snprintf(ops, sizeof(ops), "%s, %s, %s, %s",
                         rd, rn, rm, COND_NAME[cond]);
                const char *mnem = op ? (o2 ? "csneg" : "csinv")
                                      : (o2 ? "csinc" : "csel");
                put_insn(out, code, 4, mnem, ops); return true;
            }
            return false;
        }
        if (sub_ == 6) { /* data-processing 1-source and 2-source */
            if (setflags) return false;
            unsigned opcode = (w >> 10) & 63u;
            reg_name(rd, sizeof(rd), sf, RD(w), false);
            reg_name(rn, sizeof(rn), sf, RN(w), false);
            if (RM(w) == 31 && opcode <= 5) {
                const char *mnem = NULL;
                if (opcode == 0) mnem = "rbit";
                else if (opcode == 1) mnem = "rev16";
                else if (opcode == 2) mnem = sf ? "rev32" : "rev";
                else if (opcode == 3 && sf) mnem = "rev";
                else if (opcode == 4) mnem = "clz";
                else if (opcode == 5) mnem = "cls";
                if (!mnem) return false;
                snprintf(ops, sizeof(ops), "%s, %s", rd, rn);
                put_insn(out, code, 4, mnem, ops); return true;
            }
            reg_name(rm, sizeof(rm), sf, RM(w), false);
            const char *mnem = NULL;
            if (opcode == 2) mnem = "udiv";
            else if (opcode == 3) mnem = "sdiv";
            else if (opcode == 8) mnem = "lsl";
            else if (opcode == 9) mnem = "lsr";
            else if (opcode == 10) mnem = "asr";
            else if (opcode == 11) mnem = "ror";
            if (!mnem) return false;
            snprintf(ops, sizeof(ops), "%s, %s, %s", rd, rn, rm);
            put_insn(out, code, 4, mnem, ops); return true;
        }
        return false;
    }
    return false;
}

/* Load/store register name by size and opc (00 str, 01 ldr, 10 signed
 * to 64-bit, 11 signed to 32-bit); table[form][size]. */
static const char *ls_mnemonic(unsigned form, unsigned size) {
    static const char *const names[4][4] = {
        { "strb", "strh", "str", "str" },
        { "ldrb", "ldrh", "ldr", "ldr" },
        { "ldrsb", "ldrsh", "ldrsw", NULL },
        { "ldrsb", "ldrsh", NULL, NULL },
    };
    if (size > 3) return NULL;
    return names[form][size];
}

static bool dec_ldst(uint32_t w, uint64_t addr, const uint8_t *code,
                     td_insn_t *out) {
    char ops[144];
    char rt[16], rn[16], rt2[16], imm[32];

    /* Load literal: opc 011000 imm19 Rt (prfm is opc 11, left as .inst). */
    if ((w & 0x3f000000u) == 0x18000000u) {
        unsigned opc = (w >> 30) & 3u;
        if (opc == 3) return false;
        uint64_t target = addr + (uint64_t)(sign_extend((w >> 5) & 0x7ffffu, 19) * 4);
        const char *mnem = opc == 0 ? "ldr" : opc == 1 ? "ldr" : "ldrsw";
        reg_name(rt, sizeof(rt), opc == 0 ? 0 : 1, RD(w), false);
        snprintf(ops, sizeof(ops), "%s, 0x%llx", rt, (unsigned long long)target);
        put_insn(out, code, 4, mnem, ops); return true;
    }

    /* Load/store pair: opc 101 V mode L imm7 Rt2 Rn Rt. */
    if ((w & 0x3a000000u) == 0x28000000u && ((w >> 26) & 1u) == 0) {
        unsigned opc = (w >> 30) & 3u;
        unsigned mode = (w >> 23) & 7u;
        bool load = ((w >> 22) & 1u) != 0;
        if (opc == 1 || opc == 3) return false; /* SIMD pair: .inst */
        if (mode != 1 && mode != 2 && mode != 3) return false;
        int sf = opc == 2 ? 1 : 0;
        int64_t offset = sign_extend((w >> 15) & 0x7fu, 7) * (sf ? 8 : 4);
        reg_name(rt, sizeof(rt), sf, RD(w), true);
        reg_name(rt2, sizeof(rt2), sf, (w >> 10) & 31u, true);
        reg_name(rn, sizeof(rn), 1, RN(w), true);
        fmt_imm(imm, sizeof(imm), offset);
        if (mode == 2) { /* signed offset */
            if (offset == 0) snprintf(ops, sizeof(ops), "%s, %s, [%s]", rt, rt2, rn);
            else snprintf(ops, sizeof(ops), "%s, %s, [%s, %s]", rt, rt2, rn, imm);
        } else if (mode == 3) { /* pre-index */
            snprintf(ops, sizeof(ops), "%s, %s, [%s, %s]!", rt, rt2, rn, imm);
        } else { /* post-index */
            snprintf(ops, sizeof(ops), "%s, %s, [%s], %s", rt, rt2, rn, imm);
        }
        put_insn(out, code, 4, load ? "ldp" : "stp", ops); return true;
    }

    /* Load/store single register: size 111 V 0x …, V must be 0 here. */
    if (((w >> 26) & 1u) == 0 && ((w & 0x3f000000u) == 0x38000000u ||
                                  (w & 0x3f000000u) == 0x39000000u)) {
        unsigned size = (w >> 30) & 3u;
        unsigned opc = (w >> 22) & 3u;
        bool unsigned_imm = ((w >> 24) & 1u) != 0;
        const char *mnem = ls_mnemonic(opc, size);
        if (!mnem) return false;
        int rt_sf = opc == 2 ? 1 : opc == 3 ? 0 : (size == 3 ? 1 : 0);
        reg_name(rt, sizeof(rt), rt_sf, RD(w), false);
        reg_name(rn, sizeof(rn), 1, RN(w), true);
        if (unsigned_imm) {
            uint64_t offset = ((uint64_t)((w >> 10) & 0xfffu)) << size;
            fmt_imm(imm, sizeof(imm), (int64_t)offset);
            if (offset == 0) snprintf(ops, sizeof(ops), "%s, [%s]", rt, rn);
            else snprintf(ops, sizeof(ops), "%s, [%s, %s]", rt, rn, imm);
            put_insn(out, code, 4, mnem, ops); return true;
        }
        if (((w >> 21) & 1u) != 0) { /* register offset */
            unsigned opt = (w >> 13) & 7u;
            bool scaled = ((w >> 12) & 1u) != 0;
            char rm[16];
            reg_name(rm, sizeof(rm), (opt == 3 || opt == 7) ? 1 : 0, RM(w), false);
            if (opt == 3) { /* uxtx shown as lsl when scaled */
                if (scaled) snprintf(ops, sizeof(ops), "%s, [%s, %s, lsl #%u]",
                                     rt, rn, rm, size);
                else snprintf(ops, sizeof(ops), "%s, [%s, %s]", rt, rn, rm);
            } else if (scaled) {
                snprintf(ops, sizeof(ops), "%s, [%s, %s, %s #%u]",
                         rt, rn, rm, EXT_NAME[opt], size);
            } else {
                snprintf(ops, sizeof(ops), "%s, [%s, %s, %s]",
                         rt, rn, rm, EXT_NAME[opt]);
            }
            put_insn(out, code, 4, mnem, ops); return true;
        }
        /* Immediate9: unscaled / unprivileged / pre- / post-index. */
        {
            int64_t offset = sign_extend((w >> 12) & 0x1ffu, 9);
            unsigned idx = (w >> 10) & 3u;
            fmt_imm(imm, sizeof(imm), offset);
            const char *use_mnem = mnem;
            static const char *const unscaled_name[4][4] = {
                { "sturb", "sturh", "stur", "stur" },
                { "ldurb", "ldurh", "ldur", "ldur" },
                { "ldursb", "ldursh", "ldursw", NULL },
                { "ldursb", "ldursh", NULL, NULL },
            };
            static const char *const unpriv_name[4][4] = {
                { "sttrb", "sttrh", "sttr", "sttr" },
                { "ldtrb", "ldtrh", "ldtr", "ldtr" },
                { "ldtrsb", "ldtrsh", "ldtrsw", NULL },
                { "ldtrsb", "ldtrsh", NULL, NULL },
            };
            if (idx == 0) use_mnem = unscaled_name[opc][size];
            else if (idx == 2) use_mnem = unpriv_name[opc][size];
            if (!use_mnem) return false;
            if (idx == 1) { /* post-index */
                snprintf(ops, sizeof(ops), "%s, [%s], %s", rt, rn, imm);
            } else if (idx == 3) { /* pre-index */
                snprintf(ops, sizeof(ops), "%s, [%s, %s]!", rt, rn, imm);
            } else if (offset == 0) {
                snprintf(ops, sizeof(ops), "%s, [%s]", rt, rn);
            } else {
                snprintf(ops, sizeof(ops), "%s, [%s, %s]", rt, rn, imm);
            }
            put_insn(out, code, 4, use_mnem, ops); return true;
        }
    }
    return false;
}

size_t td_disasm_aarch64_one(const uint8_t *code, size_t max_len, uint64_t addr,
                             bool big_endian, td_insn_t *out) {
    memset(out, 0, sizeof(*out));
    out->addr = addr;
    if (!code || max_len == 0) return 0;
    if (max_len < 4) {
        char ops[16];
        snprintf(ops, sizeof(ops), "#0x%x", code[0]);
        put_insn(out, code, 1, ".byte", ops);
        return 1;
    }
    uint32_t w;
    if (big_endian) {
        w = ((uint32_t)code[0] << 24) | ((uint32_t)code[1] << 16) |
            ((uint32_t)code[2] << 8) | (uint32_t)code[3];
    } else {
        w = (uint32_t)code[0] | ((uint32_t)code[1] << 8) |
            ((uint32_t)code[2] << 16) | ((uint32_t)code[3] << 24);
    }
    if (dec_branch_sys(w, addr, code, out)) return 4;
    if (dec_dp_imm(w, code, out)) return 4;
    if (dec_dp_reg(w, code, out)) return 4;
    if (dec_ldst(w, addr, code, out)) return 4;
    char ops[24];
    snprintf(ops, sizeof(ops), "0x%08x", w);
    put_insn(out, code, 4, ".inst", ops);
    return 4;
}
