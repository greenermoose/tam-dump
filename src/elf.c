#include "tam_dump.h"

#include <elf.h>
#include <stdlib.h>
#include <string.h>

bool td_is_elf(const td_buf_t *b) {
    return b && b->len >= 16 &&
           b->data[0] == ELFMAG0 && b->data[1] == ELFMAG1 &&
           b->data[2] == ELFMAG2 && b->data[3] == ELFMAG3;
}

static void copy_cstr(const td_buf_t *b, size_t off, char *dst, size_t cap) {
    if (!cap) return;
    dst[0] = '\0';
    if (!b || off >= b->len) return;
    size_t i = 0;
    while (off + i < b->len && i + 1 < cap && b->data[off + i] != '\0') {
        uint8_t c = b->data[off + i];
        dst[i] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
        i++;
    }
    dst[i] = '\0';
}

static size_t align4(size_t n) {
    return (n + 3u) & ~(size_t)3u;
}

static void parse_note_chunk(const td_buf_t *b, td_elf_t *e, size_t off, size_t len, size_t align) {
    if (off > b->len || len > b->len - off) return;
    if (align != 4 && align != 8) align = 4;
    size_t pos = off;
    size_t end = off + len;
    while (pos + 12 <= end) {
        uint32_t namesz = 0, descsz = 0, type = 0;
        if (!td_read_u32(b, pos, e->big_endian, &namesz) ||
            !td_read_u32(b, pos + 4, e->big_endian, &descsz) ||
            !td_read_u32(b, pos + 8, e->big_endian, &type)) {
            break;
        }
        pos += 12;
        size_t name_aligned = (align == 8) ? ((namesz + 7u) & ~(size_t)7u) : align4(namesz);
        size_t desc_aligned = (align == 8) ? ((descsz + 7u) & ~(size_t)7u) : align4(descsz);
        /* Linux ELF notes almost always use 4-byte alignment even in ELF64 PT_NOTE */
        if (align == 8 && (pos + name_aligned > end || pos + name_aligned + desc_aligned > end)) {
            name_aligned = align4(namesz);
            desc_aligned = align4(descsz);
        }
        if (namesz > end - pos || name_aligned > end - pos) break;
        size_t name_off = pos;
        pos += name_aligned;
        if (descsz > end - pos) break;
        size_t desc_off = pos;

        td_note_t *nn = realloc(e->notes, (e->note_count + 1) * sizeof(*nn));
        if (!nn) break;
        e->notes = nn;
        td_note_t *nt = &e->notes[e->note_count++];
        memset(nt, 0, sizeof(*nt));
        copy_cstr(b, name_off, nt->name, sizeof(nt->name));
        nt->type = type;
        nt->desc_off = desc_off;
        nt->desc_len = descsz;

        if (strcmp(nt->name, "GNU") == 0 && type == NT_GNU_BUILD_ID && descsz <= sizeof(e->build_id)) {
            e->has_build_id = true;
            e->build_id_len = descsz;
            memcpy(e->build_id, b->data + desc_off, descsz);
        }

        if (desc_aligned > end - pos) break;
        pos += desc_aligned;
    }
}

static void parse_symtab(const td_buf_t *b, td_elf_t *e, const td_shdr_t *sh, bool is_dyn) {
    if (sh->link >= e->shdr_count) return;
    const td_shdr_t *strtab = &e->shdrs[sh->link];
    size_t entsz = e->is_64 ? 24 : 16;
    if (sh->entsize >= entsz) entsz = (size_t)sh->entsize;
    if (sh->offset > b->len || sh->size > b->len - sh->offset) return;

    size_t count = (size_t)(sh->size / entsz);
    if (count == 0 || count > 200000) return;

    td_sym_t *ns = realloc(e->syms, (e->sym_count + count) * sizeof(*ns));
    if (!ns) return;
    e->syms = ns;

    for (size_t i = 0; i < count; i++) {
        size_t off = (size_t)sh->offset + i * entsz;
        uint32_t st_name = 0;
        uint64_t st_val = 0, st_size = 0;
        uint8_t st_info = 0, st_other = 0;
        uint16_t st_shndx = 0;

        if (e->is_64) {
            if (!td_read_u32(b, off, e->big_endian, &st_name) ||
                !td_read_u8(b, off + 4, &st_info) ||
                !td_read_u8(b, off + 5, &st_other) ||
                !td_read_u16(b, off + 6, e->big_endian, &st_shndx) ||
                !td_read_u64(b, off + 8, e->big_endian, &st_val) ||
                !td_read_u64(b, off + 16, e->big_endian, &st_size)) {
                break;
            }
        } else {
            uint32_t v32 = 0, s32 = 0;
            if (!td_read_u32(b, off, e->big_endian, &st_name) ||
                !td_read_u32(b, off + 4, e->big_endian, &v32) ||
                !td_read_u32(b, off + 8, e->big_endian, &s32) ||
                !td_read_u8(b, off + 12, &st_info) ||
                !td_read_u8(b, off + 13, &st_other) ||
                !td_read_u16(b, off + 14, e->big_endian, &st_shndx)) {
                break;
            }
            st_val = v32;
            st_size = s32;
        }

        if (st_name == 0 && st_val == 0 && st_size == 0) continue;
        td_sym_t *sym = &e->syms[e->sym_count++];
        memset(sym, 0, sizeof(*sym));
        if (st_name < strtab->size && strtab->offset + st_name < b->len) {
            copy_cstr(b, (size_t)(strtab->offset + st_name), sym->name, sizeof(sym->name));
        }
        sym->value = st_val;
        sym->size = st_size;
        sym->info = st_info;
        sym->other = st_other;
        sym->shndx = st_shndx;
        sym->is_dynamic = is_dyn;
    }
}

static void parse_dynamic(const td_buf_t *b, td_elf_t *e, const td_shdr_t *sh) {
    const td_shdr_t *strtab = (sh->link < e->shdr_count) ? &e->shdrs[sh->link] : NULL;
    size_t entsz = e->is_64 ? 16 : 8;
    if (sh->offset > b->len || sh->size > b->len - sh->offset) return;
    size_t count = (size_t)(sh->size / entsz);
    if (count == 0 || count > 4096) return;

    e->dyns = calloc(count, sizeof(*e->dyns));
    if (!e->dyns) return;

    for (size_t i = 0; i < count; i++) {
        size_t off = (size_t)sh->offset + i * entsz;
        int64_t tag = 0;
        uint64_t val = 0;
        if (e->is_64) {
            uint64_t t64 = 0;
            if (!td_read_u64(b, off, e->big_endian, &t64) ||
                !td_read_u64(b, off + 8, e->big_endian, &val)) break;
            tag = (int64_t)t64;
        } else {
            uint32_t t32 = 0, v32 = 0;
            if (!td_read_u32(b, off, e->big_endian, &t32) ||
                !td_read_u32(b, off + 4, e->big_endian, &v32)) break;
            tag = (int32_t)t32;
            val = v32;
        }
        if (tag == DT_NULL) break;
        td_dyn_t *d = &e->dyns[e->dyn_count++];
        d->tag = tag;
        d->val = val;
        if (strtab && (tag == DT_NEEDED || tag == DT_SONAME || tag == DT_RPATH || tag == DT_RUNPATH)) {
            if (val < strtab->size && strtab->offset + val < b->len) {
                copy_cstr(b, (size_t)(strtab->offset + val), d->str, sizeof(d->str));
            }
        }
        if (tag == DT_BIND_NOW || (tag == DT_FLAGS && (val & DF_BIND_NOW)) ||
            (tag == DT_FLAGS_1 && (val & DF_1_NOW))) {
            e->has_full_relro = e->has_relro;
        }
        if (tag == DT_FLAGS_1 && (val & DF_1_PIE)) {
            e->has_pie = true;
        }
    }
}

bool td_elf_parse(const td_buf_t *b, td_elf_t *e) {
    memset(e, 0, sizeof(*e));
    if (!td_is_elf(b)) return false;

    uint8_t cls = b->data[EI_CLASS];
    uint8_t data = b->data[EI_DATA];
    if (cls != ELFCLASS32 && cls != ELFCLASS64) return false;
    if (data != ELFDATA2LSB && data != ELFDATA2MSB) return false;

    e->is_64 = (cls == ELFCLASS64);
    e->big_endian = (data == ELFDATA2MSB);
    e->osabi = b->data[EI_OSABI];

    uint16_t phentsize = 0, shentsize = 0;
    if (e->is_64) {
        if (b->len < 64) return false;
        td_read_u16(b, 16, e->big_endian, &e->e_type);
        td_read_u16(b, 18, e->big_endian, &e->e_machine);
        td_read_u32(b, 20, e->big_endian, &e->e_version);
        td_read_u64(b, 24, e->big_endian, &e->e_entry);
        td_read_u64(b, 32, e->big_endian, &e->e_phoff);
        td_read_u64(b, 40, e->big_endian, &e->e_shoff);
        td_read_u32(b, 48, e->big_endian, &e->e_flags);
        td_read_u16(b, 54, e->big_endian, &phentsize);
        td_read_u16(b, 56, e->big_endian, &e->e_phnum);
        td_read_u16(b, 58, e->big_endian, &shentsize);
        td_read_u16(b, 60, e->big_endian, &e->e_shnum);
        td_read_u16(b, 62, e->big_endian, &e->e_shstrndx);
    } else {
        if (b->len < 52) return false;
        uint32_t entry32 = 0, phoff32 = 0, shoff32 = 0;
        td_read_u16(b, 16, e->big_endian, &e->e_type);
        td_read_u16(b, 18, e->big_endian, &e->e_machine);
        td_read_u32(b, 20, e->big_endian, &e->e_version);
        td_read_u32(b, 24, e->big_endian, &entry32);
        td_read_u32(b, 28, e->big_endian, &phoff32);
        td_read_u32(b, 32, e->big_endian, &shoff32);
        td_read_u32(b, 36, e->big_endian, &e->e_flags);
        td_read_u16(b, 42, e->big_endian, &phentsize);
        td_read_u16(b, 44, e->big_endian, &e->e_phnum);
        td_read_u16(b, 46, e->big_endian, &shentsize);
        td_read_u16(b, 48, e->big_endian, &e->e_shnum);
        td_read_u16(b, 50, e->big_endian, &e->e_shstrndx);
        e->e_entry = entry32;
        e->e_phoff = phoff32;
        e->e_shoff = shoff32;
    }

    e->valid = true;

    /* Program headers */
    size_t min_ph = e->is_64 ? 56 : 32;
    if (e->e_phnum > 0 && phentsize >= min_ph && e->e_phoff < b->len) {
        size_t max_ph = (b->len - (size_t)e->e_phoff) / phentsize;
        size_t cnt = e->e_phnum < max_ph ? e->e_phnum : max_ph;
        e->phdrs = calloc(cnt, sizeof(*e->phdrs));
        if (e->phdrs) {
            e->phdr_count = cnt;
            for (size_t i = 0; i < cnt; i++) {
                size_t off = (size_t)e->e_phoff + i * phentsize;
                td_phdr_t *p = &e->phdrs[i];
                if (e->is_64) {
                    td_read_u32(b, off,      e->big_endian, &p->type);
                    td_read_u32(b, off + 4,  e->big_endian, &p->flags);
                    td_read_u64(b, off + 8,  e->big_endian, &p->offset);
                    td_read_u64(b, off + 16, e->big_endian, &p->vaddr);
                    td_read_u64(b, off + 24, e->big_endian, &p->paddr);
                    td_read_u64(b, off + 32, e->big_endian, &p->filesz);
                    td_read_u64(b, off + 40, e->big_endian, &p->memsz);
                    td_read_u64(b, off + 48, e->big_endian, &p->align);
                } else {
                    uint32_t o32 = 0, v32 = 0, p32 = 0, fs32 = 0, ms32 = 0, al32 = 0;
                    td_read_u32(b, off,      e->big_endian, &p->type);
                    td_read_u32(b, off + 4,  e->big_endian, &o32);
                    td_read_u32(b, off + 8,  e->big_endian, &v32);
                    td_read_u32(b, off + 12, e->big_endian, &p32);
                    td_read_u32(b, off + 16, e->big_endian, &fs32);
                    td_read_u32(b, off + 20, e->big_endian, &ms32);
                    td_read_u32(b, off + 24, e->big_endian, &p->flags);
                    td_read_u32(b, off + 28, e->big_endian, &al32);
                    p->offset = o32; p->vaddr = v32; p->paddr = p32;
                    p->filesz = fs32; p->memsz = ms32; p->align = al32;
                }
                if (p->type == PT_GNU_STACK && !(p->flags & PF_X)) e->has_nx = true;
                if (p->type == PT_GNU_RELRO) e->has_relro = true;
                if (p->type == PT_INTERP && p->offset < b->len) {
                    copy_cstr(b, (size_t)p->offset, e->interp, sizeof(e->interp));
                    if (e->e_type == ET_DYN) e->has_pie = true;
                }
                if (p->type == PT_NOTE && p->offset < b->len && p->filesz <= b->len - p->offset) {
                    parse_note_chunk(b, e, (size_t)p->offset, (size_t)p->filesz, (size_t)p->align);
                }
            }
        }
    }

    /* Section headers */
    size_t min_sh = e->is_64 ? 64 : 40;
    if (e->e_shnum > 0 && shentsize >= min_sh && e->e_shoff < b->len) {
        size_t max_sh = (b->len - (size_t)e->e_shoff) / shentsize;
        size_t cnt = e->e_shnum < max_sh ? e->e_shnum : max_sh;
        e->shdrs = calloc(cnt, sizeof(*e->shdrs));
        uint32_t *name_offs = calloc(cnt, sizeof(uint32_t));
        if (e->shdrs && name_offs) {
            e->shdr_count = cnt;
            for (size_t i = 0; i < cnt; i++) {
                size_t off = (size_t)e->e_shoff + i * shentsize;
                td_shdr_t *s = &e->shdrs[i];
                if (e->is_64) {
                    td_read_u32(b, off,      e->big_endian, &name_offs[i]);
                    td_read_u32(b, off + 4,  e->big_endian, &s->type);
                    td_read_u64(b, off + 8,  e->big_endian, &s->flags);
                    td_read_u64(b, off + 16, e->big_endian, &s->addr);
                    td_read_u64(b, off + 24, e->big_endian, &s->offset);
                    td_read_u64(b, off + 32, e->big_endian, &s->size);
                    td_read_u32(b, off + 40, e->big_endian, &s->link);
                    td_read_u32(b, off + 44, e->big_endian, &s->info);
                    td_read_u64(b, off + 48, e->big_endian, &s->addralign);
                    td_read_u64(b, off + 56, e->big_endian, &s->entsize);
                } else {
                    uint32_t fl32 = 0, ad32 = 0, of32 = 0, sz32 = 0, al32 = 0, es32 = 0;
                    td_read_u32(b, off,      e->big_endian, &name_offs[i]);
                    td_read_u32(b, off + 4,  e->big_endian, &s->type);
                    td_read_u32(b, off + 8,  e->big_endian, &fl32);
                    td_read_u32(b, off + 12, e->big_endian, &ad32);
                    td_read_u32(b, off + 16, e->big_endian, &of32);
                    td_read_u32(b, off + 20, e->big_endian, &sz32);
                    td_read_u32(b, off + 24, e->big_endian, &s->link);
                    td_read_u32(b, off + 28, e->big_endian, &s->info);
                    td_read_u32(b, off + 32, e->big_endian, &al32);
                    td_read_u32(b, off + 36, e->big_endian, &es32);
                    s->flags = fl32; s->addr = ad32; s->offset = of32;
                    s->size = sz32; s->addralign = al32; s->entsize = es32;
                }
            }
            if (e->e_shstrndx < cnt) {
                const td_shdr_t *shstr = &e->shdrs[e->e_shstrndx];
                for (size_t i = 0; i < cnt; i++) {
                    if (name_offs[i] < shstr->size && shstr->offset + name_offs[i] < b->len) {
                        copy_cstr(b, (size_t)(shstr->offset + name_offs[i]),
                                  e->shdrs[i].name, sizeof(e->shdrs[i].name));
                    }
                }
            }
            for (size_t i = 0; i < cnt; i++) {
                if (e->shdrs[i].type == SHT_SYMTAB) parse_symtab(b, e, &e->shdrs[i], false);
                else if (e->shdrs[i].type == SHT_DYNSYM) parse_symtab(b, e, &e->shdrs[i], true);
                else if (e->shdrs[i].type == SHT_DYNAMIC) parse_dynamic(b, e, &e->shdrs[i]);
                else if (e->shdrs[i].type == SHT_NOTE && e->phdr_count == 0) {
                    parse_note_chunk(b, e, (size_t)e->shdrs[i].offset, (size_t)e->shdrs[i].size,
                                     (size_t)e->shdrs[i].addralign);
                }
            }
        }
        free(name_offs);
    }

    return true;
}

void td_elf_free(td_elf_t *e) {
    if (!e) return;
    free(e->phdrs);
    free(e->shdrs);
    free(e->syms);
    free(e->dyns);
    free(e->notes);
    memset(e, 0, sizeof(*e));
}

const char *td_elf_type_name(uint16_t t) {
    switch (t) {
    case ET_NONE: return "NONE";
    case ET_REL:  return "REL (Relocatable)";
    case ET_EXEC: return "EXEC (Executable)";
    case ET_DYN:  return "DYN (Shared / PIE)";
    case ET_CORE: return "CORE (Core Dump)";
    default:      return "UNKNOWN";
    }
}

const char *td_elf_machine_name(uint16_t m) {
    switch (m) {
    case EM_386:     return "x86 (i386)";
    case EM_X86_64:  return "x86_64";
    case EM_ARM:     return "ARM";
    case EM_AARCH64: return "AArch64";
    case EM_RISCV:   return "RISC-V";
    case EM_MIPS:    return "MIPS";
    case EM_PPC64:   return "PowerPC64";
    default:         return "Unknown";
    }
}

const char *td_elf_pt_name(uint32_t p) {
    switch (p) {
    case PT_NULL:         return "NULL";
    case PT_LOAD:         return "LOAD";
    case PT_DYNAMIC:      return "DYNAMIC";
    case PT_INTERP:       return "INTERP";
    case PT_NOTE:         return "NOTE";
    case PT_SHLIB:        return "SHLIB";
    case PT_PHDR:         return "PHDR";
    case PT_TLS:          return "TLS";
    case PT_GNU_EH_FRAME: return "GNU_EH_FRAME";
    case PT_GNU_STACK:    return "GNU_STACK";
    case PT_GNU_RELRO:    return "GNU_RELRO";
#ifdef PT_GNU_PROPERTY
    case PT_GNU_PROPERTY: return "GNU_PROPERTY";
#endif
    default:              return "OTHER";
    }
}

const char *td_elf_sht_name(uint32_t s) {
    switch (s) {
    case SHT_NULL:          return "NULL";
    case SHT_PROGBITS:      return "PROGBITS";
    case SHT_SYMTAB:        return "SYMTAB";
    case SHT_STRTAB:        return "STRTAB";
    case SHT_RELA:          return "RELA";
    case SHT_HASH:          return "HASH";
    case SHT_DYNAMIC:       return "DYNAMIC";
    case SHT_NOTE:          return "NOTE";
    case SHT_NOBITS:        return "NOBITS";
    case SHT_REL:           return "REL";
    case SHT_DYNSYM:        return "DYNSYM";
    case SHT_INIT_ARRAY:    return "INIT_ARRAY";
    case SHT_FINI_ARRAY:    return "FINI_ARRAY";
    case SHT_GNU_HASH:      return "GNU_HASH";
    case SHT_GNU_versym:    return "VERSYM";
    case SHT_GNU_verneed:   return "VERNEED";
    default:                return "OTHER";
    }
}

bool td_elf_vaddr_to_offset(const td_elf_t *e, uint64_t vaddr, size_t *off_out) {
    if (!e || !e->valid) return false;
    for (size_t i = 0; i < e->phdr_count; i++) {
        const td_phdr_t *p = &e->phdrs[i];
        if (p->type == PT_LOAD && vaddr >= p->vaddr && vaddr - p->vaddr < p->filesz) {
            *off_out = (size_t)(p->offset + (vaddr - p->vaddr));
            return true;
        }
    }
    for (size_t i = 0; i < e->shdr_count; i++) {
        const td_shdr_t *s = &e->shdrs[i];
        if (s->type != SHT_NOBITS && s->addr != 0 && vaddr >= s->addr && vaddr - s->addr < s->size) {
            *off_out = (size_t)(s->offset + (vaddr - s->addr));
            return true;
        }
    }
    return false;
}

bool td_elf_offset_to_vaddr(const td_elf_t *e, size_t off, uint64_t *vaddr_out,
                            const char **sec_name_out) {
    if (!e || !e->valid) return false;
    if (sec_name_out) *sec_name_out = NULL;
    for (size_t i = 0; i < e->shdr_count; i++) {
        const td_shdr_t *s = &e->shdrs[i];
        if (s->type != SHT_NOBITS && off >= s->offset && off - s->offset < s->size) {
            if (sec_name_out && s->name[0]) *sec_name_out = s->name;
            if (s->addr != 0) {
                *vaddr_out = s->addr + (off - s->offset);
                return true;
            }
        }
    }
    for (size_t i = 0; i < e->phdr_count; i++) {
        const td_phdr_t *p = &e->phdrs[i];
        if (p->type == PT_LOAD && off >= p->offset && off - p->offset < p->filesz) {
            *vaddr_out = p->vaddr + (off - p->offset);
            return true;
        }
    }
    return false;
}

bool td_elf_find_symbol(const td_elf_t *e, uint64_t addr,
                        const char **name_out, uint64_t *delta_out) {
    if (!e || !e->valid || addr == 0) return false;
    const td_sym_t *best = NULL;
    uint64_t best_delta = UINT64_MAX;
    for (size_t i = 0; i < e->sym_count; i++) {
        const td_sym_t *s = &e->syms[i];
        if (!s->name[0] || s->value == 0 || addr < s->value) continue;
        uint64_t d = addr - s->value;
        if (s->size > 0 && d >= s->size) continue;
        if (s->size == 0 && d > 0x10000) continue;
        if (d < best_delta || (d == best_delta && best && best->is_dynamic && !s->is_dynamic)) {
            best = s;
            best_delta = d;
        }
    }
    if (!best) return false;
    if (name_out) *name_out = best->name;
    if (delta_out) *delta_out = best_delta;
    return true;
}

const td_shdr_t *td_elf_find_section(const td_elf_t *e, const char *name) {
    if (!e || !e->valid || !name) return NULL;
    for (size_t i = 0; i < e->shdr_count; i++) {
        if (strcmp(e->shdrs[i].name, name) == 0) return &e->shdrs[i];
    }
    return NULL;
}

const td_sym_t *td_elf_find_symbol_by_name(const td_elf_t *e, const char *name) {
    if (!e || !e->valid || !name) return NULL;
    const td_sym_t *fallback = NULL;
    for (size_t i = 0; i < e->sym_count; i++) {
        if (strcmp(e->syms[i].name, name) == 0) {
            if (!e->syms[i].is_dynamic) return &e->syms[i];
            fallback = &e->syms[i];
        }
    }
    return fallback;
}

void td_elf_print_header(const td_elf_t *e, const td_theme_t *t, FILE *out) {
    if (!e || !e->valid) return;
    fprintf(out, "%sELF Header:%s\n", t->c_bold, t->c_reset);
    fprintf(out, "  Class:       %s (%s-endian)\n",
            e->is_64 ? "ELF64" : "ELF32", e->big_endian ? "big" : "little");
    fprintf(out, "  Type:        %s\n", td_elf_type_name(e->e_type));
    fprintf(out, "  Machine:     %s\n", td_elf_machine_name(e->e_machine));
    fprintf(out, "  Entry point: %s0x%llx%s\n", t->c_addr, (unsigned long long)e->e_entry, t->c_reset);
    fprintf(out, "  Headers:     %zu program headers, %zu section headers, %zu symbols\n",
            e->phdr_count, e->shdr_count, e->sym_count);
    if (e->interp[0]) fprintf(out, "  Interpreter: %s\n", e->interp);
    if (e->has_build_id) {
        fprintf(out, "  Build ID:    ");
        for (size_t i = 0; i < e->build_id_len; i++) fprintf(out, "%02x", e->build_id[i]);
        fputc('\n', out);
    }
    if (e->e_type == ET_EXEC || e->e_type == ET_DYN) {
        fprintf(out, "  Security:    PIE=%s  NX=%s  RELRO=%s\n",
                e->has_pie ? "yes" : "no",
                e->has_nx ? "yes" : "no",
                e->has_full_relro ? "full" : (e->has_relro ? "partial" : "no"));
    }
}

void td_elf_print_phdrs(const td_elf_t *e, const td_theme_t *t, FILE *out) {
    if (!e || !e->valid) return;
    fprintf(out, "%sProgram Headers (%zu):%s\n", t->c_bold, e->phdr_count, t->c_reset);
    fprintf(out, "  %-13s %-10s %-14s %-10s %-10s %s\n",
            "Type", "Offset", "VirtAddr", "FileSiz", "MemSiz", "Flg");
    for (size_t i = 0; i < e->phdr_count; i++) {
        const td_phdr_t *p = &e->phdrs[i];
        char flg[4] = {
            (p->flags & PF_R) ? 'R' : '-',
            (p->flags & PF_W) ? 'W' : '-',
            (p->flags & PF_X) ? 'X' : '-',
            '\0'
        };
        fprintf(out, "  %-13s %s0x%08llx%s %s0x%012llx%s 0x%08llx 0x%08llx %s\n",
                td_elf_pt_name(p->type),
                t->c_offset, (unsigned long long)p->offset, t->c_reset,
                t->c_addr, (unsigned long long)p->vaddr, t->c_reset,
                (unsigned long long)p->filesz, (unsigned long long)p->memsz, flg);
    }
}

void td_elf_print_shdrs(const td_elf_t *e, const td_theme_t *t, FILE *out) {
    if (!e || !e->valid) return;
    fprintf(out, "%sSection Headers (%zu):%s\n", t->c_bold, e->shdr_count, t->c_reset);
    fprintf(out, "  [Nr] %-20s %-11s %-14s %-10s %-10s Flg\n",
            "Name", "Type", "Address", "Offset", "Size");
    for (size_t i = 0; i < e->shdr_count; i++) {
        const td_shdr_t *s = &e->shdrs[i];
        char flg[5];
        size_t fi = 0;
        if (s->flags & SHF_WRITE)     flg[fi++] = 'W';
        if (s->flags & SHF_ALLOC)     flg[fi++] = 'A';
        if (s->flags & SHF_EXECINSTR) flg[fi++] = 'X';
        if (s->flags & SHF_STRINGS)   flg[fi++] = 'S';
        flg[fi] = '\0';
        fprintf(out, "  [%2zu] %s%-20s%s %-11s %s0x%012llx%s 0x%08llx 0x%08llx %s\n",
                i, t->c_sym, s->name[0] ? s->name : "<null>", t->c_reset,
                td_elf_sht_name(s->type),
                t->c_addr, (unsigned long long)s->addr, t->c_reset,
                (unsigned long long)s->offset, (unsigned long long)s->size, flg);
    }
}

static const char *sym_type_name(uint8_t info) {
    switch (ELF64_ST_TYPE(info)) {
    case STT_NOTYPE:  return "NOTYPE";
    case STT_OBJECT:  return "OBJECT";
    case STT_FUNC:    return "FUNC";
    case STT_SECTION: return "SECTION";
    case STT_FILE:    return "FILE";
    default:          return "OTHER";
    }
}

static const char *sym_bind_name(uint8_t info) {
    switch (ELF64_ST_BIND(info)) {
    case STB_LOCAL:  return "LOCAL";
    case STB_GLOBAL: return "GLOBAL";
    case STB_WEAK:   return "WEAK";
    default:         return "OTHER";
    }
}

void td_elf_print_syms(const td_elf_t *e, const td_theme_t *t, FILE *out) {
    if (!e || !e->valid) return;
    fprintf(out, "%sSymbols (%zu):%s\n", t->c_bold, e->sym_count, t->c_reset);
    fprintf(out, "  %-16s %-8s %-7s %-6s %-4s %s\n",
            "Value", "Size", "Type", "Bind", "Tbl", "Name");
    for (size_t i = 0; i < e->sym_count; i++) {
        const td_sym_t *s = &e->syms[i];
        if (!s->name[0]) continue;
        fprintf(out, "  %s0x%014llx%s %8llu %-7s %-6s %-4s %s%s%s\n",
                t->c_addr, (unsigned long long)s->value, t->c_reset,
                (unsigned long long)s->size,
                sym_type_name(s->info), sym_bind_name(s->info),
                s->is_dynamic ? "dyn" : "sym",
                t->c_sym, s->name, t->c_reset);
    }
}

void td_elf_print_dynamic(const td_elf_t *e, const td_theme_t *t, FILE *out) {
    if (!e || !e->valid) return;
    fprintf(out, "%sDynamic Section (%zu):%s\n", t->c_bold, e->dyn_count, t->c_reset);
    for (size_t i = 0; i < e->dyn_count; i++) {
        const td_dyn_t *d = &e->dyns[i];
        const char *tname = "OTHER";
        switch (d->tag) {
        case DT_NEEDED:  tname = "NEEDED"; break;
        case DT_SONAME:  tname = "SONAME"; break;
        case DT_RPATH:   tname = "RPATH"; break;
        case DT_RUNPATH: tname = "RUNPATH"; break;
        case DT_INIT:    tname = "INIT"; break;
        case DT_FINI:    tname = "FINI"; break;
        case DT_PLTGOT:  tname = "PLTGOT"; break;
        case DT_FLAGS:   tname = "FLAGS"; break;
        case DT_FLAGS_1: tname = "FLAGS_1"; break;
        default: break;
        }
        if (d->str[0]) {
            fprintf(out, "  %-12s [%s]\n", tname, d->str);
        } else {
            fprintf(out, "  %-12s 0x%llx\n", tname, (unsigned long long)d->val);
        }
    }
}

void td_elf_print_notes(const td_buf_t *b, const td_elf_t *e, const td_theme_t *t, FILE *out) {
    (void)b;
    if (!e || !e->valid) return;
    fprintf(out, "%sELF Notes (%zu):%s\n", t->c_bold, e->note_count, t->c_reset);
    for (size_t i = 0; i < e->note_count; i++) {
        const td_note_t *n = &e->notes[i];
        fprintf(out, "  %-12s type=0x%x  offset=0x%zx  size=%zu\n",
                n->name[0] ? n->name : "<none>", n->type, n->desc_off, n->desc_len);
    }
}
