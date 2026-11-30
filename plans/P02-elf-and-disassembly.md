# P02: ELF inspection and x86_64 disassembly (0.2.0)

Status: Done (2026-11-30)

## Goal

Add a self-contained ELF32/ELF64 parser and x86_64 disassembler using only
standard C/Linux system headers (`<elf.h>`) and `libtam` — zero external
disassembly or ELF library dependencies.

## Scope

- Self-contained bounds-checked ELF32/ELF64 parser (`src/elf.c`):
  - ELF header (`-h`) with security flags (PIE, NX, RELRO, Build-ID).
  - Program headers (`-l`), section headers (`-S`), symbol tables
    `.symtab`/`.dynsym` (`--syms`), dynamic entries, relocations, and
    ELF notes (`--notes`).
  - Section hex dump (`-x <section>`).
  - Virtual address ↔ file offset mapping and symbol lookup.
- Self-contained x86_64 disassembler (`src/disasm.c`):
  - Legacy prefixes, REX prefix, 1-byte and `0F` 2-byte opcodes, ModR/M,
    SIB, displacements, immediates, RIP-relative addressing, `endbr64`,
    multi-byte `nop`, and clean `.byte` fallback for unknown opcodes.
  - Intel (`-M intel`, default) and AT&T (`-M att`) syntax;
    `--no-show-raw-insn`; `-d` executable sections, `-D` all/raw,
    `-j <section>`, `--disassemble=<sym>`.
  - Control-flow jump visualization (`--visualize-jumps=auto|color|ascii|none`)
    with Unicode box arrows in `tam-last` and ASCII `/ | \` on `TERM=linux`.

## Acceptance checks

- Unit tests verify ELF parsing, `vaddr ↔ offset` translation, and x86_64
  disassembly + jump arrows against compiled ELF fixtures.
- `make test && make sanitize` pass cleanly.
