# readelf and eu-readelf (elfutils)

Starter notes from known design.

## What it is
C (GNU binutils / elfutils, GPLv3). Deep ELF structure and core note
inspectors.

## Ideas worth taking
- **Adopt (P02, 0.2.0):** Clean structured dumps of ELF headers (`-h`),
  program headers (`-l`), section headers (`-S`), symbol tables (`--syms`),
  notes (`--notes`), and section hex dumps (`-x <sec>`).
- **Adopt (P03, 0.3.0):** Full decoding of Linux `ET_CORE` notes
  (`NT_PRPSINFO`, `NT_SIGINFO`, `NT_PRSTATUS`, `NT_FILE`, `NT_AUXV`).
- **Adopt (P02, 0.2.0):** Direct ELF parsing without `libbfd` so malformed
  or stripped binaries are still inspectable.

## Things to avoid
- **Reject:** Requiring external `libelf`/`libdw` shared libraries; in
  `tam-dump` all ELF32/ELF64 and note parsing is self-contained C17 using
  standard `<elf.h>`.

## Where to look
- `man 1 readelf`, `man 5 elf`, `<elf.h>`.
