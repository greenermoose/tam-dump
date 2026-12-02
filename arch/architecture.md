# tam-dump architecture

`tam-dump` is a single native C17 executable linking only the C standard
library, `libm` (for `log2`), Linux `<elf.h>`, and `libtam` (`libtam.a`).
It has no third-party library dependencies.

## Module layout

- `include/tam_dump.h`: shared data structures (`td_buf_t`, `td_opts_t`,
  `td_elf_t`, `td_core_t`, `td_insn_t`, `td_theme_t`) and internal APIs.
- `src/io.c`: file (`mmap`/`pread`) and `stdin` reader, bounds-checked
  endian readers (`td_u16`, `td_u32`, `td_u64`), and size/offset parser.
- `src/hex.c`: canonical hex+ASCII dumper, semantic byte-category color
  classifier, Unicode/ASCII border renderer, duplicate-line squeezer,
  `xxd` modes (`-b`, `-p`, `-i`, `-r`), and `--strings` extractor.
- `src/elf.c`: self-contained ELF32/ELF64 parser for headers, program
  headers, sections, symbols, dynamic entries, relocations, notes,
  security flags (PIE/NX/RELRO), and `vaddr ↔ offset` translation.
- `src/disasm.c`: self-contained x86_64 instruction decoder with Intel
  and AT&T formatting, symbol resolution, and intra-function jump arrow
  layout (`--visualize-jumps`).
- `src/core.c`: self-contained `ET_CORE` note decoder (`NT_PRPSINFO`,
  `NT_SIGINFO`, `NT_PRSTATUS`, `NT_FILE`, `NT_AUXV`) and frame-pointer
  stack walker across `PT_LOAD` segments.
- `src/diff.c`: offset-aligned side-by-side byte comparison with changed
  byte marking, length and first-difference summaries, and a capped
  changed-offset list.
- `src/entropy.c`: per-block Shannon entropy calculation, CLI bars, and
  the TUI sparkline.
- `src/tui.c`: 4-view interactive TUI built on `libtam` (`tam_tty`,
  `tam_key`, `tam_pager`) with jump history, live data inspector, search,
  and `TERM=linux` degradation.
- `src/main.c`: CLI argument parser, auto-detection of file format and
  TTY vs. piped output, and mode dispatch.

## Safety invariants

- Every buffer read in `src/elf.c`, `src/disasm.c`, and `src/core.c` is
  bounds-checked against `td_buf_t.len`. Truncated or fuzzed ELF/core
  files degrade gracefully without out-of-bounds reads or integer
  overflows.
- All dynamic allocations are freed before exit so `make sanitize`
  (ASan + UBSan) passes with zero leaks or UB.
