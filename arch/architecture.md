# tam-dump architecture

`tam-dump` is a single native C17 executable linking only the C standard
library, `libm` (for `log2`), Linux `<elf.h>`, `libtam` (`libtam-tui`,
`libtam-actions`, `libtam-keymap`, `libtam`), and `libatom` (`libatom.a`,
for the graphical window). It has no third-party library dependencies.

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
  and AT&T formatting, symbol resolution, intra-function jump arrow
  layout (`--visualize-jumps`), and DWARF `file:line` annotations.
- `src/dwarf.c`: self-contained DWARF `.debug_line` decoder (v2-v5,
  32-bit format) producing address rows for `--lines` and disassembly
  annotations; DWARF64 and compressed sections are skipped.
- `src/core.c`: self-contained `ET_CORE` note decoder (`NT_PRPSINFO`,
  `NT_SIGINFO`, `NT_PRSTATUS`, `NT_FILE`, `NT_AUXV`) and frame-pointer
  stack walker across `PT_LOAD` segments.
- `src/diff.c`: offset-aligned side-by-side byte comparison with changed
  byte marking, length and first-difference summaries, and a capped
  changed-offset list.
- `src/entropy.c`: per-block Shannon entropy calculation, CLI bars, and
  the TUI sparkline.
- `src/binds.c`: shared `tam-dump` action table (`td_actions_new`,
  `td_binds_print`) used by both interactive faces.
- `src/view.h`, `src/view.c`: face-independent viewer core (`td_viewer_t`:
  overview/disasm builders, jump history, hex/ASCII search, reload/open,
  role styles, inspector/status formatters, and shared cell painting).
- `src/tui.c`: terminal face built on `libtam-tui` (`tam_tty`, `tam_tui`,
  prompts, menu, Guide, OSC 52 copy, `TERM=linux` degradation).
- `src/window.h`, `src/window.c`: graphical window built on `tam-atom`
  (`atom_win_header_add`, view tabs, 6 Structure buttons, `atom_grid`,
  Hex byte inspector with LE/BE button, `atom_find_bar`, Commands menu,
  Guide, and `atom_status`).
- `src/main.c`: CLI argument parser, `tam_ui_choose` face selection
  (`--gui` / `--tui`), no-file prompt dispatch, and CLI mode dispatch.

## Safety invariants

- Every buffer read in `src/elf.c`, `src/disasm.c`, `src/dwarf.c`, and
  `src/core.c` is
  bounds-checked against `td_buf_t.len`. Truncated or fuzzed ELF/core
  files degrade gracefully without out-of-bounds reads or integer
  overflows.
- All dynamic allocations are freed before exit so `make sanitize`
  (ASan + UBSan) passes with zero leaks or UB.
