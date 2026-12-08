# Ideas synthesis for tam-dump

Starter synthesis gathering ideas from binary dumpers, ELF analyzers,
core dump triagers, and TUI hex inspectors.

## Layout and formatting (hexdump, xxd, hexyl)
- **Adopt:** Canonical hex + ASCII (`-C`, `hexdump`) as the base hex layout
  with duplicate-line squeezing (`*`, `-v` to disable).
- **Adopt:** `xxd` power modes: reverse hex→binary (`-r`), C include array
  (`-i`), binary bits (`-b`), plain hex (`-p`), width (`-c`), grouping
  (`-g`), uppercase (`-u`), offset shift (`-o`).
- **Adopt:** `hexyl` semantic byte-category colorization (`0x00` dim,
  printable ASCII cyan, whitespace/control green, non-ASCII yellow) and
  `--border=auto|unicode|ascii|none` with `TERM=linux` ASCII fallback.

## ELF and disassembly (objdump, llvm-objdump, readelf, nm)
- **Adopt:** Unified ELF header, security flags (PIE/NX/RELRO), program
  headers, sections, symbols, dynamic tags, relocations, and notes.
- **Adopt:** Disassembly with Intel/AT&T toggle (`-M intel|att`), raw
  bytes toggle (`--no-show-raw-insn`), symbol resolution, and
  control-flow jump arrows (`--visualize-jumps`).
- **Consider (PH06):** nm-style symbol inspection: full symbol details,
  defined/undefined/dynamic filters, sort/selection controls, stable
  machine-friendly output for pipelines, and an interactive TUI symbol
  browser that jumps to hex/disassembly.
- **Reject:** `libbfd`, `libelf`, `libdw`, and `capstone` external
  dependencies — keep `tam-dump` pure C17 + libc + `libtam`.

## Core dumps and interactive TUI (gdb, eu-readelf, hxedit, dhex)
- **Adopt:** Core triage view decoding `NT_PRPSINFO`, `NT_SIGINFO`,
  `NT_PRSTATUS`, `NT_FILE`, `NT_AUXV`, frame-pointer stack walk, `$rip`
  disassembly, and `$rsp` stack preview.
- **Adopt:** Live Data Inspector panel (`u8..u64`, `i8..i64`, `f32/f64`,
  bits, UTF-8, LE/BE toggle) and cross-view `Enter`/`Backspace` jumping.
- **Consider (PH05):** Side-by-side binary diff (`dhex` style) and
  per-block Shannon entropy sparklines.
