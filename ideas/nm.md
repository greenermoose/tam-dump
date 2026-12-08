# nm (GNU binutils / llvm-nm)

Starter notes from known design.

## What it is
C / C++ (GNU binutils, GPLv3; LLVM, Apache-2.0 with LLVM exception).
Lists symbols from object files, executables, shared libraries, and
archives.

## Ideas worth taking
- **Consider (PH06):** Rich symbol inspection for pipeline use: show full
  symbol details (value/address, size, type, binding, visibility,
  section/index, name) with filters for defined/undefined/dynamic/local/
  global symbols.
- **Consider (PH06):** Stable, script-friendly symbol output alongside the
  human table (for example plain/TSV/JSONL records) so `tam-dump` works in
  pipelines without scraping aligned columns; keep default output readable.
- **Consider (PH06):** Symbol sorting and selection controls (by address,
  name, size, or type; name/section filters) to make large binaries easy to
  inspect from the command line.
- **Consider (PH06):** Interactive symbol browser in the TUI: search/filter
  symbols, show full details for the selected symbol, and jump to its
  address in hex/disassembly/structure views (builds on existing `--syms`
  and `--disassemble=SYM`).
- **Consider:** Best-effort demangling as an optional display mode while
  preserving raw mangled names for exact matching and scripts.

## Things to avoid
- **Reject:** Spawning external `nm` or depending on `libbfd`/libelf; keep
  symbol extraction self-contained in tam-dump's C17 ELF parser.
- **Reject:** Making cryptic one-letter nm codes the only interface; keep
  readable labels and explicit machine-friendly output modes.
- **Reject:** Pipeline output that changes shape with terminal width or
  color; script output must be stable.

## Where to look
- `nm --help`, `man 1 nm`, LLVM `llvm-nm` docs, `<elf.h>` symbol table
  structures (`Elf64_Sym`, `STT_*`, `STB_*`, `STV_*`).
