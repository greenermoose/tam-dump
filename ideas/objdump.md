# GNU objdump and llvm-objdump

Starter notes from known design.

## What it is
C / C++ (GNU binutils, GPLv3; LLVM, Apache-2.0 with LLVM exception).
Standard ELF/object disassembler and section/header dumper.

## Ideas worth taking
- **Adopt (P02, 0.2.0):** `-d` (disassemble executable sections) and `-D`
  (disassemble all / raw bytes), plus `-j <section>` and `--disassemble=<sym>`.
- **Adopt (P02, 0.2.0):** `-M intel|att` syntax selection and
  `--no-show-raw-insn` for narrow terminals.
- **Adopt (P02, 0.2.0):** `--visualize-jumps[=color|ascii|none]` to draw
  control-flow branch arrows alongside disassembly.
- **Consider (P05, 0.5.0):** `-S` / `-l` source and line interleaving
  using a self-contained DWARF `.debug_line` decoder.

## Things to avoid
- **Reject:** `libbfd` global state and heavy multi-target plugin machinery.
  `tam-dump` uses a self-contained C17 ELF parser and x86_64 decoder.
- **Reject:** Splitting ELF metadata (`readelf`) and disassembly (`objdump`)
  into separate tools with incompatible flags.

## Where to look
- `objdump --help`, `man 1 objdump`, LLVM `llvm-objdump` docs.
