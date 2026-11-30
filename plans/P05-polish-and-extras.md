# P05: Binary diff, entropy, DWARF, and rebinding (0.5.0)

Status: Planned

## Goal

Extend `tam-dump` with advanced comparative and structural analysis tools
while keeping zero third-party dependencies.

## Scope

- Side-by-side binary diff mode (`--diff <fileA> <fileB>`, inspired by
  `dhex`).
- Per-block Shannon entropy sparkline/bar chart to spot compressed,
  encrypted, or zero-filled regions.
- Self-contained DWARF `.debug_line` decoder for `file:line` annotations.
- AArch64 disassembler backend alongside x86_64.
- User `keymap.ini` rebinding via `libtam`'s key name parser.

## Acceptance checks

- Unit and CLI tests cover diff mode, entropy calculation, and custom
  keymaps.
- `make test && make sanitize` pass cleanly.
