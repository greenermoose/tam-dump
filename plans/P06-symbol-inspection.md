# P06: Symbol inspection for interactive use and pipelines (0.6.0, proposed)

Status: Proposed (2026-12-07)

## Goal

Make binary symbol inspection a first-class `tam-dump` workflow, inspired by
`nm`, while keeping tam-dump's existing ELF/hex/disassembly/TUI model and
zero third-party dependency rule.

This phase is a proposal for Fred's review. It does not start implementation.

## Why

`tam-dump` already shows symbol tables (`--syms`) and can disassemble a named
symbol (`--disassemble=SYM`). That covers basic cases, but it is not yet a
full "inspect this binary's symbols" tool:

- CLI output is not yet positioned as a stable pipeline format.
- There are no nm-style filters (defined/undefined/dynamic/local/global),
  sort controls, or symbol selection helpers for large binaries.
- The TUI has no dedicated symbol browser with full details and jump-to-symbol
  navigation from a searchable list.

## Proposed scope

### CLI / pipeline mode

- Keep `--syms` as the human-readable symbol table, and extend it with full
  symbol details in aligned columns:
  value/address, size, type, binding, visibility, section/index, and name.
- Add symbol selection/filter options (names to be decided during
  implementation, following existing tam-dump style), such as:
  - defined / undefined / imported-exported views
  - dynamic vs. static symbol table selection
  - section/name substring or exact match filters
  - sort by address, name, size, or type
- Add a stable machine-friendly output mode for pipelines (candidate:
  `--syms-format=table|plain|tsv|jsonl`, final name/shape decided at
  implementation). Records must be line-oriented, stable across terminal
  width, and safe to parse with common shell tools.
- Preserve raw symbol names by default; optional demangling can be added as
  a display mode only if it does not require external libraries.

### Interactive TUI mode

- Add a Symbol Browser view or a first-class Symbols subview in Structure:
  searchable/filterable list, selected-symbol detail pane, and counts.
- Show full details for the selected symbol (address, size, type, binding,
  visibility, section/index, file/ELF context, raw/demangled name as
  available).
- `Enter` jumps from a symbol to its mapped address in Hex and/or
  Disassembly; `Backspace` returns through existing jump history.
- Keep behavior read-only and `TERM=linux` safe (ASCII fallback, 16-color
  friendly, no new keybinding conflicts with tam-idol).

### Shared behavior

- Reuse the existing self-contained ELF parser; extend symbol metadata
  decoding where needed (`st_size`, `st_info`, `st_other`, section/index).
- Handle ET_REL/ET_EXEC/ET_DYN/ET_CORE inputs consistently where symbols are
  present.
- Keep stdin/file behavior explicit for pipeline use.

## Non-goals

- No external `nm`/`objdump`/`readelf` subprocesses.
- No `libbfd`, `libelf`, `libdw`, or demangler library dependency.
- No DWARF type/signature recovery in this phase (DWARF line info remains
  PH05 0.5.1 work).
- No symbol editing/relocation/patching; TUI remains read-only.

## Acceptance checks (for implementation later)

- Unit tests cover symbol decoding/classification, filters, sorting, and
  stable machine-friendly record formatting.
- CLI tests cover human symbol output, filtered views, and pipeline-friendly
  output on sample ELF fixtures (including stripped/dynamic-symbol cases as
  applicable).
- PTY tests cover symbol browser navigation, detail display, and jump to
  hex/disassembly in both `TERM=xterm-256color` and `TERM=linux`.
- `make test` and `make sanitize` pass with zero warnings/sanitizer findings.
- `README`, `ROADMAP.md`, keybindings docs (if TUI keys change), and this
  plan are updated in the same change.

## Risks / decisions to confirm

- **Output contract:** pick one machine-friendly format first (TSV or JSONL)
  to avoid over-design; keep it stable.
- **Demangling:** decide whether minimal built-in demangling is worth it, or
  defer until it can be done without adding dependencies/complexity.
- **TUI placement:** either extend Structure/Symbols or add a dedicated view;
  choose based on keybinding space and existing navigation flow.
- **Large binaries:** symbol lists can be big; use paging/filtering and avoid
  eager expensive formatting.

## Suggested milestone split

- **0.6.0a / slice 1:** CLI symbol detail columns + filters/sort + stable
  pipeline output + tests.
- **0.6.0b / slice 2:** TUI symbol browser/details + jump integration + PTY
  tests + docs.
