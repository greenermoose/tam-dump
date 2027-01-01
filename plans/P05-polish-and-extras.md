# P05: Binary diff, entropy, DWARF, and rebinding (0.5.0-0.5.4)

Status: In progress (0.6.3 code done 2027-01-01; Fred trial pending)

## Goal

Extend `tam-dump` with advanced comparative and structural analysis tools
while keeping zero third-party dependencies.

## Versions

| Version | Scope | Status |
| --- | --- | --- |
| **0.5.0** | Side-by-side binary diff and per-block Shannon entropy | Done (2026-12-02) |
| **0.5.1** | Fix the PTY test hang; the program is unchanged | Done (2026-12-25) |
| **0.6.1** | Self-contained DWARF `.debug_line` decoder for `file:line` annotations | Done (2027-01-01) |
| **0.6.2** | AArch64 disassembler backend alongside x86_64 | Done (2027-01-01) |
| **0.6.3** | User key rebinding via `libtam-tui` action files and key files | Done (2027-01-01) |

A patch release may complete planned phase work (decision 2026-12-02),
because P05 bundles five independent features.

## 0.5.0: Binary diff and entropy

### Side-by-side binary diff (`src/diff.c`)

- `tam-dump --diff FILE_A FILE_B`.
- Offset-aligned raw byte comparison, not ELF-aware.
- Default 8 bytes per side so an 80-column line contains the offset,
  both hex columns, and both ASCII columns. `-c` may widen it.
- Changed bytes use the error/symbol colours and uppercase hex; `!`
  marks rows containing a difference or a length mismatch.
- Missing bytes on the shorter side are blank-padded.
- Identical ranges short-circuit to a summary with no hex rows.
- Summary reports lengths, compared range, differing byte count and
  percentage, first difference, and a capped list of changed offsets.
- `-s`, `-n`, and `-o` are honoured. `-` (stdin) is allowed for at most
  one side.
- Exit status is 0 when the comparison succeeds, even when files
  differ; usage and I/O errors return nonzero.

### Entropy analysis (`src/entropy.c`)

- Shannon entropy in bits per byte, 0.0-8.0.
- CLI `--entropy[=BLOCK]`, default 256-byte blocks.
- Per block: offset, value, a 32-cell bar, and the block size.
- Unicode eighth-block bars; ASCII fallback on `TERM=linux`,
  `TERM=dumb`, or `--border=ascii`.
- Summary: block count, minimum, average, and maximum.
- `-s`, `-n`, and `-o` are honoured.
- The TUI overview shows a downsampled sparkline (maximum block entropy
  per cell) with range and average. The hex inspector shows the current
  block's entropy.
- Links `libm` for `log2`; this is a standard system library, not a
  third-party dependency.

## Scope after 0.5.1

- 0.6.1: self-contained DWARF `.debug_line` decoder for `file:line`
  annotations. Done (2027-01-01): `src/dwarf.c` decodes DWARF v2-v5
  line programs (32-bit format) into address rows; v5 directory/file
  tables read `DW_FORM_string`, `DW_FORM_strp`, and
  `DW_FORM_line_strp`. `tam-dump --lines` lists rows and disassembly
  (CLI, TUI, and window) annotates instructions with `file:line` when
  debug info is present. DWARF64 units and compressed
  `.zdebug_line` sections are skipped. Renumbered from 0.5.2 because
  0.5.2-0.5.7 were spent on other PH05 work (see ROADMAP.md).
- 0.6.2: AArch64 disassembler backend alongside x86_64. Done
  (2027-01-01): `src/disasm_aarch64.c` decodes the core integer subset
  (data-processing immediate and register including multiply and
  conditional select/compare, branches, and loads/stores including
  pairs and literal loads) in both endiannesses; words outside the
  subset come back as `.inst` and a trailing partial word as `.byte`
  rows. The backend is selected by ELF `e_machine`, or explicitly
  with `--arch=x86_64|aarch64` (raw blobs default to x86_64 as
  before); `-M` applies to x86_64 only. Dispatch is inside
  `td_disasm_range`, so the CLI, TUI, and window all inherit it, with
  jump lanes, symbol names, and DWARF annotations unchanged. NEON,
  SVE, FP, and AArch64 core-dump registers stay out of scope.
- 0.6.3: user key rebinding. Done (2027-01-01): the mechanism arrived
  with 0.5.5 (`libtam-tui` action files plus the layered `.keys` files;
  `tam_tui_actions_load(user=true)` in both the TUI and the window,
  live reload on `tam-keys reload`, `--binds` prints the effective
  table). This slice documents it in `keys/keybindings.md` (file
  locations, `bind`/`unbind` format, precedence, bad-file fallback) and
  covers it with tests: `tests/cli.sh` checks a rebound `goto`
  (`j` to `F6`) in `--binds` and the built-in fallback for a bad file,
  and `tests/test_pty.c` drives the rebound key in the TUI under a
  private home. The program code is unchanged from 0.6.2.

## Acceptance checks

- `tests/test_dwarf.c` covers synthetic v4 and v5 line programs (state
  machine, special opcodes, sequences, directory/file indexing),
  truncated input, the ELF wrapper, the `--lines` dump, and the
  disassembly annotation. Real `-gdwarf-4` and `-gdwarf-5` binaries
  were checked row-for-row against `readelf --debug-dump=line`.
- Unit tests cover entropy values (all-zero, all-symbols, 50/50,
  partial block, empty input) and diff analysis (identical, one-byte
  change, length mismatch, first offset, changed-offset cap).
- CLI tests cover diff detection, identical files, length mismatch,
  entropy output, and rejected option combinations.
- PTY tests verify the overview entropy line and hex-inspector value in
  both `TERM=xterm-256color` and `TERM=linux`, with ASCII-only VT output.
- `tests/test_aarch64.c` covers hand-encoded words verified against
  `llvm-objdump` (immediate and register data-processing, moves,
  branches with targets, loads/stores, hints and barriers), the
  `.inst` fallback, a trailing partial word, big-endian assembly,
  jump lanes through `td_disasm_range`, and AUTO selection from a
  synthetic `EM_AARCH64` ELF. A clang `-O1` AArch64 object and an
  `llvm-mc` corpus matched `llvm-objdump -d` instruction for
  instruction (87 instructions, 0 mismatches) during this slice.
- `make test && make sanitize` pass cleanly.

## Dependencies

- No new third-party libraries.
- `libm` (glibc) for `log2`, linked with `-lm`.

## Risks

- Entropy over a very large core dump is O(file size) when the overview
  is built. It is a single pass and bounded memory (one `double` per
  sparkline cell), so it stays acceptable; revisit if a huge core makes
  TUI startup slow.
- The diff is offset-aligned, so an insertion marks every following byte
  as different. This is intentional and matches `dhex`; resynchronising
  insertions is out of scope.
- Changed-byte case marking overrides `-u` inside diff rows. Colour and
  the changed-offset list carry the same information when colour is off.

## Open points

- None for 0.5.0. Fred's trial in `tam-last` and on a kernel VT is the
  final acceptance step.
