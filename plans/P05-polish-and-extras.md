# P05: Binary diff, entropy, DWARF, and rebinding (0.5.0-0.5.4)

Status: In progress (0.5.1, 2026-12-25)

## Goal

Extend `tam-dump` with advanced comparative and structural analysis tools
while keeping zero third-party dependencies.

## Versions

| Version | Scope | Status |
| --- | --- | --- |
| **0.5.0** | Side-by-side binary diff and per-block Shannon entropy | Done (2026-12-02) |
| **0.5.1** | Fix the PTY test hang; the program is unchanged | Done (2026-12-25) |
| **0.5.2** | Self-contained DWARF `.debug_line` decoder for `file:line` annotations | Planned |
| **0.5.3** | AArch64 disassembler backend alongside x86_64 | Planned |
| **0.5.4** | User `keymap.ini` rebinding via `libtam`'s key name parser | Planned |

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

- 0.5.2: self-contained DWARF `.debug_line` decoder for `file:line`
  annotations.
- 0.5.3: AArch64 disassembler backend alongside x86_64.
- 0.5.4: user `keymap.ini` rebinding through `libtam`'s key name parser.

## Acceptance checks

- Unit tests cover entropy values (all-zero, all-symbols, 50/50,
  partial block, empty input) and diff analysis (identical, one-byte
  change, length mismatch, first offset, changed-offset cap).
- CLI tests cover diff detection, identical files, length mismatch,
  entropy output, and rejected option combinations.
- PTY tests verify the overview entropy line and hex-inspector value in
  both `TERM=xterm-256color` and `TERM=linux`, with ASCII-only VT output.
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
