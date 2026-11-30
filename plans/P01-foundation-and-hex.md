# P01: Foundation and hex/binary modes (0.1.0)

Status: Done (2026-11-30)

## Goal

Establish the `tam-dump` repository to the `tam-idol 1.5.0` standard and
deliver the core I/O engine and complete CLI hex/binary toolset combining
the best of `hexdump`, `xxd`, and `hexyl`.

## Scope

- Full `tam-idol 1.5.0` layout passing `tam-idol/tools/idol-check`.
- `Makefile` building `build/tam-dump` with C17, strict warnings
  (`-Wall -Wextra -Wpedantic -Werror -Wshadow -Wvla`), and `libtam`
  static archive via `pkg-config`.
- Paged/mmapped binary input reader (`src/io.c`) handling regular files
  and non-seekable `stdin`, plus human-readable offset/length parsing
  (`0x`, `K`, `M`, `G`).
- Hex/binary renderer (`src/hex.c`):
  - Canonical hex + ASCII (`-C`, default) with duplicate-line squeezing
    (`*`, `-v` to disable).
  - Semantic byte-category colors (`NULL`, printable ASCII, whitespace/
    control, non-ASCII) respecting `--color=auto|always|never`,
    `--no-color`, `NO_COLOR`, and `TERM=linux` 16-color fallback.
  - Box borders (`--border=auto|unicode|ascii|none`).
  - `xxd` modes: `-b` (bits), `-p` (plain hex), `-i` (C include array),
    `-r` (reverse hex to binary), `-c <cols>`, `-g <group>`, `-u`
    (uppercase), `-o <offset>`.
  - Printable string extractor (`--strings[=min]`).

## Acceptance checks

- `tam-idol/tools/idol-check ~/Code/tamlinux/tam-dump` exits 0.
- `make && make test && make sanitize` pass with zero warnings or
  sanitizer findings.
- `tam-dump -p` → `tam-dump -r -p` and `tam-dump -C` → `tam-dump -r`
  round-trip arbitrary binary inputs byte-for-byte.
