# xxd (Vim)

Starter notes from known design.

## What it is
C (Vim license / GPL-compatible). Compact single-file hex dumper and
reverse converter.

## Ideas worth taking
- **Adopt (P01, 0.1.0):** Reverse dump (`-r` / `--reverse`) to convert hex
  dumps (canonical or `-p` plain hex) back into raw binary bytes.
- **Adopt (P01, 0.1.0):** C include array output (`-i` / `--include`).
- **Adopt (P01, 0.1.0):** Binary bits output (`-b` / `--bits`) and plain
  continuous hex (`-p` / `--plain`).
- **Adopt (P01, 0.1.0):** Flexible `-c <cols>`, `-g <group>`, `-u`
  uppercase hex, and `-o <offset>` display offset shift.

## Things to avoid
- **Reject:** Legacy EBCDIC (`-E`) and Postscript alias confusion.

## Where to look
- `man 1 xxd`, Vim `src/xxd/xxd.c`.
