# hexdump (util-linux / BSD hd)

Starter notes from known design.

## What it is
C (util-linux, GPLv2 / BSD). Classic Unix binary dumper.

## Ideas worth taking
- **Adopt (P01, 0.1.0):** Canonical hex + ASCII format (`-C`): 8-hex-digit
  offset, two 8-byte hex groups, `|ASCII|` column.
- **Adopt (P01, 0.1.0):** Duplicate-line squeezing (`*`) to collapse long
  zero-filled or repeated regions in ELF padding and core dumps, with `-v`
  to show every line.
- **Adopt (P01, 0.1.0):** `-s <offset>` and `-n <length>` with `0x`, `K`,
  `M`, `G` suffixes.

## Things to avoid
- **Reject:** Cryptic custom format-string DSL (`-e`) that is hard to read
  and remember; use explicit flags and the interactive Live Data Inspector.

## Where to look
- `man 1 hexdump`.
