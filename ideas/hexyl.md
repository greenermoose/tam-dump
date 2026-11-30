# hexyl

Starter notes from known design.

## What it is
Rust (MIT/Apache-2.0, by sharkdp). Modern command-line hex viewer with
semantic byte coloring and box-drawing panels.

## Ideas worth taking
- **Adopt (P01, 0.1.0):** Semantic byte-category coloring:
  - NULL (`0x00`): dim gray
  - Printable ASCII (`0x21..0x7E`): cyan
  - ASCII whitespace (`0x20`, `\t`, `\n`, `\r`): green
  - Other ASCII control (`0x01..0x1F`, `0x7F`): dim green/magenta
  - Non-ASCII (`0x80..0xFF`): yellow
- **Adopt (P01, 0.1.0):** `--border=auto|unicode|ascii|none` with clean
  ASCII fallback on `TERM=linux` and `TERM=dumb`.
- **Adopt (P01, 0.1.0):** `--color=auto|always|never` and `NO_COLOR`.

## Things to avoid
- **Reject:** Rust toolchain dependency; implement cleanly in C17.

## Where to look
- `hexyl --help`, `sharkdp/hexyl`.
