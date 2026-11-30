# Interactive TUI hex inspectors (hxedit, dhex, bvi)

Starter notes from known design.

## What it is
C / Rust TUI binary viewers and editors (`hx`, `dhex`, `bvi`, `hxedit`).

## Ideas worth taking
- **Adopt (P04, 0.4.0):** Live Data Inspector footer/panel decoding the
  bytes at the cursor into `u8/i8`, `u16/i16`, `u32/i32`, `u64/i64`,
  `f32/f64`, binary bits, and UTF-8 with live LE/BE endianness toggle.
- **Adopt (P04, 0.4.0):** Zero-copy `mmap` / paged reads so multi-gigabyte
  core dumps open instantaneously.
- **Consider (P05, 0.5.0):** `dhex`-style side-by-side binary diff mode.

## Things to avoid
- **Reject:** Built-in vi modal keybindings (`bvi`); `tam-dump` follows
  the Tamlinux `tam-idol 1.5.0` keybinding standard.
- **Reject:** `ncurses` dependency; use `libtam`'s `tam_tty` and `tam_key`.

## Where to look
- `dhex`, `hx`, `bvi`, and `tam-idol/keys/keybindings.md`.
