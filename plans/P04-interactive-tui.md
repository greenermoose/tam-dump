# P04: Interactive TUI for tam-last and kernel VT (0.4.0)

Status: Done (2026-11-30)

## Goal

Build a fast, read-only interactive TUI on `libtam` (`tam_tty`, `tam_key`,
`tam_pager`) that works seamlessly in both `tam-last` and the Linux kernel
VT (`TERM=linux`).

## Scope

- Four interactive views (`1`–`4` or `Tab`):
  1. Overview / Core Triage (`1`)
  2. Hex + Live Data Inspector (`2`, decoding cursor bytes as
     `u8..u64`, `i8..i64`, `f32/f64`, bits, UTF-8, `e` LE/BE toggle)
  3. Disassembly (`3`, jump arrows, `$rip` marker, `M` Intel/AT&T,
     `R` raw bytes)
  4. Structure (`4`, switchable tables: Sections, Segments, Symbols,
     Mappings, Notes, Strings)
- Cross-view navigation: `Enter` jumps from symbol/section/segment/frame/
  mapping to its exact offset/`vaddr` in Hex or Disassembly; `Backspace`
  returns in jump history.
- Full `tam-idol 1.5.0` keybinding compliance (`keys/keybindings.md`):
  `Ctrl+F`/`/` search (hex or ASCII), `n`/`N`, `g` goto, `Ctrl+C` OSC 52
  copy, `Ctrl+G` guidance, `Ctrl+L` redraw, `Ctrl+P` pause, `Ctrl+Q`/`q`
  quit, and `Alt` fallbacks on `TERM=linux`.
- Automatic `TERM=linux` degradation (16-color SGR, ASCII borders,
  ASCII jump arrows).

## Acceptance checks

- PTY tests verify startup, view switching, scrolling, search, goto,
  guidance, `TERM=linux` ASCII rendering, and clean exit in both
  `TERM=xterm-256color` and `TERM=linux`.
- `make test && make sanitize` pass cleanly.
