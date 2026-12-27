# tam-dump keybindings

`tam-dump` follows the
[Tamlinux keybinding standard](https://github.com/greenermoose/tam-idol/blob/dev/keys/keybindings.md).
Because `tam-dump` is a read-only binary, ELF, and core dump inspector,
both universal `Ctrl` bindings and read-only single-key shortcuts apply.
`Meta` belongs exclusively to `tam-pane` and is never bound by `tam-dump`.

## Universal Tamlinux bindings

| Key | Action | Meaning in `tam-dump` |
| --- | --- | --- |
| `Ctrl+C` | `copy` | Copy current hex line, disassembly line, or address via OSC 52 (internal fallback on `TERM=linux`) |
| `Ctrl+F` | `find` | Search for ASCII text or hex byte sequence (`0x...`) |
| `Ctrl+G` | `guidance` | Toggle the keybindings guidance overlay |
| `Ctrl+L` | `clear-screen` | Clear and redraw the screen |
| `Ctrl+P` | `pause` | Suspend `tam-dump` (`tam_tty_job_stop`) and restore terminal |
| `Ctrl+Q` | `quit` | Quit `tam-dump` |
| `Ctrl+U` | `update` | Reload file from disk |
| `Escape` | `cancel-mode` | Cancel active prompt, search, or guidance overlay |

## Navigation and `TERM=linux` fallbacks

| Key | `TERM=linux` fallback | Action |
| --- | --- | --- |
| `Up` / `Down` | *(same)* | Move cursor / scroll line up or down |
| `Left` / `Right` | *(same)* | Move byte cursor left/right in Hex view, or switch sub-table in Structure view |
| `PageUp` / `PageDown` | `b` / `Space` | Page up / page down |
| `Home` / `End` | *(same)* | Start / end of line (or top / bottom in list views) |
| `Ctrl+Home` / `Ctrl+End` | `Alt+<` / `Alt+>` | Jump to start / end of file or view |

## View switching and inspector shortcuts

| Key | Action | Meaning |
| --- | --- | --- |
| `1` | `view-overview` | Overview / Core Dump Triage view |
| `2` | `view-hex` | Hex + Live Data Inspector view |
| `3` | `view-disasm` | Disassembly view |
| `4` | `view-struct` | Structure view (Sections, Segments, Symbols, Mappings, Notes, Strings) |
| `Tab` | `view-next` | Cycle to next view |
| `Enter` | `follow` | Jump to selected symbol, section, segment, frame, or address in Hex/Disasm |
| `Backspace` | `jump-back` | Return to previous location in jump history |
| `/` | `find` | Alias for `Ctrl+F` |
| `n` / `N` | `find-next` / `find-prev` | Next / previous search match |
| `g` | `guidance` | Open or close the guide (alias for `Ctrl+G`) |
| `j` | `goto` | Jump to file offset (`0x100`), virtual address (`@0x401000`), or symbol name |
| `e` | `toggle-endian` | Toggle Little-Endian / Big-Endian in Live Data Inspector |
| `M` | `toggle-syntax` | Toggle Intel / AT&T disassembly syntax |
| `R` | `toggle-raw-insn` | Toggle raw instruction bytes in Disassembly view |
| `s` | `toggle-squeeze` | Toggle duplicate-line squeezing (`*`) in Hex view |
| `q` | `quit` | Alias for `Ctrl+Q` (read-only surface) |
