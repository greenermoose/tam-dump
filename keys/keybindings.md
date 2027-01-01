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
| `Ctrl+E` | `execute` | Open the shared commands menu |
| `Ctrl+F` | `find` | Search for ASCII text or hex byte sequence (`0x...`) |
| `Ctrl+G` | `guidance` | Open the shared keybindings guide |
| `Ctrl+L` | `clear-screen` | Clear and redraw the screen |
| `Ctrl+O` | `open` | Prompt for a path and open it through `tam-open`, returning to the same place |
| `Ctrl+P` | `pause` | Suspend `tam-dump` (`tam_tty_job_stop`) and restore terminal |
| `Ctrl+Q` | `quit` | Quit `tam-dump` |
| `Ctrl+U` | `update` | Reload file from disk |
| `Escape` | `cancel` | Cancel active prompt, menu, or guide |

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
| `Shift+Tab` | `view-prev` | Cycle to previous view |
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

## Your own keys (0.6.3)

Rebind any action above in your own key files; the last definition of a key
wins. Write `~/.config/tamlinux/keys/tam-dump.keys`, starting with
`include standard`, where `standard` is
`~/.config/tamlinux/keys/standard.keys` layered over the shipped standard
keys:

```
include standard
unbind tam-dump j
bind tam-dump F6 goto
```

`bind PROGRAM KEY COMMAND` adds a key to a command, `unbind PROGRAM KEY`
takes one away. `PROGRAM` may be `any` (the line is skipped for commands
this program does not have); command names are the ids in the tables above
and in `tam-dump --binds`, which prints the bindings actually in effect.
Keys use `libtam` key names (`Ctrl+F`, `F6`, `Shift+Tab`, `Alt+<`, ...).

Precedence, lowest first: built-in keys, shipped key files, your
`standard.keys`, your `tam-dump.keys`, then the shared action files. After
editing, run `tam-keys reload`: running programs read their keys again (the
window says "Keys reloaded"). A file with an error — an unknown command or
key name — is rejected as a whole: the keys already in effect stay, the TUI
and window show the problem in the status line, and `--binds` falls back to
the built-in keys.

## Key migrations (D97)

- `0.5.3`: `g` moved from jump-to to `guidance` (D357); `goto` moved to `j`.
- `0.5.5`: `Ctrl+E` opens the shared commands menu (`execute`), `Ctrl+O` opens a file through `tam-open` (`open`), and `tam-dump --binds` prints the effective bindings loaded through `libtam-tui` (supporting user key files and live reload).
- `0.6.3`: user rebinding documented above and covered by CLI/PTY tests; the mechanism itself arrived with 0.5.5.
