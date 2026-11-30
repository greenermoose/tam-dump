# Terminal and kernel VT behavior

`tam-dump` runs cleanly in both `tam-last` (Wayland graphical terminal)
and the Linux kernel virtual console (`TERM=linux`), as well as in
non-interactive pipelines.

## Detection rules

- **Color mode (`--color=auto|always|never`):**
  - Disabled when `NO_COLOR` is set, `--no-color` is passed, `TERM=dumb`,
    or stdout is not a TTY (in `auto` mode).
  - `TERM=linux` selects the 16-color SGR palette (`30–37`, `90–97`)
    instead of 256-color (`38;5;N`) sequences.
- **Border & arrow style (`--border=auto|unicode|ascii|none`):**
  - `auto` selects Unicode box-drawing (`│`, `─`, `┌`, `└`, `►`) on
    UTF-8 graphical terminals (`tam-last`, `xterm-256color`, `foot`),
    and plain ASCII (`|`, `-`, `/`, `\`, `>`) on `TERM=linux` or `TERM=dumb`.
- **Interactive TUI vs. CLI:**
  - When stdout is a TTY and no one-shot CLI dump flag (`-r`, `-p`, `-i`,
    `-b`, `-h`, `-l`, `-S`, `-d`, `-D`, `--core`, `--strings`, `--no-tui`)
    is specified, `tam-dump` launches the interactive TUI.
  - Passing `-I` / `--interactive` forces TUI mode; passing `--no-tui`
    forces streaming CLI output.
- **Terminal restoration:**
  - `tam_tty_install_restore` ensures raw mode, alternate screen, and
    cursor visibility are restored on exit or fatal signals.
  - `Ctrl+P` calls `tam_tty_job_stop` so suspending and resuming (`fg`)
    restores the TUI cleanly.
