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
- **Window vs. Interactive TUI vs. CLI:**
  - When stdout and stdin are TTYs and no one-shot CLI dump flag (`-r`,
    `-p`, `-i`, `-b`, `-h`, `-l`, `-S`, `-d`, `-D`, `--core`, `--strings`,
    `--diff`, `--entropy`, `--no-tui`) is specified, `tam_ui_choose`
    selects a `tam-atom` window on `tam-last` / desktop (`--gui` forces a
    window; `--tui` or `-I` forces the terminal TUI), and automatically
    selects the terminal TUI on `TERM=linux` or over SSH.
  - Started as a window with no file (`tam-dump --gui`), it opens in an
    empty state and asks for a file via the find bar instead of blocking
    on `stdin`.
  - Passing `--no-tui`, piped stdin, or piped stdout forces streaming CLI
    output (unless `--gui` was passed).
- **Terminal restoration:**
  - `tam_tty_install_restore` ensures raw mode, alternate screen, and
    cursor visibility are restored on exit or fatal signals.
  - `Ctrl+P` calls `tam_tty_job_stop` so suspending and resuming (`fg`)
    restores the TUI cleanly.
