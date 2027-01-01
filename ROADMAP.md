# tam-dump roadmap

`tam-dump` is a native C17 binary, ELF, and core dump inspector combining
the best features of `objdump`, `hexdump`, `xxd`, `readelf`, and `hexyl`
for `tam-last` and the Linux kernel VT (`TERM=linux`).

- **Current version:** `0.6.3` (branch `dev`)
- **Progress:** 4 of 7 phases done (PH01–PH04). PH05 in progress; `0.6.0` adds the `tam-atom` window, `0.6.1` adds DWARF `.debug_line` decoding, `0.6.2` adds the AArch64 disassembler backend, and `0.6.3` documents and tests user key rebinding; PH06 (`0.7.0`) proposed.
- **Versioning:** Minor bumps open a phase; patch bumps deliver its
  planned slices and fix defects within it.

## Phase summary

| Phase | Versions | Goal | Plan | Status |
| --- | --- | --- | --- | --- |
| **PH01** | 0.1.0 | Core I/O, CLI, and `hexdump`/`xxd`/`hexyl` binary modes | [P01-foundation-and-hex.md](plans/P01-foundation-and-hex.md) | Done (2026-11-30) |
| **PH02** | 0.2.0 | Self-contained ELF32/ELF64 parser and x86_64 disassembler with jump arrows | [P02-elf-and-disassembly.md](plans/P02-elf-and-disassembly.md) | Done (2026-11-30) |
| **PH03** | 0.3.0 | Core dump (`ET_CORE`) triage, register/note decoding, and stack walk | [P03-core-dumps.md](plans/P03-core-dumps.md) | Done (2026-11-30) |
| **PH04** | 0.4.0 | Interactive read-only TUI for `tam-last` and kernel VT (`TERM=linux`) | [P04-interactive-tui.md](plans/P04-interactive-tui.md) | Done (2026-11-30) |
| **PH05** | 0.5.0–0.6.3 | Binary diff, entropy sparklines, shared `libtam-tui` interface, Guide, `LIBTAM_PREFIX`, DWARF line info, AArch64 disassembly, and user keymaps | [P05-polish-and-extras.md](plans/P05-polish-and-extras.md) | In progress |
| **0.6.0** | 0.6.0 | Graphical window on `tam-atom` alongside the terminal interface (`--gui` / `--tui`), `.desktop` entry, and `ATOM_PREFIX` | — | Done (2027-01-01) |
| **PH06** | 0.7.0 (proposed) | Symbol inspection (`nm`-style) for interactive use and pipelines | [P06-symbol-inspection.md](plans/P06-symbol-inspection.md) | Proposed |

## Decided

- **2026-11-30 — Zero third-party library dependencies:** `tam-dump` links
  only the installed C system libraries and `libtam` (no `libelf`,
  `libdw`, `capstone`, `libbfd`, or `ncurses`). ELF parsing, core note
  decoding, and x86_64 disassembly are self-contained C17.
- **2026-11-30 — Read-only TUI:** The interactive TUI is read-only for
  now (allowing single-key `q` quit per `tam-idol 1.5.0`), while CLI
  `-r` provides `xxd`-style hex-to-binary conversion.
- **2026-12-02 — PH05 delivered in patch slices:** P05 bundled five
  independent features, so a patch release may now complete planned
  phase work: 0.5.0 binary diff and entropy, 0.5.1 DWARF line info,
  0.5.2 AArch64 disassembly, and 0.5.3 `keymap.ini` bindings. The test
  fix took 0.5.1 on 2026-12-25, so the last three moved up by one.
  Shared interface work and shorter rebuilds (0.5.4, 2026-12-27) used
  the next numbers too, so the planned rows need new ones.

## Phases and milestones

### Phase PH01: Foundation and hex/binary modes (0.1.0) — [P01-foundation-and-hex.md](plans/P01-foundation-and-hex.md)

| Version | Milestone | Status |
| --- | --- | --- |
| **0.1.0** | `tam-idol 1.5.0` scaffold, paged I/O, canonical hex+ASCII with semantic colors/borders, `xxd` modes (`-b`, `-p`, `-i`, `-r`), `--strings`, and unit/CLI tests | Done (2026-11-30) |

### Phase PH02: ELF inspection and x86_64 disassembly (0.2.0) — [P02-elf-and-disassembly.md](plans/P02-elf-and-disassembly.md)

| Version | Milestone | Status |
| --- | --- | --- |
| **0.2.0** | Self-contained ELF32/ELF64 parser (`-h`, `-l`, `-S`, `--syms`, `--notes`, `-x`, security flags) and x86_64 disassembler (`-d`, `-D`, `-j`, `-M intel\|att`, `--visualize-jumps`) | Done (2026-11-30) |

### Phase PH03: Core dump triage and stack walk (0.3.0) — [P03-core-dumps.md](plans/P03-core-dumps.md)

| Version | Milestone | Status |
| --- | --- | --- |
| **0.3.0** | `ET_CORE` note parsers (`NT_PRPSINFO`, `NT_SIGINFO`, `NT_PRSTATUS`, `NT_FILE`, `NT_AUXV`), frame-pointer stack walk across `PT_LOAD`, `$rip` disassembly, and `$rsp` stack preview | Done (2026-11-30) |

### Phase PH04: Interactive TUI for tam-last and kernel VT (0.4.0) — [P04-interactive-tui.md](plans/P04-interactive-tui.md)

| Version | Milestone | Status |
| --- | --- | --- |
| **0.4.0** | 4-view read-only TUI (`libtam` `tam_tty`/`tam_key`/`tam_pager`), live data inspector, cross-view `Enter`/`Backspace` navigation, search/goto/OSC 52 copy, `TERM=linux` 16-color ASCII fallback, and PTY tests | Done (2026-11-30) |

### Phase PH05: Binary diff, entropy, DWARF, and rebinding (0.5.0–0.5.4) — [P05-polish-and-extras.md](plans/P05-polish-and-extras.md)

| Version | Milestone | Status |
| --- | --- | --- |
| **0.5.0** | Side-by-side `--diff` and per-block Shannon entropy bars/sparklines in CLI and TUI | Done (2026-12-02) |
| **0.5.1** | Fix the PTY test hang; the program is unchanged | Done (2026-12-25) |
| **0.5.2–0.5.4** | Shared footer layout, `g` guide / `j` jump key migration, shorter rebuilds | Done (2026-12-27) |
| **0.5.5** | Full `libtam-tui` shared interface, mouse controls, `--binds`, and `Ctrl+O` via `tam-open` (NB22) | Done (2026-12-29) |
| **0.5.6–0.5.7** | Shared Guide key/context (`0.5.6`), `LIBTAM_PREFIX` Makefile fix (`0.5.7`) | Done (2027-01-01) |
| **0.6.0** | Graphical window on `tam-atom` (`--gui` / `--tui`), no-file prompt, `.desktop`, `ATOM_PREFIX` | Done (2027-01-01) |
| **0.6.1** | Self-contained DWARF `.debug_line` decoding for `file:line` annotations | Done (2027-01-01) |
| **0.6.2** | AArch64 disassembler backend alongside x86_64 | Done (2027-01-01) |
| **0.6.3** | User key rebinding documented and tested (mechanism since 0.5.5) | Done (2027-01-01) |

### Phase PH06: Symbol inspection for interactive use and pipelines (0.7.0, proposed) — [P06-symbol-inspection.md](plans/P06-symbol-inspection.md)

| Version | Milestone | Status |
| --- | --- | --- |
| **0.7.0** | `nm`-style symbol listing with full details, filters/sort, stable machine-friendly output, and a TUI symbol browser that jumps to hex/disassembly | Proposed |

## How a milestone is done

A milestone is done when its acceptance checks in the phase plan pass,
`make test` and `make sanitize` pass, Fred tries the build, and
`VERSION`, the phase plan, and `ROADMAP.md` update in the same change.
