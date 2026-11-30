# P03: Core dump triage and stack walk (0.3.0)

Status: Done (2026-11-30)

## Goal

Provide immediate, zero-dependency crash triage for Linux ELF core dumps
(`ET_CORE`) by decoding core notes, registers, VMA mappings, stack frames,
and surrounding disassembly/memory.

## Scope

- Self-contained `ET_CORE` note decoder (`src/core.c`):
  - `NT_PRPSINFO`: process name, PID, PPID, UID, command line.
  - `NT_SIGINFO`: crashing signal number/name, `si_code`, fault `si_addr`.
  - `NT_PRSTATUS`: per-thread LWP/PID, signal, and full x86_64 register
    set (`r15..rax`, `rip`, `eflags`, `rsp`, `rbp`, `fs_base`, `gs_base`).
  - `NT_FILE`: mapped files and VMA ranges (start, end, offset, path).
  - `NT_AUXV`: auxiliary vector entries (`AT_ENTRY`, `AT_PHDR`, `AT_BASE`,
    `AT_PAGESZ`, etc.).
- Frame-pointer stack walk across `PT_LOAD` segments (`$rip` + `$rbp`
  chain with cycle and bounds guards) plus `$rsp` stack memory preview.
- Automatic disassembly centered on crashing `$rip` with faulting
  instruction highlight.
- CLI `--core` summary mode (and automatic core overview in TUI).

## Acceptance checks

- Unit tests verify note decoding and stack walking on synthetic and
  real `ET_CORE` fixtures.
- `make test && make sanitize` pass cleanly.
