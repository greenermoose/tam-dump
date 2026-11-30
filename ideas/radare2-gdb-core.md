# gdb and radare2 core dump triage

Starter notes from known design.

## What it is
C (GPLv3 / LGPLv3). Debuggers and reverse-engineering frameworks with
core dump inspection capabilities.

## Ideas worth taking
- **Adopt (P03, 0.3.0):** Immediate crash triage header: crashing signal,
  fault address (`si_addr`), process name/PID/cmdline, faulting thread
  registers (`$rip`, `$rsp`, `$rbp`, general-purpose registers), and
  disassembly centered directly on `$rip`.
- **Adopt (P03, 0.3.0):** Seamless `vaddr ↔ file offset` translation
  through `PT_LOAD` segments so pressing `Enter` on any pointer, register,
  or stack frame jumps directly to its bytes in Hex or Disassembly.

## Things to avoid
- **Reject:** Live `ptrace` debugging, scripting VMs, or bloated command
  languages. `tam-dump` stays focused on fast, read-only post-mortem
  inspection.

## Where to look
- Linux kernel `fs/binfmt_elf.c` core note layouts, `<sys/procfs.h>`.
