#!/bin/sh
set -eu
BIN="$1"
VER="$2"

unset WAYLAND_DISPLAY WAYLAND_SOCKET DISPLAY TAM_UI || true

fail() { echo "FAIL: $*" >&2; exit 1; }

# --version
got=$("$BIN" --version)
[ "$got" = "tam-dump $VER" ] || fail "version mismatch: got '$got', want 'tam-dump $VER'"

# --help
"$BIN" --help | grep -q "binary, ELF, and core dump inspector" || fail "--help missing summary"
"$BIN" --help | grep -q -- "--diff" || fail "--help missing --diff"
"$BIN" --help | grep -q -- "--entropy" || fail "--help missing --entropy"
"$BIN" --help | grep -q -- "--gui" || fail "--help missing --gui"
"$BIN" --help | grep -q -- "--tui" || fail "--help missing --tui"
"$BIN" --help | grep -q -- "--binds" || fail "--help missing --binds"

# --binds
binds=$("$BIN" --binds)
echo "$binds" | grep -q "	guidance	" || fail "--binds missing guidance"
echo "$binds" | grep -q "	quit	" || fail "--binds missing quit"
echo "$binds" | grep -q "	execute	" || fail "--binds missing execute"
echo "$binds" | grep -q "	open	" || fail "--binds missing open"
echo "$binds" | grep -q "	goto	" || fail "--binds missing goto"
echo "$binds" | grep -q "	find	" || fail "--binds missing find"

# User key file: rebind goto from j to F6 (isolated config, never Fred's)
keycfg=$(mktemp -d)
mkdir -p "$keycfg/config/tamlinux/keys" "$keycfg/home" "$keycfg/data"
printf 'include standard\nunbind tam-dump j\nbind tam-dump F6 goto\n' > "$keycfg/config/tamlinux/keys/tam-dump.keys"
rebound=$(env -u TAMLINUX_ACTIONS_FILE HOME="$keycfg/home" XDG_CONFIG_HOME="$keycfg/config" XDG_DATA_HOME="$keycfg/data" "$BIN" --binds)
echo "$rebound" | grep -q "	F6	goto	" || fail "--binds missing rebound F6 goto"
if echo "$rebound" | grep -q "	j	goto	"; then
    fail "--binds still shows unbound j goto"
fi

# A bad user key file falls back to the built-in keys, exit 0
printf 'bind tam-dump F6 no-such-command\n' >> "$keycfg/config/tamlinux/keys/tam-dump.keys"
fallback=$(env -u TAMLINUX_ACTIONS_FILE HOME="$keycfg/home" XDG_CONFIG_HOME="$keycfg/config" XDG_DATA_HOME="$keycfg/data" "$BIN" --binds)
echo "$fallback" | grep -q "	j	goto	" || fail "--binds bad-file fallback missing built-in j goto"
if echo "$fallback" | grep -q "	F6	goto	"; then
    fail "--binds bad-file fallback kept rebound F6 goto"
fi
rm -rf "$keycfg"

# Plain hex round-trip via stdin
out=$(printf 'Tamlinux\n' | "$BIN" -p)
[ "$out" = "54616d6c696e75780a" ] || fail "plain hex got '$out'"
back=$(printf '%s\n' "$out" | "$BIN" -r -p)
[ "$back" = "Tamlinux" ] || fail "reverse plain hex got '$back'"

# Canonical hex with ASCII borders -> reverse
back2=$(printf 'hello world!' | "$BIN" --no-color --border=ascii -v | "$BIN" -r)
[ "$back2" = "hello world!" ] || fail "reverse canonical hex got '$back2'"

# C include output
cinc=$(printf 'AB' | "$BIN" -i)
echo "$cinc" | grep -q "0x41, 0x42" || fail "C include missing bytes"

# Bits mode
bits=$(printf 'A' | "$BIN" --no-color -b)
echo "$bits" | grep -q "01000001" || fail "bits mode missing 01000001"

# Strings mode
str=$(printf '\000\001TamlinuxRocks\000' | "$BIN" --no-color --strings)
echo "$str" | grep -q "TamlinuxRocks" || fail "strings mode missing TamlinuxRocks"

# Side-by-side diff and entropy analysis
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'abcdef' > "$tmp/a.bin"
printf 'abXdef' > "$tmp/b.bin"
printf 'abcdefgh' > "$tmp/c.bin"

dif=$("$BIN" --no-color --diff "$tmp/a.bin" "$tmp/b.bin")
echo "$dif" | grep -q "1 differing byte" || fail "diff did not report one differing byte"
echo "$dif" | grep -q "first at 0x00000002" || fail "diff missing first difference"
echo "$dif" | grep -q "0x00000002:63->58" || fail "diff missing changed byte"

same=$("$BIN" --no-color --diff "$tmp/a.bin" "$tmp/a.bin")
echo "$same" | grep -q "no differences in compared range" || fail "diff identical check failed"

longer=$("$BIN" --no-color --diff "$tmp/a.bin" "$tmp/c.bin")
echo "$longer" | grep -q "B is 2 bytes longer" || fail "diff length check failed"

ent=$("$BIN" --no-color --entropy=4 "$tmp/a.bin")
echo "$ent" | grep -q "Entropy (Shannon, bits/byte, 4-byte blocks)" || fail "entropy header missing"
echo "$ent" | grep -q "2.000" || fail "entropy value missing"
echo "$ent" | grep -q "summary: 2 blocks" || fail "entropy summary missing"

if "$BIN" --no-color --entropy --diff "$tmp/a.bin" "$tmp/b.bin" >/dev/null 2>&1; then
    fail "diff and entropy should not combine"
fi
if "$BIN" --no-color --diff "$tmp/a.bin" >/dev/null 2>&1; then
    fail "diff with one file should fail"
fi

# ELF header, sections, and disassembly on tam-dump itself
"$BIN" --no-color -h "$BIN" | grep -q "Class:       ELF64" || fail "ELF header check failed"
"$BIN" --no-color -S "$BIN" | grep -q "\.text" || fail "ELF sections missing .text"
"$BIN" --no-color -d --disassemble=main "$BIN" | grep -q "ret" || fail "ELF disassemble=main missing ret"
"$BIN" --no-color -d -M att --disassemble=main "$BIN" | grep -q "%" || fail "ELF AT&T syntax check failed"

# AArch64: explicit arch on a raw blob, help text, and a rejected value
"$BIN" --help | grep -q -- "--arch=" || fail "--help missing --arch"
printf '\300\003\137\326\0' > "$tmp/a64.bin"
"$BIN" --no-color -D --arch=aarch64 "$tmp/a64.bin" | grep -q "ret" || fail "raw AArch64 blob missing ret"
"$BIN" --no-color -D --arch=aarch64 "$tmp/a64.bin" | grep -q ".byte" || fail "raw AArch64 trailing byte missing"
if "$BIN" --no-color -D --arch=arm64 "$tmp/a64.bin" >/dev/null 2>&1; then
    fail "invalid --arch value should fail"
fi

# DWARF .debug_line rows and disassembly annotations (when built with -g)
"$BIN" --help | grep -q -- "--lines" || fail "--help missing --lines"
if "$BIN" --no-color -S "$BIN" | grep -q "\.debug_line"; then
    "$BIN" --no-color --lines "$BIN" | grep -Eq "\.c:[0-9]+:[0-9]+" || fail "--lines missing DWARF rows"
    "$BIN" --no-color -d "$BIN" | grep -Eq "; [^ ]*\.c:[0-9]+" || fail "disassembly missing file:line annotation"
fi
printf 'hi' > "$tmp/plain.bin"
if "$BIN" --no-color --lines "$tmp/plain.bin" >/dev/null 2>&1; then
    fail "--lines on a non-ELF file should fail"
fi

# --gui fails cleanly when no Wayland compositor is reachable and stdout is not a TTY
if "$BIN" --gui "$BIN" >/dev/null 2>"$tmp/gui.err"; then
    fail "--gui without compositor should fail when not on a TTY"
fi
grep -q "cannot open a window" "$tmp/gui.err" || fail "--gui missing error message"

# Piped output stays plain hex even when --tui is absent
"$BIN" --no-color --no-tui -n 16 "$BIN" | grep -q "00000000" || fail "--no-tui hex header missing"

echo "tests/cli.sh: all passed"
