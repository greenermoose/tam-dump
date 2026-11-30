#!/bin/sh
set -eu
BIN="$1"
VER="$2"

fail() { echo "FAIL: $*" >&2; exit 1; }

# --version
got=$("$BIN" --version)
[ "$got" = "tam-dump $VER" ] || fail "version mismatch: got '$got', want 'tam-dump $VER'"

# --help
"$BIN" --help | grep -q "binary, ELF, and core dump inspector" || fail "--help missing summary"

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

# ELF header, sections, and disassembly on tam-dump itself
"$BIN" --no-color -h "$BIN" | grep -q "Class:       ELF64" || fail "ELF header check failed"
"$BIN" --no-color -S "$BIN" | grep -q "\.text" || fail "ELF sections missing .text"
"$BIN" --no-color -d --disassemble=main "$BIN" | grep -q "ret" || fail "ELF disassemble=main missing ret"
"$BIN" --no-color -d -M att --disassemble=main "$BIN" | grep -q "%" || fail "ELF AT&T syntax check failed"

echo "tests/cli.sh: all passed"
