#!/bin/sh
# Generate sample binary blob, ELF executable, and synthetic core dump
# in playpen/ for testing and exploring tam-dump.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)

# 1. Sample binary blob with NULLs, ASCII, whitespace, repeated lines, high bytes
python3 - "$dir/sample.bin" <<'EOF'
import sys, struct
out = bytearray()
out += b"TAMDUMP\x00" + struct.pack("<IQQf", 0x12345678, 0xdeadbeefcafebabe, 42, 3.14159)
out += b"\x00" * 64
out += b"Hello from Tamlinux! Testing tam-dump in tam-last and kernel VT.\n"
out += b"Repeating block!" * 6
out += bytes(range(256))
with open(sys.argv[1], "wb") as f:
    f.write(out)
EOF

# 1b. Paired samples for --diff: one changed byte and an inserted run
python3 - "$dir/sample-diff-a.bin" "$dir/sample-diff-b.bin" <<'EOF'
import sys
base = bytearray(b"TAMDUMP DIFF SAMPLE\n" + bytes(range(64)) + b"\x00" * 32)
a = bytearray(base)
b = bytearray(base)
b[3] = ord("X")          # one changed byte
b[20:20] = b"INSERTED"   # insertion shifts the rest
with open(sys.argv[1], "wb") as f:
    f.write(a)
with open(sys.argv[2], "wb") as f:
    f.write(b)
EOF

# 2. Sample ELF binary (compiled from small C program with loops & branches)
cat > "$dir/.sample_src.c" <<'EOF'
#include <stdio.h>
static int fib(int n) {
    int a = 0, b = 1;
    for (int i = 0; i < n; i++) {
        int t = a + b;
        a = b;
        b = t;
    }
    return a;
}
int main(void) {
    int r = fib(10);
    if (r > 50) puts("fib(10) > 50");
    return r == 55 ? 0 : 1;
}
EOF
gcc -O1 -g -fno-omit-frame-pointer -o "$dir/sample.elf" "$dir/.sample_src.c"
rm -f "$dir/.sample_src.c"

echo "Generated $dir/sample.bin, sample-diff-a.bin, sample-diff-b.bin, and $dir/sample.elf"
