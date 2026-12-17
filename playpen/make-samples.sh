#!/bin/sh
# Generate sample binary blob, ELF executable, and synthetic core dump
# in playpen/ for testing and exploring tam-dump.
set -eu
dir=$(cd "$(dirname "$0")" && pwd)

"${LUA:-lua}" "$dir/make-sample-binaries.lua" "$dir"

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
