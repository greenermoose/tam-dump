#include "tam_dump.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *run_diff_to_str(const uint8_t *a, size_t alen,
                             const uint8_t *b, size_t blen,
                             const td_opts_t *o) {
    td_buf_t ba, bb;
    assert(td_buf_from_mem(&ba, a, alen, "a.bin") == 0);
    assert(td_buf_from_mem(&bb, b, blen, "b.bin") == 0);
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_NONE, false);
    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    assert(f != NULL);
    assert(td_diff_dump(&ba, &bb, o, &t, f) == 0);
    fclose(f);
    td_buf_close(&ba);
    td_buf_close(&bb);
    return out;
}

static void test_diff_analyze(void) {
    const uint8_t a[] = "abcdef";
    const uint8_t b[] = "abXdef";
    td_diff_stats_t st;

    td_diff_analyze(a, 6, a, 6, SIZE_MAX, &st);
    assert(st.compared == 6);
    assert(st.diffs == 0);
    assert(!st.has_first);

    td_diff_analyze(a, 6, b, 6, SIZE_MAX, &st);
    assert(st.compared == 6);
    assert(st.diffs == 1);
    assert(st.has_first && st.first_off == 2);

    td_diff_analyze(a, 6, b, 6, 2, &st);
    assert(st.compared == 2);
    assert(st.diffs == 0);

    td_diff_analyze(a, 6, (const uint8_t *)"abcdefgh", 8, SIZE_MAX, &st);
    assert(st.compared == 8);
    assert(st.diffs == 2);
    assert(st.has_first && st.first_off == 6);
}

static void test_diff_dump(void) {
    td_opts_t o;
    td_opts_default(&o);

    char *out = run_diff_to_str((const uint8_t *)"abcdef", 6,
                                (const uint8_t *)"abXdef", 6, &o);
    assert(strstr(out, "tam-dump diff:") != NULL);
    assert(strstr(out, "differing byte") != NULL);
    assert(strstr(out, "first at 0x00000002") != NULL);
    assert(strstr(out, "changes: 0x00000002:63->58") != NULL);
    assert(strchr(out, '!') != NULL);
    assert(strstr(out, "58") != NULL);
    free(out);

    out = run_diff_to_str((const uint8_t *)"abcdef", 6,
                          (const uint8_t *)"abcdef", 6, &o);
    assert(strstr(out, "no differences in compared range (6 bytes)") != NULL);
    assert(strchr(out, '!') == NULL);
    free(out);

    out = run_diff_to_str((const uint8_t *)"abcdef", 6,
                          (const uint8_t *)"abcdefgh", 8, &o);
    assert(strstr(out, "2 differing bytes of 8 compared") != NULL);
    assert(strstr(out, "B is 2 bytes longer") != NULL);
    assert(strstr(out, "0x00000006:--") != NULL);
    free(out);

    out = run_diff_to_str(NULL, 0, (const uint8_t *)"abc", 3, &o);
    assert(strstr(out, "3 differing bytes") != NULL);
    assert(strstr(out, "B is 3 bytes longer") != NULL);
    free(out);
}

int main(void) {
    test_diff_analyze();
    test_diff_dump();
    puts("test_diff: all passed");
    return 0;
}
