#include "tam_dump.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *run_entropy_to_str(const uint8_t *data, size_t len, td_opts_t *o) {
    td_buf_t b;
    assert(td_buf_from_mem(&b, data, len, "sample.bin") == 0);
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_NONE, false);
    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    assert(f != NULL);
    assert(td_entropy_dump(&b, o, &t, f) == 0);
    fclose(f);
    td_buf_close(&b);
    return out;
}

static void test_entropy_values(void) {
    uint8_t zeros[64];
    memset(zeros, 0, sizeof(zeros));
    assert(td_entropy_bits(zeros, sizeof(zeros)) == 0.0);

    uint8_t all[256];
    for (size_t i = 0; i < sizeof(all); i++) all[i] = (uint8_t)i;
    assert(fabs(td_entropy_bits(all, sizeof(all)) - 8.0) < 1e-9);

    uint8_t half[100];
    for (size_t i = 0; i < sizeof(half); i++) half[i] = (uint8_t)(i & 1);
    assert(fabs(td_entropy_bits(half, sizeof(half)) - 1.0) < 1e-9);

    const uint8_t one = 0x42;
    assert(td_entropy_bits(&one, 1) == 0.0);
    assert(td_entropy_bits(NULL, 0) == 0.0);
    assert(td_entropy_bits(zeros, 0) == 0.0);
}

static void test_entropy_dump(void) {
    uint8_t data[512];
    memset(data, 0, 256);
    for (size_t i = 0; i < 256; i++) data[256 + i] = (uint8_t)i;

    td_opts_t o;
    td_opts_default(&o);
    o.entropy_block = 256;

    char *out = run_entropy_to_str(data, sizeof(data), &o);
    assert(strstr(out, "Entropy (Shannon, bits/byte, 256-byte blocks)") != NULL);
    assert(strstr(out, "00000000") != NULL);
    assert(strstr(out, "0.000") != NULL);
    assert(strstr(out, "00000100") != NULL);
    assert(strstr(out, "8.000") != NULL);
    assert(strstr(out, "summary: 2 blocks") != NULL);
    free(out);

    o.entropy_block = 2;
    uint8_t three[3] = { 1, 2, 3 };
    out = run_entropy_to_str(three, sizeof(three), &o);
    assert(strstr(out, "00000002") != NULL);
    assert(strstr(out, "summary: 2 blocks") != NULL);
    free(out);

    o.entropy_block = 256;
    out = run_entropy_to_str(NULL, 0, &o);
    assert(strstr(out, "(no data)") != NULL);
    free(out);
}

static void test_entropy_sparkline(void) {
    uint8_t data[512];
    memset(data, 0, 256);
    for (size_t i = 0; i < 256; i++) data[256 + i] = (uint8_t)i;

    td_buf_t b;
    assert(td_buf_from_mem(&b, data, sizeof(data), "sample.bin") == 0);
    char spark[64];
    double min_h = 0.0, avg_h = 0.0, max_h = 0.0;
    assert(td_entropy_sparkline(&b, 256, 2, false, spark, sizeof(spark),
                                &min_h, &avg_h, &max_h) == 0);
    assert(strlen(spark) == 2);
    assert(spark[0] == ' ');
    assert(spark[1] == '@');
    assert(min_h == 0.0);
    assert(fabs(avg_h - 4.0) < 1e-9);
    assert(fabs(max_h - 8.0) < 1e-9);

    assert(td_entropy_sparkline(&b, 256, 2, true, spark, sizeof(spark),
                                NULL, NULL, NULL) == 0);
    assert(strstr(spark, "\xe2\x96\x88") != NULL);

    assert(td_entropy_sparkline(&b, 256, 1, false, spark, sizeof(spark),
                                NULL, NULL, NULL) == 0);
    assert(strlen(spark) == 1);
    assert(spark[0] == '@');

    td_buf_close(&b);

    td_buf_t empty;
    assert(td_buf_from_mem(&empty, NULL, 0, "empty") == 0);
    assert(td_entropy_sparkline(&empty, 256, 8, false, spark, sizeof(spark),
                                &min_h, &avg_h, &max_h) == 0);
    assert(spark[0] == '\0');
    assert(min_h == 0.0 && avg_h == 0.0 && max_h == 0.0);
    td_buf_close(&empty);
}

int main(void) {
    test_entropy_values();
    test_entropy_dump();
    test_entropy_sparkline();
    puts("test_entropy: all passed");
    return 0;
}
