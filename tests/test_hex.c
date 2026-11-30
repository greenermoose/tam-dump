#include "tam_dump.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *run_hex_to_str(const uint8_t *data, size_t len, const td_opts_t *o, const td_theme_t *t) {
    td_buf_t b;
    assert(td_buf_from_mem(&b, data, len, "sample.bin") == 0);
    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    assert(f != NULL);
    assert(td_hex_dump(&b, o, t, f) == 0);
    fclose(f);
    td_buf_close(&b);
    return out;
}

static void test_parse_size(void) {
    uint64_t v = 0;
    assert(td_parse_size("0", &v) && v == 0);
    assert(td_parse_size("42", &v) && v == 42);
    assert(td_parse_size("0x100", &v) && v == 256);
    assert(td_parse_size("4K", &v) && v == 4096);
    assert(td_parse_size("2M", &v) && v == 2ULL * 1024 * 1024);
    assert(td_parse_size("1G", &v) && v == 1ULL * 1024 * 1024 * 1024);
    assert(!td_parse_size("-5", &v));
    assert(!td_parse_size("xyz", &v));
}

static void test_endian_readers(void) {
    const uint8_t raw[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    td_buf_t b;
    assert(td_buf_from_mem(&b, raw, sizeof(raw), "raw") == 0);
    uint16_t u16 = 0;
    uint32_t u32 = 0;
    uint64_t u64 = 0;
    assert(td_read_u16(&b, 0, false, &u16) && u16 == 0x0201);
    assert(td_read_u16(&b, 0, true, &u16) && u16 == 0x0102);
    assert(td_read_u32(&b, 0, false, &u32) && u32 == 0x04030201u);
    assert(td_read_u32(&b, 0, true, &u32) && u32 == 0x01020304u);
    assert(td_read_u64(&b, 0, false, &u64) && u64 == 0x0807060504030201ULL);
    assert(td_read_u64(&b, 0, true, &u64) && u64 == 0x0102030405060708ULL);
    assert(!td_read_u32(&b, 6, false, &u32));
    td_buf_close(&b);
}

static void test_hex_and_reverse_roundtrip(void) {
    uint8_t sample[256];
    for (size_t i = 0; i < sizeof(sample); i++) sample[i] = (uint8_t)i;

    td_opts_t o;
    td_opts_default(&o);
    o.squeeze = false;
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_ASCII, false);

    /* Canonical ASCII-bordered -> reverse */
    char *dump = run_hex_to_str(sample, sizeof(sample), &o, &t);
    assert(strstr(dump, "+----------+") != NULL);
    td_buf_t hex_in;
    assert(td_buf_from_mem(&hex_in, (const uint8_t *)dump, strlen(dump), "hex") == 0);
    char *rev = NULL;
    size_t rev_len = 0;
    FILE *f = open_memstream(&rev, &rev_len);
    assert(td_hex_reverse(&hex_in, false, f) == 0);
    fclose(f);
    assert(rev_len == sizeof(sample));
    assert(memcmp(rev, sample, sizeof(sample)) == 0);
    free(rev);
    free(dump);
    td_buf_close(&hex_in);

    /* Plain hex -> reverse -p */
    o.hex_style = TD_HEX_PLAIN;
    char *plain = run_hex_to_str(sample, sizeof(sample), &o, &t);
    assert(td_buf_from_mem(&hex_in, (const uint8_t *)plain, strlen(plain), "plain") == 0);
    rev = NULL;
    rev_len = 0;
    f = open_memstream(&rev, &rev_len);
    assert(td_hex_reverse(&hex_in, true, f) == 0);
    fclose(f);
    assert(rev_len == sizeof(sample));
    assert(memcmp(rev, sample, sizeof(sample)) == 0);
    free(rev);
    free(plain);
    td_buf_close(&hex_in);
}

static void test_squeeze_and_modes(void) {
    uint8_t zeros[64];
    memset(zeros, 0, sizeof(zeros));
    td_opts_t o;
    td_opts_default(&o);
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_NONE, false);

    char *sq = run_hex_to_str(zeros, sizeof(zeros), &o, &t);
    assert(strstr(sq, "\n*\n") != NULL);
    free(sq);

    o.hex_style = TD_HEX_C_INCLUDE;
    const uint8_t hi[3] = {0x41, 0x42, 0x00};
    char *cinc = run_hex_to_str(hi, sizeof(hi), &o, &t);
    assert(strstr(cinc, "unsigned char sample_bin[] = {") != NULL);
    assert(strstr(cinc, "0x41, 0x42, 0x00") != NULL);
    assert(strstr(cinc, "unsigned int sample_bin_len = 3;") != NULL);
    free(cinc);

    o.hex_style = TD_HEX_BITS;
    char *bits = run_hex_to_str(hi, sizeof(hi), &o, &t);
    assert(strstr(bits, "01000001 01000010 00000000") != NULL);
    free(bits);
}

static void test_strings(void) {
    const uint8_t blob[] = "\x00\x01hello world\x00\x02hi\x00Tamlinux123\xff";
    td_buf_t b;
    assert(td_buf_from_mem(&b, blob, sizeof(blob) - 1, "blob") == 0);
    td_theme_t t;
    td_theme_init(&t, TD_COLOR_NEVER, TD_BORDER_NONE, false);
    char *out = NULL;
    size_t out_len = 0;
    FILE *f = open_memstream(&out, &out_len);
    assert(td_strings_dump(&b, 4, &t, f) == 0);
    fclose(f);
    assert(strstr(out, "hello world") != NULL);
    assert(strstr(out, "Tamlinux123") != NULL);
    assert(strstr(out, "hi\n") == NULL);
    free(out);
    td_buf_close(&b);
}

int main(void) {
    test_parse_size();
    test_endian_readers();
    test_hex_and_reverse_roundtrip();
    test_squeeze_and_modes();
    test_strings();
    puts("test_hex: all passed");
    return 0;
}
