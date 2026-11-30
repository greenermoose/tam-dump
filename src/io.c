#include "tam_dump.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int read_stream_all(int fd, uint8_t **out_data, size_t *out_len) {
    size_t cap = 4096;
    size_t len = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) return -1;

    for (;;) {
        if (len == cap) {
            if (cap > (size_t)-1 / 2) {
                free(buf);
                errno = ENOMEM;
                return -1;
            }
            size_t ncap = cap * 2;
            uint8_t *nbuf = realloc(buf, ncap);
            if (!nbuf) {
                free(buf);
                return -1;
            }
            buf = nbuf;
            cap = ncap;
        }
        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return -1;
        }
        if (n == 0) break;
        len += (size_t)n;
    }

    *out_data = buf;
    *out_len = len;
    return 0;
}

int td_buf_open(td_buf_t *b, const char *path) {
    memset(b, 0, sizeof(*b));
    if (!path || strcmp(path, "-") == 0) {
        uint8_t *mem = NULL;
        size_t len = 0;
        if (read_stream_all(STDIN_FILENO, &mem, &len) != 0) return -1;
        b->data = mem;
        b->len = len;
        b->is_mmap = false;
        b->is_stdin = true;
        b->path = strdup("<stdin>");
        return b->path ? 0 : -1;
    }

    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }

    if (S_ISDIR(st.st_mode)) {
        close(fd);
        errno = EISDIR;
        return -1;
    }

    if (S_ISREG(st.st_mode)) {
        size_t len = (size_t)st.st_size;
        if (len == 0) {
            close(fd);
            b->data = NULL;
            b->len = 0;
            b->is_mmap = false;
            b->path = strdup(path);
            return b->path ? 0 : -1;
        }
        void *p = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
        close(fd);
        if (p == MAP_FAILED) return -1;
        b->data = (const uint8_t *)p;
        b->len = len;
        b->is_mmap = true;
        b->path = strdup(path);
        if (!b->path) {
            munmap(p, len);
            b->data = NULL;
            b->len = 0;
            return -1;
        }
        return 0;
    }

    /* Non-regular file (FIFO, char device, etc.) */
    uint8_t *mem = NULL;
    size_t len = 0;
    int rc = read_stream_all(fd, &mem, &len);
    close(fd);
    if (rc != 0) return -1;
    b->data = mem;
    b->len = len;
    b->is_mmap = false;
    b->path = strdup(path);
    if (!b->path) {
        free(mem);
        b->data = NULL;
        return -1;
    }
    return 0;
}

int td_buf_from_mem(td_buf_t *b, const uint8_t *data, size_t len, const char *name) {
    memset(b, 0, sizeof(*b));
    uint8_t *copy = NULL;
    if (len > 0) {
        copy = malloc(len);
        if (!copy) return -1;
        memcpy(copy, data, len);
    }
    b->data = copy;
    b->len = len;
    b->is_mmap = false;
    b->path = strdup(name ? name : "<memory>");
    if (!b->path) {
        free(copy);
        b->data = NULL;
        return -1;
    }
    return 0;
}

void td_buf_close(td_buf_t *b) {
    if (!b) return;
    if (b->data) {
        if (b->is_mmap) {
            munmap((void *)(uintptr_t)b->data, b->len);
        } else {
            free((void *)(uintptr_t)b->data);
        }
    }
    free(b->path);
    memset(b, 0, sizeof(*b));
}

bool td_read_u8(const td_buf_t *b, size_t off, uint8_t *out) {
    if (!b || off >= b->len) return false;
    *out = b->data[off];
    return true;
}

bool td_read_u16(const td_buf_t *b, size_t off, bool big_endian, uint16_t *out) {
    if (!b || off > b->len || b->len - off < 2) return false;
    const uint8_t *p = b->data + off;
    if (big_endian) {
        *out = (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
    } else {
        *out = (uint16_t)(((uint16_t)p[1] << 8) | (uint16_t)p[0]);
    }
    return true;
}

bool td_read_u32(const td_buf_t *b, size_t off, bool big_endian, uint32_t *out) {
    if (!b || off > b->len || b->len - off < 4) return false;
    const uint8_t *p = b->data + off;
    if (big_endian) {
        *out = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
    } else {
        *out = ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
               ((uint32_t)p[1] << 8)  | (uint32_t)p[0];
    }
    return true;
}

bool td_read_u64(const td_buf_t *b, size_t off, bool big_endian, uint64_t *out) {
    if (!b || off > b->len || b->len - off < 8) return false;
    uint32_t lo = 0, hi = 0;
    if (big_endian) {
        if (!td_read_u32(b, off, true, &hi) || !td_read_u32(b, off + 4, true, &lo)) return false;
    } else {
        if (!td_read_u32(b, off, false, &lo) || !td_read_u32(b, off + 4, false, &hi)) return false;
    }
    *out = ((uint64_t)hi << 32) | (uint64_t)lo;
    return true;
}

bool td_parse_size(const char *s, uint64_t *out) {
    if (!s || !*s) return false;
    while (isspace((unsigned char)*s)) s++;
    if (*s == '-' || *s == '+') return false;

    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 0);
    if (errno != 0 || end == s) return false;

    uint64_t mult = 1;
    if (*end != '\0') {
        if (end[1] != '\0' && !(end[1] == 'B' || end[1] == 'b' ||
            ((end[1] == 'i' || end[1] == 'I') && (end[2] == 'B' || end[2] == 'b') && end[3] == '\0'))) {
            return false;
        }
        switch (toupper((unsigned char)*end)) {
        case 'K': mult = 1024ULL; break;
        case 'M': mult = 1024ULL * 1024ULL; break;
        case 'G': mult = 1024ULL * 1024ULL * 1024ULL; break;
        default: return false;
        }
    }
    if (val > UINT64_MAX / mult) return false;
    *out = (uint64_t)val * mult;
    return true;
}
