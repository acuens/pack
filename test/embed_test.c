/*
 * embed_test.c - the library as an application sees it: only include/acuens_pack.h and
 * libacuens_pack.a. A file format of its own on top: chunks cut by FastCDC, named by their BLAKE3,
 * kept once each as Zstandard entries of a ZIP in memory; then a tar.gz read through a callback.
 */
#include "acuens_pack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks;
#define EXPECT(c)                                                                                                                                    \
    do {                                                                                                                                             \
        checks++;                                                                                                                                    \
        if (!(c)) {                                                                                                                                  \
            fails++;                                                                                                                                 \
            printf("FAIL line %d: %s\n", __LINE__, #c);                                                                                              \
        }                                                                                                                                            \
    } while (0)

typedef struct source {
    const unsigned char *p;
    size_t n, calls;
} source;

static int read_at(void *ctx, uint64_t off, void *dst, size_t n) {
    source *const s = (source *)ctx;
    s->calls++;
    if (off > s->n || n > s->n - off) return APACK_ERR_IO;
    memcpy(dst, s->p + (size_t)off, n);
    return APACK_OK;
}

int main(void) {
    enum { N = 600000 };
    unsigned char *const data = (unsigned char *)malloc(N), *p, digest[32];
    char report[2000];
    unsigned x = 1;
    size_t i, n, at, cut, chunks = 0;
    apack_buf file;
    apack_io out, in;
    apack_zip_writer *w = NULL;
    apack_zip *z = NULL;
    apack_tar_writer *tw = NULL;
    apack_tar *t = NULL;
    apack_entry e;
    source s;
    if (!data) return 1;
    for (i = 0; i < N; i++) x = x * 1103515245u + 12345u, data[i] = (unsigned char)(i < N / 2 ? x >> 16 & 63 : data[i - N / 2]);
    EXPECT(!strcmp(apack_version(), APACK_VERSION));
    EXPECT(apack_selftest(report, sizeof report) == APACK_OK);

    memset(&file, 0, sizeof file);
    apack_io_buffer(&out, &file);
    EXPECT(apack_zip_writer_new(&w, &out, APACK_DETERMINISTIC) == APACK_OK);
    for (at = 0; at < N; at += cut, chunks++) {
        char name[2 * 32 + 1];
        if (apack_fastcdc(data + at, N - at, NULL, &cut) || !cut) break;
        apack_blake3(data + at, cut, digest);
        for (i = 0; i < sizeof digest; i++) sprintf(name + 2 * i, "%02x", digest[i]);
        memset(&e, 0, sizeof e);
        e.name = name;
        e.name_len = strlen(name);
        apack_io_memory(&in, data + at, cut);
        EXPECT(apack_zip_add(w, &e, &in, APACK_ZSTD, 3) == APACK_OK);
    }
    EXPECT(at == N && chunks > 10);
    EXPECT(apack_zip_finish(w) == APACK_OK);
    apack_zip_writer_free(w);
    apack_io_memory(&in, file.p, file.n);
    EXPECT(apack_zip_open(&z, &in, NULL) == APACK_OK && apack_zip_count(z) == chunks);
    for (at = i = 0; i < chunks && !apack_zip_read(z, i, &p, &n); i++) {
        EXPECT(n <= N - at && !memcmp(p, data + at, n));
        at += n;
        apack_free(p);
    }
    EXPECT(at == N);
    apack_zip_close(z);
    apack_free(file.p);

    memset(&file, 0, sizeof file);
    apack_io_buffer(&out, &file);
    EXPECT(apack_tar_writer_new(&tw, &out, APACK_TAR_GZIP, 6, 0) == APACK_OK);
    memset(&e, 0, sizeof e);
    e.name = "data.bin";
    e.name_len = 8;
    e.mtime = 1700000000;
    apack_io_memory(&in, data, N);
    EXPECT(apack_tar_add(tw, &e, &in) == APACK_OK && apack_tar_finish(tw) == APACK_OK);
    apack_tar_writer_free(tw);
    s.p = file.p, s.n = file.n, s.calls = 0;
    memset(&in, 0, sizeof in);
    in.ctx = &s;
    in.read_at = read_at;
    in.size = file.n;
    EXPECT(apack_tar_open(&t, &in, APACK_TAR_AUTO, NULL) == APACK_OK && apack_tar_next(t, &e) == APACK_OK && e.size == N && e.mtime == 1700000000);
    for (at = 0; !apack_tar_read(t, digest, sizeof digest, &n) && n; at += n)
        if (memcmp(digest, data + at, n)) break;
    EXPECT(at == N && apack_tar_next(t, &e) == APACK_END && s.calls > 0);
    apack_tar_close(t);
    apack_free(file.p);
    free(data);
    printf("embed_test: %d checks, %d failures (acuens_pack.h and libacuens_pack.a alone)\n", checks, fails);
    return fails != 0;
}
