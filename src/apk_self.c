/* apk_self.c - the self-test: published answers, frames made by the reference zlib and zstd, and
 * round trips, one line per part. All in memory. */
#include "apk_internal.h"

enum { TEXT = 1960, BIG = 200000 };

/* TEXT bytes from words() as the reference zstd (level 19, --check) and zlib (level 9) write them */
static const uint8_t ZSTD_TEXT[118] = {
    40,  181, 47,  253, 100, 168, 6,   69,  3,   0,   178, 194, 9,   16,  192, 183, 1,   75,  78,  180, 220, 44,  189, 185,
    58,  164, 48,  194, 158, 16,  68,  148, 231, 50,  42,  243, 141, 72,  176, 228, 40,  250, 99,  60,  44,  190, 248, 38,
    207, 215, 34,  30,  28,  160, 128, 45,  85,  150, 57,  16,  16,  162, 105, 48,  15,  109, 238, 244, 223, 127, 143, 135,
    13,  53,  13,  0,   74,  68,  182, 251, 138, 128, 12,  123, 132, 161, 86,  111, 252, 163, 33,  30,  96,  88,  77,  73,
    188, 254, 129, 1,   253, 149, 198, 60,  40,  112, 15,  6,   7,   76,  95,  49,  151, 2,   96,  0,   104, 225};
static const uint8_t ZLIB_TEXT[118] = {
    120, 218, 237, 144, 65,  10,  192, 32,  12,  4,   239, 121, 133, 111, 40,  253, 80,  106, 165, 66,  181, 120, 104, 255,
    223, 144, 205, 165, 168, 215, 158, 2,   178, 174, 43,  36,  203, 112, 105, 153, 195, 150, 110, 14,  141, 227, 9,   199,
    163, 80,  229, 224, 90,  57,  196, 252, 92,  167, 249, 73,  12,  221, 83,  145, 223, 117, 49,  51,  12,  161, 186, 135,
    112, 245, 137, 10,  198, 163, 27,  252, 36,  134, 202, 2,   237, 38,  119, 23,  200, 33,  107, 67,  223, 7,   217, 36,
    116, 128, 31,  101, 236, 220, 156, 155, 115, 115, 110, 206, 205, 185, 253, 192, 237, 5,   211, 121, 135, 159};

static size_t words(uint8_t *p, size_t cap) {
    static const char W[8][7] = {"alpha", "beta", "gamma", "delta", "pack", "chunk", "42", "\n"};
    size_t n = 0;
    uint32_t i;
    for (i = 0;; i++) {
        const char *const w = W[(i * i + (i >> 3)) % 8];
        const size_t k = strlen(w);
        if ((cap == TEXT && i == 400) || n + k + 1 > cap) return n;
        memcpy(p + n, w, k);
        p[n + k] = ' ';
        n += k + 1;
    }
}

static int same(const void *a, size_t an, const void *b, size_t bn) { return an == bn && !memcmp(a, b, bn); }

static int t_hash(uint8_t *b) {
    static const uint8_t KEY[33] = "whats the Elvish word for friend";
    static const uint8_t H[32] = {0x71, 0x24, 0xb4, 0x95, 0x01, 0x01, 0x2f, 0x81, 0xcc, 0x7f, 0x11, 0xca, 0x06, 0x9e, 0xc9, 0x22,
                                  0x6c, 0xec, 0xb8, 0xa2, 0xc8, 0x50, 0xcf, 0xe6, 0x44, 0xe3, 0x27, 0xd2, 0x2d, 0x3e, 0x1c, 0xd3};
    static const uint8_t HK[4] = {0x68, 0xde, 0xde, 0x9b}, HD[4] = {0x72, 0x61, 0x3c, 0x9e};
    uint8_t h[32], k[32], d[32];
    size_t i;
    for (i = 0; i < 3073; i++) b[i] = (uint8_t)(i % 251);
    apack_blake3(b, 3073, h);
    apack_blake3_keyed(KEY, b, 3073, k);
    apack_blake3_derive_key("BLAKE3 2019-12-27 16:29:52 test vectors context", b, 3073, d, 32);
    return !memcmp(h, H, 32) && !memcmp(k, HK, 4) && !memcmp(d, HD, 4) && apack_crc32(0, "123456789", 9) == 0xcbf43926u &&
           apack_crc32c(0, "123456789", 9) == 0xe3069283u && apack_adler32(1, "123456789", 9) == 0x091e01deu &&
           apack_xxh64("123456789", 9, 0) == 0x8cb841db40e6ae83ull;
}

static int t_deflate(uint8_t *b) {
    uint8_t *z = NULL, *p = NULL;
    size_t n = words(b, TEXT), zn, pn, used;
    int f, l, ok = !apack_inflate(ZLIB_TEXT, sizeof ZLIB_TEXT, APACK_ZLIB, 0, &p, &pn, NULL) && same(p, pn, b, n);
    apk_free(p);
    n = words(b, BIG);
    for (f = APACK_RAW; f <= APACK_GZIP; f++)
        for (l = 0; ok && l <= 9; l += 3) {
            p = z = NULL;
            ok = !apack_deflate(b, n, f, l, &z, &zn) && !apack_inflate(z, zn, f, 0, &p, &pn, &used) && used == zn && same(p, pn, b, n) &&
                 (!l || zn < n / 4);
            apk_free(p);
            if (ok) ok = apack_inflate(z, zn, f, n - 1, &p, &pn, NULL) == APACK_ERR_LIMIT && apack_inflate(z, zn - 1, f, 0, &p, &pn, NULL) != APACK_OK;
            apk_free(z);
        }
    return ok;
}

static int t_predict(uint8_t *b) {
    static const uint8_t P[7] = {2, 10, 11, 12, 13, 14, 15};
    uint8_t *const e = b + 4000, *const d = b + 9000;
    size_t i, en, dn;
    int ok = 1;
    for (i = 0; i < 3600; i++) b[i] = (uint8_t)(i * i >> 5);
    for (i = 0; i < 7; i++)
        ok &= !apack_predict_encode(P[i], 3, 8, 100, b, 3600, e, 5000, &en) && !apack_predict_decode(P[i], 3, 8, 100, e, en, d, 5000, &dn) &&
              same(d, dn, b, 3600);
    return ok;
}

static int t_zstd(uint8_t *b) {
    uint8_t *z = NULL, *p = NULL;
    size_t n = words(b, TEXT), zn, pn;
    int l, ok = !apack_zstd_decompress(ZSTD_TEXT, sizeof ZSTD_TEXT, NULL, 0, 0, &p, &pn) && same(p, pn, b, n);
    apk_free(p);
    n = words(b, BIG);
    for (l = 0; ok && l <= 9; l += 3) {
        z = p = NULL;
        ok = !apack_zstd_compress(b, n, l, 1, NULL, &z, &zn) && !apack_zstd_decompress(z, zn, NULL, 0, 0, &p, &pn) && same(p, pn, b, n) &&
             (!l || zn < n / 4);
        apk_free(p);
        if (ok) {
            z[zn - 1] ^= 1;
            ok = apack_zstd_decompress(z, zn, NULL, 0, 0, &p, &pn) == APACK_ERR_CHECKSUM &&
                 apack_zstd_decompress(z, zn, NULL, 0, n - 1, &p, &pn) == APACK_ERR_LIMIT;
        }
        apk_free(z);
    }
    return ok;
}

static void entry(apack_entry *e, const char *name) {
    memset(e, 0, sizeof *e);
    e->name = name;
    e->name_len = strlen(name);
}

static int t_zip(uint8_t *b) {
    static const int M[3] = {APACK_STORE, APACK_DEFLATE, APACK_ZSTD};
    static const char *const N[3] = {"a/store.bin", "a/deflate.bin", "\xe4\xb8\xad\xe6\x96\x87.bin"};
    const size_t n = words(b, BIG);
    apack_buf a;
    apack_io out, in;
    apack_zip_writer *w = NULL;
    apack_zip *z = NULL;
    apack_entry e;
    uint8_t *p;
    size_t i, pn;
    int ok;
    memset(&a, 0, sizeof a);
    apack_io_buffer(&out, &a);
    apack_io_memory(&in, b, n);
    ok = !apack_zip_writer_new(&w, &out, APACK_DETERMINISTIC);
    for (i = 0; ok && i < 3; i++) {
        entry(&e, N[i]);
        ok = !apack_zip_add(w, &e, &in, M[i], 3);
    }
    entry(&e, "../evil");
    ok = ok && apack_zip_add(w, &e, &in, 0, 0) == APACK_ERR_PATH && !apack_zip_finish(w);
    apack_zip_writer_free(w);
    apack_io_memory(&in, a.p, a.n);
    ok = ok && !apack_zip_open(&z, &in, NULL) && apack_zip_count(z) == 3;
    for (i = 0; ok && i < 3; i++) {
        ok = !apack_zip_entry(z, i, &e) && same(e.name, e.name_len, N[i], strlen(N[i])) && !apack_zip_read(z, i, &p, &pn);
        if (ok) {
            ok = same(p, pn, b, n);
            apk_free(p);
        }
    }
    apack_zip_close(z);
    apk_free(a.p);
    return ok;
}

static int t_tar(uint8_t *b) {
    const size_t n = words(b, BIG / 2);
    char name[181];
    int k, ok = 1;
    memset(name, 'n', 180);
    name[180] = 0;
    for (k = APACK_TAR_PLAIN; ok && k <= APACK_TAR_ZSTD; k++) {
        apack_buf a;
        apack_io out, in;
        apack_tar_writer *w = NULL;
        apack_tar *t = NULL;
        apack_entry e;
        size_t got = 0, m = 1;
        memset(&a, 0, sizeof a);
        apack_io_buffer(&out, &a);
        apack_io_memory(&in, b, n);
        entry(&e, name);
        ok = !apack_tar_writer_new(&w, &out, k, 3, APACK_DETERMINISTIC) && !apack_tar_add(w, &e, &in) && !apack_tar_finish(w);
        apack_tar_writer_free(w);
        apack_io_memory(&in, a.p, a.n);
        ok = ok && !apack_tar_open(&t, &in, APACK_TAR_AUTO, NULL) && apack_tar_compression(t) == k && !apack_tar_next(t, &e) &&
             same(e.name, e.name_len, name, 180) && e.size == n;
        while (ok && m) {
            ok = !apack_tar_read(t, b + BIG / 2, 5000, &m) && !memcmp(b + BIG / 2, b + got, m);
            got += m;
        }
        ok = ok && got == n && apack_tar_next(t, &e) == APACK_END;
        apack_tar_close(t);
        apk_free(a.p);
    }
    return ok;
}

static int t_paths(uint8_t *b) {
    static const char *const BAD[] = {"", "/etc/passwd", "\\x", "C:x", "c:/x", "..", "a/../b", "a\\..\\..\\b", "../x", "a/.. /b", "\\\\server\\x"};
    size_t i;
    int ok = !apack_path_check("a/b..c/.d", 9) && apack_path_check("a\0b", 3) && !apack_link_check("a/l", 3, "../b", 4) &&
             apack_link_check("a/l", 3, "../../b", 7) && apack_link_check("l", 1, "/x", 2) && apack_link_check("a/l", 3, "x/../../../y", 12) &&
             apack_link_check("a\\b\\l", 5, "../x", 4) && apack_link_check("a/.\\", 4, "../x", 4) && apack_link_check("a/l", 3, ".\\/../x", 7);
    (void)b;
    for (i = 0; i < sizeof BAD / sizeof *BAD; i++) ok &= apack_path_check(BAD[i], strlen(BAD[i])) == APACK_ERR_PATH;
    return ok;
}

static int t_cdc(uint8_t *b) {
    size_t at = 0, cut, sum = 0, chunks = 0;
    uint32_t x = 1;
    int ok = 1;
    for (at = 0; at < BIG; at++) x = x * 1103515245u + 12345u, b[at] = (uint8_t)(x >> 16);
    for (at = 0; ok && at < BIG; at += cut, chunks++) {
        ok = !apack_fastcdc(b + at, BIG - at, NULL, &cut) && cut && cut <= 65536 && (cut >= 4096 || at + cut == BIG);
        sum += cut;
    }
    return ok && sum == BIG && chunks > 5 && chunks < 30;
}

int apack_selftest(char *report, size_t cap) {
    static const struct {
        char name[36];
        int (*run)(uint8_t *b);
    } T[] = {{"hashes: BLAKE3, CRC, Adler, XXH64", t_hash}, {"Deflate, zlib, gzip", t_deflate}, {"predictors", t_predict},
             {"Zstandard", t_zstd}, {"ZIP", t_zip}, {"TAR, tar.gz, tar.zst", t_tar}, {"path checks", t_paths}, {"FastCDC", t_cdc}};
    uint8_t *const b = (uint8_t *)apk_malloc(BIG + 5000);
    size_t i, n = 0;
    int bad = 0;
    if (cap && report) report[0] = 0;
    if (!b) return APACK_ERR_NOMEM;
    for (i = 0; i < sizeof T / sizeof *T; i++) {
        const int ok = T[i].run(b);
        const size_t k = strlen(T[i].name);
        bad += !ok;
        if (!report || cap - n < k + 7) continue;
        memcpy(report + n, ok ? "ok   " : "FAIL ", 5);
        memcpy(report + n + 5, T[i].name, k);
        n += k + 5;
        report[n++] = '\n';
        report[n] = 0;
    }
    apk_free(b);
    return bad ? APACK_ERR : APACK_OK;
}
