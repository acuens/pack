/*
 * test_pack.c - the library's tests, with every allocation counted (APK_TRACK_ALLOC): known
 * answers, files of the reference tools, round trips at every level and through every way of
 * cutting a stream, archives good and hostile, decompression bombs, sizes at the edge of 32 bits,
 * every allocation failing once, and mutated input. After each part nothing may be left allocated.
 *
 *   test_pack --vectors test/vectors --work build/unit [--fuzz 2000] [--seed N]
 */
#include "apk_internal.h"

#include <stdio.h>
#include <stdlib.h>

#define MIB ((size_t)1 << 20)

static int g_checks, g_fails;
static const char *g_vectors = "test/vectors", *g_work = "build/unit";

static int g_line, g_repeats; /* a failure in a loop is shown three times */
#define CHECK(ok, ...)                                                              \
    do {                                                                            \
        g_checks++;                                                                 \
        if (!(ok)) {                                                                \
            g_fails++;                                                              \
            g_repeats = g_line == __LINE__ ? g_repeats + 1 : 0, g_line = __LINE__;  \
            if (g_repeats < 3) {                                                    \
                printf("FAIL line %d: ", __LINE__);                                 \
                printf(__VA_ARGS__);                                                \
                printf("\n");                                                       \
            }                                                                       \
        }                                                                           \
    } while (0)

static int64_t live(void) {
    int64_t n;
    apk_alloc_stats(&n, NULL, NULL, NULL);
    return n;
}

/* ------------------------------------------------------------------ data */

static uint64_t g_rng = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void) {
    g_rng ^= g_rng << 13, g_rng ^= g_rng >> 7, g_rng ^= g_rng << 17;
    return (uint32_t)(g_rng >> 16);
}
static size_t below(size_t n) { return n ? (((size_t)rnd() << 16) ^ rnd()) % n : 0; }

enum { D_EMPTY, D_ONE, D_ZEROS, D_NOISE, D_TEXT, D_RECORDS, D_FAR, D_FEW, NDATA };
static const char *const DATA[NDATA] = {"empty", "one", "zeros", "noise", "text", "records", "far", "few"};

static size_t make_data(int kind, uint8_t *p, size_t cap) {
    size_t i = 0, k;
    uint32_t x = 2463534242u;
#define NEXT() (x ^= x << 13, x ^= x >> 17, x ^= x << 5)
    switch (kind) {
    case D_EMPTY: return 0;
    case D_ONE: p[0] = 'x'; return 1;
    case D_ZEROS: memset(p, 0, cap); return cap;
    case D_NOISE:
        for (; i < cap; i++) p[i] = (uint8_t)(NEXT() >> 11);
        return cap;
    case D_TEXT:
        while (i < cap) {
            uint32_t w;
            NEXT();
            w = 1u << (x >> 8) % 10;
            w += (x >> 12) % w;
            for (k = 0, w *= 2654435761u; k < 2 + (w >> 8) % 7 && i < cap; k++, w = w * 69069u + 1) p[i++] = (uint8_t)"etaoinshrdlucmfwypvbgk"[(w >> 24) % 22];
            if (i < cap) p[i++] = x >> 28 ? ' ' : '\n';
        }
        return cap;
    case D_RECORDS:
        for (; i < cap; i++) p[i] = (uint8_t)(i % 16 < 4 ? i / 16 >> 8 * (i % 16) : i % 16 < 12 ? 0 : NEXT() >> 14);
        return cap;
    case D_FAR: /* noise, much of nothing, the same noise: a match as far away as cap allows */
        for (k = cap / 5; i < k; i++) p[i] = (uint8_t)(NEXT() >> 11);
        memset(p + k, 'f', cap - 2 * k);
        memcpy(p + cap - k, p, k);
        return cap;
    default:
        for (; i < cap; i++) p[i] = (uint8_t)('a' + (NEXT() >> 13 & 1));
        return cap;
    }
#undef NEXT
}

static int same(const void *a, size_t an, const void *b, size_t bn) { return an == bn && (!bn || !memcmp(a, b, bn)); }

/* a file whole, or NULL; plain malloc: the counters stay out of it */
static uint8_t *load(const char *dir, const char *name, size_t *n) {
    char path[1200];
    FILE *f;
    uint8_t *p = NULL;
    long size;
    *n = 0;
    snprintf(path, sizeof path, "%.500s/%.500s", dir, name);
    if (!(f = fopen(path, "rb"))) return NULL;
    if (!fseek(f, 0, SEEK_END) && (size = ftell(f)) >= 0 && !fseek(f, 0, SEEK_SET) && (p = (uint8_t *)malloc((size_t)size + 1)) != NULL) {
        *n = fread(p, 1, (size_t)size, f);
        p[*n] = 0;
    }
    fclose(f);
    return p;
}

static unsigned hex_digit(char c) { return (unsigned)(c <= '9' ? c - '0' : c - 'a' + 10); }
static size_t unhex(const char *s, uint8_t *out, size_t cap) {
    size_t n = 0;
    for (; n < cap && s[0] > ' ' && s[1] > ' '; s += 2) out[n++] = (uint8_t)(hex_digit(s[0]) << 4 | hex_digit(s[1]));
    return n;
}

/* ------------------------------------------------------------------ hashes */

static void test_hashes(void) {
    static const size_t WANT[] = {0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 65536, 102400};
    static const uint8_t KEY[33] = "whats the Elvish word for friend";
    static const char CONTEXT[] = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    size_t vn, i, cases = 0, seen = 0;
    char *const v = (char *)load(g_vectors, "blake3.txt", &vn), *p = v;
    uint8_t *const d = (uint8_t *)malloc(102400);
    static apack_blake3_state s;
    CHECK(v != NULL, "blake3.txt missing");
    for (i = 0; i < 102400; i++) d[i] = (uint8_t)(i % 251);
    while (p && *p) {
        const size_t n = (size_t)strtoul(p, &p, 10);
        uint8_t want[131], got[200];
        int mode;
        cases++;
        for (i = 0; i < sizeof WANT / sizeof *WANT; i++) seen += WANT[i] == n;
        for (mode = 0; mode < 3; mode++) {
            int way;
            p++;
            CHECK(unhex(p, want, 131) == 131, "a row of blake3.txt");
            p += 262;
            for (way = 0; way < 5; way++) { /* at once, byte by byte, and in uneven pieces */
                size_t at = 0;
                if (mode == 0) apack_blake3_init(&s);
                else if (mode == 1) apack_blake3_init_keyed(&s, KEY);
                else apack_blake3_init_derive_key(&s, CONTEXT);
                while (at < n) {
                    size_t k = way == 0 ? n : way == 1 ? 1 : 1 + below(way == 2 ? 100 : way == 3 ? 3000 : 40000);
                    if (k > n - at) k = n - at;
                    apack_blake3_update(&s, d + at, k);
                    at += k;
                }
                apack_blake3_final_xof(&s, 0, got, 131);
                CHECK(!memcmp(got, want, 131), "BLAKE3 mode %d of %u bytes, way %d", mode, (unsigned)n, way);
                apack_blake3_final_xof(&s, 61, got, 70); /* the output from the middle of a block on */
                CHECK(!memcmp(got, want + 61, 70), "BLAKE3 XOF with a seek");
            }
            if (mode == 0) apack_blake3(d, n, got);
            else if (mode == 1) apack_blake3_keyed(KEY, d, n, got);
            else apack_blake3_derive_key(CONTEXT, d, n, got, 131);
            CHECK(!memcmp(got, want, mode == 2 ? 131 : 32), "BLAKE3 one call, mode %d of %u bytes", mode, (unsigned)n);
        }
        while (*p == '\n') p++;
    }
    CHECK(cases >= 36 && seen == sizeof WANT / sizeof *WANT, "%u BLAKE3 cases, %u of the lengths asked for", (unsigned)cases, (unsigned)seen);
    /* published check values (CRC catalogue, RFC 3720 B.4, RFC 1950, xxHash) */
    CHECK(apack_crc32(0, "123456789", 9) == 0xcbf43926u && apack_crc32(0, "", 0) == 0, "CRC-32");
    CHECK(apack_crc32c(0, "123456789", 9) == 0xe3069283u, "CRC-32C");
    memset(d, 0, 32);
    CHECK(apack_crc32c(0, d, 32) == 0x8a9136aau, "CRC-32C of 32 zeros");
    memset(d, 0xff, 32);
    CHECK(apack_crc32c(0, d, 32) == 0x62a8ab43u, "CRC-32C of 32 ones");
    CHECK(apack_adler32(1, "Wikipedia", 9) == 0x11e60398u && apack_adler32(1, "", 0) == 1, "Adler-32");
    CHECK(apack_xxh64("", 0, 0) == 0xef46db3751d8e999ull && apack_xxh64("abc", 3, 0) == 0x44bc2cf5ad770999ull &&
              apack_xxh64("Nobody inspects the spammish repetition", 39, 0) == 0xfbcea83c8a378bf1ull,
          "XXH64");
    make_data(D_NOISE, d, 100000);
    for (i = 0; i < 60; i++) { /* pieces give what one call gives; a bitwise CRC as the referee */
        const size_t n = i < 30 ? i : below(100000), a = below(n + 1);
        const uint32_t crc = apack_crc32(0, d, n), c = apack_crc32c(0, d, n), ad = apack_adler32(1, d, n);
        apack_xxh64_state x;
        uint32_t r = ~0u, rc = ~0u, lo = 1, hi = 0;
        size_t k;
        int b;
        for (k = 0; k < n; k++) {
            for (r ^= d[k], rc ^= d[k], b = 0; b < 8; b++) r = r >> 1 ^ (0xEDB88320u & (0 - (r & 1))), rc = rc >> 1 ^ (0x82F63B78u & (0 - (rc & 1)));
            lo = (lo + d[k]) % 65521, hi = (hi + lo) % 65521;
        }
        CHECK(crc == ~r && c == ~rc && ad == (hi << 16 | lo), "checksums of %u bytes", (unsigned)n);
        CHECK(apack_crc32(apack_crc32(0, d, a), d + a, n - a) == crc && apack_crc32c(apack_crc32c(0, d, a), d + a, n - a) == c &&
                  apack_adler32(apack_adler32(1, d, a), d + a, n - a) == ad,
              "checksums in two pieces");
        apack_xxh64_init(&x, i);
        for (k = 0; k < n;) {
            size_t m = 1 + below(70);
            if (m > n - k) m = n - k;
            apack_xxh64_update(&x, d + k, m);
            k += m;
        }
        CHECK(apack_xxh64_final(&x) == apack_xxh64(d, n, i), "XXH64 in pieces");
    }
    memset(d, 0xff, 100000); /* Adler-32's sums at their largest */
    {
        uint32_t lo = 1, hi = 0;
        for (i = 0; i < 100000; i++) lo = (lo + 255) % 65521, hi = (hi + lo) % 65521;
        CHECK(apack_adler32(1, d, 100000) == (hi << 16 | lo), "Adler-32 of 0xff");
    }
    free(d);
    free(v);
}

/* ------------------------------------------------------------------ streams */

/* all of in through c, in_step and out_step bytes at a time (0: random pieces); the final code */
static int stream(const apk_codec *c, const uint8_t *in, size_t n, size_t in_step, size_t out_step, uint8_t *out, size_t cap, size_t *out_n, size_t *used_n) {
    size_t at = 0;
    int idle = 0;
    *out_n = 0;
    for (;;) {
        size_t k = in_step ? in_step : 1 + below(5000), o = out_step ? out_step : 1 + below(5000), used, got;
        uint8_t *const exact_in = (uint8_t *)malloc(k), *const exact_out = (uint8_t *)malloc(o); /* the sanitizer sees any byte too far */
        int rc;
        if (k > n - at) k = n - at;
        if (k) memcpy(exact_in, in + at, k);
        rc = apk_codec_run(c, exact_in, k, &used, exact_out, o, &got, at + k == n);
        if (rc >= 0 && got <= cap - *out_n && got) memcpy(out + *out_n, exact_out, got);
        free(exact_in);
        free(exact_out);
        if (rc < 0) return rc;
        if (used > k || got > o) {
            CHECK(0, "a stream took or gave more than there was");
            return APACK_ERR;
        }
        if (got > cap - *out_n) return APACK_ERR_LIMIT;
        at += used, *out_n += got;
        if (used_n) *used_n = at;
        if (rc == APACK_END) return rc;
        idle = used || got ? 0 : idle + 1;
        if (idle > 3) return APACK_ERR; /* it stands still */
    }
}

static const size_t STEPS[][2] = {{1, 1}, {1, 65536}, {65536, 1}, {0, 0}, {17, 4099}};

static void test_deflate(void) {
    const size_t cap = 300000;
    uint8_t *const d = (uint8_t *)malloc(cap), *const b = (uint8_t *)malloc(cap + 100000), *z, *p;
    size_t n, zn, pn, used;
    int k, f, l;
    unsigned s;
    for (k = 0; k < NDATA; k++) {
        size_t sizes[2];
        int si;
        sizes[0] = cap, sizes[1] = 3000;
        for (si = 0; si < 2; si++) {
            size_t before = 0;
            n = make_data(k, d, sizes[si]);
            for (f = APACK_RAW; f <= APACK_GZIP; f++)
                for (l = 0; l <= 9; l++) {
                    CHECK(!apack_deflate(d, n, f, l, &z, &zn), "deflate %s", DATA[k]);
                    CHECK(!apack_inflate(z, zn, f, 0, &p, &pn, NULL) && same(p, pn, d, n), "inflate(deflate) %s, format %d, level %d", DATA[k], f, l);
                    apack_free(p);
                    CHECK(!apack_inflate_into(z, zn, f, b, n, &pn, &used) && used == zn && same(b, pn, d, n), "inflate_into with no byte to spare");
                    if (n) CHECK(apack_inflate_into(z, zn, f, b, n - 1, &pn, NULL) == APACK_ERR_LIMIT, "inflate_into one byte short");
                    if (n > 1) CHECK(apack_inflate(z, zn, f, n - 1, &p, &pn, NULL) == APACK_ERR_LIMIT && !p, "max_out one byte short");
                    CHECK(!apack_inflate(z, zn, f, n + !n, &p, &pn, NULL), "max_out exactly");
                    apack_free(p);
                    if (f && zn) {
                        z[zn - 1] ^= 1;
                        CHECK(apack_inflate(z, zn, f, 0, &p, &pn, NULL) == (f == APACK_GZIP ? APACK_ERR_CORRUPT : APACK_ERR_CHECKSUM) ||
                                  apack_inflate(z, zn, f, 0, &p, &pn, NULL) == APACK_ERR_CHECKSUM,
                              "a wrong trailer");
                    }
                    if (l == 1 || l == 6) {
                        CHECK(zn <= n + n / 1000 + 64, "%s grew to %u", DATA[k], (unsigned)zn);
                        if (l == 6 && (k == D_TEXT || k == D_ZEROS || k == D_RECORDS)) CHECK(zn < n * 7 / 10 && zn <= before, "level 6 of %s: %u", DATA[k], (unsigned)zn);
                        before = zn;
                    }
                    apack_free(z);
                }
            /* cut anywhere, the stream is the same */
            for (s = 0; s < sizeof STEPS / sizeof *STEPS; s++) {
                apk_codec c;
                const size_t m = STEPS[s][0] == 1 || STEPS[s][1] == 1 ? n < 40000 ? n : 40000 : n;
                f = (int)(s % 3), l = (int)(s * 2 + (unsigned)k) % 10;
                CHECK(!apack_deflate(d, m, f, l, &z, &zn), "deflate");
                memset(&c, 0, sizeof c);
                CHECK(!apack_zenc_new(&c.ze, f, l), "zenc_new");
                CHECK(stream(&c, d, m, STEPS[s][0], STEPS[s][1], b, cap + 100000, &pn, NULL) == APACK_END && same(b, pn, z, zn), "zenc in pieces %u, %s, level %d", s,
                      DATA[k], l);
                apk_codec_free(&c);
                CHECK(!apack_zdec_new(&c.zd, f, 0), "zdec_new");
                CHECK(stream(&c, z, zn, STEPS[s][0], STEPS[s][1], b, cap + 100000, &pn, NULL) == APACK_END && same(b, pn, d, m), "zdec in pieces %u, %s", s, DATA[k]);
                apk_codec_free(&c);
                apack_free(z);
            }
        }
    }
    /* gzip: members, fields, what follows */
    {
        static const uint8_t HEAD[] = {0x1f, 0x8b, 8, 0x1c, 1, 2, 3, 4, 0, 3, 4, 0, 'A', 'P', 0, 0, 'n', 0, 'c', 'o', 0};
        uint8_t *z2 = NULL;
        size_t z2n = 0, hn = sizeof HEAD;
        apk_codec c;
        n = make_data(D_TEXT, d, 5000);
        CHECK(!apack_deflate(d, n, APACK_GZIP, 6, &z, &zn) && !apack_deflate(d, 100, APACK_GZIP, 1, &z2, &z2n), "two members");
        memcpy(b, z, zn), memcpy(b + zn, z2, z2n);
        CHECK(!apack_inflate(b, zn + z2n, APACK_AUTO, 0, &p, &pn, NULL) && pn == n + 100 && !memcmp(p, d, n) && !memcmp(p + n, d, 100), "members one after another");
        apack_free(p);
        memset(b + zn + z2n, 0, 512); /* tar and tapes pad with zeros */
        CHECK(!apack_inflate(b, zn + z2n + 512, APACK_GZIP, 0, &p, &pn, NULL) && pn == n + 100, "zeros behind the last member");
        apack_free(p);
        memcpy(b, HEAD, hn);
        memcpy(b + hn, z + 10, zn - 10);
        CHECK(!apack_inflate(b, hn + zn - 10, APACK_GZIP, 0, &p, &pn, NULL) && same(p, pn, d, n), "FEXTRA, FNAME, FCOMMENT");
        apack_free(p);
        b[3] |= 2; /* FHCRC */
        memmove(b + hn + 2, b + hn, zn - 10);
        apk_put16(b + hn, apack_crc32(0, b, hn) & 0xffff);
        CHECK(!apack_inflate(b, hn + 2 + zn - 10, APACK_GZIP, 0, &p, &pn, NULL) && same(p, pn, d, n), "FHCRC");
        apack_free(p);
        b[hn] ^= 1;
        CHECK(apack_inflate(b, hn + 2 + zn - 10, APACK_GZIP, 0, &p, &pn, NULL) < 0, "a wrong FHCRC");
        b[hn] ^= 1, b[3] |= 0x20;
        CHECK(apack_inflate(b, hn + 2 + zn - 10, APACK_GZIP, 0, &p, &pn, NULL) < 0, "a reserved flag");
        z[zn - 1] ^= 1;
        CHECK(apack_inflate(z, zn, APACK_GZIP, 0, &p, &pn, NULL) < 0, "a wrong ISIZE");
        z[zn - 1] ^= 1, z[zn - 8] ^= 1;
        CHECK(apack_inflate(z, zn, APACK_GZIP, 0, &p, &pn, NULL) == APACK_ERR_CHECKSUM, "a wrong CRC-32");
        apack_free(z), apack_free(z2);
        memset(&c, 0, sizeof c);
        CHECK(!apack_zenc_new(&c.ze, APACK_GZIP, 6) && !apack_zenc_gzip_meta(c.ze, 1700000000u, "a name.txt"), "gzip_meta");
        CHECK(stream(&c, d, n, 1000, 1000, b, cap, &pn, NULL) == APACK_END && b[3] == 8 && apk_le32(b + 4) == 1700000000u && !strcmp((char *)b + 10, "a name.txt"),
              "name and time in the header");
        CHECK(apack_zenc_gzip_meta(c.ze, 0, NULL) == APACK_ERR_ARG, "gzip_meta too late");
        apk_codec_free(&c);
    }
    free(d);
    free(b);
}

/* hand-made and damaged Deflate: bits from the least significant up */
static void test_deflate_bad(void) {
    static const struct {
        const char *hex, *what;
        int format, rc; /* rc 1: any error; 0: valid */
    } T[] = {
        {"", "nothing", APACK_RAW, 1},
        {"07", "block type 3", APACK_RAW, 1},
        {"0300", "an empty fixed block", APACK_RAW, 0},
        {"03", "a fixed block cut short", APACK_RAW, 1},
        {"010000ffff", "an empty stored block", APACK_RAW, 0},
        {"010100feff61", "a stored block of one byte", APACK_RAW, 0},
        {"010100feff", "a stored block without its byte", APACK_RAW, 1},
        {"010100ffff61", "a stored block with a wrong complement", APACK_RAW, 1},
        {"4b0400", "fixed: 'a'", APACK_RAW, 0},
        {"030200", "a match before any output", APACK_RAW, 1},
        {"4b84010000", "fixed: distance beyond the start", APACK_RAW, 1},
        {"050000000000000000", "dynamic: no code lengths at all", APACK_RAW, 1},
        {"fcffffffffffffffff", "dynamic: over-subscribed", APACK_RAW, 1},
        {"ed fd", "dynamic: more than 286 literal codes", APACK_RAW, 1},
        {"05e0810000000000", "dynamic: a length repeated before any", APACK_RAW, 1},
        {"789c030000000001", "an empty zlib stream", APACK_ZLIB, 0},
        {"789c030000000002", "zlib: a wrong Adler-32", APACK_ZLIB, APACK_ERR_CHECKSUM},
        {"789d030000000001", "zlib: a wrong FCHECK", APACK_ZLIB, 1},
        {"779c030000000001", "zlib: another method", APACK_ZLIB, 1},
        {"889c030000000001", "zlib: a window over 32 KiB", APACK_ZLIB, 1},
        {"78bb00000001030000000001", "zlib: a preset dictionary", APACK_ZLIB, APACK_ERR_UNSUPPORTED},
        {"789c03000000000100", "zlib: a byte too many", APACK_ZLIB, 1},
        {"1f8b0800000000000003", "gzip: only a header", APACK_GZIP, 1},
        {"1f8b0700000000000003030000000000000000 00", "gzip: another method", APACK_GZIP, 1},
        {"1f8b08000000000000030300000000000000 0000", "an empty gzip file", APACK_GZIP, 0},
        {"1f8b0800000000000003030000000000000000001f", "gzip: a member's first byte only", APACK_GZIP, 1},
    };
    size_t i, n, used;
    uint8_t in[64], *p;
    for (i = 0; i < sizeof T / sizeof *T; i++) {
        size_t in_n = 0;
        const char *h = T[i].hex;
        int rc;
        while (*h) {
            const size_t k = unhex(h, in + in_n, sizeof in - in_n);
            in_n += k, h += 2 * k;
            while (*h == ' ') h++;
        }
        rc = apack_inflate(in, in_n, T[i].format, 0, &p, &n, NULL);
        CHECK(T[i].rc == 1 ? rc < 0 : rc == T[i].rc, "%s: %d", T[i].what, rc);
        apack_free(p);
    }
    unhex("4b0400aabb", in, 5);
    CHECK(!apack_inflate(in, 5, APACK_RAW, 0, &p, &n, &used) && used == 3 && n == 1 && *p == 'a', "bytes behind a stream are left alone");
    apack_free(p);
    CHECK(apack_inflate(in, 5, APACK_RAW, 0, &p, &n, NULL) == APACK_ERR_CORRUPT, "or refused");
    /* arguments */
    CHECK(apack_deflate(in, 1, 3, 6, &p, &n) == APACK_ERR_ARG && apack_deflate(in, 1, 0, 10, &p, &n) == APACK_ERR_ARG &&
              apack_deflate(in, 1, 0, -1, &p, &n) == APACK_ERR_ARG && apack_deflate(NULL, 1, 0, 1, &p, &n) == APACK_ERR_ARG &&
              apack_deflate(in, 1, 0, 1, NULL, &n) == APACK_ERR_ARG && apack_inflate(NULL, 1, 0, 0, &p, &n, NULL) == APACK_ERR_ARG &&
              apack_inflate(in, 1, 9, 0, &p, &n, NULL) == APACK_ERR_ARG,
          "bad arguments");
}

/* ------------------------------------------------------------------ predictors */

/* one row, the plain way, component by component: the referee for predictor 2 and the PNG filters */
static unsigned sample_at(const uint8_t *row, size_t i, unsigned bits) {
    if (bits == 16) return (unsigned)row[2 * i] << 8 | row[2 * i + 1];
    if (bits == 8) return row[i];
    return row[i * bits / 8] >> (8 - bits - i * bits % 8) & ((1u << bits) - 1);
}
static void set_sample(uint8_t *row, size_t i, unsigned bits, unsigned v) {
    if (bits == 16) row[2 * i] = (uint8_t)(v >> 8), row[2 * i + 1] = (uint8_t)v;
    else if (bits == 8) row[i] = (uint8_t)v;
    else {
        const unsigned sh = (unsigned)(8 - bits - i * bits % 8);
        row[i * bits / 8] = (uint8_t)((row[i * bits / 8] & ~(((1u << bits) - 1) << sh)) | (v & ((1u << bits) - 1)) << sh);
    }
}
static int paeth(int a, int b, int c) {
    const int p = a + b - c, pa = abs(p - a), pb = abs(p - b), pc = abs(p - c);
    return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

static void test_predictors(void) {
    static const unsigned BITS[] = {1, 2, 4, 8, 16};
    uint8_t *const d = (uint8_t *)malloc(1 << 18), *const e = (uint8_t *)malloc(1 << 18), *const b = (uint8_t *)malloc(1 << 18);
    unsigned bi, colors, p, r;
    size_t n, en, bn, size, i;
    for (bi = 0; bi < 5; bi++)
        for (colors = 1; colors <= 5; colors++)
            for (p = 1; p <= 15; p = p == 2 ? 10 : p + 1) {
                const unsigned bits = BITS[bi], rows = 9;
                const size_t columns = 1 + below(70), row = (columns * colors * bits + 7) / 8, bpp = (colors * bits + 7) / 8;
                n = row * rows;
                make_data(colors & 1 ? D_NOISE : D_RECORDS, d, n);
                if (columns * colors * bits % 8) /* the bits a row does not use: zeros, as writers leave them */
                    for (r = 0; r < rows; r++) d[r * row + row - 1] &= (uint8_t)(0xff00 >> columns * colors * bits % 8);
                CHECK(!apack_predict_size((int)p, colors, bits, columns, n, 1, &size) && size == n + (p >= 10 ? rows : 0), "predict_size");
                CHECK(!apack_predict_encode((int)p, colors, bits, columns, d, n, e, size, &en) && en == size, "predict_encode %u", p);
                CHECK(!apack_predict_decode((int)p, colors, bits, columns, e, en, b, n, &bn) && same(b, bn, d, n), "predictor %u, %u x %u bits, %u columns", p, colors, bits,
                      (unsigned)columns);
                CHECK(apack_predict_encode((int)p, colors, bits, columns, d, n, b, size - 1, &bn) == APACK_ERR_LIMIT, "no room");
                for (r = 0; p == 2 && r < rows; r++) { /* against the definition */
                    memcpy(b, d + r * row, row);
                    for (i = columns * colors; i-- > colors;) set_sample(b, i, bits, sample_at(d + r * row, i, bits) - sample_at(d + r * row, i - colors, bits));
                    CHECK(!memcmp(b, e + r * row, row), "TIFF predictor, %u x %u bits", colors, bits);
                }
                for (r = 0; p >= 10 && r < rows; r++) {
                    const uint8_t *const cur = d + r * row, *const f = e + r * (row + 1);
                    int bad = p < 15 ? f[0] != p - 10 : f[0] > 4;
                    for (i = 0; i < row && !bad; i++) {
                        const int left = i >= bpp ? cur[i - bpp] : 0, up = r ? cur[(ptrdiff_t)i - (ptrdiff_t)row] : 0, ul = r && i >= bpp ? cur[(ptrdiff_t)i - (ptrdiff_t)row - (ptrdiff_t)bpp] : 0;
                        const int guess = f[0] == 0 ? 0 : f[0] == 1 ? left : f[0] == 2 ? up : f[0] == 3 ? (left + up) / 2 : paeth(left, up, ul);
                        bad = f[1 + i] != (uint8_t)(cur[i] - guess);
                    }
                    CHECK(!bad, "PNG filter %u against the definition", p - 10);
                }
                memcpy(b, e, en); /* in place */
                CHECK(!apack_predict_decode((int)p, colors, bits, columns, b, en, b, en, &bn) && same(b, bn, d, n), "decoding in place");
                if (p >= 10) {
                    e[(row + 1) * 3] = 5;
                    CHECK(apack_predict_decode((int)p, colors, bits, columns, e, en, b, n, &bn) == APACK_ERR_CORRUPT, "filter type 5");
                }
                if (row > 1) CHECK(apack_predict_decode((int)p, colors, bits, columns, e, en - 1, b, n, &bn) < 0 || p == 1, "a row cut short");
            }
    /* arguments, and rows that do not fit into 32 bits */
    CHECK(apack_predict_size(3, 1, 8, 1, 0, 1, &size) == APACK_ERR_ARG && apack_predict_size(16, 1, 8, 1, 0, 1, &size) == APACK_ERR_ARG &&
              apack_predict_size(2, 0, 8, 1, 0, 1, &size) == APACK_ERR_ARG && apack_predict_size(2, 33, 8, 1, 0, 1, &size) == APACK_ERR_ARG &&
              apack_predict_size(2, 1, 3, 1, 0, 1, &size) == APACK_ERR_ARG && apack_predict_size(2, 1, 8, 0, 0, 1, &size) == APACK_ERR_ARG,
          "bad predictor arguments");
    CHECK(apack_predict_size(12, 32, 16, SIZE_MAX, 64, 1, &size) < 0 && apack_predict_size(12, 32, 16, SIZE_MAX / 64 + 2, 64, 1, &size) < 0 &&
              apack_predict_size(2, 4, 8, SIZE_MAX / 4 + 1, 64, 0, &size) < 0,
          "a row's size wraps around");
    free(d), free(e), free(b);
}

/* ------------------------------------------------------------------ Zstandard */

static void test_zstd(void) {
    const size_t cap = 700000;
    uint8_t *const d = (uint8_t *)malloc(cap), *const b = (uint8_t *)malloc(cap + 100000), *z, *p;
    size_t n, zn, pn;
    int k, l, si;
    unsigned s;
    for (k = 0; k < NDATA; k++)
        for (si = 0; si < 3; si++) {
            size_t before = 0;
            n = make_data(k, d, si == 0 ? cap : si == 1 ? 900 : 131072 + 1); /* many blocks; one literal stream; one byte over a block */
            for (l = 0; l <= 9; l++) {
                CHECK(!apack_zstd_compress(d, n, l, l & 1, NULL, &z, &zn), "zstd %s", DATA[k]);
                CHECK(!apack_zstd_decompress(z, zn, NULL, 0, 0, &p, &pn) && same(p, pn, d, n), "unzstd(zstd) %s, level %d", DATA[k], l);
                apack_free(p);
                CHECK(!apack_zstd_decompress_into(z, zn, NULL, b, n, &pn) && same(b, pn, d, n), "decompress_into with no byte to spare, %s, level %d", DATA[k], l);
                if (n) {
                    CHECK(apack_zstd_decompress_into(z, zn, NULL, b, n - 1, &pn) == APACK_ERR_LIMIT, "one byte short");
                    CHECK(n == 1 || (apack_zstd_decompress(z, zn, NULL, 0, n - 1, &p, &pn) == APACK_ERR_LIMIT && !p), "max_out one byte short");
                    CHECK(!apack_zstd_decompress(z, zn, NULL, 0, n, &p, &pn), "max_out exactly");
                    apack_free(p);
                }
                CHECK(apack_zstd_decompress(z, zn - 1, NULL, 0, 0, &p, &pn) < 0, "cut short");
                CHECK(zn <= n + n / 1000 + 32, "%s grew to %u", DATA[k], (unsigned)zn);
                if (l == 6 && (k == D_TEXT || k == D_ZEROS || k == D_RECORDS)) CHECK(zn < n * 7 / 10 && (!before || zn <= before), "level 6 of %s: %u", DATA[k], (unsigned)zn);
                if (l == 1) before = zn;
                apack_free(z);
            }
            for (s = 0; s < sizeof STEPS / sizeof *STEPS; s++) {
                apk_codec c;
                const size_t m = STEPS[s][0] == 1 || STEPS[s][1] == 1 ? n < 60000 ? n : 60000 : n;
                l = (int)(s * 2 + (unsigned)k) % 10;
                CHECK(!apack_zstd_compress(d, m, l, 1, NULL, &z, &zn), "zstd");
                memset(&c, 0, sizeof c);
                CHECK(!apack_zstd_enc_new(&c.se, l, 1, m, NULL), "enc_new");
                CHECK(stream(&c, d, m, STEPS[s][0], STEPS[s][1], b, cap + 100000, &pn, NULL) == APACK_END && same(b, pn, z, zn), "enc in pieces %u, %s, level %d", s, DATA[k],
                      l);
                apk_codec_free(&c);
                CHECK(!apack_zstd_dec_new(&c.sd, NULL, 0, 0), "dec_new");
                CHECK(stream(&c, z, zn, STEPS[s][0], STEPS[s][1], b, cap + 100000, &pn, NULL) == APACK_END && same(b, pn, d, m), "dec in pieces %u, %s", s, DATA[k]);
                apk_codec_free(&c);
                apack_free(z);
                /* the size not known: a window instead of one segment */
                CHECK(!apack_zstd_enc_new(&c.se, l, 1, APACK_NO_LIMIT, NULL), "enc_new");
                CHECK(stream(&c, d, m, 0, 0, b, cap + 100000, &pn, NULL) == APACK_END, "enc without a size");
                apk_codec_free(&c);
                CHECK(!apack_zstd_decompress(b, pn, NULL, 0, 0, &p, &zn) && same(p, zn, d, m), "and back");
                apack_free(p);
            }
        }
    /* a size that is not kept */
    {
        apk_codec c;
        n = make_data(D_TEXT, d, 5000);
        memset(&c, 0, sizeof c);
        CHECK(!apack_zstd_enc_new(&c.se, 3, 0, 4999, NULL) && stream(&c, d, n, 0, 0, b, cap, &pn, NULL) == APACK_ERR_ARG, "more than content_size");
        apk_codec_free(&c);
        CHECK(!apack_zstd_enc_new(&c.se, 3, 0, 5001, NULL) && stream(&c, d, n, 0, 0, b, cap, &pn, NULL) == APACK_ERR_ARG, "less than content_size");
        apk_codec_free(&c);
        CHECK(apack_zstd_enc_new(&c.se, 10, 0, 0, NULL) == APACK_ERR_ARG && apack_zstd_enc_new(&c.se, -1, 0, 0, NULL) == APACK_ERR_ARG && !c.se, "levels");
    }
    /* an output that slides through the window many times over, with matches across it */
    {
        apk_codec c;
        size_t made = 0, at = 0, rounds = 0;
        const size_t total = 30 * MIB, piece = 48611;
        apack_blake3_state hs;
        uint8_t h1[32], h2[32];
        apack_buf zb;
        memset(&zb, 0, sizeof zb);
        memset(&c, 0, sizeof c);
        make_data(D_TEXT, d, cap);
        CHECK(!apack_zstd_enc_new(&c.se, 1, 1, APACK_NO_LIMIT, NULL), "enc_new");
        apack_blake3_init(&hs);
        for (;;) {
            size_t used, got, k2 = total - at < piece ? total - at : piece;
            const uint8_t *const src = d + at * 7 % (cap - piece);
            const int rc = apack_zstd_enc_run(c.se, src, k2, &used, b, cap, &got, at + k2 == total);
            if (rc < 0 || apk_buf_put(&zb, b, got)) {
                CHECK(0, "a long stream: %d", rc);
                break;
            }
            apack_blake3_update(&hs, src, used);
            at += used;
            if (rc == APACK_END) break;
            if (++rounds > 100000) break;
        }
        apack_blake3_final(&hs, h1);
        apk_codec_free(&c);
        CHECK(!apack_zstd_dec_new(&c.sd, NULL, 0, 0), "dec_new");
        apack_blake3_init(&hs);
        for (at = 0;;) {
            size_t used, got;
            const int rc = apack_zstd_dec_run(c.sd, zb.p + at, zb.n - at, &used, b, piece, &got, 1);
            if (rc < 0) {
                CHECK(0, "a long stream back: %d", rc);
                break;
            }
            apack_blake3_update(&hs, b, got);
            at += used, made += got;
            if (rc == APACK_END) break;
        }
        apack_blake3_final(&hs, h2);
        CHECK(made == total && !memcmp(h1, h2, 32), "30 MiB through a 512 KiB window");
        apk_codec_free(&c);
        apack_free(zb.p);
    }
    free(d);
    free(b);
}

static void test_zstd_bad(void) {
    static const struct {
        const char *hex, *what;
        int rc; /* 1: any error */
    } T[] = {
        {"", "nothing", 1},
        {"28b52ffd", "only the magic number", 1},
        {"28b52ffd2000010000", "an empty frame", 0},
        {"502a4d1800000000", "an empty skippable frame", 0},
        {"5f2a4d180200000001", "a skippable frame cut short", 1},
        {"28b52ffe2000010000", "another magic number", 1},
        {"28b52ffd2800010000", "a reserved bit", APACK_ERR_UNSUPPORTED},
        {"28b52ffd2000070000", "block type 3", 1},
        {"28b52ffd200109000061", "a raw block", 0},
        {"28b52ffd200209000061", "a content size that is not kept", 1},
        {"28b52ffd20050b000061", "RLE shorter than the content size", 1},
        {"28b52ffd20052b000061", "RLE", 0},
        {"28b52ffd00000b001061", "RLE over the block size of a 1 KiB window", 1},
        {"28b52ffd00ff010000", "a window of 3.75 TiB", APACK_ERR_LIMIT},
        {"28b52ffd2101" "00" "010000", "a dictionary that is not there", APACK_ERR_UNSUPPORTED},
        {"28b52ffd2000" "050000", "an empty compressed block", 1},
        {"28b52ffd2001" "150000" "0800" , "literals cut short", 1},
        {"28b52ffd200a" "1d0000" "516100", "ten literals, no sequences", 0},
        {"28b52ffd2001" "1d0000" "086100", "a compressed block larger than the block size", 1},
        {"28b52ffd200a" "250000" "51610000", "a byte behind no sequences", 1},
        {"28b52ffd200a" "3d0000" "51610100" "000000", "a bit stream without its end mark", 1},
        {"28b52ffd200a" "250000" "51610103", "reserved mode bits", 1},
        {"28b52ffd200a" "250000" "516101fc", "tables repeated that never were", 1},
        {"28b52ffd200a" "250000" "a3000000", "treeless literals without a tree", 1},
    };
    size_t i, n;
    uint8_t in[64], *p;
    for (i = 0; i < sizeof T / sizeof *T; i++) {
        const size_t in_n = unhex(T[i].hex, in, sizeof in);
        apk_codec c;
        uint8_t out[1000];
        int rc = apack_zstd_decompress(in, in_n, NULL, 0, 0, &p, &n), rs;
        CHECK(T[i].rc == 1 ? rc < 0 : rc == T[i].rc, "%s: %d", T[i].what, rc);
        apack_free(p);
        memset(&c, 0, sizeof c);
        CHECK(!apack_zstd_dec_new(&c.sd, NULL, 0, 0), "dec_new");
        rs = stream(&c, in, in_n, 1, 7, out, sizeof out, &n, NULL);
        CHECK(rc ? rs == rc : rs == APACK_END, "%s, byte by byte: %d, at once: %d", T[i].what, rs, rc);
        apk_codec_free(&c);
    }
}

/* the reference tools' files listed in index.txt */
static void test_vectors(void) {
    size_t in = 0, files = 0;
    char *const index = (char *)load(g_vectors, "index.txt", &in), *line = index;
    CHECK(index != NULL, "index.txt missing");
    while (line && *line) {
        char name[128], kind[16], dic[64], hash[80];
        unsigned long size;
        uint8_t want[32], got[32], *z, *p = NULL;
        size_t zn, n = 0;
        apack_blake3_state h;
        uint64_t total = 0;
        int rc = 0;
        if (sscanf(line, "%127s %15s %63s %lu %79s", name, kind, dic, &size, hash) != 5) break;
        line = strchr(line, '\n') + 1;
        files++;
        unhex(hash, want, 32);
        z = load(g_vectors, name, &zn);
        CHECK(z != NULL, "%s missing", name);
        if (!z) continue;
        apack_blake3_init(&h);
        if (!strcmp(kind, "zip") || !strcmp(kind, "tar")) {
            apack_io io;
            apack_entry e;
            apack_io_memory(&io, z, zn);
            if (kind[0] == 'z') {
                apack_zip *a = NULL;
                size_t i;
                rc = apack_zip_open(&a, &io, NULL);
                for (i = 0; !rc && i < apack_zip_count(a); i++) {
                    rc = apack_zip_entry(a, i, &e);
                    if (!rc && e.type == APACK_TYPE_FILE && !(rc = apack_zip_read(a, i, &p, &n))) {
                        apack_blake3_update(&h, e.name, e.name_len + 1);
                        apack_blake3_update(&h, p, n);
                        total += e.name_len + 1 + n;
                        apack_free(p);
                    }
                }
                apack_zip_close(a);
            } else {
                apack_tar *a = NULL;
                uint8_t buf[777];
                rc = apack_tar_open(&a, &io, APACK_TAR_AUTO, NULL);
                while (!rc && !(rc = apack_tar_next(a, &e))) {
                    if (e.type != APACK_TYPE_FILE) continue;
                    apack_blake3_update(&h, e.name, e.name_len + 1);
                    total += e.name_len + 1;
                    while (!(rc = apack_tar_read(a, buf, sizeof buf, &n)) && n) apack_blake3_update(&h, buf, n), total += n;
                }
                if (rc == APACK_END) rc = 0;
                apack_tar_close(a);
            }
        } else if (!strcmp(kind, "zstd")) {
            apack_zstd_dict *d = NULL;
            uint8_t *out = (uint8_t *)malloc(size + 1);
            apk_codec c;
            if (dic[0] != '-') {
                size_t dn;
                uint8_t *const db = load(g_vectors, dic, &dn);
                CHECK(db && !apack_zstd_dict_new(&d, db, dn), "%s", dic);
                CHECK((apack_zstd_dict_id(d) != 0) == (dic[0] == 't'), "the dictionary's ID");
                free(db);
                if (dic[0] == 't') CHECK(apack_zstd_decompress(z, zn, NULL, 0, 0, &p, &n) == APACK_ERR_UNSUPPORTED, "without its dictionary");
            }
            rc = apack_zstd_decompress(z, zn, d, 0, 0, &p, &n);
            apack_blake3_update(&h, p, n);
            memset(&c, 0, sizeof c);
            CHECK(!apack_zstd_dec_new(&c.sd, d, 0, 0), "dec_new");
            CHECK(stream(&c, z, zn, 0, 0, out, size + 1, &zn, NULL) == APACK_END && same(out, zn, p, n), "%s in pieces", name);
            apk_codec_free(&c);
            if (d) { /* and ours with the same dictionary */
                int l;
                for (l = 1; l <= 9; l++) {
                    uint8_t *y, *q = NULL;
                    size_t yn, qn;
                    CHECK(!apack_zstd_compress(p, n, l, 1, d, &y, &yn) && !apack_zstd_decompress(y, yn, d, 0, 0, &q, &qn) && same(q, qn, p, n), "dictionary, level %d", l);
                    apack_free(q);
                    if (dic[0] == 't') CHECK(apack_zstd_decompress(y, yn, NULL, 0, 0, &q, &qn) == APACK_ERR_UNSUPPORTED, "the frame names its dictionary");
                    apack_free(y);
                    CHECK(!apack_zstd_compress(p, 700, l, 1, d, &y, &yn) && yn < 330, "700 bytes with a dictionary: %u", (unsigned)yn);
                    apack_free(y);
                }
            }
            total = n;
            apack_free(p);
            apack_zstd_dict_free(d);
            free(out);
        } else {
            rc = apack_inflate(z, zn, kind[0] == 'g' ? APACK_GZIP : APACK_ZLIB, 0, &p, &n, NULL);
            apack_blake3_update(&h, p, n);
            total = n;
            apack_free(p);
        }
        apack_blake3_final(&h, got);
        CHECK(!rc && total == size && !memcmp(got, want, 32), "%s: %d, %lu bytes of %lu", name, rc, (unsigned long)total, size);
        free(z);
    }
    CHECK(files >= 18, "%u files of the reference tools", (unsigned)files);
    free(index);
}

/* ------------------------------------------------------------------ archives */

static void name_entry(apack_entry *e, const char *name, int type) {
    memset(e, 0, sizeof *e);
    e->name = name;
    e->name_len = strlen(name);
    e->type = type;
    e->mtime = 1700000001;
    e->mode = 0640;
}

/* a ZIP written by hand: one Store entry each, headers as given */
static void raw_zip_entry(apack_buf *z, apack_buf *dir, const char *name, size_t name_n, uint32_t flags, const void *extra, size_t extra_n, const char *data) {
    uint8_t h[46];
    const size_t n = strlen(data);
    const uint32_t crc = apack_crc32(0, data, n), at = (uint32_t)z->n;
    memset(h, 0, sizeof h);
    apk_put32(h, 0x04034b50), h[4] = 20, apk_put16(h + 6, flags), apk_put32(h + 14, crc), apk_put32(h + 18, (uint32_t)n), apk_put32(h + 22, (uint32_t)n);
    apk_put16(h + 26, (uint32_t)name_n);
    apk_buf_put(z, h, 30), apk_buf_put(z, name, name_n), apk_buf_put(z, data, n);
    memset(h, 0, sizeof h);
    apk_put32(h, 0x02014b50), h[4] = 20, h[5] = 3, h[6] = 20, apk_put16(h + 8, flags), apk_put32(h + 16, crc), apk_put32(h + 20, (uint32_t)n), apk_put32(h + 24, (uint32_t)n);
    apk_put16(h + 28, (uint32_t)name_n), apk_put16(h + 30, (uint32_t)extra_n), apk_put32(h + 38, 0100644u << 16), apk_put32(h + 42, at);
    apk_buf_put(dir, h, 46), apk_buf_put(dir, name, name_n), apk_buf_put(dir, extra, extra_n);
}
static void raw_zip_end(apack_buf *z, apack_buf *dir, unsigned count, const char *comment) {
    uint8_t h[22];
    memset(h, 0, sizeof h);
    apk_put32(h, 0x06054b50), apk_put16(h + 8, count), apk_put16(h + 10, count), apk_put32(h + 12, (uint32_t)dir->n), apk_put32(h + 16, (uint32_t)z->n);
    apk_put16(h + 20, (uint32_t)strlen(comment));
    apk_buf_put(z, dir->p, dir->n), apk_buf_put(z, h, 22), apk_buf_put(z, comment, strlen(comment));
    apack_free(dir->p);
    memset(dir, 0, sizeof *dir);
}

static int open_zip(apack_zip **a, const apack_buf *z, const apack_limits *lim) {
    apack_io io;
    apack_io_memory(&io, z->p, z->n);
    return apack_zip_open(a, &io, lim);
}

static const char *const BAD_NAMES[] = {"../evil", "a/../../evil", "/etc/evil", "\\evil", "C:evil", "c:\\evil", "\\\\server\\share\\evil", "a\\..\\..\\evil", "..", "a/..",
                                        ".. /evil", "a/.../../evil", "..\\evil", "//evil"};

static void test_zip(void) {
    const size_t cap = 5 * MIB;
    uint8_t *const d = (uint8_t *)malloc(cap), *p;
    size_t n, pn, i;
    int m, l, det;
    apack_zip *a;
    apack_entry e;
    apack_buf z, dir;
    memset(&z, 0, sizeof z);
    memset(&dir, 0, sizeof dir);
    for (m = 0; m < 3; m++) /* everything through the writer and back */
        for (det = 0; det < 2; det++)
            for (l = m ? 1 : 0; l <= (m ? 9 : 0); l += 4) {
                static const int METHOD[3] = {APACK_STORE, APACK_DEFLATE, APACK_ZSTD};
                apack_zip_writer *w;
                apack_io out, in;
                z.n = 0;
                apack_io_buffer(&out, &z);
                CHECK(!apack_zip_writer_new(&w, &out, det), "zip_writer_new");
                for (i = 0; i <= NDATA; i++) {
                    char name[64];
                    snprintf(name, sizeof name, i & 1 ? "\xe6\x95\xb0\xe6\x8d\xae/%s" : "plain/%s", i < NDATA ? DATA[i] : "large");
                    /* the last one is over 4 MiB: written with a data descriptor */
                    n = i < NDATA ? make_data((int)i, d, 100000) : make_data(D_TEXT, d, cap);
                    apack_io_memory(&in, d, n);
                    name_entry(&e, name, APACK_TYPE_FILE);
                    if (i == NDATA && l == 9) in.size = 100;
                    CHECK(!apack_zip_add(w, &e, &in, METHOD[m], l), "zip_add");
                }
                name_entry(&e, "folder", APACK_TYPE_DIR);
                CHECK(!apack_zip_add(w, &e, NULL, 0, 0), "a directory");
                name_entry(&e, "link", APACK_TYPE_SYMLINK);
                apack_io_memory(&in, "plain/one", 9);
                CHECK(!apack_zip_add(w, &e, &in, APACK_STORE, 0), "a link");
                for (i = 0; i < sizeof BAD_NAMES / sizeof *BAD_NAMES; i++) {
                    name_entry(&e, BAD_NAMES[i], APACK_TYPE_FILE);
                    CHECK(apack_zip_add(w, &e, &in, 0, 0) == APACK_ERR_PATH, "writing %s", BAD_NAMES[i]);
                }
                CHECK(!apack_zip_finish(w), "zip_finish");
                CHECK(apack_zip_finish(w) == APACK_ERR_ARG && apack_zip_add(w, &e, &in, 0, 0) == APACK_ERR_ARG, "after the end");
                apack_zip_writer_free(w);
                CHECK(!open_zip(&a, &z, NULL) && apack_zip_count(a) == NDATA + 3, "zip_open");
                for (i = 0; i <= NDATA; i++) {
                    n = i < NDATA ? make_data((int)i, d, 100000) : l == 9 ? make_data(D_TEXT, d, 100) : make_data(D_TEXT, d, cap);
                    if (i == NDATA && l == 9) make_data(D_TEXT, d, cap), n = 100;
                    CHECK(!apack_zip_entry(a, i, &e) && e.size == n && e.type == APACK_TYPE_FILE && !e.unsafe && e.mode == (det ? 0644u : 0640u) &&
                              e.mtime == (det ? 315532800 : 1700000001),
                          "zip_entry");
                    CHECK(!apack_zip_read(a, i, &p, &pn) && same(p, pn, d, n), "zip_read, method %d, level %d, %s", m, l, e.name);
                    apack_free(p);
                }
                CHECK(!apack_zip_entry(a, NDATA + 1, &e) && e.type == APACK_TYPE_DIR && !strcmp(e.name, "folder/"), "the directory");
                CHECK(!apack_zip_entry(a, NDATA + 2, &e) && e.type == APACK_TYPE_SYMLINK && !apack_zip_read(a, NDATA + 2, &p, &pn) && same(p, pn, "plain/one", 9), "the link");
                apack_free(p);
                CHECK(apack_zip_entry(a, NDATA + 3, &e) == APACK_ERR_ARG && apack_zip_read(a, NDATA + 3, &p, &pn) == APACK_ERR_ARG, "past the end");
                apack_zip_close(a);
                { /* limits: one entry, all of them */
                    apack_limits lim;
                    memset(&lim, 0, sizeof lim);
                    lim.max_entry_bytes = 99999;
                    CHECK(!open_zip(&a, &z, &lim) && !apack_zip_read(a, D_ONE, &p, &pn), "a small entry");
                    apack_free(p);
                    CHECK(apack_zip_read(a, D_TEXT, &p, &pn) == APACK_ERR_LIMIT && !p, "max_entry_bytes");
                    apack_zip_close(a);
                    lim.max_entry_bytes = 0, lim.max_total_bytes = 250000;
                    CHECK(!open_zip(&a, &z, &lim), "zip_open");
                    for (i = D_ZEROS; i <= D_NOISE; i++) {
                        CHECK(!apack_zip_read(a, i, &p, &pn), "within max_total_bytes");
                        apack_free(p);
                    }
                    CHECK(apack_zip_read(a, D_TEXT, &p, &pn) == APACK_ERR_LIMIT, "max_total_bytes");
                    apack_zip_close(a);
                }
            }
    /* names: hostile, CP437, flag 11, the Unicode path field; a comment; bytes in front */
    z.n = 0;
    apk_buf_put(&z, "#!/bin/sh\n", 10);
    {
        uint8_t uni[32], bad[32];
        static const char CP[] = "caf\x82", GB[] = "\xc4\xe3";
        apack_buf body;
        memset(&body, 0, sizeof body);
        for (i = 0; i < sizeof BAD_NAMES / sizeof *BAD_NAMES; i++) raw_zip_entry(&body, &dir, BAD_NAMES[i], strlen(BAD_NAMES[i]), 0, "", 0, "evil");
        raw_zip_entry(&body, &dir, "nul\0evil", 8, 0, "", 0, "evil");
        raw_zip_entry(&body, &dir, "", 0, 0, "", 0, "evil");
        raw_zip_entry(&body, &dir, CP, 4, 0, "", 0, "cp437");
        raw_zip_entry(&body, &dir, "caf\xc3\xa9", 5, 1 << 11, "", 0, "flag 11");
        raw_zip_entry(&body, &dir, "\xe4\xbd\xa0", 3, 0, "", 0, "no flag");
        apk_put16(uni, 0x7075), apk_put16(uni + 2, 5 + 3), uni[4] = 1, apk_put32(uni + 5, apack_crc32(0, GB, 2)), memcpy(uni + 9, "\xe4\xbd\xa0", 3);
        raw_zip_entry(&body, &dir, GB, 2, 0, uni, 12, "0x7075");
        memcpy(bad, uni, 12), bad[5] ^= 1; /* made for another name: ignored */
        raw_zip_entry(&body, &dir, "x", 1, 0, bad, 12, "stale 0x7075");
        memcpy(uni + 9, "../", 3); /* the name that counts is the one checked */
        raw_zip_entry(&body, &dir, GB, 2, 0, uni, 12, "evil 0x7075");
        raw_zip_end(&body, &dir, (unsigned)i + 8, "PK\5\6 a comment that looks like an end");
        apk_buf_put(&z, body.p, body.n);
        apack_free(body.p);
    }
    CHECK(!open_zip(&a, &z, NULL), "hostile names: listed");
    for (i = 0; a && i < sizeof BAD_NAMES / sizeof *BAD_NAMES + 2; i++) {
        apack_io out;
        apack_buf b;
        memset(&b, 0, sizeof b);
        apack_io_buffer(&out, &b);
        CHECK(!apack_zip_entry(a, i, &e) && e.unsafe, "entry %u is unsafe", (unsigned)i);
        CHECK(apack_zip_read(a, i, &p, &pn) == APACK_ERR_PATH && apack_zip_extract(a, i, &out) == APACK_ERR_PATH && apack_zip_extract_to(a, i, g_work) == APACK_ERR_PATH && !b.n,
              "entry %u is refused", (unsigned)i);
    }
    {
        static const char *const NAME[] = {"caf\xc3\xa9", "caf\xc3\xa9", "\xe4\xbd\xa0", "\xe4\xbd\xa0", "x", "../"};
        size_t k;
        for (k = 0; a && k < 6; k++) CHECK(!apack_zip_entry(a, i + k, &e) && !strcmp(e.name, NAME[k]) && e.unsafe == (k == 5), "name %u: %s", (unsigned)k, e.name);
        CHECK(a && !apack_zip_read(a, i + 3, &p, &pn) && same(p, pn, "0x7075", 6), "data under a name from 0x7075");
        apack_free(p);
    }
    apack_zip_close(a);
    /* damage in turn: signatures, sizes, overlap, encryption, CRC, a method, truncation */
    {
        size_t cd;
        uint8_t keep[4];
        z.n = 0;
        raw_zip_entry(&z, &dir, "one", 3, 0, "", 0, "first");
        raw_zip_entry(&z, &dir, "two", 3, 0, "", 0, "second");
        cd = z.n;
        raw_zip_end(&z, &dir, 2, "");
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_count(a) == 2, "two entries");
        apack_zip_close(a);
#define PATCH32(at, v) (memcpy(keep, z.p + (at), 4), apk_put32(z.p + (at), v))
#define RESTORE(at) memcpy(z.p + (at), keep, 4)
        PATCH32(cd + 49 + 42, 0); /* both entries at the first one's place */
        CHECK(open_zip(&a, &z, NULL) == APACK_ERR_CORRUPT, "overlapping entries");
        RESTORE(cd + 49 + 42);
        PATCH32(cd + 42, 0xfffffff0u);
        CHECK(open_zip(&a, &z, NULL) == APACK_ERR_CORRUPT, "an offset past the end");
        RESTORE(cd + 42);
        PATCH32(cd + 20, 0xffffffffu);
        CHECK(open_zip(&a, &z, NULL) == APACK_ERR_CORRUPT, "2^32 - 1 without a ZIP64 field");
        RESTORE(cd + 20);
        PATCH32(cd + 16, 1);
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_read(a, 0, &p, &pn) == APACK_ERR_CHECKSUM && !p && !apack_zip_read(a, 1, &p, &pn), "a wrong CRC-32");
        apack_free(p);
        apack_zip_close(a);
        RESTORE(cd + 16);
        z.p[cd + 8] = 1;
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_read(a, 0, &p, &pn) == APACK_ERR_UNSUPPORTED, "encrypted");
        apack_zip_close(a);
        z.p[cd + 8] = 0, z.p[cd + 10] = 12;
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_read(a, 0, &p, &pn) == APACK_ERR_UNSUPPORTED, "bzip2");
        apack_zip_close(a);
        z.p[cd + 10] = 8;
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_read(a, 0, &p, &pn) == APACK_ERR_CORRUPT, "another method in the local header");
        apack_zip_close(a);
        z.p[cd + 10] = 0, z.p[30] = 'O';
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_read(a, 0, &p, &pn) == APACK_ERR_CORRUPT, "another name in the local header");
        apack_zip_close(a);
        z.p[30] = 'o', z.p[0] = 'X';
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_read(a, 0, &p, &pn) == APACK_ERR_CORRUPT, "no local header");
        apack_zip_close(a);
        z.p[0] = 'P';
        z.p[z.n - 22 + 10] = 3;
        CHECK(open_zip(&a, &z, NULL) < 0, "a wrong count");
        z.p[z.n - 22 + 10] = 2, z.p[z.n - 22 + 4] = 1;
        CHECK(open_zip(&a, &z, NULL) == APACK_ERR_UNSUPPORTED, "a split archive");
        z.p[z.n - 22 + 4] = 0;
        for (i = 0; i < z.n; i++) {
            const size_t full = z.n;
            z.n = i;
            CHECK(open_zip(&a, &z, NULL) < 0 && !a, "cut to %u bytes", (unsigned)i);
            z.n = full;
        }
#undef PATCH32
#undef RESTORE
    }
    /* the quadratic bomb: local extra fields that reach over the entries behind them to one and the same
     * data, which the central directory does not show; in the directory's order and out of it */
    for (m = 0; m < 2; m++) {
        enum { N = 5, HEAD = 30 + 1, ENTRY = HEAD + 6 };
        apack_buf turned;
        apack_io out;
        apack_buf b;
        memset(&turned, 0, sizeof turned);
        memset(&b, 0, sizeof b);
        apack_io_buffer(&out, &b);
        z.n = 0;
        for (i = 0; i < N; i++) raw_zip_entry(&z, &dir, &"abcde"[i], 1, 0, "", 0, "shared");
        for (i = 0; i < N; i++) apk_put16(z.p + i * ENTRY + 28, (uint32_t)((N - 1 - i) * ENTRY)); /* all at the last one's data */
        for (i = 0; m && i < N; i++) apk_buf_put(&turned, dir.p + (N - 1 - i) * 47, 47);
        if (m) memcpy(dir.p, turned.p, turned.n);
        raw_zip_end(&z, &dir, N, "");
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_count(a) == N, "the directory looks sound");
        for (i = 0; a && i < N; i++) {
            const size_t k = m ? N - 1 - i : i;
            const int rc = apack_zip_read(a, k, &p, &pn);
            CHECK(i == N - 1 ? !rc && same(p, pn, "shared", 6) : rc == APACK_ERR_CORRUPT && !p, "entry %u shares its data: %d", (unsigned)i, rc);
            apack_free(p);
            b.n = 0;
            CHECK(i == N - 1 || (apack_zip_extract(a, k, &out) == APACK_ERR_CORRUPT && apack_zip_extract_to(a, k, g_work) == APACK_ERR_CORRUPT && !b.n), "nor is it extracted");
        }
        apack_zip_close(a);
        /* an extra field up to the next entry is fine, one byte more is not */
        z.n = 0;
        raw_zip_entry(&z, &dir, "a", 1, 0, "", 0, "123456789");
        raw_zip_entry(&z, &dir, "b", 1, 0, "", 0, "last");
        raw_zip_end(&z, &dir, 2, "");
        apk_put16(z.p + 28, 5), memcpy(z.p + HEAD + 5, "6789", 4);
        apk_put32(z.p + z.n - 22 - 2 * 47 + 16, apack_crc32(0, "6789", 4));
        for (i = 20; i <= 24; i += 4) apk_put32(z.p + z.n - 22 - 2 * 47 + i, 4);
        CHECK(!open_zip(&a, &z, NULL) && !apack_zip_read(a, 0, &p, &pn) && same(p, pn, "6789", 4), "a local extra field");
        apack_free(p);
        apack_zip_close(a);
        apk_put16(z.p + 28, 6);
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_read(a, 0, &p, &pn) == APACK_ERR_CORRUPT && !apack_zip_read(a, 1, &p, &pn), "one byte into the next entry");
        apack_free(p);
        apack_zip_close(a);
        apack_free(turned.p), apack_free(b.p);
    }
    /* a size of 2^64 - 1 without limits: one more is not 0, which would mean the default limit. The
     * frame promises 2 GiB and holds one byte. */
    {
        uint8_t extra[12], frame[18];
        apack_limits lim;
        apack_io out;
        apack_buf b;
        size_t cd;
        memset(&b, 0, sizeof b);
        apack_io_buffer(&out, &b);
        lim.max_entry_bytes = lim.max_total_bytes = lim.max_window = APACK_NO_LIMIT;
        memset(extra, 0xff, sizeof extra), apk_put16(extra, 1), apk_put16(extra + 2, 8);
        unhex("28b52ffd" "c0" "38" "0000008000000000" "090000" "61", frame, sizeof frame);
        z.n = 0;
        raw_zip_entry(&z, &dir, "x", 1, 0, extra, 12, "##################");
        memcpy(z.p + 31, frame, 18), z.p[8] = 93;
        cd = z.n;
        raw_zip_end(&z, &dir, 1, "");
        z.p[cd + 10] = 93, apk_put32(z.p + cd + 24, 0xffffffffu);
        CHECK(!open_zip(&a, &z, &lim) && !apack_zip_entry(a, 0, &e) && e.size == APACK_NO_LIMIT, "an entry of 2^64 - 1 bytes");
        CHECK(apack_zip_extract(a, 0, &out) == APACK_ERR_CORRUPT, "no limit but its own size");
        apack_zip_close(a);
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_extract(a, 0, &out) == APACK_ERR_LIMIT, "the default limits");
        apack_zip_close(a);
        apack_free(b.p);
    }
    /* more entries than 16 bits count */
    {
        apack_zip_writer *w;
        apack_io out;
        z.n = 0;
        apack_io_buffer(&out, &z);
        CHECK(!apack_zip_writer_new(&w, &out, 1), "zip_writer_new");
        for (i = 0; i < 65600; i++) {
            char name[16];
            snprintf(name, sizeof name, "%u", (unsigned)i);
            name_entry(&e, name, APACK_TYPE_FILE);
            if (apack_zip_add(w, &e, NULL, 8, 6)) break;
        }
        CHECK(i == 65600 && !apack_zip_finish(w), "65600 entries");
        apack_zip_writer_free(w);
        CHECK(!open_zip(&a, &z, NULL) && apack_zip_count(a) == 65600 && !apack_zip_entry(a, 65599, &e) && !strcmp(e.name, "65599"), "ZIP64 count");
        apack_zip_close(a);
    }
    apack_free(z.p);
    free(d);
}

/* a source of size bytes that takes no memory, and a sink that keeps what is not zero */
typedef struct sparse {
    uint64_t size, at;
    struct {
        uint64_t at;
        uint8_t b[512];
    } v[64];
    int n;
} sparse;
static int sparse_read(void *ctx, uint64_t off, void *dst, size_t n) {
    const sparse *const s = (const sparse *)ctx;
    int i;
    memset(dst, 0, n);
    for (i = 0; i < s->n; i++) {
        const uint64_t a = s->v[i].at > off ? s->v[i].at : off, e = s->v[i].at + 512 < off + n ? s->v[i].at + 512 : off + n;
        if (a < e) memcpy((uint8_t *)dst + (a - off), s->v[i].b + (a - s->v[i].at), (size_t)(e - a));
    }
    return 0;
}
static int sparse_write(void *ctx, const void *src, size_t n) {
    sparse *const s = (sparse *)ctx;
    const uint8_t *p = (const uint8_t *)src;
    while (n) {
        const uint64_t cell = s->at & ~(uint64_t)511;
        const size_t in = (size_t)(s->at - cell), k = n < 512 - in ? n : 512 - in;
        size_t i = 0;
        while (i < k && !p[i]) i++;
        if (i < k) {
            if (!s->n || s->v[s->n - 1].at != cell) {
                if (s->n == 64) return APACK_ERR;
                memset(&s->v[s->n], 0, sizeof s->v[0]);
                s->v[s->n++].at = cell;
            }
            memcpy(s->v[s->n - 1].b + in, p, k);
        }
        s->at += k, p += k, n -= k;
    }
    s->size = s->at;
    return 0;
}
static int count_write(void *ctx, const void *src, size_t n) {
    (void)src;
    *(uint64_t *)ctx += n;
    return 0;
}

/* over 4 and over 8 GiB, without a disk */
static void test_huge(void) {
    static sparse out, big;
    apack_io sink, src, back;
    apack_zip_writer *w;
    apack_zip *a = NULL;
    apack_tar *t = NULL;
    apack_entry e;
    apack_limits lim;
    uint64_t made = 0;
    const uint64_t size = ((uint64_t)4 << 30) + 77;
    uint8_t h[512];
    memset(&lim, 0, sizeof lim);
    lim.max_entry_bytes = APACK_NO_LIMIT, lim.max_total_bytes = APACK_NO_LIMIT;
    memset(&src, 0, sizeof src);
    big.n = 0;
    src.ctx = &big, src.read_at = sparse_read, src.size = size;
    memset(&sink, 0, sizeof sink);
    out.n = 0, out.at = 0;
    sink.ctx = &out, sink.write = sparse_write;
    CHECK(!apack_zip_writer_new(&w, &sink, 0), "zip_writer_new");
    name_entry(&e, "4 GiB and more", APACK_TYPE_FILE);
    CHECK(!apack_zip_add(w, &e, &src, APACK_STORE, 0), "Store of more than 4 GiB");
    name_entry(&e, "behind it", APACK_TYPE_FILE);
    src.size = 5000;
    CHECK(!apack_zip_add(w, &e, &src, APACK_STORE, 0) && !apack_zip_finish(w), "an entry at an offset over 4 GiB");
    apack_zip_writer_free(w);
    back = sink, back.read_at = sparse_read, back.size = out.size;
    CHECK(!apack_zip_open(&a, &back, &lim) && apack_zip_count(a) == 2 && !apack_zip_entry(a, 0, &e) && e.size == size && e.packed == size, "ZIP64 sizes");
    memset(&sink, 0, sizeof sink);
    sink.ctx = &made, sink.write = count_write;
    CHECK(a && !apack_zip_extract(a, 0, &sink) && made == size, "extracted: size and CRC-32");
    CHECK(a && !apack_zip_entry(a, 1, &e) && e.size == 5000 && !apack_zip_extract(a, 1, &sink), "ZIP64 offset");
    apack_zip_close(a);
    /* TAR: 9 GiB said by a base-256 field, then by a PAX record: skipping costs nothing */
    {
        const uint64_t nine = ((uint64_t)9 << 30) + 5;
        apack_tar_writer *tw;
        apack_buf b;
        apack_io mem, one;
        memset(&b, 0, sizeof b);
        apack_io_buffer(&mem, &b);
        src.size = 5;
        CHECK(!apack_tar_writer_new(&tw, &mem, APACK_TAR_PLAIN, 0, 1), "tar_writer_new");
        name_entry(&e, "nine", APACK_TYPE_FILE);
        CHECK(!apack_tar_add(tw, &e, &src), "tar_add");
        apack_tar_writer_free(tw);
        memcpy(h, b.p, 512);
        apack_free(b.p);
        memset(h + 124, 0, 12), h[124] = 0x80, h[135] = 5, h[131] = 2, h[132] = 0x40; /* 9 * 2^30 + 5 = 2 40 00 00 05 */
        {
            unsigned sum = 8 * ' ', i;
            for (i = 0; i < 512; i++) sum += i < 148 || i > 155 ? h[i] : 0;
            for (i = 6; i-- > 0; sum >>= 3) h[148 + i] = (uint8_t)('0' + (sum & 7));
        }
        out.n = 2, out.v[0].at = 0;
        memcpy(out.v[0].b, h, 512);
        out.v[1].at = 512 + ((nine + 511) & ~(uint64_t)511);
        h[124] = '0', memset(h + 124, '0', 11), h[135] = 0;
        {
            unsigned sum = 8 * ' ', i;
            for (i = 0; i < 512; i++) sum += i < 148 || i > 155 ? h[i] : 0;
            for (i = 6; i-- > 0; sum >>= 3) h[148 + i] = (uint8_t)('0' + (sum & 7));
        }
        memcpy(out.v[1].b, h, 512);
        back.size = out.v[1].at + 512 + 1024;
        CHECK(!apack_tar_open(&t, &back, APACK_TAR_PLAIN, &lim) && !apack_tar_next(t, &e) && e.size == nine && !apack_tar_next(t, &e) && !e.size && apack_tar_next(t, &e) == APACK_END,
              "a base-256 size of 9 GiB");
        apack_tar_close(t);
        /* our own writer's 9 GiB header: base-256 and a PAX record; the write stops after it */
        memset(&one, 0, sizeof one);
        memset(&b, 0, sizeof b);
        b.max = 512 * 3 + 100;
        apack_io_buffer(&mem, &b);
        src.size = nine;
        CHECK(!apack_tar_writer_new(&tw, &mem, APACK_TAR_PLAIN, 0, 1), "tar_writer_new");
        name_entry(&e, "nine", APACK_TYPE_FILE);
        CHECK(apack_tar_add(tw, &e, &src) == APACK_ERR_LIMIT && b.n == 512 * 3 && strstr((char *)b.p + 512, "size=9663676421\n"), "a PAX size of 9 GiB");
        apack_tar_writer_free(tw);
        out.n = 3;
        if (b.n == 512 * 3)
            for (one.size = 0; one.size < 3; one.size++) out.v[one.size].at = 512 * one.size, memcpy(out.v[one.size].b, b.p + 512 * one.size, 512);
        apack_free(b.p);
        back.size = 512 * 3 + ((nine + 511) & ~(uint64_t)511) + 1024;
        CHECK(!apack_tar_open(&t, &back, APACK_TAR_AUTO, &lim) && !apack_tar_next(t, &e) && e.size == nine && apack_tar_next(t, &e) == APACK_END, "read back");
        apack_tar_close(t);
    }
}

/* the ustar header for name, checksummed */
static void raw_tar(apack_buf *b, const char *name, int type, const char *link, uint64_t size, const char *data) {
    uint8_t h[512];
    unsigned sum = 0, i;
    memset(h, 0, sizeof h);
    memcpy(h, name, strlen(name) < 100 ? strlen(name) : 100);
    memcpy(h + 100, "0000644\0" "0000000\0" "0000000", 23);
    for (i = 11; i-- > 0; size >>= 3) h[124 + i] = (uint8_t)('0' + (size & 7));
    memcpy(h + 136, "00000000001", 11);
    memset(h + 148, ' ', 8);
    h[156] = (uint8_t)type;
    memcpy(h + 157, link, strlen(link) < 100 ? strlen(link) : 100);
    memcpy(h + 257, "ustar\0" "00", 8);
    for (i = 0; i < 512; i++) sum += h[i];
    for (i = 6; i-- > 0; sum >>= 3) h[148 + i] = (uint8_t)('0' + (sum & 7));
    h[154] = 0;
    apk_buf_put(b, h, 512);
    if (*data) {
        memset(h, 0, sizeof h);
        apk_buf_put(b, data, strlen(data));
        apk_buf_put(b, h, (0 - strlen(data)) & 511);
    }
}
static int open_tar(apack_tar **t, const apack_buf *b, const apack_limits *lim) {
    apack_io io;
    apack_io_memory(&io, b->p, b->n);
    return apack_tar_open(t, &io, APACK_TAR_AUTO, lim);
}
static void zeros(apack_buf *b, size_t n) {
    static const uint8_t z[1024];
    for (; n; n -= n < 1024 ? n : 1024) apk_buf_put(b, z, n < 1024 ? n : 1024);
}

static void test_tar(void) {
    const size_t cap = 300000;
    uint8_t *const d = (uint8_t *)malloc(cap), *const got = (uint8_t *)malloc(cap + 1);
    char longname[600];
    static const char *const NAME[] = {"short", "\xe6\x96\x87\xe4\xbb\xb6", NULL, "dir/x", NULL, "a b", "c", "d"};
    apack_tar *t;
    apack_entry e;
    apack_buf b;
    size_t i, n, k;
    int kind, det;
    memset(&b, 0, sizeof b);
    for (kind = APACK_TAR_PLAIN; kind <= APACK_TAR_ZSTD; kind++)
        for (det = 0; det < 2; det++) {
            apack_tar_writer *w;
            apack_io out, in;
            b.n = 0;
            apack_io_buffer(&out, &b);
            CHECK(!apack_tar_writer_new(&w, &out, kind, 1 + 4 * det, det), "tar_writer_new");
            for (i = 0; i < NDATA; i++) {
                const char *name = NAME[i];
                if (!name) memset(longname, 'n', sizeof longname), longname[i == 2 ? 101 : 590] = 0, longname[i == 2 ? 50 : 300] = '/', name = longname;
                n = make_data((int)i, d, cap);
                apack_io_memory(&in, d, n);
                name_entry(&e, name, APACK_TYPE_FILE);
                if (i == 3) e.mtime = -86400, e.uid = 3000000, e.gid = 4000000000u;
                CHECK(!apack_tar_add(w, &e, &in), "tar_add");
            }
            name_entry(&e, "folder", APACK_TYPE_DIR);
            CHECK(!apack_tar_add(w, &e, NULL), "a directory");
            name_entry(&e, "l", APACK_TYPE_SYMLINK);
            memset(longname, 'n', 150);
            e.link = longname, e.link_len = 150;
            CHECK(!apack_tar_add(w, &e, NULL), "a link");
            name_entry(&e, "h", APACK_TYPE_HARDLINK);
            e.link = "short", e.link_len = 5;
            CHECK(!apack_tar_add(w, &e, NULL), "a hard link");
            for (i = 0; i < sizeof BAD_NAMES / sizeof *BAD_NAMES; i++) {
                name_entry(&e, BAD_NAMES[i], APACK_TYPE_FILE);
                CHECK(apack_tar_add(w, &e, NULL) == APACK_ERR_PATH, "writing %s", BAD_NAMES[i]);
            }
            CHECK(!apack_tar_finish(w) && apack_tar_finish(w) == APACK_ERR_ARG, "tar_finish");
            apack_tar_writer_free(w);
            CHECK(!open_tar(&t, &b, NULL) && apack_tar_compression(t) == kind, "tar_open");
            for (i = 0; i < NDATA; i++) {
                const char *name = NAME[i];
                if (!name) memset(longname, 'n', sizeof longname), longname[i == 2 ? 101 : 590] = 0, longname[i == 2 ? 50 : 300] = '/', name = longname;
                n = make_data((int)i, d, cap);
                CHECK(!apack_tar_next(t, &e) && !strcmp(e.name, name) && e.size == n && !e.unsafe, "tar_next %u", (unsigned)i);
                if (i == 3 && !det) CHECK(e.mtime == -86400 && e.uid == 3000000 && e.gid == 4000000000u && e.mode == 0640, "time and owner");
                if (det) CHECK(!e.mtime && !e.uid && e.mode == 0644, "deterministic");
                if (i == 4) continue; /* not read: skipped */
                for (k = 0;;) {
                    size_t m;
                    if (apack_tar_read(t, got + k, 1 + below(cap - k), &m) || !m) break;
                    k += m;
                }
                CHECK(same(got, k, d, n), "tar_read %u, kind %d", (unsigned)i, kind);
            }
            CHECK(!apack_tar_next(t, &e) && e.type == APACK_TYPE_DIR && !strcmp(e.name, "folder/"), "the directory");
            CHECK(!apack_tar_next(t, &e) && e.type == APACK_TYPE_SYMLINK && e.link_len == 150, "the link");
            CHECK(!apack_tar_next(t, &e) && e.type == APACK_TYPE_HARDLINK && !strcmp(e.link, "short"), "the hard link");
            CHECK(apack_tar_next(t, &e) == APACK_END && apack_tar_next(t, &e) == APACK_END, "the end, twice");
            apack_tar_close(t);
            if (kind > APACK_TAR_PLAIN) { /* damage behind the last entry is found too */
                apack_limits lim;
                b.p[b.n - 2] ^= 1;
                CHECK(!open_tar(&t, &b, NULL), "tar_open");
                while (!(k = (size_t)apack_tar_next(t, &e))) {
                }
                CHECK((int)k < 0, "a wrong checksum at the end");
                apack_tar_close(t);
                b.p[b.n - 2] ^= 1;
                memset(&lim, 0, sizeof lim);
                lim.max_total_bytes = 500000;
                CHECK(!open_tar(&t, &b, &lim), "tar_open");
                while (!(k = (size_t)apack_tar_next(t, &e))) {
                }
                CHECK((int)k == APACK_ERR_LIMIT, "max_total_bytes counts what is skipped");
                apack_tar_close(t);
                lim.max_total_bytes = 0, lim.max_entry_bytes = 1000;
                CHECK(!open_tar(&t, &b, &lim) && !apack_tar_next(t, &e) && !apack_tar_next(t, &e) && !apack_tar_read(t, got, cap, &k) && !apack_tar_next(t, &e) &&
                          apack_tar_read(t, got, cap, &k) == APACK_ERR_LIMIT,
                      "max_entry_bytes");
                apack_tar_close(t);
            }
        }
    /* by hand: GNU long names, PAX in odd places, hostile paths, a signed checksum, no end mark */
    b.n = 0;
    raw_tar(&b, "././@LongLink", 'L', "", 5, "long");
    raw_tar(&b, "././@LongLink", 'K', "", 7, "target");
    raw_tar(&b, "cut", '2', "cut", 0, "");
    raw_tar(&b, "g", 'g', "", 30, "19 path=everywhere\n11 uid=77\n\n");
    b.n -= 512, raw_tar(&b, "x", '0', "", 0, "");
    b.n -= 1024;
    raw_tar(&b, "g", 'g', "", 10, "10 uid=77\n");
    raw_tar(&b, "x", 'x', "", 22, "11 mtime=9\n11 path=ab\n");
    raw_tar(&b, "one", '0', "", 3, "123");
    raw_tar(&b, "two", '7', "", 1, "1");
    raw_tar(&b, "old/", 0, "", 0, "");
    raw_tar(&b, "fifo", '6', "", 99, "");
    raw_tar(&b, "vol", 'V', "", 0, "");
    CHECK(!open_tar(&t, &b, NULL), "tar_open");
    CHECK(!apack_tar_next(t, &e) && !strcmp(e.name, "long") && !strcmp(e.link, "target") && e.type == APACK_TYPE_SYMLINK, "GNU L and K");
    CHECK(!apack_tar_next(t, &e) && !strcmp(e.name, "ab") && e.mtime == 9 && e.uid == 77 && e.size == 3, "PAX x over g: %s", e.name ? e.name : "");
    CHECK(!apack_tar_next(t, &e) && !strcmp(e.name, "two") && e.mtime == 1 && e.uid == 77 && e.type == APACK_TYPE_FILE, "g stays, x is gone");
    CHECK(!apack_tar_next(t, &e) && e.type == APACK_TYPE_DIR, "a directory from before ustar");
    CHECK(!apack_tar_next(t, &e) && e.type == APACK_TYPE_OTHER && !e.size, "a fifo has no data");
    CHECK(!apack_tar_next(t, &e) && e.type == APACK_TYPE_OTHER, "a volume label");
    CHECK(apack_tar_next(t, &e) == APACK_END, "the end without zeros");
    apack_tar_close(t);
    for (i = 0; i < sizeof BAD_NAMES / sizeof *BAD_NAMES; i++) {
        b.n = 0;
        raw_tar(&b, BAD_NAMES[i], '0', "", 4, "evil");
        CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e) && e.unsafe && apack_tar_extract_to(t, g_work) == APACK_ERR_PATH, "%s is refused", BAD_NAMES[i]);
        apack_tar_close(t);
        b.n = 0;
        raw_tar(&b, "a/link", '2', BAD_NAMES[i], 0, "");
        CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e), "tar_next");
        if (strcmp(BAD_NAMES[i], "../evil") && strcmp(BAD_NAMES[i], "..") && strcmp(BAD_NAMES[i], ".. /evil") && strcmp(BAD_NAMES[i], "..\\evil") && strcmp(BAD_NAMES[i], "a/.."))
            CHECK(apack_tar_extract_to(t, g_work) == APACK_ERR_PATH, "a link to %s is refused", BAD_NAMES[i]);
        apack_tar_close(t);
        b.n = 0;
        raw_tar(&b, "a/link", '1', BAD_NAMES[i], 0, "");
        CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e) && apack_tar_extract_to(t, g_work) == APACK_ERR_PATH, "a hard link to %s is refused", BAD_NAMES[i]);
        apack_tar_close(t);
    }
    {
        static const struct {
            const char *what, *data;
            int type, rc;
        } T[] = {{"a sparse file", "", 'S', APACK_ERR_UNSUPPORTED},
                 {"a PAX record longer than the header", "99 path=x\n", 'x', APACK_ERR_CORRUPT},
                 {"a PAX record without =", "8 pathx\n", 'x', APACK_ERR_CORRUPT},
                 {"a PAX record of length 0", "0 path=x\n", 'x', APACK_ERR_CORRUPT},
                 {"a huge PAX record length", "99999999999999999999 path=x\n", 'x', APACK_ERR_CORRUPT},
                 {"a negative PAX size", "11 size=-1\n", 'x', APACK_ERR_CORRUPT},
                 {"a PAX size over 2^63", "28 size=99999999999999999999\n", 'x', APACK_ERR_CORRUPT},
                 {"a PAX sparse file", "22 GNU.sparse.major=1\n", 'x', APACK_ERR_UNSUPPORTED},
                 {"a PAX header and nothing behind it", "9 uid=77\n", 'x', APACK_ERR_CORRUPT}};
        for (i = 0; i < sizeof T / sizeof *T; i++) {
            int rc;
            b.n = 0;
            raw_tar(&b, "h", T[i].type, "", strlen(T[i].data), T[i].data);
            if (i < 8) raw_tar(&b, "f", '0', "", 0, "");
            zeros(&b, 1024);
            CHECK(!open_tar(&t, &b, NULL), "tar_open");
            rc = apack_tar_next(t, &e);
            CHECK(rc == T[i].rc && apack_tar_next(t, &e) == rc, "%s: %d", T[i].what, rc);
            apack_tar_close(t);
        }
    }
    b.n = 0;
    raw_tar(&b, "sum", '0', "", 5, "12345");
    zeros(&b, 1024);
    b.p[0] ^= 1;
    CHECK(!open_tar(&t, &b, NULL) && apack_tar_next(t, &e) == APACK_ERR_CORRUPT, "a wrong header checksum");
    apack_tar_close(t);
    {
        int sum = 8 * ' ';
        b.p[0] = 0xc3, b.p[1] = 0xa9; /* bytes over 127, summed as signed the way old programs did */
        for (i = 0; i < 512; i++) sum += i < 148 || i > 155 ? (int8_t)b.p[i] : 0;
        for (i = 6; i-- > 0; sum >>= 3) b.p[148 + i] = (uint8_t)('0' + (sum & 7));
        CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e) && !strcmp(e.name, "\xc3\xa9m"), "a checksum of signed bytes");
        apack_tar_close(t);
    }
    for (n = b.n, i = 0; i < n - 1024; i += 1 + i % 37) { /* cut anywhere but between entries */
        if (i % 512 == 0 && i != 512) continue;
        b.n = i;
        CHECK(!open_tar(&t, &b, NULL), "tar_open");
        while (!(k = (size_t)apack_tar_next(t, &e)))
            while (!apack_tar_read(t, got, cap, &n) && n) {
            }
        n = 512 * 4;
        CHECK((int)k == APACK_ERR_CORRUPT, "cut to %u bytes: %d", (unsigned)i, (int)k);
        apack_tar_close(t);
    }
    /* a bomb behind the end mark */
    {
        uint8_t *z;
        size_t zn;
        apack_io io;
        b.n = 0;
        raw_tar(&b, "a", '0', "", 0, "");
        zeros(&b, 20 * MIB);
        CHECK(!apack_deflate(b.p, b.n, APACK_GZIP, 1, &z, &zn), "deflate");
        apack_io_memory(&io, z, zn);
        CHECK(!apack_tar_open(&t, &io, 0, NULL) && !apack_tar_next(t, &e) && apack_tar_next(t, &e) == APACK_ERR_LIMIT, "20 MiB of zeros behind the end");
        apack_tar_close(t);
        apack_free(z);
    }
    apack_free(b.p);
    free(d), free(got);
}

/* ------------------------------------------------------------------ on disk */

static int disk_is(const char *name, const void *want, size_t n) {
    size_t got_n;
    uint8_t *const got = load(g_work, name, &got_n);
    const int ok = got && same(got, got_n, want, n);
    free(got);
    return ok;
}

static void test_disk(void) {
    char path[600], long_dir[1200];
    apack_file *f;
    apack_buf b, names;
    apack_tar *t;
    apack_entry e;
    apk_stat st;
    size_t i;
    memset(&b, 0, sizeof b);
    memset(&names, 0, sizeof names);
    /* files: written under another name, renamed when complete */
    raw_tar(&b, "keep", '0', "", 3, "old");
    zeros(&b, 1024);
    CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e) && !apack_tar_extract_to(t, g_work) && disk_is("keep", "old", 3), "a first file in a new directory");
    apack_tar_close(t);
    snprintf(path, sizeof path, "%.500s/keep", g_work);
    CHECK(!apack_file_create(&f, path) && !apack_file_io(f)->write(apack_file_io(f)->ctx, "new", 3), "file_create");
    CHECK(disk_is("keep", "old", 3), "the old file stays until the new one is complete");
    apack_file_close(f);
    CHECK(disk_is("keep", "old", 3), "and for good without a commit");
    CHECK(!apack_file_create(&f, path) && !apack_file_io(f)->write(apack_file_io(f)->ctx, "new", 3) && !apack_file_commit(f), "file_commit");
    apack_file_close(f);
    CHECK(disk_is("keep", "new", 3), "the new file");
    CHECK(!apack_file_open(&f, path) && apack_file_io(f)->size == 3 && apack_file_commit(f) == APACK_ERR_ARG, "file_open");
    apack_file_close(f);
    CHECK(apack_file_open(&f, g_work) == APACK_ERR_IO && !f && apack_file_create(&f, g_work) == APACK_ERR_IO && !f && apack_file_open(&f, "") < 0 &&
              apack_file_open(&f, "no/such/file") == APACK_ERR_IO,
          "directories and missing files");
    /* a name longer than MAX_PATH, not ASCII */
    i = (size_t)snprintf(long_dir, sizeof long_dir, "%.500s", g_work);
    b.n = 0;
    {
        char name[400];
        memset(name, 'q', sizeof name);
        name[130] = name[260] = '/', name[390] = 0;
        memcpy(name, "\xe9\x95\xbf", 3);
        raw_tar(&b, "././@LongLink", 'L', "", 390, name);
        raw_tar(&b, "x", '0', "", 4, "deep");
        zeros(&b, 1024);
        CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e) && !apack_tar_extract_to(t, g_work), "a path of 390 bytes");
        apack_tar_close(t);
        snprintf(long_dir + i, sizeof long_dir - i, "/%s", name);
        CHECK(!apack_file_open(&f, long_dir) && apack_file_io(f)->size == 4, "opened again");
        apack_file_close(f);
    }
    /* links: a target outside is refused, and a file through a link inside is too */
    b.n = 0;
    raw_tar(&b, "real/", '5', "", 0, "");
    raw_tar(&b, "door", '2', "real", 0, "");
    raw_tar(&b, "door/through", '0', "", 4, "evil");
    raw_tar(&b, "keep/below", '0', "", 4, "evil");
    raw_tar(&b, "twin", '1', "keep", 0, "");
    raw_tar(&b, "./", '5', "", 0, "");
    raw_tar(&b, "real", '0', "", 4, "evil");
    zeros(&b, 1024);
    CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e) && !apack_tar_extract_to(t, g_work), "a directory");
    CHECK(!apack_tar_next(t, &e), "tar_next");
    i = (size_t)apack_tar_extract_to(t, g_work);
#if defined(_WIN32)
    CHECK((int)i == APACK_ERR_UNSUPPORTED, "symbolic links are not made on Windows");
    CHECK(!apack_tar_next(t, &e), "tar_next");
#else
    CHECK((int)i == 0, "a link that stays inside");
    CHECK(!apack_tar_next(t, &e) && apack_tar_extract_to(t, g_work) == APACK_ERR_PATH, "a file through a link");
    CHECK(!disk_is("real/through", "evil", 4), "nothing was written");
#endif
    CHECK(!apack_tar_next(t, &e) && apack_tar_extract_to(t, g_work) < 0, "a file below a file");
    CHECK(!apack_tar_next(t, &e) && !apack_tar_extract_to(t, g_work) && disk_is("twin", "new", 3), "a hard link");
    CHECK(!apack_tar_next(t, &e) && !apack_tar_extract_to(t, g_work), "the directory itself");
    CHECK(!apack_tar_next(t, &e) && apack_tar_extract_to(t, g_work) == APACK_ERR_IO, "a file over a directory");
    apack_tar_close(t);
#if defined(_WIN32)
    {
        static const char *const N[] = {"nul", "CON.txt", "com1", "lpt9.x", "a:b", "dot.", "space ", "wh?t", "x/aux/y", "CONIN$", "com\xc2\xb9", "tab\tx"};
        for (i = 0; i < sizeof N / sizeof *N; i++) {
            b.n = 0;
            raw_tar(&b, N[i], '0', "", 4, "evil");
            CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e) && apack_tar_extract_to(t, g_work) == APACK_ERR_PATH, "a name Windows bends: %s", N[i]);
            apack_tar_close(t);
        }
        b.n = 0;
        raw_tar(&b, "company.txt", '0', "", 4, "fine");
        CHECK(!open_tar(&t, &b, NULL) && !apack_tar_next(t, &e) && !apack_tar_extract_to(t, g_work), "a name that only starts like a device");
        apack_tar_close(t);
    }
#endif
    /* A hard link's target must be a file: a second name for a symbolic link would lead out from
     * another depth. And symbolic links whose names or targets POSIX and Windows read differently. */
    {
        static const struct {
            int type;
            const char *name, *link;
            int posix, windows;
        } T[] = {{'5', "a/b", "", 0, 0},
                 {'2', "a/b/c/sym", "../../../x", 0, APACK_ERR_UNSUPPORTED},
                 {'1', "leak", "a/b/c/sym", APACK_ERR_PATH, APACK_ERR_IO},
                 {'1', "leak", "a/b", APACK_ERR_PATH, APACK_ERR_PATH},
                 {'1', "leak", "a/none", APACK_ERR_IO, APACK_ERR_IO},
                 {'2', "a\\b\\c\\sym", "../../../x", APACK_ERR_PATH, APACK_ERR_PATH},
                 {'2', "d/k", "..", 0, APACK_ERR_UNSUPPORTED},
                 {'2', "d/.\\", "k", 0, APACK_ERR_UNSUPPORTED}, /* to POSIX a link to the root */
                 {'2', "d/leak", ".\\/../x", APACK_ERR_PATH, APACK_ERR_PATH},
                 {'2', "d/.\\", "../x", APACK_ERR_PATH, APACK_ERR_PATH}};
        static const char *const GONE[] = {"leak", "d/leak", "a\\b\\c\\sym"};
        char dir[600], at[700];
        apack_zip *z;
        apack_buf zip, cd;
        memset(&zip, 0, sizeof zip);
        memset(&cd, 0, sizeof cd);
        snprintf(dir, sizeof dir, "%.500s/links", g_work);
        b.n = 0;
        for (i = 0; i < sizeof T / sizeof *T; i++) raw_tar(&b, T[i].name, T[i].type, T[i].link, 0, "");
        zeros(&b, 1024);
        CHECK(!open_tar(&t, &b, NULL), "tar_open");
        for (i = 0; t && i < sizeof T / sizeof *T; i++) {
            const int next = apack_tar_next(t, &e), rc = apack_tar_extract_to(t, dir);
#if defined(_WIN32)
            CHECK(!next && rc == T[i].windows, "%s to %s: %d", T[i].name, T[i].link, rc);
#else
            CHECK(!next && rc == T[i].posix, "%s to %s: %d", T[i].name, T[i].link, rc);
#endif
        }
        apack_tar_close(t);
        for (i = 0; i < sizeof T / sizeof *T; i++) { /* the same from a ZIP, which has no hard links */
            int rc = -100;
            if (T[i].type != '2') continue;
            zip.n = 0;
            raw_zip_entry(&zip, &cd, T[i].name, strlen(T[i].name), 0, "", 0, T[i].link);
            apk_put32(cd.p + 38, 0120777u << 16);
            raw_zip_end(&zip, &cd, 1, "");
            if (!open_zip(&z, &zip, NULL)) rc = apack_zip_extract_to(z, 0, dir);
            apack_zip_close(z);
#if defined(_WIN32)
            CHECK(rc == T[i].windows, "%s to %s in a ZIP: %d", T[i].name, T[i].link, rc);
#else
            CHECK(rc == T[i].posix, "%s to %s in a ZIP: %d", T[i].name, T[i].link, rc);
#endif
        }
        for (i = 0; i < sizeof GONE / sizeof *GONE; i++) {
            snprintf(at, sizeof at, "%s/%s", dir, GONE[i]);
            CHECK(!apk_lstat(at, &st) && st.type == -1, "%s was made", GONE[i]);
        }
        apack_free(zip.p);
    }
    /* no temporary file is left */
    CHECK(!apk_listdir(g_work, &names), "listdir");
    for (i = 0; i < names.n; i += strlen((char *)names.p + i) + 1) CHECK(strncmp((char *)names.p + i, ".apk-", 5), "a temporary file is left: %s", (char *)names.p + i);
    CHECK(!apk_lstat(path, &st) && st.type == APACK_TYPE_FILE && st.size == 3 && !apk_lstat(g_work, &st) && st.type == APACK_TYPE_DIR && !apk_lstat("no/such", &st) && st.type == -1,
          "lstat");
    apack_free(b.p), apack_free(names.p);
}

/* ------------------------------------------------------------------ chunking */

static size_t cut_all(const uint8_t *p, size_t n, const apack_cdc_params *q, size_t *cuts, size_t cap) {
    size_t at = 0, k = 0, cut;
    while (at < n) {
        if (apack_fastcdc(p + at, n - at, q, &cut) || !cut || k == cap) return 0;
        cuts[k++] = at += cut;
    }
    return k;
}

static void test_cdc(void) {
    const size_t n = 8 * MIB;
    uint8_t *const d = (uint8_t *)malloc(n + 1);
    size_t *const a = (size_t *)malloc(sizeof *a * 200000), *const b = (size_t *)malloc(sizeof *b * 200000), an, bn, i, j, kept;
    static const apack_cdc_params P[] = {{4096, 16384, 65536}, {64, 256, 1024}, {2048, 8192, 8192}, {4096, 4096, 4096}, {100, 1000, 100000}};
    apack_cdc c;
    unsigned p;
    int round;
    make_data(D_NOISE, d, n);
    for (p = 0; p < 5; p++) {
        an = cut_all(d, n, &P[p], a, 200000);
        CHECK(an && a[an - 1] == n, "the chunks cover the data");
        for (i = 0; i + 1 < an; i++)
            if (a[i + 1] - a[i] > P[p].max_size || (i + 2 < an && a[i + 1] - a[i] < P[p].min_size)) break;
        CHECK(i + 1 >= an, "sizes within min and max");
        if (p < 2) CHECK(n / an > P[p].avg_size * 3 / 4 && n / an < P[p].avg_size * 3 / 2, "mean chunk %u, asked for %u", (unsigned)(n / an), P[p].avg_size);
        CHECK(!apack_cdc_init(&c, &P[p]), "cdc_init"); /* streamed in pieces: the same cuts */
        for (i = j = 0, bn = 0; i < n;) {
            size_t used, k = 1 + below(p & 1 ? 100 : 300000);
            int cut;
            if (k > n - i) k = n - i;
            apack_cdc_feed(&c, d + i, k, &used, &cut);
            i += used;
            if (cut) b[bn++] = i;
            if (used < k && !cut) break;
        }
        if (!bn || b[bn - 1] != n) b[bn++] = n;
        CHECK(an == bn && !memcmp(a, b, an * sizeof *a), "chunks of a stream, parameters %u", p);
    }
    for (round = 0; round < 6; round++) { /* a byte put in or taken out: the cuts fall into step again */
        const size_t at = (size_t)(round / 2) * n / 3 + 1000;
        make_data(D_NOISE, d, n);
        an = cut_all(d, n, NULL, a, 200000);
        if (round & 1) memmove(d + at, d + at + 1, n - at - 1), bn = cut_all(d, n - 1, NULL, b, 200000);
        else memmove(d + at + 1, d + at, n - at), d[at] = 'I', bn = cut_all(d, n + 1, NULL, b, 200000);
        for (i = j = kept = 0; i < an && j < bn;) { /* boundaries before the change as they are, behind it moved by one */
            const size_t x = a[i] <= at ? a[i] : round & 1 ? a[i] - 1 : a[i] + 1;
            if (x == b[j]) kept++, i++, j++;
            else if (x < b[j]) i++;
            else j++;
        }
        CHECK(kept * 100 >= an * 98, "%u of %u boundaries stay after one byte %s at %u", (unsigned)kept, (unsigned)an, round & 1 ? "less" : "more", (unsigned)at);
    }
    {
        static const apack_cdc_params BAD[] = {{63, 256, 1024}, {64, 255, 1024}, {300, 256, 1024}, {64, 2048, 1024}, {64, 256, (1u << 30) + 1}, {0, 0, 0}};
        size_t cut;
        for (p = 0; p < 6; p++) CHECK(apack_fastcdc(d, 10, &BAD[p], &cut) == APACK_ERR_ARG && apack_cdc_init(&c, &BAD[p]) == APACK_ERR_ARG, "parameters %u", p);
        CHECK(!apack_fastcdc(d, 0, NULL, &cut) && !cut && !apack_fastcdc(d, 10, NULL, &cut) && cut == 10, "nothing, and less than min");
    }
    free(d), free(a), free(b);
}

/* ------------------------------------------------------------------ bombs and 32 bits */

static void test_limits(void) {
    uint8_t *z, *p, *const d = (uint8_t *)calloc(1, 64 * MIB), in[64];
    size_t zn, n;
    int64_t base, peak;
    int k;
    base = live();
    for (k = 0; k < 4; k++) { /* 64 MiB from a few KB, 1 MiB allowed: refused early, in little memory */
        if (k < 3) CHECK(!apack_deflate(d, 64 * MIB, k, 9, &z, &zn), "deflate");
        else CHECK(!apack_zstd_compress(d, 64 * MIB, 3, 0, NULL, &z, &zn), "zstd");
        CHECK(zn < 70000, "a bomb of %u bytes", (unsigned)zn);
        apk_alloc_reset_peak();
        CHECK((k < 3 ? apack_inflate(z, zn, k, MIB, &p, &n, NULL) : apack_zstd_decompress(z, zn, NULL, 0, MIB, &p, &n)) == APACK_ERR_LIMIT && !p && !n, "max_out, kind %d", k);
        apk_alloc_stats(NULL, &peak, NULL, NULL);
        CHECK(peak - live() < (int64_t)(8 * MIB), "%u bytes to refuse a bomb", (unsigned)(peak - live()));
        apack_free(z);
    }
    CHECK(live() == base, "nothing is left");
    /* a frame that promises 2^60 bytes and holds one: no allocation follows the promise */
    unhex("28b52ffd" "c0" "38" "0000000000000010" "090000" "61", in, sizeof in);
    apk_alloc_reset_peak();
    CHECK(apack_zstd_decompress(in, 18, NULL, 0, 0, &p, &n) == APACK_ERR_LIMIT, "2^60 bytes promised, the default limit");
    CHECK(apack_zstd_decompress(in, 18, NULL, 0, APACK_NO_LIMIT, &p, &n) == APACK_ERR_CORRUPT, "without a limit");
    apk_alloc_stats(NULL, &peak, NULL, NULL);
    CHECK(peak - live() < (int64_t)(2 * MIB), "%u bytes for a promise", (unsigned)(peak - live()));
    /* more than any buffer can hold: a limit, told by the header; one byte less is only not there */
    apk_put64(in + 6, (uint64_t)APK_ALLOC_MAX - 31);
    CHECK(apack_zstd_decompress(in, 18, NULL, 0, APACK_NO_LIMIT, &p, &n) == APACK_ERR_LIMIT && !p && !n, "content over APK_ALLOC_MAX");
    apk_put64(in + 6, (uint64_t)APK_ALLOC_MAX - 32);
    CHECK(apack_zstd_decompress(in, 18, NULL, 0, APACK_NO_LIMIT, &p, &n) == APACK_ERR_CORRUPT, "content that would fit");
    /* windows: 128 MiB is the default's edge */
    unhex("28b52ffd" "00" "88" "090000" "61", in, sizeof in);
    CHECK(!apack_zstd_decompress(in, 10, NULL, 0, 0, &p, &n) && n == 1, "a window of 128 MiB");
    apack_free(p);
    in[5] = 0x89;
    CHECK(apack_zstd_decompress(in, 10, NULL, 0, 0, &p, &n) == APACK_ERR_LIMIT, "a window of 144 MiB");
    CHECK(!apack_zstd_decompress(in, 10, NULL, (uint64_t)1 << 28, 0, &p, &n), "allowed when asked for");
    apack_free(p);
    CHECK(apack_zstd_decompress(in, 10, NULL, 1024, 0, &p, &n) == APACK_ERR_LIMIT, "max_window");
    /* allocations that cannot be: refused before any arithmetic wraps */
    CHECK(!apack_alloc(SIZE_MAX) && !apack_alloc(SIZE_MAX - 15) && !apack_alloc(SIZE_MAX / 2), "apack_alloc of almost everything");
    {
        apack_buf b;
        memset(&b, 0, sizeof b);
        CHECK(apk_buf_room(&b, SIZE_MAX) == APACK_ERR_LIMIT && !apk_buf_put(&b, "x", 1) && apk_buf_room(&b, SIZE_MAX) == APACK_ERR_LIMIT &&
                  apk_buf_room(&b, SIZE_MAX / 2) == APACK_ERR_LIMIT,
              "a buffer's size cannot wrap");
        apack_free(b.p);
        memset(&b, 0, sizeof b);
        b.max = 5;
        CHECK(!apk_buf_put(&b, "12345", 5) && apk_buf_put(&b, "6", 1) == APACK_ERR_LIMIT && b.n == 5, "a buffer's max");
        apack_free(b.p);
    }
    free(d);
}

static void test_paths(void) {
    static const char *const GOOD[] = {"a", "a/b", "..a/b..", "a/...b", ".hidden", "./a", "a//b", "a/", "\xe4\xb8\xad/\xe6\x96\x87", "C", "ab:c", "1:x"};
    static const struct {
        const char *name, *target;
        int ok;
    } L[] = {{"l", "x", 1}, {"d/l", "../x", 1}, {"d/e/l", "../../x", 1}, {"l", "../x", 0}, {"d/l", "../../x", 0}, {"d/l", "x/../../..", 0},
             {"l", "/x", 0}, {"l", "", 0}, {"./l", "../x", 0}, {"d//l", "../../x", 0}, {"l", "C:x", 0}, {"d/l", "..\\..\\x", 0}, {"l", "a/b/c", 1}, {"d/l", "x/..", 0},
             /* what POSIX and Windows read differently: the smaller depth counts, and both must like the target */
             {"a\\b\\c\\sym", "../../../x", 0}, {"a\\b\\l", "../x", 0}, {"a\\b\\l", "x", 1}, {"d/.\\", "../x", 0}, {"d/.\\", "x", 1}, {".\\", "x", 0},
             {"d/e\\f/l", "../../x", 1}, {"d/e\\f/l", "../../../x", 0}, {"d/l", ".\\/../x", 0}, {"d/l", ".\\..\\x", 1}, {"d/e/l", ".../../x", 0}};
    size_t i;
    for (i = 0; i < sizeof GOOD / sizeof *GOOD; i++) CHECK(!apack_path_check(GOOD[i], strlen(GOOD[i])), "%s is fine", GOOD[i]);
    for (i = 0; i < sizeof BAD_NAMES / sizeof *BAD_NAMES; i++) CHECK(apack_path_check(BAD_NAMES[i], strlen(BAD_NAMES[i])) == APACK_ERR_PATH, "%s", BAD_NAMES[i]);
    CHECK(apack_path_check("", 0) && apack_path_check(NULL, 0) && apack_path_check("a\0", 2), "nothing, NULL and NUL");
    for (i = 0; i < sizeof L / sizeof *L; i++)
        CHECK((apack_link_check(L[i].name, strlen(L[i].name), L[i].target, strlen(L[i].target)) == APACK_OK) == L[i].ok, "link %s to %s", L[i].name, L[i].target);
    for (i = 0; i < 12; i++) CHECK(apack_strerror(1 - (int)i)[0], "strerror");
    {
        static const int64_t T[] = {0, -1, 951782400, 4107542400, -2208988800, 253402300799, -62135596800};
        int64_t c[6];
        for (i = 0; i < sizeof T / sizeof *T; i++) {
            apk_civil(T[i], c);
            CHECK(apk_seconds(c) == T[i], "a date and back");
        }
        apk_civil(951782400, c);
        CHECK(c[0] == 2000 && c[1] == 2 && c[2] == 29, "29 February 2000");
    }
}

/* ------------------------------------------------------------------ every allocation fails once */

typedef struct material { /* inputs the runs below share, made with plain malloc */
    uint8_t *text, *gz, *zst, *dzst, *dict, *zip, *tgz, *tzst;
    size_t text_n, gz_n, zst_n, dzst_n, dict_n, zip_n, tgz_n, tzst_n;
} material;

static uint8_t *keep(uint8_t *p, size_t n) { /* a counted block as a plain one */
    uint8_t *const q = (uint8_t *)malloc(n + 1);
    memcpy(q, p, n);
    apack_free(p);
    return q;
}

static int write_archive(const material *m, int kind, apack_buf *b) { /* 0: ZIP, else a TAR kind */
    static const int METHOD[3] = {APACK_DEFLATE, APACK_ZSTD, APACK_STORE};
    apack_io out, in;
    apack_entry e;
    int rc, i;
    apack_zip_writer *w = NULL;
    apack_tar_writer *t = NULL;
    memset(b, 0, sizeof *b);
    apack_io_buffer(&out, b);
    rc = kind ? apack_tar_writer_new(&t, &out, kind, 5, 0) : apack_zip_writer_new(&w, &out, 0);
    for (i = 0; !rc && i < 3; i++) {
        static const char *const N[3] = {"one.txt", "\xe4\xba\x8c/two.txt", "three/a name much longer than a hundred bytes/so that a PAX header has to be written/for this third entry/three.txt"};
        apack_io_memory(&in, m->text, m->text_n / (size_t)(i + 1));
        name_entry(&e, N[i], APACK_TYPE_FILE);
        rc = kind ? apack_tar_add(t, &e, &in) : apack_zip_add(w, &e, &in, METHOD[i], 5);
    }
    if (!rc) rc = kind ? apack_tar_finish(t) : apack_zip_finish(w);
    apack_tar_writer_free(t);
    apack_zip_writer_free(w);
    return rc;
}

/* all entries, read into memory or extracted; the first error */
static int read_archive(const uint8_t *p, size_t n, int zip, const apack_limits *lim, const char *dir) {
    apack_io io;
    apack_entry e;
    int rc;
    size_t i, got;
    apack_io_memory(&io, p, n);
    if (zip) {
        apack_zip *a;
        if ((rc = apack_zip_open(&a, &io, lim)) != 0) return rc;
        for (i = 0; !rc && i < apack_zip_count(a); i++) {
            uint8_t *d = NULL;
            if ((rc = apack_zip_entry(a, i, &e)) != 0) break;
            rc = dir ? apack_zip_extract_to(a, i, dir) : apack_zip_read(a, i, &d, &got);
            apack_free(d);
        }
        apack_zip_close(a);
    } else {
        apack_tar *a;
        uint8_t buf[5000];
        if ((rc = apack_tar_open(&a, &io, APACK_TAR_AUTO, lim)) != 0) return rc;
        while (!(rc = apack_tar_next(a, &e))) {
            if (dir) rc = apack_tar_extract_to(a, dir);
            else
                while (!(rc = apack_tar_read(a, buf, sizeof buf, &got)) && got) {
                }
            if (rc) break;
        }
        apack_tar_close(a);
        if (rc == APACK_END) rc = APACK_OK;
    }
    return rc;
}

static int run_stream(apk_codec *c, const uint8_t *in, size_t n) {
    uint8_t out[3000];
    size_t at = 0;
    int rc;
    do {
        size_t used, got;
        rc = apk_codec_run(c, in + at, n - at, &used, out, sizeof out, &got, 1);
        at += used;
    } while (rc == APACK_OK);
    apk_codec_free(c);
    return rc == APACK_END ? APACK_OK : rc;
}

enum { NOOM = 24 };
static int oom_case(const material *m, int k) {
    uint8_t *p = NULL;
    size_t n;
    apk_codec c;
    apack_buf b;
    apack_zstd_dict *d = NULL;
    int rc = 0;
    memset(&c, 0, sizeof c);
    switch (k) {
    case 0: case 1: case 2: rc = apack_deflate(m->text, m->text_n, k, 3 * k, &p, &n); break;
    case 3: rc = apack_inflate(m->gz, m->gz_n, APACK_AUTO, 0, &p, &n, NULL); break;
    case 4: rc = apack_zenc_new(&c.ze, APACK_GZIP, 7); if (!rc) rc = apack_zenc_gzip_meta(c.ze, 1, "name"); if (rc) apk_codec_free(&c); else rc = run_stream(&c, m->text, m->text_n); break;
    case 5: if (!(rc = apack_zdec_new(&c.zd, APACK_GZIP, 0))) rc = run_stream(&c, m->gz, m->gz_n); break;
    case 6: case 7: case 8: rc = apack_zstd_compress(m->text, m->text_n, k * 4 - 24, 1, NULL, &p, &n); break;
    case 9: rc = apack_zstd_decompress(m->zst, m->zst_n, NULL, 0, 0, &p, &n); break;
    case 10: if (!(rc = apack_zstd_enc_new(&c.se, 6, 1, APACK_NO_LIMIT, NULL))) rc = run_stream(&c, m->text, m->text_n); break;
    case 11: if (!(rc = apack_zstd_dec_new(&c.sd, NULL, 0, 0))) rc = run_stream(&c, m->zst, m->zst_n); break;
    case 12: case 13:
        if (!(rc = apack_zstd_dict_new(&d, m->dict, m->dict_n)))
            rc = k == 12 ? apack_zstd_compress(m->text, m->text_n, 4, 1, d, &p, &n) : apack_zstd_decompress(m->dzst, m->dzst_n, d, 0, 0, &p, &n);
        apack_zstd_dict_free(d);
        break;
    case 14: case 15: case 16: case 17: rc = write_archive(m, k - 14, &b), p = b.p; break;
    case 18: rc = read_archive(m->zip, m->zip_n, 1, NULL, NULL); break;
    case 19: rc = read_archive(m->tgz, m->tgz_n, 0, NULL, NULL); break;
    case 20: rc = read_archive(m->tzst, m->tzst_n, 0, NULL, NULL); break;
    case 21: rc = read_archive(m->zip, m->zip_n, 1, NULL, g_work); break;
    case 22: rc = read_archive(m->tzst, m->tzst_n, 0, NULL, g_work); break;
    default: rc = apack_selftest(NULL, 0); break;
    }
    if (rc) CHECK(!p || (k >= 14 && k <= 17), "case %d: an output with an error", k);
    apack_free(p);
    return rc;
}

static void make_material(material *m, size_t n) {
    apack_buf b;
    apack_zstd_dict *d = NULL;
    memset(m, 0, sizeof *m);
    m->text = (uint8_t *)malloc(n);
    m->text_n = make_data(D_TEXT, m->text, n);
    m->dict = load(g_vectors, "trained.dict", &m->dict_n);
    CHECK(m->dict && !apack_zstd_dict_new(&d, m->dict, m->dict_n), "the dictionary");
    CHECK(!apack_deflate(m->text, n, APACK_GZIP, 6, &m->gz, &m->gz_n) && !apack_zstd_compress(m->text, n, 5, 1, NULL, &m->zst, &m->zst_n) &&
              !apack_zstd_compress(m->text, n, 5, 1, d, &m->dzst, &m->dzst_n),
          "material");
    apack_zstd_dict_free(d);
    m->gz = keep(m->gz, m->gz_n), m->zst = keep(m->zst, m->zst_n), m->dzst = keep(m->dzst, m->dzst_n);
    CHECK(!write_archive(m, 0, &b), "a ZIP");
    m->zip_n = b.n, m->zip = keep(b.p, b.n);
    CHECK(!write_archive(m, 2, &b), "a tar.gz");
    m->tgz_n = b.n, m->tgz = keep(b.p, b.n);
    CHECK(!write_archive(m, 3, &b), "a tar.zst");
    m->tzst_n = b.n, m->tzst = keep(b.p, b.n);
}
static void free_material(material *m) {
    free(m->text), free(m->gz), free(m->zst), free(m->dzst), free(m->dict), free(m->zip), free(m->tgz), free(m->tzst);
}

static int g_oom_runs;
static void test_oom(void) {
    material m;
    int k;
    make_material(&m, 150000);
    for (k = 0; k < NOOM; k++) {
        const int64_t base = live();
        int64_t i;
        int rc = 1;
        for (i = 0; rc && i < 100000; i++, g_oom_runs++) {
            /* the self-test allocates a few thousand times: every one at first, then in larger steps */
            const int64_t at = k == NOOM - 1 && i > 40 ? 40 + (i - 40) * 23 : i;
            apk_alloc_fail_at(at);
            rc = oom_case(&m, k);
            apk_alloc_fail_at(-1);
            CHECK(!rc || rc == APACK_ERR_NOMEM || k == NOOM - 1, "case %d, allocation %d: error %d", k, (int)at, rc);
            if (live() != base) {
                CHECK(0, "case %d, allocation %d: %d bytes leaked", k, (int)at, (int)(live() - base));
                break;
            }
        }
        CHECK(!rc && i > 0, "case %d ends in success", k);
    }
    free_material(&m);
}

/* ------------------------------------------------------------------ mutated input */

static size_t mutate(uint8_t *p, size_t n, size_t cap) {
    static const uint8_t ODD[] = {0, 1, 0x7f, 0x80, 0xff, 0xfe, 'P', 'K', 0x28, 0xb5, 0x1f, 0x8b};
    int edits = 1 + (int)below(4);
    while (edits--) {
        const size_t reach = below(3) ? n : n < 64 ? n : 64, at = below(reach), k = 1 + below(8);
        if (!n) return n;
        switch (below(8)) {
        case 0: case 1: p[at] ^= (uint8_t)(1u << below(8)); break;
        case 2: p[at] = (uint8_t)rnd(); break;
        case 3: p[at] = ODD[below(sizeof ODD)]; break;
        case 4: /* four bytes: a size or an offset */
            if (n - at >= 4) apk_put32(p + at, below(2) ? rnd() : below(2) ? 0xffffffffu : (uint32_t)below(300));
            break;
        case 5: /* bytes gone */
            if (n - at > k) memmove(p + at, p + at + k, n - at - k), n -= k;
            break;
        case 6: /* bytes more */
            if (cap - n >= k) {
                memmove(p + at + k, p + at, n - at);
                memset(p + at, (int)rnd(), k);
                n += k;
            }
            break;
        default: /* cut, or a piece copied over another */
            if (!below(4)) n = at;
            else if (n - at >= k) memmove(p + at, p + below(n - k + 1), k);
            break;
        }
    }
    return n;
}

/* one call and a stream must agree about in; what they accept is checked by the caller */
static int decode_both(int zstd, int format, const uint8_t *in, size_t n, const apack_zstd_dict *d, uint8_t *out, size_t cap, size_t *out_n) {
    uint8_t *p = NULL;
    size_t pn, sn = 0, used = 0;
    apk_codec c;
    int a, b;
    memset(&c, 0, sizeof c);
    a = zstd ? apack_zstd_decompress(in, n, d, 8 * MIB, cap, &p, &pn) : apack_inflate(in, n, format, cap, &p, &pn, NULL);
    b = zstd ? apack_zstd_dec_new(&c.sd, d, 8 * MIB, cap) : apack_zdec_new(&c.zd, format, cap);
    if (!b) b = stream(&c, in, n, 0, 0, out, cap, &sn, &used);
    apk_codec_free(&c);
    if (b == APACK_END && used < n) b = APACK_ERR_CORRUPT; /* the one call refuses what follows; a stream leaves it */
    CHECK(a == (b == APACK_END ? APACK_OK : b), "one call says %d, the stream %d", a, b);
    if (!a) CHECK(same(p, pn, out, sn), "one call and the stream differ");
    apack_free(p);
    *out_n = sn;
    return a;
}

static const char *const GROUPS[6] = {"Deflate, zlib, gzip", "Zstandard", "ZIP, ZIP64", "TAR", "tar.gz, tar.zst", "predictors, FastCDC"};
static int g_accepted[6];

static void fuzz(int group, int times) {
    enum { CAP = 1 << 18 };
    material m;
    uint8_t *const in = (uint8_t *)malloc(CAP), *const out = (uint8_t *)malloc(CAP);
    apack_buf tar;
    apack_zstd_dict *d;
    apack_limits lim;
    double slowest = 0;
    int64_t base, peak = 0;
    int i;
    make_material(&m, 20000);
    CHECK(!write_archive(&m, 1, &tar) && !apack_zstd_dict_new(&d, m.dict, m.dict_n), "material");
    memset(&lim, 0, sizeof lim);
    lim.max_entry_bytes = CAP, lim.max_total_bytes = 4 * CAP, lim.max_window = 8 * MIB;
    base = live();
    apk_alloc_reset_peak();
    for (i = 0; i < times; i++) {
        const double t = apk_now();
        double took;
        const uint8_t *src = m.gz;
        uint8_t *made = NULL;
        size_t n = m.gz_n, on;
        int64_t top;
        int rc = 0, f = 0, l = (int)below(10);
        switch (group) {
        case 0:
            f = (int)below(3);
            on = below(3) ? 1 + below(4000) : below(20000);
            rc = apack_deflate(m.text + below(20000 - on + 1), on, f, l, &made, &n), src = made;
            break;
        case 1:
            on = below(3) ? 1 + below(4000) : below(20000);
            f = (int)below(4) == 0;
            rc = apack_zstd_compress(m.text + below(20000 - on + 1), on, l, (int)below(2), f ? d : NULL, &made, &n), src = made;
            break;
        case 2: src = m.zip, n = m.zip_n; break;
        case 3: src = tar.p, n = tar.n; break;
        case 4: src = i & 1 ? m.tgz : m.tzst, n = i & 1 ? m.tgz_n : m.tzst_n; break;
        default: n = 0; break;
        }
        CHECK(!rc && n <= CAP, "fuzz material");
        if (n) memcpy(in, src, n);
        apack_free(made);
        if (group == 4 && below(2)) { /* the TAR inside changed, the stream around it sound */
            uint8_t *z;
            memcpy(in, tar.p, tar.n);
            n = mutate(in, tar.n, CAP);
            rc = i & 1 ? apack_deflate(in, n, APACK_GZIP, 1, &z, &on) : apack_zstd_compress(in, n, 1, 1, NULL, &z, &on);
            CHECK(!rc && on <= CAP, "packed again");
            if (!rc) memcpy(in, z, n = on), apack_free(z);
        } else if (group < 5) {
            n = mutate(in, n, CAP);
            if (group == 2 && n > 200 && below(2)) in[n - 200 + below(200)] = (uint8_t)rnd(); /* most of a ZIP's secrets are at its end */
        }
        if (group < 2) rc = decode_both(group, f, in, n, group && f ? d : NULL, out, CAP, &on);
        else if (group < 5) rc = read_archive(in, n, group == 2, &lim, NULL);
        else { /* any parameters and any bytes */
            static const int P[] = {0, 1, 2, 3, 9, 10, 11, 12, 13, 14, 15, 16};
            static const unsigned BITS[] = {1, 2, 4, 8, 16, 3};
            const int p = P[below(12)];
            const unsigned colors = (unsigned)below(34), bits = BITS[below(6)];
            const size_t columns = below(20) ? below(100) : SIZE_MAX / (1 + below(300));
            apack_cdc_params q;
            apack_cdc c;
            size_t size, at, cut;
            n = below(5000);
            for (on = 0; on < n; on++) in[on] = (uint8_t)(rnd() >> 7);
            if (below(4) && columns < 100) n -= n % ((columns * colors * bits + 7) / 8 + (p >= 10) + !columns + !colors);
            if (p >= 10 && columns < 100 && columns)
                for (on = 0; on < n; on += (columns * colors * bits + 7) / 8 + 1) in[on] %= 5;
            rc = apack_predict_decode(p, colors, bits, columns, in, n, out, CAP / 2, &on);
            if (!rc && !apack_predict_size(p, colors, bits, columns, on, 1, &size)) {
                uint8_t *const again = out + CAP / 2;
                CHECK(size == n && !apack_predict_encode(p, colors, bits, columns, out, on, again, CAP / 2, &size), "encoding what was decoded");
                CHECK(!apack_predict_decode(p, colors, bits, columns, again, size, in, CAP, &cut) && same(in, cut, out, on), "and decoding it");
            }
            q.min_size = (uint32_t)below(2000), q.avg_size = (uint32_t)below(4000), q.max_size = (uint32_t)below(9000);
            if (!apack_cdc_init(&c, &q)) {
                for (at = 0; at < n; at += cut)
                    if (apack_fastcdc(in + at, n - at, &q, &cut) || !cut || cut > q.max_size || (cut < q.min_size && at + cut != n)) break;
                CHECK(at == n, "chunks of random sizes");
            }
        }
        g_accepted[group] += !rc;
        took = apk_now() - t;
        if (took > slowest) slowest = took;
        if (live() != base) {
            CHECK(0, "group %d, round %d: %d bytes leaked", group, i, (int)(live() - base));
            break;
        }
        apk_alloc_stats(NULL, &top, NULL, NULL);
        if (top > peak) peak = top;
    }
    CHECK(slowest < 20, "group %d: %d ms for one input", group, (int)(slowest * 1000));
    CHECK(peak - base < (int64_t)(24 * MIB), "group %d: %d KiB at the peak", group, (int)((peak - base) >> 10));
    printf("  fuzz %-22s %d inputs, %d accepted, slowest %d ms, peak %d KiB\n", GROUPS[group], times, g_accepted[group], (int)(slowest * 1000), (int)((peak - base) >> 10));
    apack_zstd_dict_free(d);
    apack_free(tar.p);
    free_material(&m);
    free(in), free(out);
}

/* ------------------------------------------------------------------ */

static void test_self(void) {
    char r[1500], tiny[8];
    CHECK(!apack_selftest(r, sizeof r) && strstr(r, "ok   ") && !strstr(r, "FAIL"), "apack_selftest:\n%s", r);
    CHECK(!apack_selftest(NULL, 0) && !apack_selftest(tiny, sizeof tiny) && !tiny[0], "without room for a report");
    CHECK(!strcmp(apack_version(), "1.0.0") && !strcmp(APACK_SCHEMA, "acuens-pack/1"), "version");
}

int main(int argc, char **argv) {
    static const struct {
        const char *name;
        void (*run)(void);
    } T[] = {{"hashes", test_hashes}, {"Deflate", test_deflate}, {"damaged Deflate", test_deflate_bad}, {"predictors", test_predictors}, {"Zstandard", test_zstd},
             {"damaged Zstandard", test_zstd_bad}, {"reference files", test_vectors}, {"ZIP", test_zip}, {"TAR", test_tar}, {"over 4 GiB", test_huge},
             {"files on disk", test_disk}, {"FastCDC", test_cdc}, {"bombs and limits", test_limits}, {"paths", test_paths}, {"allocation failures", test_oom},
             {"self-test", test_self}};
    int times = 2000, i;
    size_t k;
    const double start = apk_now();
    for (i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--vectors")) g_vectors = argv[i + 1];
        else if (!strcmp(argv[i], "--work")) g_work = argv[i + 1];
        else if (!strcmp(argv[i], "--fuzz")) times = atoi(argv[i + 1]);
        else if (!strcmp(argv[i], "--seed")) g_rng ^= strtoul(argv[i + 1], NULL, 10) * 0x9E3779B97F4A7C15ull;
        else break;
    }
    if (i < argc) {
        fprintf(stderr, "usage: test_pack [--vectors DIR] [--work DIR] [--fuzz N] [--seed N]\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    for (k = 0; k < sizeof T / sizeof *T; k++) {
        const int before = g_checks, bad = g_fails;
        const int64_t base = live();
        const double t = apk_now();
        T[k].run();
        CHECK(live() == base, "%s: %d bytes left allocated", T[k].name, (int)(live() - base));
        printf("%s %-20s %6d checks, %d ms\n", g_fails == bad ? "ok  " : "FAIL", T[k].name, g_checks - before, (int)((apk_now() - t) * 1000));
    }
    for (i = 0; i < 6; i++) fuzz(i, times);
    CHECK(live() == 0, "%d bytes left allocated", (int)live());
    printf("test_pack: %d checks, %d failures; %d runs with a failing allocation; 6 fuzz groups of %d; 0 bytes left; %d s\n", g_checks, g_fails, g_oom_runs, times,
           (int)(apk_now() - start));
    return g_fails != 0;
}
