/*
 * apk_hash.c - CRC-32, CRC-32C, Adler-32, XXH64 and BLAKE3.
 *
 * The CRC tables are constants the compiler computes: a CRC is linear over XOR, so an entry is the
 * XOR of the eight one-bit entries (the columns below) for the bits set in its index.
 */
#include "apk_internal.h"

/* ------------------------------------------------------------------ CRC-32, CRC-32C */

#if APK_WASM
#define SLICES 4 /* half the tables: size counts there */
#else
#define SLICES 8
#endif

#define BIT(i, b, v) ((((i) >> (b)) & 1u) * (v))
#define ENT(i, a, b, c, d, e, f, g, h) \
    (BIT(i, 0, a) ^ BIT(i, 1, b) ^ BIT(i, 2, c) ^ BIT(i, 3, d) ^ BIT(i, 4, e) ^ BIT(i, 5, f) ^ BIT(i, 6, g) ^ BIT(i, 7, h))
#define E4(M, i) M((i) + 0u), M((i) + 1u), M((i) + 2u), M((i) + 3u)
#define E16(M, i) E4(M, i), E4(M, (i) + 4u), E4(M, (i) + 8u), E4(M, (i) + 12u)
#define E64(M, i) E16(M, i), E16(M, (i) + 16u), E16(M, (i) + 32u), E16(M, (i) + 48u)
#define E256(M) \
    { E64(M, 0u), E64(M, 64u), E64(M, 128u), E64(M, 192u) }

/* table k, entry 1 << b: the CRC of that byte followed by k zero bytes */
#define A0(i) ENT(i, 0x77073096u, 0xee0e612cu, 0x076dc419u, 0x0edb8832u, 0x1db71064u, 0x3b6e20c8u, 0x76dc4190u, 0xedb88320u)
#define A1(i) ENT(i, 0x191b3141u, 0x32366282u, 0x646cc504u, 0xc8d98a08u, 0x4ac21251u, 0x958424a2u, 0xf0794f05u, 0x3b83984bu)
#define A2(i) ENT(i, 0x01c26a37u, 0x0384d46eu, 0x0709a8dcu, 0x0e1351b8u, 0x1c26a370u, 0x384d46e0u, 0x709a8dc0u, 0xe1351b80u)
#define A3(i) ENT(i, 0xb8bc6765u, 0xaa09c88bu, 0x8f629757u, 0xc5b428efu, 0x5019579fu, 0xa032af3eu, 0x9b14583du, 0xed59b63bu)
#define A4(i) ENT(i, 0x3d6029b0u, 0x7ac05360u, 0xf580a6c0u, 0x30704bc1u, 0x60e09782u, 0xc1c12f04u, 0x58f35849u, 0xb1e6b092u)
#define A5(i) ENT(i, 0xcb5cd3a5u, 0x4dc8a10bu, 0x9b914216u, 0xec53826du, 0x03d6029bu, 0x07ac0536u, 0x0f580a6cu, 0x1eb014d8u)
#define A6(i) ENT(i, 0xa6770bb4u, 0x979f1129u, 0xf44f2413u, 0x33ef4e67u, 0x67de9cceu, 0xcfbd399cu, 0x440b7579u, 0x8816eaf2u)
#define A7(i) ENT(i, 0xccaa009eu, 0x4225077du, 0x844a0efau, 0xd3e51bb5u, 0x7cbb312bu, 0xf9766256u, 0x299dc2edu, 0x533b85dau)
#define C0(i) ENT(i, 0xf26b8303u, 0xe13b70f7u, 0xc79a971fu, 0x8ad958cfu, 0x105ec76fu, 0x20bd8edeu, 0x417b1dbcu, 0x82f63b78u)
#define C1(i) ENT(i, 0x13a29877u, 0x274530eeu, 0x4e8a61dcu, 0x9d14c3b8u, 0x3fc5f181u, 0x7f8be302u, 0xff17c604u, 0xfbc3faf9u)
#define C2(i) ENT(i, 0xa541927eu, 0x4f6f520du, 0x9edea41au, 0x38513ec5u, 0x70a27d8au, 0xe144fb14u, 0xc76580d9u, 0x8b277743u)
#define C3(i) ENT(i, 0xdd45aab8u, 0xbf672381u, 0x7b2231f3u, 0xf64463e6u, 0xe964b13du, 0xd725148bu, 0xaba65fe7u, 0x52a0c93fu)
#define C4(i) ENT(i, 0x38116facu, 0x7022df58u, 0xe045beb0u, 0xc5670b91u, 0x8f2261d3u, 0x1ba8b557u, 0x37516aaeu, 0x6ea2d55cu)
#define C5(i) ENT(i, 0xef306b19u, 0xdb8ca0c3u, 0xb2f53777u, 0x6006181fu, 0xc00c303eu, 0x85f4168du, 0x0e045bebu, 0x1c08b7d6u)
#define C6(i) ENT(i, 0x68032cc8u, 0xd0065990u, 0xa5e0c5d1u, 0x4e2dfd53u, 0x9c5bfaa6u, 0x3d5b83bdu, 0x7ab7077au, 0xf56e0ef4u)
#define C7(i) ENT(i, 0x493c7d27u, 0x9278fa4eu, 0x211d826du, 0x423b04dau, 0x847609b4u, 0x0d006599u, 0x1a00cb32u, 0x34019664u)

static const uint32_t T32[SLICES][256] = {E256(A0), E256(A1), E256(A2), E256(A3),
#if SLICES == 8
                                          E256(A4), E256(A5), E256(A6), E256(A7)
#endif
};
static const uint32_t T32C[SLICES][256] = {E256(C0), E256(C1), E256(C2), E256(C3),
#if SLICES == 8
                                           E256(C4), E256(C5), E256(C6), E256(C7)
#endif
};

static uint32_t crc(const uint32_t t[SLICES][256], uint32_t c, const uint8_t *p, size_t n) {
    c = ~c;
    for (; n >= SLICES; n -= SLICES, p += SLICES) {
        const uint32_t a = apk_le32(p) ^ c;
#if SLICES == 8
        const uint32_t b = apk_le32(p + 4);
        c = t[7][a & 255] ^ t[6][a >> 8 & 255] ^ t[5][a >> 16 & 255] ^ t[4][a >> 24] ^ t[3][b & 255] ^ t[2][b >> 8 & 255] ^
            t[1][b >> 16 & 255] ^ t[0][b >> 24];
#else
        c = t[3][a & 255] ^ t[2][a >> 8 & 255] ^ t[1][a >> 16 & 255] ^ t[0][a >> 24];
#endif
    }
    while (n--) c = c >> 8 ^ t[0][(c ^ *p++) & 255];
    return ~c;
}

uint32_t apack_crc32(uint32_t c, const void *p, size_t n) { return n ? crc(T32, c, (const uint8_t *)p, n) : c; }
uint32_t apack_crc32c(uint32_t c, const void *p, size_t n) { return n ? crc(T32C, c, (const uint8_t *)p, n) : c; }

/* ------------------------------------------------------------------ Adler-32 */

uint32_t apack_adler32(uint32_t adler, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t a = adler & 0xffff, b = adler >> 16;
    while (n) {
        size_t k = n < 5552 ? n : 5552; /* the most bytes before b can pass 2^32 */
        n -= k;
        for (; k >= 8; k -= 8, p += 8) {
            /* eight steps at once: b gains 8a + 8p0 + 7p1 + ... + p7 */
            b += 8 * a + 8u * p[0] + 7u * p[1] + 6u * p[2] + 5u * p[3] + 4u * p[4] + 3u * p[5] + 2u * p[6] + p[7];
            a += (uint32_t)p[0] + p[1] + p[2] + p[3] + p[4] + p[5] + p[6] + p[7];
        }
        while (k--) a += *p++, b += a;
        a %= 65521, b %= 65521;
    }
    return b << 16 | a;
}

/* ------------------------------------------------------------------ XXH64 */

#define P1 0x9E3779B185EBCA87ull
#define P2 0xC2B2AE3D27D4EB4Full
#define P3 0x165667B19E3779F9ull
#define P4 0x85EBCA77C2B2AE63ull
#define P5 0x27D4EB2F165667C5ull

APK_INLINE uint64_t rol(uint64_t x, unsigned r) { return x << r | x >> (64 - r); }
APK_INLINE uint64_t round64(uint64_t v, uint64_t x) { return rol(v + x * P2, 31) * P1; }

static void stripes(uint64_t v[4], const uint8_t *p, size_t n) {
    uint64_t a = v[0], b = v[1], c = v[2], d = v[3];
    for (; n; n--, p += 32) {
        a = round64(a, apk_le64(p));
        b = round64(b, apk_le64(p + 8));
        c = round64(c, apk_le64(p + 16));
        d = round64(d, apk_le64(p + 24));
    }
    v[0] = a, v[1] = b, v[2] = c, v[3] = d;
}

void apack_xxh64_init(apack_xxh64_state *s, uint64_t seed) {
    memset(s, 0, sizeof *s);
    s->seed = seed;
    s->v[0] = seed + P1 + P2;
    s->v[1] = seed + P2;
    s->v[2] = seed;
    s->v[3] = seed - P1;
}

void apack_xxh64_update(apack_xxh64_state *s, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    if (!n) return;
    s->total += n;
    if (s->fill) {
        const size_t k = n < 32 - s->fill ? n : 32 - s->fill;
        memcpy(s->buf + s->fill, p, k);
        s->fill += (uint32_t)k;
        p += k, n -= k;
        if (s->fill < 32) return;
        stripes(s->v, s->buf, 1);
        s->fill = 0;
    }
    stripes(s->v, p, n / 32);
    p += n & ~(size_t)31;
    n &= 31;
    if (n) memcpy(s->buf, p, n);
    s->fill = (uint32_t)n;
}

uint64_t apack_xxh64_final(const apack_xxh64_state *s) {
    const uint8_t *p = s->buf, *const e = p + s->fill;
    uint64_t h;
    int i;
    if (s->total >= 32) {
        h = rol(s->v[0], 1) + rol(s->v[1], 7) + rol(s->v[2], 12) + rol(s->v[3], 18);
        for (i = 0; i < 4; i++) h = (h ^ round64(0, s->v[i])) * P1 + P4;
    } else {
        h = s->seed + P5;
    }
    h += s->total;
    for (; e - p >= 8; p += 8) h = rol(h ^ round64(0, apk_le64(p)), 27) * P1 + P4;
    if (e - p >= 4) h = rol(h ^ apk_le32(p) * P1, 23) * P2 + P3, p += 4;
    for (; p < e; p++) h = rol(h ^ *p * P5, 11) * P1;
    h = (h ^ h >> 33) * P2;
    h = (h ^ h >> 29) * P3;
    return h ^ h >> 32;
}

uint64_t apack_xxh64(const void *p, size_t n, uint64_t seed) {
    apack_xxh64_state s;
    apack_xxh64_init(&s, seed);
    apack_xxh64_update(&s, p, n);
    return apack_xxh64_final(&s);
}

/* ------------------------------------------------------------------ BLAKE3 */

enum { CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8, KEYED = 16, DERIVE_CONTEXT = 32, DERIVE_MATERIAL = 64 };

static const uint32_t IV[8] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au, 0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};

APK_INLINE uint32_t ror(uint32_t x, unsigned r) { return x >> r | x << (32 - r); }

#define G(a, b, c, d, x, y)                       \
    do {                                          \
        a += b + (x), d = ror(d ^ a, 16);         \
        c += d, b = ror(b ^ c, 12);               \
        a += b + (y), d = ror(d ^ a, 8);          \
        c += d, b = ror(b ^ c, 7);                \
    } while (0)

/* the whole 64-byte state: out[0..7] is the chaining value, all 16 words are XOF output */
static void compress(const uint32_t cv[8], const uint8_t block[64], unsigned len, uint64_t counter, unsigned flags, uint32_t out[16]) {
    /* the message order of the seven rounds: each is the one before, permuted */
    static const uint8_t S[7][16] = {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},  {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
                                     {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},  {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
                                     {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},  {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
                                     {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13}};
    uint32_t m[16], a0 = cv[0], a1 = cv[1], a2 = cv[2], a3 = cv[3], b0 = cv[4], b1 = cv[5], b2 = cv[6], b3 = cv[7];
    uint32_t c0 = IV[0], c1 = IV[1], c2 = IV[2], c3 = IV[3], d0 = (uint32_t)counter, d1 = (uint32_t)(counter >> 32), d2 = len, d3 = flags;
    int r, i;
    for (i = 0; i < 16; i++) m[i] = apk_le32(block + 4 * i);
    for (r = 0; r < 7; r++) {
        const uint8_t *const s = S[r];
        G(a0, b0, c0, d0, m[s[0]], m[s[1]]);
        G(a1, b1, c1, d1, m[s[2]], m[s[3]]);
        G(a2, b2, c2, d2, m[s[4]], m[s[5]]);
        G(a3, b3, c3, d3, m[s[6]], m[s[7]]);
        G(a0, b1, c2, d3, m[s[8]], m[s[9]]);
        G(a1, b2, c3, d0, m[s[10]], m[s[11]]);
        G(a2, b3, c0, d1, m[s[12]], m[s[13]]);
        G(a3, b0, c1, d2, m[s[14]], m[s[15]]);
    }
    out[0] = a0 ^ c0, out[1] = a1 ^ c1, out[2] = a2 ^ c2, out[3] = a3 ^ c3;
    out[4] = b0 ^ d0, out[5] = b1 ^ d1, out[6] = b2 ^ d2, out[7] = b3 ^ d3;
    out[8] = c0 ^ cv[0], out[9] = c1 ^ cv[1], out[10] = c2 ^ cv[2], out[11] = c3 ^ cv[3];
    out[12] = d0 ^ cv[4], out[13] = d1 ^ cv[5], out[14] = d2 ^ cv[6], out[15] = d3 ^ cv[7];
}

/* a node whose root flag is not decided yet */
typedef struct {
    uint32_t cv[8];
    uint8_t block[64];
    uint64_t counter;
    unsigned len, flags;
} node;

static void parent_block(uint8_t b[64], const uint32_t l[8], const uint32_t r[8]) {
    int i;
    for (i = 0; i < 8; i++) apk_put32(b + 4 * i, l[i]), apk_put32(b + 32 + 4 * i, r[i]);
}

static void init(apack_blake3_state *s, const uint32_t key[8], unsigned flags) {
    memcpy(s->key, key, sizeof s->key);
    memcpy(s->cv, key, sizeof s->cv);
    memset(s->buf, 0, sizeof s->buf);
    s->chunk = 0;
    s->buf_len = s->blocks = s->depth = 0;
    s->flags = (uint8_t)flags;
}

static void key_words(uint32_t w[8], const uint8_t key[32]) {
    int i;
    for (i = 0; i < 8; i++) w[i] = apk_le32(key + 4 * i);
}

void apack_blake3_init(apack_blake3_state *s) { init(s, IV, 0); }

void apack_blake3_init_keyed(apack_blake3_state *s, const uint8_t key[32]) {
    uint32_t w[8];
    key_words(w, key);
    init(s, w, KEYED);
}

void apack_blake3_init_derive_key(apack_blake3_state *s, const char *context) {
    uint8_t k[32];
    uint32_t w[8];
    init(s, IV, DERIVE_CONTEXT);
    apack_blake3_update(s, context, strlen(context));
    apack_blake3_final(s, k);
    key_words(w, k);
    init(s, w, DERIVE_MATERIAL);
}

/* a finished chunk's chaining value: merge it with every finished subtree of the same size */
static void add_chunk(apack_blake3_state *s, uint32_t cv[8]) {
    uint64_t t = ++s->chunk;
    uint8_t b[64];
    uint32_t w[16];
    for (; !(t & 1); t >>= 1) {
        parent_block(b, s->stack[--s->depth], cv);
        compress(s->key, b, 64, 0, s->flags | PARENT, w);
        memcpy(cv, w, 32);
    }
    memcpy(s->stack[s->depth++], cv, 32);
}

static void chunk_block(apack_blake3_state *s, const uint8_t *p, unsigned extra) {
    uint32_t w[16];
    compress(s->cv, p, 64, s->chunk, s->flags | (s->blocks ? 0u : (unsigned)CHUNK_START) | extra, w);
    memcpy(s->cv, w, 32);
    s->blocks++;
}

void apack_blake3_update(apack_blake3_state *s, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    /* a block is compressed only when a byte follows it: the last one may carry CHUNK_END or ROOT */
    while (n) {
        if (s->buf_len == 64) {
            const int last = s->blocks == 15;
            chunk_block(s, s->buf, last ? CHUNK_END : 0);
            s->buf_len = 0;
            if (last) {
                uint32_t cv[8];
                memcpy(cv, s->cv, 32);
                add_chunk(s, cv);
                memcpy(s->cv, s->key, 32);
                s->blocks = 0;
            }
        }
        if (!s->buf_len && n > 64) {
            while (n > 64 && s->blocks < 15) chunk_block(s, p, 0), p += 64, n -= 64;
        }
        {
            const size_t k = n < 64u - s->buf_len ? n : 64u - s->buf_len;
            memcpy(s->buf + s->buf_len, p, k);
            s->buf_len = (uint8_t)(s->buf_len + k);
            p += k, n -= k;
        }
    }
}

/* the root node, all but its flag: the open chunk, merged with the stack from the top down */
static void root(const apack_blake3_state *s, node *o) {
    unsigned d = s->depth;
    memcpy(o->cv, s->cv, 32);
    memset(o->block, 0, 64);
    memcpy(o->block, s->buf, s->buf_len);
    o->counter = s->chunk;
    o->len = s->buf_len;
    o->flags = s->flags | (s->blocks ? 0u : (unsigned)CHUNK_START) | CHUNK_END;
    while (d) {
        uint32_t w[16];
        compress(o->cv, o->block, o->len, o->counter, o->flags, w);
        parent_block(o->block, s->stack[--d], w);
        memcpy(o->cv, s->key, 32);
        o->counter = 0;
        o->len = 64;
        o->flags = s->flags | PARENT;
    }
}

void apack_blake3_final_xof(const apack_blake3_state *s, uint64_t seek, uint8_t *out, size_t out_n) {
    node o;
    uint64_t block = seek / 64;
    unsigned skip = (unsigned)(seek % 64);
    if (!out_n) return;
    root(s, &o);
    while (out_n) {
        uint32_t w[16];
        uint8_t b[64];
        const size_t k = out_n < 64 - skip ? out_n : 64 - skip;
        int i;
        compress(o.cv, o.block, o.len, block++, o.flags | ROOT, w);
        for (i = 0; i < 16; i++) apk_put32(b + 4 * i, w[i]);
        memcpy(out, b + skip, k);
        out += k, out_n -= k;
        skip = 0;
    }
}

void apack_blake3_final(const apack_blake3_state *s, uint8_t out[32]) { apack_blake3_final_xof(s, 0, out, 32); }

void apack_blake3(const void *p, size_t n, uint8_t out[32]) {
    apack_blake3_state s;
    apack_blake3_init(&s);
    apack_blake3_update(&s, p, n);
    apack_blake3_final(&s, out);
}

void apack_blake3_keyed(const uint8_t key[32], const void *p, size_t n, uint8_t out[32]) {
    apack_blake3_state s;
    apack_blake3_init_keyed(&s, key);
    apack_blake3_update(&s, p, n);
    apack_blake3_final(&s, out);
}

void apack_blake3_derive_key(const char *context, const void *material, size_t n, uint8_t *out, size_t out_n) {
    apack_blake3_state s;
    apack_blake3_init_derive_key(&s, context);
    apack_blake3_update(&s, material, n);
    apack_blake3_final_xof(&s, 0, out, out_n);
}
