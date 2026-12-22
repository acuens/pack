/* apk_internal.h - shared by the library's sources. Every internal global symbol starts with apk_. */
#ifndef APK_INTERNAL_H
#define APK_INTERNAL_H

#include "acuens_pack.h"

#if defined(__wasm__) && !defined(__wasi__) && !defined(__EMSCRIPTEN__)
#define APK_WASM 1 /* freestanding: no C library, memory from apk_wasm.c */
void *memcpy(void *d, const void *s, size_t n);
void *memmove(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
#else
#define APK_WASM 0
#include <string.h>
#endif

#if defined(__GNUC__) || defined(__clang__)
#define APK_INLINE static inline __attribute__((always_inline))
#define APK_NOINLINE __attribute__((noinline))
#define APK_COLD __attribute__((noinline, cold))
#define APK_LIKELY(x) __builtin_expect(!!(x), 1)
#define APK_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define APK_INLINE static inline
#define APK_NOINLINE
#define APK_COLD
#define APK_LIKELY(x) (x)
#define APK_UNLIKELY(x) (x)
#endif

#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define APK_LE 1
#elif defined(_WIN32)
#define APK_LE 1
#else
#define APK_LE 0
#endif

/* ------------------------------------------------------------------ memory (apk_util.c) */

/* No request over APK_ALLOC_MAX is tried: sizes stay clear of ptrdiff_t's range on every target. */
#define APK_ALLOC_MAX (SIZE_MAX / 2 - 65536)
void *apk_malloc(size_t n);
void *apk_calloc(size_t n);
void *apk_realloc(void *p, size_t n);
void apk_free(void *p);

/* the system's allocator: apk_os.c, or apk_wasm.c */
void *apk_sys_malloc(size_t n);
void *apk_sys_realloc(void *p, size_t n);
void apk_sys_free(void *p);

#ifdef APK_TRACK_ALLOC /* test builds: count, and fail the nth allocation or file write */
void apk_alloc_stats(int64_t *live, int64_t *peak, int64_t *blocks, int64_t *calls);
void apk_alloc_reset_peak(void);
void apk_alloc_fail_at(int64_t n); /* n more succeed, then one fails; negative: never */
void apk_write_fail_at(int64_t n);
int apk_write_fails(void);
#endif

/* ------------------------------------------------------------------ bytes and bits */

APK_INLINE uint32_t apk_le16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
APK_INLINE uint32_t apk_le24(const uint8_t *p) { return apk_le16(p) | (uint32_t)p[2] << 16; }
APK_INLINE uint32_t apk_le32(const uint8_t *p) {
#if APK_LE
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
#else
    return apk_le16(p) | apk_le16(p + 2) << 16;
#endif
}
APK_INLINE uint64_t apk_le64(const uint8_t *p) {
#if APK_LE
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
#else
    return apk_le32(p) | (uint64_t)apk_le32(p + 4) << 32;
#endif
}
APK_INLINE void apk_put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8); }
APK_INLINE void apk_put32(uint8_t *p, uint32_t v) {
#if APK_LE
    memcpy(p, &v, 4);
#else
    apk_put16(p, v), apk_put16(p + 2, v >> 16);
#endif
}
APK_INLINE void apk_put64(uint8_t *p, uint64_t v) {
#if APK_LE
    memcpy(p, &v, 8);
#else
    apk_put32(p, (uint32_t)v), apk_put32(p + 4, (uint32_t)(v >> 32));
#endif
}

/* the index of the highest / lowest bit set; v != 0 */
APK_INLINE unsigned apk_high(uint32_t v) {
#if defined(__GNUC__) || defined(__clang__)
    return 31u - (unsigned)__builtin_clz(v);
#else
    unsigned r = 0;
    while (v >>= 1) r++;
    return r;
#endif
}
APK_INLINE unsigned apk_low64(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    return (unsigned)__builtin_ctzll(v);
#else
    unsigned r = 0;
    while (!(v & 1)) v >>= 1, r++;
    return r;
#endif
}

/* how many bytes at a and b are equal, a up to end; b < a */
APK_INLINE size_t apk_common(const uint8_t *a, const uint8_t *b, const uint8_t *end) {
    const uint8_t *const s = a;
    while (end - a >= 8) {
        const uint64_t x = apk_le64(a) ^ apk_le64(b);
        if (x) return (size_t)(a - s) + (apk_low64(x) >> 3);
        a += 8, b += 8;
    }
    while (a < end && *a == *b) a++, b++;
    return (size_t)(a - s);
}

/* copy n bytes from dist back, which may overlap; exact, no byte past d + n is touched */
APK_INLINE void apk_copy_match(uint8_t *d, size_t dist, size_t n) {
    const uint8_t *s = d - dist;
    if (dist >= n) {
        memcpy(d, s, n);
    } else {
        while (n--) *d++ = *s++;
    }
}
/* the same, 16 bytes past the end may be written (and read) */
APK_INLINE void apk_copy_wild(uint8_t *d, size_t dist, size_t n) {
    const uint8_t *s = d - dist;
    uint8_t *const e = d + n;
    if (dist >= 16) {
        do {
            memcpy(d, s, 16);
            d += 16, s += 16;
        } while (d < e);
    } else if (dist >= 8) {
        do {
            memcpy(d, s, 8);
            d += 8, s += 8;
        } while (d < e);
    } else if (dist == 1) {
        memset(d, *s, n);
    } else {
        while (d < e) *d++ = *s++;
    }
}

/* ------------------------------------------------------------------ shared pieces */

/* Huffman code lengths of at most max bits for the n symbols with freq != 0. Fewer than two used
 * symbols: that one (or none) gets length 1. scratch-free; n <= 288. */
void apk_huff_lengths(const uint32_t *freq, unsigned n, unsigned max, uint8_t *lens);

void apk_sort(void *base, size_t n, size_t size, int (*cmp)(const void *a, const void *b, void *ctx), void *ctx); /* heap sort, size <= 64 */

int apk_buf_put(apack_buf *b, const void *p, size_t n);
int apk_buf_room(apack_buf *b, size_t n); /* cap - n of the buffer >= n, or an error */

/* n bytes at off, checked against io->size */
int apk_io_read(const apack_io *io, uint64_t off, void *dst, size_t n);

/* 0: ASCII only, 1: well-formed UTF-8, -1: neither */
int apk_utf8(const char *s, size_t n);

/* seconds since 1970 as year, month, day, hour, minute, second (UTC), and back (the fields in range) */
void apk_civil(int64_t t, int64_t c[6]);
int64_t apk_seconds(const int64_t c[6]);

APK_INLINE uint64_t apk_or_default(uint64_t v, uint64_t dflt) { return v ? v : dflt; }

/* encoder and decoder objects kept for one archive entry after another */
void apk_zenc_reset(apack_zenc *z);
void apk_zdec_reset(apack_zdec *z, uint64_t max_out);
void apk_zstd_dec_reset(apack_zstd_dec *z, uint64_t max_out);

/* any of the four streams behind one call */
typedef struct apk_codec {
    apack_zenc *ze;
    apack_zdec *zd;
    apack_zstd_enc *se;
    apack_zstd_dec *sd;
} apk_codec;
int apk_codec_run(const apk_codec *c, const void *in, size_t in_n, size_t *used, void *out, size_t cap, size_t *out_n, int finish);
void apk_codec_free(apk_codec *c);

/* data source for writing an entry below a directory: *n == 0 ends it */
typedef int (*apk_pull)(void *ctx, void *dst, size_t cap, size_t *n);

/* ------------------------------------------------------------------ files (apk_os.c; not in WebAssembly) */

#if !APK_WASM
typedef struct apk_stat {
    int type; /* APACK_TYPE_*, -1: nothing there */
    uint32_t mode;
    int64_t mtime;
    uint64_t size;
    uint64_t dev, ino; /* the same file, the same pair; 0, 0: not known */
} apk_stat;

/* e below dir: directories made as needed, no component may be a link; data from pull, or for a
 * symbolic link its target in link. *skipped = 1: a kind this system or library does not create */
int apk_place(const char *dir, const apack_entry *e, const char *link, size_t link_n, apk_pull pull, void *ctx, int *skipped);
int apk_lstat(const char *path, apk_stat *s); /* a link is not followed; missing: type -1, APACK_OK */
int apk_readlink(const char *path, apack_buf *target);
/* the names in a directory, NUL-separated, "." and ".." left out */
int apk_listdir(const char *path, apack_buf *names);
double apk_now(void); /* seconds */
#endif

#endif /* APK_INTERNAL_H */
