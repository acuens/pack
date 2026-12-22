/* apk_util.c - memory, growing buffers, sorting, Huffman code lengths, path checks, errors. */
#include "apk_internal.h"

const char *apack_version(void) { return APACK_VERSION; }

const char *apack_strerror(int code) {
    static const char *const T[] = {"ok",
                                    "error",
                                    "bad argument",
                                    "out of memory",
                                    "damaged or truncated data",
                                    "over a size limit",
                                    "not supported",
                                    "input or output error",
                                    "unsafe path (outside the target directory)",
                                    "checksum mismatch"};
    if (code == APACK_END) return "complete";
    if (code > 0 || code < APACK_ERR_CHECKSUM) return "unknown error";
    return T[-code];
}

/* ------------------------------------------------------------------ memory */

#ifdef APK_TRACK_ALLOC
/* every block carries its size in front (16 bytes keep the alignment) */
static int64_t g_live, g_peak, g_blocks, g_calls, g_fail = -1, g_wfail = -1;

void apk_alloc_stats(int64_t *live, int64_t *peak, int64_t *blocks, int64_t *calls) {
    if (live) *live = g_live;
    if (peak) *peak = g_peak;
    if (blocks) *blocks = g_blocks;
    if (calls) *calls = g_calls;
}
void apk_alloc_reset_peak(void) { g_peak = g_live; }
void apk_alloc_fail_at(int64_t n) { g_fail = n; }
void apk_write_fail_at(int64_t n) { g_wfail = n; }
int apk_write_fails(void) { return g_wfail >= 0 && g_wfail-- == 0; }

static int fails(void) {
    g_calls++;
    return g_fail >= 0 && g_fail-- == 0;
}
static void *stamp(uint8_t *p, size_t n) {
    memcpy(p, &n, sizeof n);
    g_live += (int64_t)n;
    if (g_live > g_peak) g_peak = g_live;
    return p + 16;
}
void *apk_malloc(size_t n) {
    uint8_t *p;
    if (n > APK_ALLOC_MAX || fails() || !(p = (uint8_t *)apk_sys_malloc(n + 16))) return NULL;
    g_blocks++;
    memset(p, 0xa5, n + 16); /* reads of memory never written show up */
    return stamp(p, n);
}
void *apk_realloc(void *q, size_t n) {
    uint8_t *p;
    size_t old;
    if (!q) return apk_malloc(n);
    memcpy(&old, (uint8_t *)q - 16, sizeof old);
    if (n > APK_ALLOC_MAX || fails() || !(p = (uint8_t *)apk_sys_realloc((uint8_t *)q - 16, n + 16))) return NULL;
    g_live -= (int64_t)old;
    return stamp(p, n);
}
void apk_free(void *q) {
    size_t old;
    if (!q) return;
    memcpy(&old, (uint8_t *)q - 16, sizeof old);
    g_live -= (int64_t)old;
    g_blocks--;
    memset((uint8_t *)q - 16, 0xdd, old + 16);
    apk_sys_free((uint8_t *)q - 16);
}
#else
void *apk_malloc(size_t n) { return n > APK_ALLOC_MAX ? NULL : apk_sys_malloc(n ? n : 1); }
void *apk_realloc(void *p, size_t n) { return n > APK_ALLOC_MAX ? NULL : apk_sys_realloc(p, n ? n : 1); }
void apk_free(void *p) { apk_sys_free(p); }
#endif

void *apk_calloc(size_t n) {
    void *p = apk_malloc(n);
    if (p) memset(p, 0, n);
    return p;
}

void *apack_alloc(size_t n) { return apk_malloc(n); }
void apack_free(void *p) { apk_free(p); }

/* ------------------------------------------------------------------ buffers and memory I/O */

int apk_buf_room(apack_buf *b, size_t n) {
    size_t want, cap;
    uint8_t *p;
    if (n > APK_ALLOC_MAX || b->n > APK_ALLOC_MAX - n) return APACK_ERR_LIMIT;
    want = b->n + n;
    if (b->max && want > b->max) return APACK_ERR_LIMIT;
    if (want <= b->cap) return APACK_OK;
    cap = b->cap > APK_ALLOC_MAX / 2 ? APK_ALLOC_MAX : b->cap * 2;
    if (cap < 256) cap = 256;
    if (cap < want) cap = want;
    if (b->max && cap > b->max) cap = b->max;
    if (!(p = (uint8_t *)apk_realloc(b->p, cap))) return APACK_ERR_NOMEM;
    b->p = p, b->cap = cap;
    return APACK_OK;
}

int apk_buf_put(apack_buf *b, const void *p, size_t n) {
    const int rc = apk_buf_room(b, n);
    if (rc) return rc;
    if (n) memcpy(b->p + b->n, p, n);
    b->n += n;
    return APACK_OK;
}

static int buf_write(void *ctx, const void *src, size_t n) { return apk_buf_put((apack_buf *)ctx, src, n); }

void apack_io_buffer(apack_io *io, apack_buf *b) {
    memset(io, 0, sizeof *io);
    io->ctx = b;
    io->write = buf_write;
}

typedef union {
    const void *c;
    void *v;
} unconst; /* the reader only reads through it */

static int mem_read_at(void *ctx, uint64_t off, void *dst, size_t n) {
    memcpy(dst, (const uint8_t *)ctx + (size_t)off, n); /* apk_io_read has checked off + n <= size */
    return APACK_OK;
}

void apack_io_memory(apack_io *io, const void *p, size_t n) {
    static const uint8_t none[1] = {0};
    unconst u;
    u.c = p ? p : none;
    memset(io, 0, sizeof *io);
    io->ctx = u.v;
    io->read_at = mem_read_at;
    io->size = p ? n : 0;
}

int apk_io_read(const apack_io *io, uint64_t off, void *dst, size_t n) {
    if (!n) return APACK_OK;
    if (off > io->size || n > io->size - off) return APACK_ERR_CORRUPT;
    return io->read_at(io->ctx, off, dst, n);
}

/* ------------------------------------------------------------------ one call for every stream */

int apk_codec_run(const apk_codec *c, const void *in, size_t in_n, size_t *used, void *out, size_t cap, size_t *out_n, int finish) {
    size_t k;
    if (c->ze) return apack_zenc_run(c->ze, in, in_n, used, out, cap, out_n, finish);
    if (c->zd) return apack_zdec_run(c->zd, in, in_n, used, out, cap, out_n, finish);
    if (c->se) return apack_zstd_enc_run(c->se, in, in_n, used, out, cap, out_n, finish);
    if (c->sd) return apack_zstd_dec_run(c->sd, in, in_n, used, out, cap, out_n, finish);
    k = in_n < cap ? in_n : cap; /* no codec: a copy */
    if (k) memcpy(out, in, k);
    *used = *out_n = k;
    return finish && k == in_n ? APACK_END : APACK_OK;
}

void apk_codec_free(apk_codec *c) {
    apack_zenc_free(c->ze);
    apack_zdec_free(c->zd);
    apack_zstd_enc_free(c->se);
    apack_zstd_dec_free(c->sd);
    memset(c, 0, sizeof *c);
}

/* ------------------------------------------------------------------ sorting and Huffman code lengths */

static void swap(uint8_t *a, uint8_t *b, size_t size) {
    uint8_t t[64];
    memcpy(t, a, size);
    memcpy(a, b, size);
    memcpy(b, t, size);
}

static void sift(uint8_t *a, size_t i, size_t n, size_t size, int (*cmp)(const void *, const void *, void *), void *ctx) {
    for (;;) {
        size_t c = 2 * i + 1;
        if (c >= n) return;
        if (c + 1 < n && cmp(a + c * size, a + (c + 1) * size, ctx) < 0) c++;
        if (cmp(a + i * size, a + c * size, ctx) >= 0) return;
        swap(a + i * size, a + c * size, size);
        i = c;
    }
}

void apk_sort(void *base, size_t n, size_t size, int (*cmp)(const void *a, const void *b, void *ctx), void *ctx) {
    uint8_t *a = (uint8_t *)base;
    size_t i;
    for (i = n / 2; i-- > 0;) sift(a, i, n, size, cmp, ctx);
    for (i = n; i-- > 1;) {
        swap(a, a + i * size, size);
        sift(a, 0, i, size, cmp, ctx);
    }
}

void apk_huff_lengths(const uint32_t *freq, unsigned n, unsigned max, uint8_t *lens) {
    static const uint8_t GAP[] = {57, 23, 10, 4, 1};
    uint32_t key[288], w[576];
    uint16_t up[576];
    unsigned cnt[64], used = 0, i, k, g, leaf, node, last, total;
    memset(lens, 0, n);
    for (i = 0; i < n; i++)
        if (freq[i]) key[used++] = freq[i] << 9 | i; /* freq < 2^23: at most 128 Ki symbols in a block */
    if (used < 2) {
        if (used) lens[key[0] & 511] = 1;
        return;
    }
    for (g = 0; g < sizeof GAP; g++) { /* shell sort: rarest first */
        const unsigned h = GAP[g];
        for (i = h; i < used; i++) {
            const uint32_t t = key[i];
            for (k = i; k >= h && key[k - h] > t; k -= h) key[k] = key[k - h];
            key[k] = t;
        }
    }
    for (i = 0; i < used; i++) w[i] = key[i] >> 9;
    /* leaves in 0..used-1 and inner nodes behind them are both in order of weight: take the two lightest */
    last = 2 * used - 2;
    for (leaf = 0, node = i = used; i <= last; i++) {
        uint32_t sum = 0;
        for (k = 0; k < 2; k++) {
            const unsigned pick = leaf < used && (node == i || w[leaf] <= w[node]) ? leaf++ : node++;
            sum += w[pick];
            up[pick] = (uint16_t)i;
        }
        w[i] = sum;
    }
    memset(cnt, 0, sizeof cnt);
    w[last] = 0; /* from here on w is the depth */
    for (i = last; i-- > 0;) {
        w[i] = w[up[i]] + 1;
        if (i < used) cnt[w[i] < max ? w[i] : max]++;
    }
    for (total = 0, i = 1; i <= max; i++) total += cnt[i] << (max - i);
    for (; total > 1u << max; total--) { /* too many codes cut to max bits: lengthen the longest shorter one */
        cnt[max]--;
        for (i = max - 1; !cnt[i]; i--) {
        }
        cnt[i]--;
        cnt[i + 1] += 2;
    }
    for (i = 0, k = max; k > 0; k--)
        for (g = cnt[k]; g > 0; g--) lens[key[i++] & 511] = (uint8_t)k;
}

/* ------------------------------------------------------------------ text and time */

int apk_utf8(const char *s, size_t n) {
    const uint8_t *p = (const uint8_t *)s;
    size_t i = 0;
    int high = 0;
    while (i < n) {
        const unsigned c = p[i];
        unsigned k, lo = 0x80, hi = 0xbf; /* the range of the second byte */
        if (c < 0x80) {
            i++;
            continue;
        }
        if (c < 0xc2 || c > 0xf4) return -1;
        k = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
        if (c == 0xe0) lo = 0xa0;
        if (c == 0xed) hi = 0x9f; /* no surrogates */
        if (c == 0xf0) lo = 0x90;
        if (c == 0xf4) hi = 0x8f;
        if (n - i <= k) return -1;
        for (i++; k > 0; k--, i++, lo = 0x80, hi = 0xbf)
            if (p[i] < lo || p[i] > hi) return -1;
        high = 1;
    }
    return high;
}

/* the proleptic Gregorian calendar in 400-year cycles of 146097 days, years starting in March */
void apk_civil(int64_t t, int64_t c[6]) {
    int64_t day = t / 86400, sec = t % 86400, era, doe, yoe, doy, mp;
    if (sec < 0) sec += 86400, day--;
    day += 719468;
    era = (day >= 0 ? day : day - 146096) / 146097;
    doe = day - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    c[2] = doy - (153 * mp + 2) / 5 + 1;
    c[1] = mp < 10 ? mp + 3 : mp - 9;
    c[0] = yoe + era * 400 + (c[1] <= 2);
    c[3] = sec / 3600, c[4] = sec / 60 % 60, c[5] = sec % 60;
}
int64_t apk_seconds(const int64_t c[6]) {
    const int64_t y = c[0] - (c[1] <= 2), era = (y >= 0 ? y : y - 399) / 400, yoe = y - era * 400;
    const int64_t doy = (153 * (c[1] + (c[1] > 2 ? -3 : 9)) + 2) / 5 + c[2] - 1;
    return (era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468) * 86400 + c[3] * 3600 + c[4] * 60 + c[5];
}

/* ------------------------------------------------------------------ paths */

static int is_sep(char c) { return c == '/' || c == '\\'; }

/* relative, no drive letter, no NUL */
static int rooted(const char *s, size_t n) {
    size_t i;
    if (!n || is_sep(s[0])) return 1;
    if (n > 1 && s[1] == ':' && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))) return 1;
    for (i = 0; i < n; i++)
        if (!s[i]) return 1;
    return 0;
}

/* the next component from *i on: 0 none left, 1 a name, 2 "." or nothing, 3 "..". win: the way Windows
 * reads it, where a backslash separates too and dots and spaces at the end are dropped */
static int component(const char *s, size_t n, size_t *i, int win) {
    size_t a = *i, e, k;
    if (a >= n) return 0;
    for (e = a; e < n && s[e] != '/' && !(win && s[e] == '\\'); e++) {
    }
    *i = e + 1;
    if (e == a || (e == a + 1 && s[a] == '.')) return 2;
    if (s[a] != '.' || s[a + 1] != '.') return 1;
    for (k = a + 2; k < e; k++)
        if (!win || (s[k] != '.' && s[k] != ' ')) return 1;
    return 3;
}

int apack_path_check(const char *name, size_t n) {
    size_t i = 0;
    int k;
    if (!name || rooted(name, n)) return APACK_ERR_PATH;
    while ((k = component(name, n, &i, 1)) != 0) /* what is ".." to POSIX is so to Windows */
        if (k == 3) return APACK_ERR_PATH;
    return APACK_OK;
}

/* Read both ways, as POSIX and as Windows do: "a\b\l" is a link in a/b to one and in the root to the
 * other, ".\" is a name to one and nothing to the other. The link must stay inside whoever is right. */
int apack_link_check(const char *name, size_t n, const char *target, size_t target_n) {
    size_t i, depth = SIZE_MAX; /* of the directory the link is in: the smaller one */
    int k, win;
    if (apack_path_check(name, n) || !target || rooted(target, target_n)) return APACK_ERR_PATH;
    for (win = 0; win < 2; win++) {
        size_t names = 0;
        for (i = 0; (k = component(name, n, &i, win)) != 0;) names += k == 1;
        if (!names) return APACK_ERR_PATH;
        if (names - 1 < depth) depth = names - 1;
    }
    for (win = 0; win < 2; win++) {
        size_t left = depth;
        int down = 0;
        for (i = 0; (k = component(target, target_n, &i, win)) != 0;) {
            if (k == 1) down = 1;
            if (k != 3) continue;
            if (down || !left) return APACK_ERR_PATH; /* "a/.." may leave through a link a */
            left--;
        }
    }
    return APACK_OK;
}
