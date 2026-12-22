/*
 * apk_zstd.c - Zstandard (RFC 8878) both ways, dictionaries included.
 *
 * Decoding works block by block into a linear buffer that holds the frame's history: the output
 * itself for the one-call functions, a sliding window for streams, which grows with what a frame
 * really produces, not with what its header claims. Every table is checked while it is built, every
 * bit stream must end exactly where it says, every offset must lie in the window (or the
 * dictionary, while the window reaches it).
 *
 * Encoding: match finding fills a list of sequences and a buffer of literals; the literals get
 * Huffman codes (new ones, or the last block's), the three sequence fields FSE codes (predefined,
 * new, the last block's, or one repeated symbol), whatever is smallest; a block that does not
 * shrink is stored. Blocks are 128 KiB of input whatever the caller's pieces were.
 */
#include "apk_internal.h"

enum {
    BLOCK_MAX = 1 << 17,
    HUF_LOG = 11,
    SLACK = 32,
    K_LL = 0,
    K_OF = 1,
    K_ML = 2,
    DICT_MAX = 1 << 30
};
#define ZSTD_MAGIC 0xFD2FB528u
#define SKIP_MAGIC 0x184D2A50u
#define DICT_MAGIC 0xEC30A437u

/* literal lengths, offsets, match lengths: number of codes, most accurate table, default table */
static const uint8_t NSYM[3] = {36, 32, 53}, MAXLOG[3] = {9, 8, 9}, DEFLOG[3] = {6, 5, 6}, DEFSYM[3] = {36, 29, 53};
static const int16_t DEFNORM[3][53] = {
    {4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1},
    {1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1},
    {1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1}};
static const uint32_t LL_BASE[20] = {16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536};
static const uint8_t LL_BITS[20] = {1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
static const uint32_t ML_BASE[21] = {35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539};
static const uint8_t ML_BITS[21] = {1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

static void code_value(int kind, unsigned sym, uint32_t *base, unsigned *bits) {
    if (kind == K_LL) {
        *base = sym < 16 ? sym : LL_BASE[sym - 16];
        *bits = sym < 16 ? 0 : LL_BITS[sym - 16];
    } else if (kind == K_ML) {
        *base = sym < 32 ? sym + 3 : ML_BASE[sym - 32];
        *bits = sym < 32 ? 0 : ML_BITS[sym - 32];
    } else {
        *base = 1u << sym;
        *bits = sym;
    }
}

/* ------------------------------------------------------------------ bits, read from the end */

typedef struct rbits {
    const uint8_t *start, *p; /* c holds the 8 bytes at p, or all of a shorter stream */
    uint64_t c;
    unsigned used; /* bits taken from the top of c: 64 at p == start is the exact end, more is too much */
} rbits;

static int rb_open(rbits *b, const uint8_t *p, size_t n) {
    if (!n || !p[n - 1]) return -1; /* the last byte holds the end mark, its highest bit */
    b->start = p;
    if (n >= 8) {
        b->p = p + n - 8;
        b->c = apk_le64(b->p);
        b->used = 8 - apk_high(p[n - 1]);
    } else {
        size_t i;
        b->p = p;
        b->c = 0;
        for (i = 0; i < n; i++) b->c |= (uint64_t)p[i] << (8 * i);
        b->used = 8 * (8 - (unsigned)n) + 8 - apk_high(p[n - 1]);
    }
    return 0;
}
APK_INLINE int rb_ended(const rbits *b) { return b->p == b->start && b->used == 64; }

APK_INLINE unsigned rb_peek(const rbits *b, unsigned n) { /* n <= 31; past the start: zeros or stale bits, never memory */
    return (unsigned)(b->c << (b->used & 63) >> 1 >> (63 - n));
}
APK_INLINE unsigned rb_take(rbits *b, unsigned n) {
    const unsigned v = rb_peek(b, n);
    b->used += n;
    return v;
}
/* at least 57 fresh bits, or all that are left */
APK_INLINE void rb_fill(rbits *b) {
    if (APK_LIKELY(b->p - b->start >= 8 && b->used <= 64)) {
        b->p -= b->used >> 3;
        b->used &= 7;
        b->c = apk_le64(b->p);
    } else if (b->p > b->start && b->used <= 64) {
        size_t k = b->used >> 3;
        if (k > (size_t)(b->p - b->start)) k = (size_t)(b->p - b->start);
        b->p -= k;
        b->used -= 8 * (unsigned)k;
        b->c = apk_le64(b->p);
    }
}

/* ------------------------------------------------------------------ FSE tables */

/* the probabilities of a table description (RFC 8878, 4.1.1): bytes read, or -1 */
static int read_norm(const uint8_t *p, size_t n, int16_t *norm, unsigned nsym, unsigned maxlog, unsigned *log) {
    size_t bit = 4;
    unsigned sym = 0;
    int left;
    if (!n || (p[0] & 15) + 5u > maxlog) return -1;
    *log = (p[0] & 15) + 5u;
    left = 1 << *log;
    memset(norm, 0, sizeof *norm * nsym);
#define PEEK_LE() /* 24 bits at `bit`, zeros past the end */                                             \
    ((uint32_t)((bit / 8 < n ? p[bit / 8] : 0u) | (bit / 8 + 1 < n ? p[bit / 8 + 1] : 0u) << 8 |          \
                (bit / 8 + 2 < n ? (uint32_t)p[bit / 8 + 2] : 0u) << 16) >> (bit & 7))
    while (left > 0) {
        const unsigned bits = apk_high((uint32_t)left + 1) + 1, half = 1u << (bits - 1);
        const unsigned cut = (1u << bits) - 1 - ((unsigned)left + 1);
        unsigned v = PEEK_LE() & ((1u << bits) - 1);
        int pr;
        if (sym >= nsym) return -1;
        if ((v & (half - 1)) < cut) {
            v &= half - 1;
            bit += bits - 1;
        } else {
            if (v >= half) v -= cut;
            bit += bits;
        }
        pr = (int)v - 1; /* -1: "less than one", one cell */
        left -= pr < 0 ? 1 : pr;
        norm[sym++] = (int16_t)pr;
        if (!pr) {
            unsigned r;
            do {
                r = PEEK_LE() & 3;
                bit += 2;
                if (r > nsym - sym) return -1;
                sym += r;
                if (bit / 8 > n) return -1;
            } while (r == 3);
        }
        if (bit / 8 > n) return -1;
    }
    if (left || (bit + 7) / 8 > n) return -1;
    return (int)((bit + 7) / 8);
#undef PEEK_LE
}

/* the symbol of every cell */
static void spread(uint8_t *cells, const int16_t *norm, unsigned nsym, unsigned log) {
    const unsigned size = 1u << log, step = (size >> 1) + (size >> 3) + 3, mask = size - 1;
    unsigned s, top = size, at = 0;
    for (s = 0; s < nsym; s++)
        if (norm[s] < 0) cells[--top] = (uint8_t)s;
    for (s = 0; s < nsym; s++) {
        int k;
        for (k = 0; k < norm[s]; k++) {
            cells[at] = (uint8_t)s;
            do at = (at + step) & mask;
            while (at >= top);
        }
    }
}

typedef struct cell { /* a state of a decoding table */
    uint16_t next;    /* the next state is next + nb bits */
    uint8_t nb, bits; /* the value is base + bits bits */
    uint32_t base;
} cell;

static void build_cells(cell *t, const int16_t *norm, unsigned nsym, unsigned log, int kind) {
    uint8_t cells[512];
    uint16_t next[53];
    unsigned i;
    spread(cells, norm, nsym, log);
    for (i = 0; i < nsym; i++) next[i] = (uint16_t)(norm[i] < 0 ? 1 : norm[i]);
    for (i = 0; i < 1u << log; i++) {
        const unsigned s = cells[i], x = next[s]++, nb = log - apk_high(x);
        unsigned bits;
        t[i].nb = (uint8_t)nb;
        t[i].next = (uint16_t)((x << nb) - (1u << log));
        if (kind < 0) { /* Huffman weights: the symbol itself */
            t[i].base = s;
            t[i].bits = 0;
        } else {
            code_value(kind, s, &t[i].base, &bits);
            t[i].bits = (uint8_t)bits;
        }
    }
}

/* ------------------------------------------------------------------ Huffman tables */

typedef struct huf_dec {
    uint16_t t[1 << HUF_LOG]; /* symbol | length << 8 */
    unsigned log;             /* 0: no table yet */
} huf_dec;

/* the weights of a tree description, the last one worked out: bytes read, or -1 */
static int read_weights(const uint8_t *p, size_t n, uint8_t w[256], unsigned *nsym, unsigned *log) {
    unsigned i, k, sum = 0, ones = 0, left;
    size_t used;
    if (!n) return -1;
    if (p[0] >= 128) { /* 4 bits each */
        k = p[0] - 127u;
        used = 1 + (k + 1) / 2;
        if (used > n) return -1;
        for (i = 0; i < k; i++) w[i] = i & 1 ? p[1 + i / 2] & 15 : p[1 + i / 2] >> 4;
    } else {
        int16_t norm[16];
        cell t[64];
        rbits b;
        unsigned tl, s1, s2;
        int h;
        used = 1 + (size_t)p[0];
        if (used > n || (h = read_norm(p + 1, p[0], norm, 13, 6, &tl)) < 0) return -1;
        if (rb_open(&b, p + 1 + h, p[0] - (size_t)h)) return -1;
        build_cells(t, norm, 13, tl, -1);
        s1 = rb_take(&b, tl);
        s2 = rb_take(&b, tl);
        if (b.used > 64) return -1;
        rb_fill(&b);
        for (k = 0;;) { /* two states take turns; when one cannot get its bits, the other's symbol is the last */
            unsigned s;
            if (k > 254) return -1;
            w[k++] = (uint8_t)t[s1].base;
            s = t[s1].next + rb_take(&b, t[s1].nb);
            s1 = s2;
            if (b.used > 64) {
                w[k++] = (uint8_t)t[s1].base;
                break;
            }
            s2 = s;
            rb_fill(&b);
        }
        if (k > 255) return -1;
    }
    for (i = 0; i < k; i++) {
        if (w[i] > HUF_LOG) return -1;
        if (w[i]) sum += 1u << (w[i] - 1);
    }
    if (!sum) return -1;
    *log = apk_high(sum) + 1;
    if (*log > HUF_LOG) return -1;
    left = (1u << *log) - sum; /* the last symbol fills the tree up: a power of two */
    if (left & (left - 1)) return -1;
    w[k] = (uint8_t)(apk_high(left) + 1);
    *nsym = k + 1;
    for (i = 0; i <= k; i++) ones += w[i] == 1;
    if (ones < 2 || (ones & 1)) return -1;
    return (int)used;
}

static void build_huf(huf_dec *h, const uint8_t *w, unsigned nsym, unsigned log) {
    unsigned k, s, at = 0;
    for (k = 1; k <= log; k++)
        for (s = 0; s < nsym; s++)
            if (w[s] == k) {
                const uint16_t e = (uint16_t)(s | (log + 1 - k) << 8);
                unsigned i;
                for (i = 0; i < 1u << (k - 1); i++) h->t[at++] = e;
            }
    h->log = log;
}

/* ------------------------------------------------------------------ dictionaries */

/* the entropy tables one block leaves to the next, as probabilities and code lengths */
typedef struct entropy {
    uint8_t len[256]; /* Huffman code lengths */
    int16_t norm[3][53];
    uint8_t log[3];
    uint8_t huf, fse[3]; /* which of them can be used again */
} entropy;

struct apack_zstd_dict {
    uint8_t *data;
    const uint8_t *content;
    size_t n;
    uint32_t id, rep[3];
    int formatted;
    entropy e;
    huf_dec huf;
    cell of[256], ml[512], ll[512];
};

int apack_zstd_dict_new(apack_zstd_dict **out, const void *src, size_t n) {
    const uint8_t *p;
    apack_zstd_dict *d;
    uint8_t w[256];
    unsigned i, nsym, log;
    int k;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (!src || !n) return APACK_ERR_ARG;
    if (n > DICT_MAX) return APACK_ERR_LIMIT;
    if (!(d = (apack_zstd_dict *)apk_calloc(sizeof *d))) return APACK_ERR_NOMEM;
    if (!(d->data = (uint8_t *)apk_malloc(n))) {
        apk_free(d);
        return APACK_ERR_NOMEM;
    }
    memcpy(d->data, src, n);
    d->content = p = d->data;
    d->n = n;
    d->rep[0] = 1, d->rep[1] = 4, d->rep[2] = 8;
    if (n >= 8 && apk_le32(p) == DICT_MAGIC) {
        static const uint8_t ORDER[3] = {K_OF, K_ML, K_LL};
        const uint8_t *const e = p + n;
        d->formatted = 1;
        d->id = apk_le32(p + 4);
        p += 8;
        if ((k = read_weights(p, (size_t)(e - p), w, &nsym, &log)) < 0) goto bad;
        p += k;
        build_huf(&d->huf, w, nsym, log);
        for (i = 0; i < nsym; i++) d->e.len[i] = (uint8_t)(w[i] ? log + 1 - w[i] : 0);
        d->e.huf = 1;
        for (i = 0; i < 3; i++) {
            const int kind = ORDER[i];
            if ((k = read_norm(p, (size_t)(e - p), d->e.norm[kind], NSYM[kind], MAXLOG[kind], &log)) < 0) goto bad;
            p += k;
            d->e.log[kind] = (uint8_t)log;
            d->e.fse[kind] = 1;
            build_cells(kind == K_OF ? d->of : kind == K_ML ? d->ml : d->ll, d->e.norm[kind], NSYM[kind], log, kind);
        }
        if (e - p < 12) goto bad;
        d->content = p + 12;
        d->n = (size_t)(e - d->content);
        for (i = 0; i < 3; i++) {
            d->rep[i] = apk_le32(p + 4 * i);
            if (!d->rep[i] || d->rep[i] > d->n) goto bad;
        }
    }
    *out = d;
    return APACK_OK;
bad:
    apack_zstd_dict_free(d);
    return APACK_ERR_CORRUPT;
}

uint32_t apack_zstd_dict_id(const apack_zstd_dict *d) { return d ? d->id : 0; }

void apack_zstd_dict_free(apack_zstd_dict *d) {
    if (!d) return;
    apk_free(d->data);
    apk_free(d);
}

/* ------------------------------------------------------------------ decoding: a frame's header and blocks */

typedef struct frame {
    const apack_zstd_dict *dict;
    uint64_t window, fcs, made; /* made: bytes of this frame so far */
    size_t block_max;
    int has_fcs, checksum;
    uint32_t rep[3];
    apack_xxh64_state xxh;
    unsigned lit_n;
    huf_dec huf;
    unsigned tlog[3], tok[3]; /* accuracy, and whether the table exists */
    cell ll[512], of[256], ml[512];
    uint8_t lit[BLOCK_MAX + SLACK];
} frame;

/* the header at p: its size when complete, 0 and *need when more bytes are needed, or an error.
 * Skippable frames: 8, with *skip set to the size of what follows. */
static int frame_head(frame *f, const uint8_t *p, size_t n, size_t *need, uint64_t *skip, uint64_t max_window) {
    static const uint8_t DID[4] = {0, 1, 2, 4}, FCS[4] = {0, 2, 4, 8};
    unsigned d, k, single;
    uint32_t id = 0;
    size_t size;
    *skip = 0;
    *need = 4;
    if (n < 4) return 0;
    if ((apk_le32(p) & 0xfffffff0u) == SKIP_MAGIC) {
        *need = 8;
        if (n < 8) return 0;
        *skip = apk_le32(p + 4);
        return 8;
    }
    if (apk_le32(p) != ZSTD_MAGIC) return APACK_ERR_CORRUPT;
    *need = 5;
    if (n < 5) return 0;
    d = p[4];
    single = d >> 5 & 1;
    if (d & 8) return APACK_ERR_UNSUPPORTED; /* a reserved bit */
    k = FCS[d >> 6];
    if (single && !k) k = 1;
    size = 5 + !single + DID[d & 3] + k;
    *need = size;
    if (n < size) return 0;
    p += 5;
    if (!single) {
        const uint64_t base = (uint64_t)1 << (10 + (*p >> 3));
        f->window = base + base / 8 * (*p & 7);
        p++;
    }
    if ((d & 3) == 1) id = p[0];
    if ((d & 3) == 2) id = apk_le16(p);
    if ((d & 3) == 3) id = apk_le32(p);
    p += DID[d & 3];
    f->has_fcs = k != 0;
    f->fcs = k == 1 ? p[0] : k == 2 ? apk_le16(p) + 256u : k == 4 ? apk_le32(p) : k == 8 ? apk_le64(p) : 0;
    if (single) f->window = f->fcs;
    if (f->window > max_window) return APACK_ERR_LIMIT;
    if (id && (!f->dict || f->dict->id != id)) return APACK_ERR_UNSUPPORTED; /* made with another dictionary */
    f->checksum = d >> 2 & 1;
    f->block_max = f->window < BLOCK_MAX ? (size_t)f->window : BLOCK_MAX;
    f->made = 0;
    f->huf.log = 0;
    memset(f->tok, 0, sizeof f->tok);
    f->rep[0] = 1, f->rep[1] = 4, f->rep[2] = 8;
    if (f->dict && f->dict->formatted) {
        memcpy(f->rep, f->dict->rep, sizeof f->rep);
        f->huf = f->dict->huf;
        memcpy(f->ll, f->dict->ll, sizeof f->ll);
        memcpy(f->of, f->dict->of, sizeof f->of);
        memcpy(f->ml, f->dict->ml, sizeof f->ml);
        for (k = 0; k < 3; k++) f->tlog[k] = f->dict->e.log[k], f->tok[k] = 1;
    }
    apack_xxh64_init(&f->xxh, 0);
    return (int)size;
}

/* n symbols of one Huffman stream; 0, or -1 when it does not end exactly there */
static int huf_stream(const huf_dec *h, const uint8_t *src, size_t sn, uint8_t *dst, size_t n) {
    const unsigned sh = 64 - h->log;
    rbits b;
    uint8_t *const e = dst + n;
    if (rb_open(&b, src, sn)) return -1;
    while (e - dst >= 5 && b.p - b.start >= 8) {
        int k;
        b.p -= b.used >> 3;
        b.used &= 7;
        b.c = apk_le64(b.p);
        for (k = 0; k < 5; k++) { /* 7 + 5 * 11 bits: they are all there */
            const unsigned v = h->t[b.c << b.used >> sh];
            b.used += v >> 8;
            *dst++ = (uint8_t)v;
        }
    }
    while (dst < e) {
        unsigned v;
        rb_fill(&b);
        if (b.used >= 64) return -1;
        v = h->t[b.c << b.used >> sh];
        b.used += v >> 8;
        *dst++ = (uint8_t)v;
    }
    rb_fill(&b);
    return rb_ended(&b) ? 0 : -1;
}

/* the literals section: bytes read, or -1 */
static int64_t literals(frame *f, const uint8_t *p, size_t n) {
    unsigned type, sf, streams, hs, regen, comp, i;
    const uint8_t *q;
    size_t left;
    if (!n) return -1;
    type = p[0] & 3;
    sf = p[0] >> 2 & 3;
    if (type < 2) { /* raw, or one byte repeated */
        hs = sf == 1 ? 2 : sf == 3 ? 3 : 1;
        if (n < hs) return -1;
        regen = hs == 1 ? p[0] >> 3 : hs == 2 ? apk_le16(p) >> 4 : apk_le24(p) >> 4;
        if (regen > f->block_max || n - hs < (type ? 1u : regen)) return -1;
        if (type) memset(f->lit, p[hs], regen);
        else if (regen) memcpy(f->lit, p + hs, regen);
        f->lit_n = regen;
        return (int64_t)hs + (type ? 1 : regen);
    }
    hs = sf < 2 ? 3 : sf + 2;
    if (n < hs) return -1;
    if (sf < 2) {
        const uint32_t v = apk_le24(p);
        regen = v >> 4 & 1023, comp = v >> 14;
    } else if (sf == 2) {
        const uint32_t v = apk_le32(p);
        regen = v >> 4 & 16383, comp = v >> 18;
    } else {
        const uint64_t v = apk_le32(p) | (uint64_t)p[4] << 32;
        regen = (unsigned)(v >> 4) & 0x3ffff, comp = (unsigned)(v >> 22);
    }
    streams = sf ? 4 : 1;
    if (regen > f->block_max || comp > n - hs || !regen) return -1;
    q = p + hs;
    left = comp;
    if (type == 2) {
        uint8_t w[256];
        unsigned nsym, log;
        const int k = read_weights(q, left, w, &nsym, &log);
        if (k < 0) return -1;
        build_huf(&f->huf, w, nsym, log);
        q += k, left -= (size_t)k;
    } else if (!f->huf.log) {
        return -1;
    }
    if (streams == 1) {
        if (huf_stream(&f->huf, q, left, f->lit, regen)) return -1;
    } else {
        const unsigned seg = (regen + 3) / 4;
        const uint8_t *const jump = q;
        if (left < 10 || regen < 6) return -1;
        q += 6, left -= 6;
        for (i = 0; i < 4; i++) {
            const size_t k = i < 3 ? apk_le16(jump + 2 * i) : left;
            if (k > left || (i == 3 && 3 * seg > regen)) return -1;
            if (huf_stream(&f->huf, q, k, f->lit + i * seg, i < 3 ? seg : regen - 3 * seg)) return -1;
            q += k, left -= k;
        }
    }
    f->lit_n = regen;
    return (int64_t)hs + comp;
}

/* the table of one sequence field: bytes read, or -1 */
static int seq_table(frame *f, int kind, unsigned mode, const uint8_t *p, size_t n) {
    cell *const t = kind == K_LL ? f->ll : kind == K_OF ? f->of : f->ml;
    int16_t norm[53];
    unsigned log, bits;
    int k;
    switch (mode) {
    case 0:
        build_cells(t, DEFNORM[kind], DEFSYM[kind], DEFLOG[kind], kind);
        log = DEFLOG[kind];
        k = 0;
        break;
    case 1:
        if (!n || p[0] >= NSYM[kind]) return -1;
        t[0].next = 0;
        t[0].nb = 0;
        code_value(kind, p[0], &t[0].base, &bits);
        t[0].bits = (uint8_t)bits;
        log = 0;
        k = 1;
        break;
    case 2:
        if ((k = read_norm(p, n, norm, NSYM[kind], MAXLOG[kind], &log)) < 0) return -1;
        build_cells(t, norm, NSYM[kind], log, kind);
        break;
    default: return f->tok[kind] ? 0 : -1;
    }
    f->tlog[kind] = log;
    f->tok[kind] = 1;
    return k;
}

/* match bytes from off back at op when off reaches before base: out of the dictionary first */
static int dict_match(const frame *f, const uint8_t *base, uint8_t *op, size_t off, size_t ml, uint64_t made) {
    const size_t have = (size_t)(op - base), back = off - have;
    size_t k;
    /* the dictionary lies right before the frame, and in reach while no more than a window is out */
    if (!f->dict || made != have || made > f->window || back > f->dict->n) return -1;
    k = back < ml ? back : ml;
    memcpy(op, f->dict->content + f->dict->n - back, k);
    if (ml > k) apk_copy_match(op + k, off, ml - k);
    return 0;
}

/* a compressed block to op; base: the oldest byte still there. Bytes made, or an error */
static int64_t block(frame *f, const uint8_t *p, size_t n, const uint8_t *base, uint8_t *const out, const uint8_t *oend) {
    const uint8_t *lit = f->lit, *lit_end;
    uint8_t *op = out;
    size_t room = (size_t)(oend - out), left;
    unsigned nseq, modes, sl, so, sm, i;
    uint32_t r0 = f->rep[0], r1 = f->rep[1], r2 = f->rep[2];
    rbits b;
    const int tight = room < f->block_max + SLACK; /* no wild copies near the end of the output */
    int64_t k = literals(f, p, n);
    if (k < 0) return APACK_ERR_CORRUPT;
    p += k, n -= (size_t)k;
    lit_end = lit + f->lit_n;
    if (!n) return APACK_ERR_CORRUPT;
    nseq = p[0];
    if (nseq < 128) {
        p++, n--;
    } else if (nseq < 255) {
        if (n < 2) return APACK_ERR_CORRUPT;
        nseq = (nseq - 128) << 8 | p[1];
        p += 2, n -= 2;
    } else {
        if (n < 3) return APACK_ERR_CORRUPT;
        nseq = apk_le16(p + 1) + 0x7f00;
        p += 3, n -= 3;
    }
    if (!nseq) {
        if (n) return APACK_ERR_CORRUPT;
        if (f->lit_n > room) return APACK_ERR_LIMIT;
        if (f->lit_n) memcpy(op, lit, f->lit_n);
        return f->lit_n;
    }
    if (!n || (p[0] & 3)) return APACK_ERR_CORRUPT;
    modes = p[0];
    p++, n--;
    for (i = 0; i < 3; i++) { /* literal lengths, offsets, match lengths */
        const int used = seq_table(f, (int)i, modes >> (6 - 2 * i) & 3, p, n);
        if (used < 0) return APACK_ERR_CORRUPT;
        p += used, n -= (size_t)used;
    }
    if (rb_open(&b, p, n)) return APACK_ERR_CORRUPT;
    left = f->block_max;
    sl = rb_take(&b, f->tlog[K_LL]);
    so = rb_take(&b, f->tlog[K_OF]);
    sm = rb_take(&b, f->tlog[K_ML]);
    rb_fill(&b);
    for (i = nseq; i > 0; i--) {
        const cell cl = f->ll[sl], co = f->of[so], cm = f->ml[sm];
        const unsigned extra = (unsigned)cl.bits + co.bits + cm.bits;
        size_t ll, ml, off, all;
        off = co.base + (co.bits ? rb_take(&b, co.bits) : 0);
        if (APK_UNLIKELY(extra > 30)) rb_fill(&b);
        ml = cm.base + rb_take(&b, cm.bits);
        ll = cl.base + rb_take(&b, cl.bits);
        if (i > 1) { /* at most 26 more bits */
            if (APK_UNLIKELY(extra > 30)) rb_fill(&b);
            sl = cl.next + rb_take(&b, cl.nb);
            sm = cm.next + rb_take(&b, cm.nb);
            so = co.next + rb_take(&b, co.nb);
            rb_fill(&b);
        }
        if (APK_UNLIKELY(b.used > 64)) return APACK_ERR_CORRUPT; /* more bits than there are */
        if (off > 3) {
            off -= 3;
            r2 = r1, r1 = r0, r0 = (uint32_t)off;
        } else {
            const unsigned which = (unsigned)off - 1 + (ll == 0);
            if (which) {
                off = which == 1 ? r1 : which == 2 ? r2 : (size_t)r0 - 1;
                if (!off) return APACK_ERR_CORRUPT;
                if (which > 1) r2 = r1;
                r1 = r0, r0 = (uint32_t)off;
            } else {
                off = r0;
            }
        }
        all = ll + ml;
        if (APK_UNLIKELY(ll > (size_t)(lit_end - lit) || all > left)) return APACK_ERR_CORRUPT;
        left -= all;
        if (APK_UNLIKELY(tight)) {
            if (all > room) return APACK_ERR_LIMIT;
            room -= all;
            if (ll) memcpy(op, lit, ll);
        } else {
            memcpy(op, lit, 16);
            if (ll > 16) memcpy(op + 16, lit + 16, ll - 16);
        }
        op += ll, lit += ll;
        if (APK_UNLIKELY(off > (size_t)(op - base))) {
            if (dict_match(f, base, op, off, ml, f->made + (uint64_t)(op - out))) return APACK_ERR_CORRUPT;
        } else {
            if (APK_UNLIKELY(off > f->window)) return APACK_ERR_CORRUPT;
            if (tight) apk_copy_match(op, off, ml);
            else apk_copy_wild(op, off, ml);
        }
        op += ml;
    }
    rb_fill(&b);
    if (!rb_ended(&b)) return APACK_ERR_CORRUPT; /* every bit must be used */
    f->rep[0] = r0, f->rep[1] = r1, f->rep[2] = r2;
    {
        const size_t rest = (size_t)(lit_end - lit);
        if (rest > left) return APACK_ERR_CORRUPT;
        if (rest > (size_t)(oend - op)) return APACK_ERR_LIMIT;
        if (rest) memcpy(op, lit, rest);
        op += rest;
    }
    return op - out;
}

/* one block with its three-byte header at p (n bytes there, all of it): bytes made, or an error */
static int64_t any_block(frame *f, const uint8_t *p, size_t n, const uint8_t *base, uint8_t *op, const uint8_t *oend) {
    const uint32_t h = apk_le24(p);
    const size_t size = h >> 3;
    int64_t made;
    if ((h >> 1 & 3) == 2) {
        made = block(f, p + 3, n - 3, base, op, oend);
    } else {
        if (size > (size_t)(oend - op)) return APACK_ERR_LIMIT;
        if (h >> 1 & 3) memset(op, p[3], size);
        else if (size) memcpy(op, p + 3, size);
        made = (int64_t)size;
    }
    if (made > 0) {
        if (f->checksum) apack_xxh64_update(&f->xxh, op, (size_t)made);
        f->made += (uint64_t)made;
        if (f->has_fcs && f->made > f->fcs) return APACK_ERR_CORRUPT;
    }
    return made;
}

/* the bytes a block takes with its header, or an error */
static int block_size(const frame *f, const uint8_t *p) {
    const uint32_t h = apk_le24(p), type = h >> 1 & 3, size = h >> 3;
    if (type == 3 || size > f->block_max) return APACK_ERR_CORRUPT;
    return 3 + (type == 1 ? 1 : (int)size);
}

/* ------------------------------------------------------------------ decoding in one call */

#define ROOM_MAX (APK_ALLOC_MAX - SLACK) /* content that still fits into a buffer, which is less than 4 GiB in 32 bits */

static int decode_all(const uint8_t *p, size_t n, const apack_zstd_dict *dict, uint64_t max_window, uint64_t max_out, uint8_t *dst, size_t cap,
                      apack_buf *b, size_t *out_n) {
    frame *f;
    size_t made = 0;
    int rc = APACK_OK, frames = 0;
    uint8_t none[1];
    if (!(f = (frame *)apk_malloc(sizeof *f))) return APACK_ERR_NOMEM;
    f->dict = dict;
    if (!dst) dst = none;
    while (n && !rc) {
        size_t need, start = made;
        uint64_t skip;
        const int h = frame_head(f, p, n, &need, &skip, max_window), skippable = h == 8 && apk_le32(p) != ZSTD_MAGIC;
        uint32_t last;
        if (h <= 0) {
            rc = h ? h : APACK_ERR_CORRUPT;
            break;
        }
        p += h, n -= (size_t)h;
        frames++;
        if (skippable) {
            if (skip > n) rc = APACK_ERR_CORRUPT;
            else p += (size_t)skip, n -= (size_t)skip;
            continue;
        }
        if (f->has_fcs && (f->fcs > max_out - made || (b && (made > ROOM_MAX || f->fcs > ROOM_MAX - made)))) {
            rc = APACK_ERR_LIMIT; /* more than allowed, or than a buffer can ever hold */
            break;
        }
        do {
            int k;
            int64_t got;
            uint8_t *op;
            if (n < 3 || (k = block_size(f, p)) < 0 || (size_t)k > n) {
                rc = APACK_ERR_CORRUPT;
                break;
            }
            last = p[0] & 1;
            if (b) { /* room for a whole block, and more the more there is already */
                size_t want = f->block_max + SLACK;
                if (f->has_fcs && f->fcs - f->made < f->block_max) want = (size_t)(f->fcs - f->made) + SLACK;
                b->n = made;
                if (b->cap - made < want) {
                    if (made / 2 > want) want = made / 2;
                    if (!made && f->has_fcs && f->fcs <= ROOM_MAX && f->fcs / 16 < n) want = (size_t)f->fcs + SLACK; /* believable: at once */
                    if ((rc = apk_buf_room(b, want)) != 0) break;
                }
                dst = b->p;
                cap = b->cap;
            }
            op = dst + made;
            got = any_block(f, p, (size_t)k, dst + start, op, dst + cap);
            if (got < 0) {
                rc = (int)got;
                /* with a buffer that grows only a wrong content size runs out of room */
                if (b && rc == APACK_ERR_LIMIT) rc = APACK_ERR_CORRUPT;
                break;
            }
            if ((uint64_t)got > max_out - made) {
                rc = APACK_ERR_LIMIT;
                break;
            }
            made += (size_t)got;
            p += k, n -= (size_t)k;
        } while (!last);
        if (rc) break;
        if (f->has_fcs && f->made != f->fcs) rc = APACK_ERR_CORRUPT;
        if (!rc && f->checksum) {
            if (n < 4) rc = APACK_ERR_CORRUPT;
            else if (apk_le32(p) != (uint32_t)apack_xxh64_final(&f->xxh)) rc = APACK_ERR_CHECKSUM;
            p += rc ? 0 : 4, n -= rc ? 0 : 4;
        }
    }
    if (!rc && !frames) rc = APACK_ERR_CORRUPT;
    apk_free(f);
    if (!rc) *out_n = made;
    return rc;
}

int apack_zstd_decompress(const void *src, size_t n, const apack_zstd_dict *dict, uint64_t max_window, uint64_t max_out, uint8_t **out,
                          size_t *out_n) {
    apack_buf b;
    uint8_t *fit;
    int rc;
    if (!out || !out_n || (!src && n)) return APACK_ERR_ARG;
    *out = NULL;
    *out_n = 0;
    memset(&b, 0, sizeof b);
    rc = decode_all((const uint8_t *)src, n, dict, apk_or_default(max_window, APACK_MAX_WINDOW_DEFAULT), apk_or_default(max_out, APACK_MAX_OUT_DEFAULT),
                    NULL, 0, &b, out_n);
    if (rc) {
        apk_free(b.p);
        return rc;
    }
    fit = (uint8_t *)apk_realloc(b.p, *out_n ? *out_n : 1);
    if (!fit && !b.p) return APACK_ERR_NOMEM;
    *out = fit ? fit : b.p;
    return APACK_OK;
}

int apack_zstd_decompress_into(const void *src, size_t n, const apack_zstd_dict *dict, void *dst, size_t cap, size_t *out_n) {
    if (!out_n || (!src && n) || (!dst && cap)) return APACK_ERR_ARG;
    *out_n = 0;
    return decode_all((const uint8_t *)src, n, dict, APACK_NO_LIMIT, APACK_NO_LIMIT, (uint8_t *)dst, cap, NULL, out_n);
}

/* ------------------------------------------------------------------ decoding in pieces */

enum { D_HEAD, D_SKIP, D_BLOCK, D_CHECK };

struct apack_zstd_dec {
    uint64_t max_window, max_out, total, skip;
    const uint8_t *in, *in_end;
    size_t have; /* bytes in hold: a header or block that came in pieces */
    uint8_t *win;
    size_t cap, base, op, rd; /* history from base, output up to op, taken by the caller up to rd */
    int st, frames, err;
    frame f;
    uint8_t hold[BLOCK_MAX + 8];
};

/* need bytes in one piece, not yet taken, or NULL while there are fewer */
static const uint8_t *piece(apack_zstd_dec *z, size_t need) {
    size_t k = (size_t)(z->in_end - z->in);
    if (!z->have && k >= need) return z->in;
    if (z->have < need) {
        if (k > need - z->have) k = need - z->have;
        if (k) memcpy(z->hold + z->have, z->in, k);
        z->in += k;
        z->have += k;
    }
    return z->have >= need ? z->hold : NULL;
}
static void drop(apack_zstd_dec *z, size_t n) {
    if (z->have) z->have = 0;
    else z->in += n;
}

/* room for the next block behind op: move the window down, or make the buffer larger */
static int make_room(apack_zstd_dec *z) {
    const size_t need = z->f.block_max + SLACK;
    const uint64_t w = z->f.window, part = w / 2 < (1u << 20) ? 1u << 20 : w / 2 > (1u << 25) ? 1u << 25 : w / 2;
    const uint64_t full = w + part + need;
    size_t cap;
    uint8_t *p;
    if (z->cap - z->op >= need) return APACK_OK;
    if (z->op - z->base > w) { /* what a match cannot reach any more */
        const size_t keep = (size_t)w;
        z->base = z->op - keep;
    }
    if (z->base && (z->cap >= full || z->base >= z->op - z->base)) {
        memmove(z->win, z->win + z->base, z->op - z->base);
        z->op -= z->base;
        z->rd = z->op;
        z->base = 0;
        if (z->cap - z->op >= need) return APACK_OK;
    }
    cap = z->cap ? z->cap : 65536;
    while (cap - z->op < need) {
        if (cap > APK_ALLOC_MAX / 2) return APACK_ERR_LIMIT;
        cap *= 2;
    }
    if (cap > full && full - z->op >= need) cap = (size_t)full;
    if (!(p = (uint8_t *)apk_realloc(z->win, cap))) return APACK_ERR_NOMEM;
    z->win = p;
    z->cap = cap;
    return APACK_OK;
}

enum { NEED_IN = 2 };

static int dec_step(apack_zstd_dec *z) {
    const uint8_t *p;
    size_t need = 4;
    int k;
    int64_t got;
    switch (z->st) {
    case D_HEAD:
        for (k = 0; !k;) {
            if (!(p = piece(z, need))) return NEED_IN;
            k = frame_head(&z->f, p, need, &need, &z->skip, z->max_window);
        }
        if (k < 0) return k;
        z->st = apk_le32(p) == ZSTD_MAGIC ? D_BLOCK : D_SKIP;
        drop(z, (size_t)k);
        z->frames++;
        z->base = z->op;
        if (z->st == D_BLOCK && z->f.has_fcs && z->f.fcs > z->max_out - z->total) return APACK_ERR_LIMIT;
        return APACK_OK;
    case D_SKIP:
        need = (size_t)(z->in_end - z->in);
        if (need > z->skip) need = (size_t)z->skip;
        z->in += need;
        z->skip -= need;
        if (z->skip) return NEED_IN;
        z->st = D_HEAD;
        return APACK_OK;
    case D_BLOCK:
        if (!(p = piece(z, 3))) return NEED_IN;
        if ((k = block_size(&z->f, p)) < 0) return k;
        if (!(p = piece(z, (size_t)k))) return NEED_IN;
        if ((got = make_room(z)) != 0) return (int)got;
        got = any_block(&z->f, p, (size_t)k, z->win + z->base, z->win + z->op, z->win + z->cap);
        if (got < 0) return got == APACK_ERR_LIMIT ? APACK_ERR_CORRUPT : (int)got;
        if ((uint64_t)got > z->max_out - z->total) return APACK_ERR_LIMIT;
        z->op += (size_t)got;
        z->total += (uint64_t)got;
        if (p[0] & 1) {
            if (z->f.has_fcs && z->f.made != z->f.fcs) return APACK_ERR_CORRUPT;
            z->st = z->f.checksum ? D_CHECK : D_HEAD;
        }
        drop(z, (size_t)k);
        return APACK_OK;
    default:
        if (!(p = piece(z, 4))) return NEED_IN;
        if (apk_le32(p) != (uint32_t)apack_xxh64_final(&z->f.xxh)) return APACK_ERR_CHECKSUM;
        drop(z, 4);
        z->st = D_HEAD;
        return APACK_OK;
    }
}

int apack_zstd_dec_new(apack_zstd_dec **out, const apack_zstd_dict *dict, uint64_t max_window, uint64_t max_out) {
    apack_zstd_dec *z;
    if (!out) return APACK_ERR_ARG;
    if (!(*out = z = (apack_zstd_dec *)apk_malloc(sizeof *z))) return APACK_ERR_NOMEM;
    memset(z, 0, offsetof(apack_zstd_dec, f));
    z->f.dict = dict;
    z->max_window = apk_or_default(max_window, APACK_MAX_WINDOW_DEFAULT);
    z->max_out = apk_or_default(max_out, APACK_MAX_OUT_DEFAULT);
    return APACK_OK;
}

void apk_zstd_dec_reset(apack_zstd_dec *z, uint64_t max_out) {
    z->max_out = apk_or_default(max_out, APACK_MAX_OUT_DEFAULT);
    z->total = z->skip = 0;
    z->have = z->base = z->op = z->rd = 0;
    z->st = D_HEAD;
    z->frames = z->err = 0;
}

void apack_zstd_dec_free(apack_zstd_dec *z) {
    if (!z) return;
    apk_free(z->win);
    apk_free(z);
}

int apack_zstd_dec_run(apack_zstd_dec *z, const void *in, size_t in_n, size_t *in_used, void *out, size_t out_cap, size_t *out_n, int finish) {
    static const uint8_t none[1] = {0};
    uint8_t *o = (uint8_t *)out;
    size_t left = out_cap;
    int rc = APACK_OK;
    if (!z || !in_used || !out_n || (!in && in_n) || (!out && out_cap)) return APACK_ERR_ARG;
    *in_used = *out_n = 0;
    if (z->err) return z->err;
    z->in = in ? (const uint8_t *)in : none;
    z->in_end = z->in + in_n;
    for (;;) {
        size_t k = z->op - z->rd;
        if (k > left) k = left;
        if (k) {
            memcpy(o, z->win + z->rd, k);
            o += k, left -= k, z->rd += k;
        }
        if (z->rd != z->op) break;
        if (rc) {
            if (rc == NEED_IN) {
                rc = APACK_OK;
                if (finish) rc = z->st == D_HEAD && !z->have && z->frames ? APACK_END : APACK_ERR_CORRUPT;
            }
            break;
        }
        rc = dec_step(z);
    }
    if (rc == NEED_IN) rc = APACK_OK; /* output is still waiting */
    if (rc < 0) z->err = rc;
    *in_used = in_n - (size_t)(z->in_end - z->in);
    *out_n = out_cap - left;
    return rc;
}

/* ------------------------------------------------------------------ encoding: bits, FSE, Huffman */

typedef struct wbits { /* bits from the bottom up; past lim nothing is written and over is set */
    uint8_t *p, *lim;
    uint64_t b;
    unsigned n;
    int over;
} wbits;

APK_INLINE void wb_put(wbits *w, uint32_t v, unsigned n) { /* n <= 32, no bits above them */
    w->b |= (uint64_t)v << w->n;
    w->n += n;
    if (w->n >= 32) {
        if (w->lim - w->p >= 4) {
            apk_put32(w->p, (uint32_t)w->b);
            w->p += 4;
        } else {
            w->over = 1;
        }
        w->b >>= 32;
        w->n -= 32;
    }
}
static void wb_flush(wbits *w) { /* to a whole byte */
    for (; w->n > 0; w->b >>= 8, w->n = w->n > 8 ? w->n - 8 : 0) {
        if (w->p < w->lim) *w->p++ = (uint8_t)w->b;
        else w->over = 1;
    }
    w->b = 0;
}
static void wb_open(wbits *w, uint8_t *p, uint8_t *lim) {
    memset(w, 0, sizeof *w);
    w->p = p;
    w->lim = lim;
}

/* log2(v) in 1/256 bits, the fraction by a straight line; v != 0 */
APK_INLINE unsigned log2_256(uint32_t v) {
    const unsigned h = apk_high(v);
    return h * 256 + (unsigned)(((uint64_t)v << 8 >> h) - 256);
}

static unsigned best_log(unsigned total, unsigned nsym, unsigned max) {
    unsigned a = apk_high(total - 1 ? total - 1 : 1), b = apk_high(nsym) + 2, c = apk_high(total) + 1;
    a = a > 2 ? a - 2 : 0;
    if (b > c) b = c;
    if (a < b) a = b;
    return a < 5 ? 5 : a > max ? max : a;
}

/* probabilities with sum 1 << log: every used symbol gets a cell, the rest goes where it saves most */
static void normalize(const uint32_t *freq, unsigned nsym, uint32_t total, unsigned log, int16_t *norm) {
    int left = 1 << log;
    unsigned s;
    for (s = 0; s < nsym; s++) {
        const uint32_t p = (uint32_t)(((uint64_t)freq[s] << log) / total);
        norm[s] = (int16_t)(!freq[s] ? 0 : p ? (int)p : -1);
        left -= !freq[s] ? 0 : p ? (int)p : 1;
    }
    while (left) {
        unsigned best = nsym;
        for (s = 0; s < nsym; s++) {
            uint64_t a, b;
            if (!freq[s] || (left < 0 && norm[s] < 2)) continue;
            if (best == nsym) {
                best = s;
                continue;
            }
            /* the most frequent per cell gains most from one more, the least frequent loses least */
            a = (uint64_t)freq[s] * (unsigned)(norm[best] < 0 ? 1 : norm[best]);
            b = (uint64_t)freq[best] * (unsigned)(norm[s] < 0 ? 1 : norm[s]);
            if (left > 0 ? a > b : a < b) best = s;
        }
        if (left > 0) norm[best] = (int16_t)(norm[best] < 0 ? 2 : norm[best] + 1), left--;
        else norm[best]--, left++;
    }
}

static void write_norm(wbits *w, const int16_t *norm, unsigned log) {
    int left = 1 << log;
    unsigned s = 0;
    wb_put(w, log - 5, 4);
    while (left > 0) {
        const unsigned bits = apk_high((uint32_t)left + 1) + 1, half = 1u << (bits - 1), cut = (1u << bits) - 1 - ((unsigned)left + 1);
        const int p = norm[s++];
        const unsigned v = (unsigned)(p + 1);
        if (v < cut) wb_put(w, v, bits - 1);
        else wb_put(w, v < half ? v : v + cut, bits);
        left -= p < 0 ? 1 : p;
        if (!p) {
            unsigned run = 0;
            while (!norm[s]) run++, s++; /* a used symbol follows: left > 0 */
            for (; run >= 3; run -= 3) wb_put(w, 3, 2);
            wb_put(w, run, 2);
        }
    }
    wb_flush(w);
}

typedef struct fse_enc {
    uint16_t next[512];
    struct {
        uint32_t nb;  /* (state + nb) >> 16: the bits to write */
        int32_t find; /* next[(state >> bits) + find]: the new state */
    } sym[53];
    unsigned log;
} fse_enc;

static void build_fse(fse_enc *e, const int16_t *norm, unsigned nsym, unsigned log) {
    uint8_t cells[512];
    uint16_t at[54];
    unsigned s, i, sum = 0;
    spread(cells, norm, nsym, log);
    for (s = 0; s < nsym; s++) {
        const unsigned p = norm[s] < 0 ? 1u : (unsigned)norm[s];
        at[s] = (uint16_t)sum;
        if (p) {
            const unsigned bits = p == 1 ? log : log - apk_high(p - 1);
            e->sym[s].nb = (bits << 16) - (p << bits);
            e->sym[s].find = (int32_t)sum - (int32_t)p;
        }
        sum += p;
    }
    for (i = 0; i < 1u << log; i++) e->next[at[cells[i]]++] = (uint16_t)((1u << log) + i);
    e->log = log;
}
/* the state before any symbol, holding s */
static unsigned fse_first(const fse_enc *e, unsigned s) {
    const unsigned bits = (e->sym[s].nb + (1u << 15)) >> 16, v = (bits << 16) - e->sym[s].nb;
    return e->next[(int32_t)(v >> bits) + e->sym[s].find];
}
APK_INLINE unsigned fse_put(const fse_enc *e, wbits *w, unsigned state, unsigned s) {
    const unsigned bits = (state + e->sym[s].nb) >> 16;
    wb_put(w, state & ((1u << bits) - 1), bits);
    return e->next[(int32_t)(state >> bits) + e->sym[s].find];
}

/* a tree description for these code lengths: bytes written to p (at most 129), or 0 */
static size_t write_weights(const uint8_t *len, unsigned last, unsigned log, uint8_t *p) {
    uint8_t w[256];
    uint32_t freq[13];
    int16_t norm[13];
    unsigned i, top = 0, most = 0;
    size_t n = 0;
    memset(freq, 0, sizeof freq);
    for (i = 0; i < last; i++) {
        w[i] = (uint8_t)(len[i] ? log + 1 - len[i] : 0);
        freq[w[i]]++;
        if (w[i] > top) top = w[i];
    }
    for (i = 0; i <= top; i++)
        if (freq[i] > most) most = freq[i];
    if (last > 2 && most < last && most > 1) { /* FSE with two states, from the last weight back */
        const unsigned tl = best_log(last, top + 1, 6);
        fse_enc e;
        wbits b;
        unsigned s1, s2;
        normalize(freq, top + 1, last, tl, norm);
        wb_open(&b, p + 1, p + 128);
        write_norm(&b, norm, tl);
        build_fse(&e, norm, top + 1, tl);
        i = last;
        if (i & 1) {
            s1 = fse_first(&e, w[--i]);
            s2 = fse_first(&e, w[--i]);
            s1 = fse_put(&e, &b, s1, w[--i]);
        } else {
            s2 = fse_first(&e, w[--i]);
            s1 = fse_first(&e, w[--i]);
        }
        while (i > 0) {
            s2 = fse_put(&e, &b, s2, w[--i]);
            s1 = fse_put(&e, &b, s1, w[--i]);
        }
        wb_put(&b, s2 & ((1u << tl) - 1), tl);
        wb_put(&b, s1 & ((1u << tl) - 1), tl);
        wb_put(&b, 1, 1);
        wb_flush(&b);
        n = (size_t)(b.p - p);
        if (b.over || n > 128) n = 0;
        else p[0] = (uint8_t)(n - 1);
    }
    if (last <= 128 && (!n || 1 + (last + 1) / 2 < n)) { /* 4 bits each */
        p[0] = (uint8_t)(127 + last);
        n = 1 + (last + 1) / 2;
        memset(p + 1, 0, n - 1);
        for (i = 0; i < last; i++) p[1 + i / 2] = (uint8_t)(p[1 + i / 2] | w[i] << (i & 1 ? 0 : 4));
    }
    return n;
}

static unsigned max_len(const uint8_t *len) {
    unsigned i, m = 0;
    for (i = 0; i < 256; i++)
        if (len[i] > m) m = len[i];
    return m;
}

static void huf_codes(const uint8_t *len, unsigned log, uint16_t *code) {
    unsigned k, s, at = 0;
    for (k = 1; k <= log; k++)
        for (s = 0; s < 256; s++)
            if (len[s] && log + 1 - len[s] == k) {
                code[s] = (uint16_t)(at >> (k - 1));
                at += 1u << (k - 1);
            }
}

/* one stream: the last symbol first, then the end mark */
static void huf_put(wbits *w, const uint8_t *len, const uint16_t *code, const uint8_t *s, size_t n) {
    while (n--) wb_put(w, code[s[n]], len[s[n]]);
    wb_put(w, 1, 1);
    wb_flush(w);
}

/* ------------------------------------------------------------------ encoding: matches */

typedef struct seq {
    uint32_t ll, ml, off; /* literals, match length, offset value (1 to 3: a repeated one) */
} seq;

typedef struct zparams {
    uint8_t wlog, hlog, clog, chain, lazy, bytes; /* clog 0: no chains; bytes: hashed (8: with a long hash) */
    uint16_t nice;
} zparams;
static const zparams PARAMS[10] = {{17, 0, 0, 0, 0, 0, 0},      {19, 15, 0, 0, 0, 6, 0},    {20, 16, 0, 0, 0, 5, 0},    {21, 17, 0, 0, 0, 8, 0},
                                   {21, 17, 18, 5, 1, 4, 32},   {21, 18, 19, 8, 1, 4, 64},  {21, 18, 20, 14, 1, 4, 96}, {21, 19, 21, 12, 2, 4, 128},
                                   {22, 19, 21, 20, 2, 4, 160}, {22, 20, 22, 40, 2, 4, 224}};

enum { MIN_MATCH = 4, SEQ_MAX = BLOCK_MAX / MIN_MATCH + 1, ZPEND = BLOCK_MAX + 256 };
enum { E_START, E_DATA, E_DONE };

struct apack_zstd_enc {
    zparams pr;
    int level, checksum, st, err, single;
    uint64_t fcs, total;
    const apack_zstd_dict *dict;
    uint8_t *buf;              /* history and what is to do: from index 1 on, 0 means "none" */
    size_t cap, pos, end;      /* encoded up to pos, filled up to end */
    uint64_t window, made;     /* made: input bytes encoded */
    uint32_t *hash, *hash2, *chain;
    size_t upto;               /* chains: positions below are inserted */
    uint32_t rep[3];
    seq *seqs;
    uint8_t *lits;
    size_t nseq, nlit;
    uint8_t *pend;
    size_t pn, pt;
    apack_xxh64_state xxh;
    entropy cur, nxt;
    uint8_t llc[64], mlc[128];
    fse_enc fse;
    fse_enc fse3[3];
};

APK_INLINE uint32_t hash_at(const uint8_t *p, unsigned bytes, unsigned log) {
    if (bytes == 4) return apk_le32(p) * 0x9E3779B1u >> (32 - log);
    return (uint32_t)((apk_le64(p) << (64 - 8 * bytes)) * 0x9E3779B185EBCA87ull >> (64 - log));
}

/* the offset value for distance off after ll literals, and the new repeated offsets */
APK_INLINE uint32_t off_value(uint32_t r[3], uint32_t off, uint32_t ll) {
    uint32_t v;
    if (ll) {
        if (off == r[0]) return 1;
        if (off == r[1]) {
            r[1] = r[0], r[0] = off;
            return 2;
        }
        v = off == r[2] ? 3 : off + 3;
    } else {
        if (off == r[1]) {
            r[1] = r[0], r[0] = off;
            return 1;
        }
        v = off == r[2] ? 2 : off == r[0] - 1 ? 3 : off + 3;
    }
    r[2] = r[1], r[1] = r[0], r[0] = off;
    return v;
}

APK_INLINE void emit(apack_zstd_enc *z, size_t from, size_t ll, size_t off, size_t ml) {
    seq *const s = &z->seqs[z->nseq++];
    if (ll) memcpy(z->lits + z->nlit, z->buf + from, ll);
    z->nlit += ll;
    s->ll = (uint32_t)ll;
    s->ml = (uint32_t)ml;
    s->off = off_value(z->rep, (uint32_t)off, (uint32_t)ll);
}

/* match length at index i against i - off, 0 when below 4 or out of reach */
APK_INLINE size_t match_at(const uint8_t *b, size_t i, size_t off, size_t low, size_t end) {
    if (off > i - low || apk_le32(b + i) != apk_le32(b + i - off)) return 0;
    return 4 + apk_common(b + i + 4, b + i + 4 - off, b + end);
}

/* hash tables only (levels 1 to 3): sequences for [ip, end), the start of the literals left over */
static size_t find_fast(apack_zstd_enc *z, size_t ip, size_t end, size_t low) {
    const uint8_t *const b = z->buf;
    const int two = z->pr.bytes == 8;
    const unsigned bytes = two ? 5 : z->pr.bytes, hl = z->pr.hlog, sl = two ? hl - 1u : hl;
    size_t anchor = ip;
    if (end - ip < 16) return anchor;
    {
        const size_t stop = end - 9; /* 8 bytes at ip + 1 */
        while (ip <= stop) {
            const uint32_t h = hash_at(b + ip, bytes, sl);
            size_t c = z->hash[h], ml, off, from = ip;
            uint32_t h2 = 0;
            size_t c2 = 0;
            z->hash[h] = (uint32_t)ip;
            if (two) {
                h2 = hash_at(b + ip, 8, hl);
                c2 = z->hash2[h2];
                z->hash2[h2] = (uint32_t)ip;
            }
            if ((ml = match_at(b, ip + 1, z->rep[0], low, end)) != 0) {
                from = ip + 1;
                off = z->rep[0];
            } else {
                if (c2 >= low && apk_le64(b + c2) == apk_le64(b + ip)) {
                    c = c2;
                } else if (c < low || apk_le32(b + c) != apk_le32(b + ip)) {
                    ip += 1 + ((ip - anchor) >> (two ? 8 : 7));
                    continue;
                } else if (two) { /* a short match: a long one may start at the next byte */
                    const uint32_t h3 = hash_at(b + ip + 1, 8, hl);
                    const size_t c3 = z->hash2[h3];
                    z->hash2[h3] = (uint32_t)(ip + 1);
                    if (c3 >= low && apk_le64(b + c3) == apk_le64(b + ip + 1)) c = c3, from = ip + 1;
                }
                off = from - c;
                ml = 4 + apk_common(b + from + 4, b + c + 4, b + end);
                while (from > anchor && c > low && b[from - 1] == b[c - 1]) from--, c--, ml++;
            }
            emit(z, anchor, from - anchor, off, ml);
            anchor = from + ml;
            if (anchor <= stop) {
                const size_t k = ip + 2, e = anchor - 2;
                z->hash[hash_at(b + k, bytes, sl)] = (uint32_t)k;
                z->hash[hash_at(b + e, bytes, sl)] = (uint32_t)e;
                if (two) {
                    z->hash2[hash_at(b + k, 8, hl)] = (uint32_t)k;
                    z->hash2[hash_at(b + e, 8, hl)] = (uint32_t)e;
                }
                while (anchor <= stop && (ml = match_at(b, anchor, z->rep[1], low, end)) != 0) {
                    const size_t r = z->rep[1];
                    z->hash[hash_at(b + anchor, bytes, sl)] = (uint32_t)anchor;
                    emit(z, anchor, 0, r, ml);
                    anchor += ml;
                }
            }
            ip = anchor;
        }
    }
    return anchor;
}

/* the best match at ip in its hash chain, ip and everything before it inserted */
static size_t search(apack_zstd_enc *z, size_t ip, size_t end, size_t low, size_t best, size_t *off) {
    const uint8_t *const b = z->buf;
    const unsigned hl = z->pr.hlog;
    const size_t mask = ((size_t)1 << z->pr.clog) - 1;
    const size_t reach = ip > mask && ip - mask > low ? ip - mask : low; /* older links are overwritten */
    unsigned left = z->pr.chain;
    size_t c, i = z->upto;
    if (ip - i > 512) { /* a long match was skipped: its middle is not worth inserting */
        size_t k;
        for (k = 0; k < 128; k++, i++) {
            const uint32_t h = hash_at(b + i, 4, hl);
            z->chain[i & mask] = z->hash[h];
            z->hash[h] = (uint32_t)i;
        }
        i = ip - 128;
    }
    for (; i < ip; i++) {
        const uint32_t h = hash_at(b + i, 4, hl);
        z->chain[i & mask] = z->hash[h];
        z->hash[h] = (uint32_t)i;
    }
    {
        const uint32_t h = hash_at(b + ip, 4, hl);
        c = z->hash[h];
        z->chain[ip & mask] = (uint32_t)c;
        z->hash[h] = (uint32_t)ip;
        z->upto = ip + 1;
    }
    for (; c >= reach && left; left--, c = z->chain[c & mask]) {
        size_t n;
        if (b[c + best] != b[ip + best] || apk_le32(b + c) != apk_le32(b + ip)) continue;
        n = 4 + apk_common(b + ip + 4, b + c + 4, b + end);
        if (n > best) {
            best = n;
            *off = ip - c;
            if (n >= z->pr.nice || ip + n >= end) break;
        }
    }
    return best;
}

/* hash chains (levels 4 to 9), looking pr.lazy bytes further for something better */
static size_t find_lazy(apack_zstd_enc *z, size_t ip, size_t end, size_t low) {
    const uint8_t *const b = z->buf;
    size_t anchor = ip;
    if (end - ip < 16) return anchor;
    {
        const size_t stop = end - 9;
        while (ip <= stop) {
            size_t ml = match_at(b, ip + 1, z->rep[0], low, end), off = z->rep[0], from = ip + 1, o2 = 0, m2;
            unsigned ahead;
            m2 = search(z, ip, end, low, ml > 3 ? ml : 3, &o2);
            if (o2) ml = m2, off = o2, from = ip;
            if (ml < MIN_MATCH) {
                ip += 1 + ((ip - anchor) >> 8);
                continue;
            }
            for (ahead = 1; ahead <= z->pr.lazy && ip + ahead <= stop && ml < z->pr.nice; ahead++) {
                const size_t at = ip + ahead;
                /* what a match saves, in quarters of a literal, against the bits of its offset */
                const int have = (int)ml * 4 - (off == z->rep[0] ? 1 : (int)apk_high((uint32_t)off + 3)) + (ahead == 1 ? 4 : 7);
                m2 = match_at(b, at, z->rep[0], low, end);
                if (at > from && m2 && (int)m2 * 4 - 1 > have) ml = m2, off = z->rep[0], from = at;
                o2 = 0;
                m2 = search(z, at, end, low, 3, &o2);
                if (o2 && (int)m2 * 4 - (int)apk_high((uint32_t)o2 + 3) > have && (from != at || m2 > ml)) {
                    ml = m2, off = o2, from = at;
                    ip = at; /* start over from the better one */
                    ahead = 0;
                }
            }
            if (off != z->rep[0]) {
                while (from > anchor && from - off > low && b[from - 1] == b[from - off - 1]) from--, ml++;
            }
            emit(z, anchor, from - anchor, off, ml);
            anchor = from + ml;
            while (anchor <= stop && (ml = match_at(b, anchor, z->rep[1], low, end)) != 0) {
                emit(z, anchor, 0, z->rep[1], ml);
                anchor += ml;
            }
            ip = anchor;
        }
    }
    return anchor;
}

/* ------------------------------------------------------------------ encoding: a block */

/* the literals section at p, before lim: its size, or 0 when it does not fit */
static size_t put_literals(apack_zstd_enc *z, uint8_t *p, uint8_t *lim) {
    const uint8_t *const s = z->lits;
    const size_t n = z->nlit;
    const unsigned streams = n < 256 ? 1 : 4;
    uint32_t freq[256];
    uint8_t len[256], tree[132];
    uint16_t code[256];
    const uint8_t *use = NULL;
    uint64_t cost_new = 0, cost_old = 0;
    size_t i, nt = 0, best = n, seg = (n + 3) / 4, hs;
    unsigned last = 0, log;
    memset(freq, 0, sizeof freq);
    for (i = 0; i < n; i++) freq[s[i]]++;
    for (i = 0; i < 256; i++)
        if (freq[i]) last = (unsigned)i;
    if (n > 3 && freq[s[0]] == n) { /* one byte repeated */
        hs = n < 32 ? 1 : n < 4096 ? 2 : 3;
        if ((size_t)(lim - p) < hs + 1) return 0;
        if (hs == 1) p[0] = (uint8_t)(1 | n << 3);
        else if (hs == 2) apk_put16(p, 1 | 1 << 2 | (uint32_t)n << 4);
        else apk_put16(p, 1 | 3 << 2 | ((uint32_t)n << 4 & 0xffff)), p[2] = (uint8_t)(n >> 12);
        p[hs] = s[0];
        return hs + 1;
    }
    if (n >= 16) {
        const size_t extra = streams == 4 ? 10 : 1; /* the jump table and the end marks */
        apk_huff_lengths(freq, 256, HUF_LOG, len);
        for (i = 0; i < 256; i++) {
            cost_new += (uint64_t)freq[i] * len[i];
            cost_old += freq[i] && !z->cur.len[i] ? (uint64_t)1 << 40 : (uint64_t)freq[i] * z->cur.len[i];
        }
        if (cost_new / 8 + extra + n / 64 < best && (nt = write_weights(len, last, max_len(len), tree)) != 0 && cost_new / 8 + extra + nt < best) {
            best = (size_t)(cost_new / 8) + extra + nt;
            use = len;
        }
        if (z->cur.huf && cost_old / 8 + extra <= best && cost_old / 8 + extra + n / 64 < n) {
            use = z->cur.len;
            nt = 0;
        }
    }
    if (use) {
        const unsigned sf = streams == 1 ? 0 : n < 1024 ? 1 : n < 16384 ? 2 : 3;
        uint8_t *q, *jump = NULL;
        wbits w;
        uint64_t v;
        size_t comp;
        log = max_len(use);
        hs = sf < 2 ? 3 : sf + 2;
        if ((size_t)(lim - p) < hs + nt + 6) return 0;
        q = p + hs;
        if (nt) memcpy(q, tree, nt);
        q += nt;
        huf_codes(use, log, code);
        if (streams == 4) jump = q, q += 6;
        wb_open(&w, q, lim);
        for (i = 0; i < streams; i++) {
            const size_t from = i * seg, k = streams == 1 ? n : i < 3 ? seg : n - 3 * seg;
            uint8_t *const at = w.p;
            huf_put(&w, use, code, s + from, k);
            if (i < 3 && jump) apk_put16(jump + 2 * i, (uint32_t)(w.p - at));
        }
        comp = (size_t)(w.p - (p + hs));
        if (w.over) return 0;
        if (comp + hs < n + 3 && (sf != 1 || comp < 1024) && (sf != 2 || comp < 16384)) {
            v = (nt ? 2u : 3u) | sf << 2 | (uint64_t)n << 4 | (uint64_t)comp << (sf < 2 ? 14 : sf == 2 ? 18 : 22);
            for (i = 0; i < hs; i++) p[i] = (uint8_t)(v >> (8 * i));
            if (nt) memcpy(z->nxt.len, len, 256);
            z->nxt.huf = 1;
            return hs + comp;
        }
    }
    hs = n < 32 ? 1 : n < 4096 ? 2 : 3;
    if ((size_t)(lim - p) < hs + n) return 0;
    if (hs == 1) p[0] = (uint8_t)(n << 3);
    else if (hs == 2) apk_put16(p, 1 << 2 | (uint32_t)n << 4);
    else apk_put16(p, 3 << 2 | ((uint32_t)n << 4 & 0xffff)), p[2] = (uint8_t)(n >> 12);
    if (n) memcpy(p + hs, s, n);
    return hs + n;
}

/* bits (times 256) for these symbols with these probabilities; huge when one has none */
static uint64_t cost_of(const uint32_t *freq, unsigned nsym, const int16_t *norm, unsigned have, unsigned log) {
    uint64_t c = 0;
    unsigned s;
    for (s = 0; s < nsym; s++) {
        if (!freq[s]) continue;
        if (s >= have || !norm[s]) return (uint64_t)1 << 60;
        c += (uint64_t)freq[s] * (log * 256 - log2_256(norm[s] < 0 ? 1u : (unsigned)norm[s]));
    }
    return c;
}

/* pick the cheapest table for a field, write its description, build the encoder: the mode */
static unsigned pick_table(apack_zstd_enc *z, int kind, const uint32_t *freq, uint32_t total, wbits *w) {
    const unsigned nsym = NSYM[kind];
    int16_t norm[53];
    uint8_t desc[128];
    wbits d;
    uint64_t pre, rep, fresh;
    unsigned s, top = 0, kinds = 0, log;
    for (s = 0; s < nsym; s++)
        if (freq[s]) top = s, kinds++;
    pre = cost_of(freq, nsym, DEFNORM[kind], DEFSYM[kind], DEFLOG[kind]);
    rep = z->cur.fse[kind] ? cost_of(freq, nsym, z->cur.norm[kind], nsym, z->cur.log[kind]) : (uint64_t)1 << 60;
    if (kinds == 1 && pre > 8 * 256 && rep > 8 * 256) { /* one symbol: a byte names it, no bits after that */
        if (w->p < w->lim) *w->p++ = (uint8_t)top;
        else w->over = 1;
        z->fse3[kind].log = 0;
        z->nxt.fse[kind] = 0;
        return 1;
    }
    fresh = (uint64_t)1 << 61;
    log = 0;
    if (kinds > 1 && total > 4) {
        memset(norm, 0, sizeof norm);
        log = best_log(total, top + 1, MAXLOG[kind]);
        normalize(freq, top + 1, total, log, norm);
        wb_open(&d, desc, desc + sizeof desc);
        write_norm(&d, norm, log);
        fresh = cost_of(freq, nsym, norm, nsym, log) + (uint64_t)(d.p - desc) * 8 * 256;
        if (d.over) fresh = (uint64_t)1 << 61;
    }
    if (rep <= pre && rep <= fresh) {
        build_fse(&z->fse3[kind], z->cur.norm[kind], nsym, z->cur.log[kind]);
        return 3;
    }
    if (pre <= fresh) {
        build_fse(&z->fse3[kind], DEFNORM[kind], DEFSYM[kind], DEFLOG[kind]);
        z->nxt.fse[kind] = 0;
        return 0;
    }
    if (w->lim - w->p < d.p - desc) {
        w->over = 1;
        return 0;
    }
    memcpy(w->p, desc, (size_t)(d.p - desc));
    w->p += d.p - desc;
    build_fse(&z->fse3[kind], norm, top + 1, log);
    memcpy(z->nxt.norm[kind], norm, sizeof norm);
    z->nxt.log[kind] = (uint8_t)log;
    z->nxt.fse[kind] = 1;
    return 2;
}

APK_INLINE unsigned ll_code(const apack_zstd_enc *z, uint32_t v) { return v < 64 ? z->llc[v] : apk_high(v) + 19; }
APK_INLINE unsigned ml_code(const apack_zstd_enc *z, uint32_t v) { return v < 128 ? z->mlc[v] : apk_high(v) + 36; } /* v: length - 3 */

static size_t put_sequences(apack_zstd_enc *z, uint8_t *p, uint8_t *lim) {
    const size_t n = z->nseq;
    uint32_t freq[3][53];
    unsigned st[3] = {0, 0, 0}, mode[3];
    wbits w;
    size_t i;
    uint8_t *modes;
    if (lim - p < 8) return 0;
    wb_open(&w, p, lim);
    if (n < 128) {
        *w.p++ = (uint8_t)n;
    } else if (n < 0x7f00) {
        *w.p++ = (uint8_t)(128 + (n >> 8));
        *w.p++ = (uint8_t)n;
    } else {
        *w.p++ = 255;
        apk_put16(w.p, (uint32_t)n - 0x7f00);
        w.p += 2;
    }
    if (!n) return 1;
    memset(freq, 0, sizeof freq);
    for (i = 0; i < n; i++) {
        freq[K_LL][ll_code(z, z->seqs[i].ll)]++;
        freq[K_OF][apk_high(z->seqs[i].off)]++;
        freq[K_ML][ml_code(z, z->seqs[i].ml - 3)]++;
    }
    modes = w.p++;
    for (i = 0; i < 3; i++) mode[i] = pick_table(z, (int)i, freq[i], (uint32_t)n, &w);
    *modes = (uint8_t)(mode[0] << 6 | mode[1] << 4 | mode[2] << 2);
    for (i = n; i-- > 0;) { /* backwards: the decoder reads this from the end */
        const seq *const s = &z->seqs[i];
        const uint32_t m = s->ml - 3;
        const unsigned cl = ll_code(z, s->ll), co = apk_high(s->off), cm = ml_code(z, m);
        if (i == n - 1) {
            if (mode[K_LL] != 1) st[K_LL] = fse_first(&z->fse3[K_LL], cl);
            if (mode[K_OF] != 1) st[K_OF] = fse_first(&z->fse3[K_OF], co);
            if (mode[K_ML] != 1) st[K_ML] = fse_first(&z->fse3[K_ML], cm);
        } else {
            if (mode[K_OF] != 1) st[K_OF] = fse_put(&z->fse3[K_OF], &w, st[K_OF], co);
            if (mode[K_ML] != 1) st[K_ML] = fse_put(&z->fse3[K_ML], &w, st[K_ML], cm);
            if (mode[K_LL] != 1) st[K_LL] = fse_put(&z->fse3[K_LL], &w, st[K_LL], cl);
        }
        if (cl >= 16) wb_put(&w, s->ll - LL_BASE[cl - 16], LL_BITS[cl - 16]);
        if (cm >= 32) wb_put(&w, s->ml - ML_BASE[cm - 32], ML_BITS[cm - 32]);
        if (co) wb_put(&w, s->off - (1u << co), co);
        if (w.over) return 0;
    }
    if (mode[K_ML] != 1) wb_put(&w, st[K_ML] & ((1u << z->fse3[K_ML].log) - 1), z->fse3[K_ML].log);
    if (mode[K_OF] != 1) wb_put(&w, st[K_OF] & ((1u << z->fse3[K_OF].log) - 1), z->fse3[K_OF].log);
    if (mode[K_LL] != 1) wb_put(&w, st[K_LL] & ((1u << z->fse3[K_LL].log) - 1), z->fse3[K_LL].log);
    wb_put(&w, 1, 1);
    wb_flush(&w);
    return w.over ? 0 : (size_t)(w.p - p);
}

/* n bytes from pos on as one block, appended to pend */
static void put_block(apack_zstd_enc *z, size_t n, int last) {
    uint8_t *const h = z->pend + z->pn, *const s = z->buf + z->pos;
    uint32_t type = 0, size = (uint32_t)n;
    size_t made = n;
    if (n > 3 && !memcmp(s, s + 1, n - 1)) {
        type = 1;
        h[3] = s[0];
        made = 1;
        if (z->level > 3) z->upto = z->pos + n > 16 ? z->pos + n - 16 : z->pos; /* nothing to find in there */
        if (z->upto < z->pos) z->upto = z->pos;
    } else if (z->level && n >= 16) {
        const size_t end = z->pos + n;
        const uint64_t after = z->made + n;
        /* the window as of the block's end; the dictionary counts while nothing has left it */
        const size_t low = after > z->window ? end - (size_t)z->window : 1;
        uint32_t rep[3];
        size_t rest, k, k2;
        memcpy(rep, z->rep, sizeof rep);
        z->nseq = z->nlit = 0;
        rest = z->pr.clog ? find_lazy(z, z->pos, end, low) : find_fast(z, z->pos, end, low);
        memcpy(z->lits + z->nlit, z->buf + rest, end - rest);
        z->nlit += end - rest;
        z->nxt = z->cur;
        k = put_literals(z, h + 3, h + 3 + n);
        k2 = k ? put_sequences(z, h + 3 + k, h + 3 + n) : 0;
        if (k2 && k + k2 < n) {
            type = 2;
            size = (uint32_t)(k + k2);
            made = size;
            z->cur = z->nxt;
        } else {
            memcpy(z->rep, rep, sizeof rep); /* a stored block changes nothing for the decoder */
        }
    }
    if (!type && n) memcpy(h + 3, s, n);
    h[0] = (uint8_t)((uint32_t)last | type << 1 | size << 3);
    h[1] = (uint8_t)(size >> 5);
    h[2] = (uint8_t)(size >> 13);
    z->pn += 3 + made;
    z->pos += n;
    z->made += n;
}

/* ------------------------------------------------------------------ encoding: the stream */

static unsigned ceil_log2(uint64_t v) {
    unsigned k = 0;
    while (k < 63 && ((uint64_t)1 << k) < v) k++;
    return k;
}

int apack_zstd_enc_new(apack_zstd_enc **out, int level, int checksum, uint64_t content_size, const apack_zstd_dict *dict) {
    apack_zstd_enc *z;
    size_t dn, tables = 0, h2 = 0;
    unsigned i, k, fit;
    uint64_t cap;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (level < 0 || level > 9) return APACK_ERR_ARG;
    if (!(z = (apack_zstd_enc *)apk_calloc(sizeof *z))) return APACK_ERR_NOMEM;
    z->level = level;
    z->checksum = checksum != 0;
    z->fcs = content_size;
    z->dict = dict;
    z->pr = PARAMS[level];
    dn = dict && level ? dict->n : 0;
    if (dn > (size_t)1 << z->pr.wlog) dn = (size_t)1 << z->pr.wlog; /* its end is what counts */
    z->window = (uint64_t)1 << z->pr.wlog;
    cap = 2 * z->window + 2 * BLOCK_MAX;
    if (content_size != APACK_NO_LIMIT && content_size <= z->window) {
        z->single = 1;
        z->window = content_size;
        cap = content_size;
        /* tables no larger than the data asks for */
        fit = ceil_log2(content_size + dn);
        if (fit < 8) fit = 8;
        if (z->pr.hlog > fit + 1) z->pr.hlog = (uint8_t)(fit + 1);
        if (z->pr.clog > fit) z->pr.clog = (uint8_t)fit;
    }
    cap += 1 + dn;
    z->cap = (size_t)cap;
    if (level) {
        if (z->pr.bytes == 8) h2 = (size_t)1 << z->pr.hlog;
        tables = ((size_t)1 << z->pr.hlog) + h2;
        z->hash = (uint32_t *)apk_calloc(sizeof *z->hash * tables);
        z->hash2 = z->hash && h2 ? z->hash + ((size_t)1 << z->pr.hlog) : NULL;
        if (z->pr.clog) z->chain = (uint32_t *)apk_calloc(sizeof *z->chain << z->pr.clog);
        z->seqs = (seq *)apk_malloc(sizeof *z->seqs * SEQ_MAX);
        z->lits = (uint8_t *)apk_malloc(BLOCK_MAX + SLACK);
    }
    z->buf = (uint8_t *)apk_malloc(z->cap + 8);
    z->pend = (uint8_t *)apk_malloc(ZPEND);
    if (!z->buf || !z->pend || (level && (!z->hash || !z->seqs || !z->lits || (z->pr.clog && !z->chain)))) {
        apack_zstd_enc_free(z);
        return APACK_ERR_NOMEM;
    }
    for (i = k = 0; i < 64; i++) {
        while (k < 35 && i >= (k + 1 < 16 ? k + 1 : LL_BASE[k + 1 - 16])) k++;
        z->llc[i] = (uint8_t)k;
    }
    for (i = k = 0; i < 128; i++) {
        while (k < 52 && i + 3 >= (k + 1 < 32 ? k + 4 : ML_BASE[k + 1 - 32])) k++;
        z->mlc[i] = (uint8_t)k;
    }
    z->buf[0] = 0;
    z->pos = z->end = z->upto = 1;
    z->rep[0] = 1, z->rep[1] = 4, z->rep[2] = 8;
    if (dn) {
        memcpy(z->buf + 1, dict->content + dict->n - dn, dn);
        z->pos = z->end = 1 + dn;
        if (z->pr.clog) {
            size_t p;
            const size_t mask = ((size_t)1 << z->pr.clog) - 1;
            for (p = 1; p + 8 <= z->end; p++) {
                const uint32_t h = hash_at(z->buf + p, 4, z->pr.hlog);
                z->chain[p & mask] = z->hash[h];
                z->hash[h] = (uint32_t)p;
            }
            z->upto = p;
        } else {
            const int two = z->pr.bytes == 8;
            size_t p;
            for (p = 1; p + 8 <= z->end; p++) {
                z->hash[hash_at(z->buf + p, two ? 5 : z->pr.bytes, two ? z->pr.hlog - 1u : z->pr.hlog)] = (uint32_t)p;
                if (two) z->hash2[hash_at(z->buf + p, 8, z->pr.hlog)] = (uint32_t)p;
            }
        }
    }
    if (dict && level && dict->formatted) {
        z->cur = dict->e;
        memcpy(z->rep, dict->rep, sizeof z->rep);
    }
    apack_xxh64_init(&z->xxh, 0);
    *out = z;
    return APACK_OK;
}

void apack_zstd_enc_free(apack_zstd_enc *z) {
    if (!z) return;
    apk_free(z->buf);
    apk_free(z->hash);
    apk_free(z->chain);
    apk_free(z->seqs);
    apk_free(z->lits);
    apk_free(z->pend);
    apk_free(z);
}

static void frame_start(apack_zstd_enc *z) {
    uint8_t *p = z->pend;
    const uint32_t id = z->dict && z->level ? z->dict->id : 0;
    const unsigned did = !id ? 0 : id < 256 ? 1 : id < 65536 ? 2 : 3;
    unsigned f = 0;
    apk_put32(p, ZSTD_MAGIC);
    p += 5;
    if (z->fcs != APACK_NO_LIMIT) f = z->fcs < 256 ? 0 : z->fcs < 65536 + 256 ? 1 : z->fcs <= 0xffffffffu ? 2 : 3;
    z->pend[4] = (uint8_t)(f << 6 | (unsigned)z->single << 5 | (unsigned)z->checksum << 2 | did);
    if (!z->single) *p++ = (uint8_t)((z->pr.wlog - 10) << 3);
    if (did == 1) *p++ = (uint8_t)id;
    if (did == 2) apk_put16(p, id), p += 2;
    if (did == 3) apk_put32(p, id), p += 4;
    if (!f && z->single) *p++ = (uint8_t)z->fcs;
    if (f == 1) apk_put16(p, (uint32_t)z->fcs - 256), p += 2;
    if (f == 2) apk_put32(p, (uint32_t)z->fcs), p += 4;
    if (f == 3) apk_put64(p, z->fcs), p += 8;
    z->pn = (size_t)(p - z->pend);
}

/* the buffer is full: keep a window before pos */
static void enc_slide(apack_zstd_enc *z) {
    const size_t w = (size_t)z->window;
    /* a multiple of the chains' size: a link's place is its position modulo that */
    const size_t cut = z->pos > w + 1 ? (z->pos - w - 1) >> z->pr.clog << z->pr.clog : 0;
    size_t i, n;
    if (!cut) return;
    memmove(z->buf + 1, z->buf + 1 + cut, z->end - 1 - cut);
    z->pos -= cut;
    z->end -= cut;
    z->upto = z->upto > cut ? z->upto - cut : 1;
    if (!z->level) return;
    n = ((size_t)1 << z->pr.hlog) * (z->hash2 ? 2 : 1);
    for (i = 0; i < n; i++) z->hash[i] = z->hash[i] > cut ? z->hash[i] - (uint32_t)cut : 0;
    if (z->pr.clog) {
        n = (size_t)1 << z->pr.clog;
        for (i = 0; i < n; i++) z->chain[i] = z->chain[i] > cut ? z->chain[i] - (uint32_t)cut : 0;
    }
}

int apack_zstd_enc_run(apack_zstd_enc *z, const void *in, size_t in_n, size_t *in_used, void *out, size_t out_cap, size_t *out_n, int finish) {
    const uint8_t *p = (const uint8_t *)in;
    uint8_t *o = (uint8_t *)out;
    size_t left = in_n, room = out_cap;
    int rc = APACK_OK;
    if (!z || !in_used || !out_n || (!in && in_n) || (!out && out_cap)) return APACK_ERR_ARG;
    *in_used = *out_n = 0;
    if (z->err) return z->err;
    if (z->st == E_START) {
        frame_start(z);
        z->st = E_DATA;
    }
    for (;;) {
        size_t k = z->pn - z->pt;
        if (k > room) k = room;
        if (k) {
            memcpy(o, z->pend + z->pt, k);
            o += k, room -= k, z->pt += k;
        }
        if (z->pt != z->pn) break;
        z->pt = z->pn = 0;
        if (z->st == E_DONE) {
            rc = APACK_END;
            break;
        }
        if (z->end == z->cap && z->end - z->pos <= BLOCK_MAX && left) enc_slide(z);
        k = z->cap - z->end;
        if (k > left) k = left;
        if (z->fcs != APACK_NO_LIMIT && left > z->fcs - z->total) { /* more than was announced */
            rc = z->err = APACK_ERR_ARG;
            break;
        }
        if (k) {
            memcpy(z->buf + z->end, p, k);
            if (z->checksum) apack_xxh64_update(&z->xxh, p, k);
            z->end += k;
            z->total += k;
            p += k, left -= k;
        }
        if (z->end - z->pos > BLOCK_MAX) { /* one more byte is there: not the last block */
            put_block(z, BLOCK_MAX, 0);
        } else if (finish && !left) {
            if (z->fcs != APACK_NO_LIMIT && z->total != z->fcs) {
                rc = z->err = APACK_ERR_ARG;
                break;
            }
            put_block(z, z->end - z->pos, 1);
            if (z->checksum) {
                apk_put32(z->pend + z->pn, (uint32_t)apack_xxh64_final(&z->xxh));
                z->pn += 4;
            }
            z->st = E_DONE;
        } else if (!left) {
            break;
        }
    }
    *in_used = in_n - left;
    *out_n = out_cap - room;
    return rc;
}

int apack_zstd_compress(const void *src, size_t n, int level, int checksum, const apack_zstd_dict *dict, uint8_t **out, size_t *out_n) {
    apack_zstd_enc *z;
    apack_buf b;
    const uint8_t *p = (const uint8_t *)src;
    uint8_t *fit;
    int rc;
    if (!out || !out_n || (!src && n)) return APACK_ERR_ARG;
    *out = NULL;
    *out_n = 0;
    if ((rc = apack_zstd_enc_new(&z, level, checksum, n, dict)) != 0) return rc;
    memset(&b, 0, sizeof b);
    do {
        size_t used, got;
        if ((rc = apk_buf_room(&b, b.n ? b.n : 64 + (n > 65536 ? n / 4 : n))) != 0) break;
        rc = apack_zstd_enc_run(z, p, n, &used, b.p + b.n, b.cap - b.n, &got, 1);
        if (used) p += used;
        n -= used;
        b.n += got;
    } while (rc == APACK_OK);
    apack_zstd_enc_free(z);
    if (rc != APACK_END) {
        apk_free(b.p);
        return rc;
    }
    fit = (uint8_t *)apk_realloc(b.p, b.n);
    *out = fit ? fit : b.p;
    *out_n = b.n;
    return APACK_OK;
}
