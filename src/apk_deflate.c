/*
 * apk_deflate.c - Deflate (RFC 1951), zlib (RFC 1950) and gzip (RFC 1952) both ways, and the TIFF
 * and PNG predictors.
 *
 * One state machine decodes everything. It writes to a linear buffer that holds its own history:
 * the caller's (or a growing) buffer for the one-call functions, a sliding window for streams. A
 * symbol is taken only when all its bits are there, so any split of the input works; input bytes
 * are taken one by one near the end, so nothing behind the stream is ever swallowed.
 *
 * The encoder finds matches in hash chains (4-byte hashes, plus a table of 3-byte ones), greedily
 * at levels 1 to 3 and lazily from 4 on, and writes each block the cheapest of three ways: dynamic
 * codes, the fixed codes or stored. It works only when 258 bytes lie ahead or the input has ended:
 * the output does not depend on how the input was split.
 */
#include "apk_internal.h"

static const uint16_t LEN_BASE[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LEN_EXTRA[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t DIST_BASE[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,   33,   49,   65,    97,    129,
                                       193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const uint8_t CL_ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

APK_INLINE unsigned dist_extra(unsigned sym) { return sym < 4 ? 0 : (sym >> 1) - 1; }

/* ------------------------------------------------------------------ decoding: Huffman tables */

enum { LT_BITS = 11, DT_BITS = 9 };
/* a table entry: bits 0-3 the code's length, 4-6 its kind, 8-11 the number of extra bits, 16-31 the
 * literal or base value; 0: no code this short has these bits */
enum { E_LIT = 0x10, E_END = 0x20, E_BAD = 0x40 };

typedef struct canon { /* the canonical code, for lengths the table does not index */
    uint16_t cnt[16], sym[288];
} canon;

static uint32_t entry(int dist, unsigned sym) {
    if (dist) return sym < 30 ? (uint32_t)DIST_BASE[sym] << 16 | dist_extra(sym) << 8 : (uint32_t)E_BAD;
    if (sym < 256) return (uint32_t)sym << 16 | E_LIT;
    if (sym == 256) return E_END;
    return sym < 286 ? (uint32_t)LEN_BASE[sym - 257] << 16 | (uint32_t)LEN_EXTRA[sym - 257] << 8 : (uint32_t)E_BAD;
}

static unsigned reverse(unsigned v, unsigned n) {
    unsigned r = 0;
    for (; n; n--, v >>= 1) r = r << 1 | (v & 1);
    return r;
}

/* 0: a complete prefix code; 1: one code of one bit, or none at all, which blocks may have for their
 * distances (using what is missing is the error, as in zlib); -1: over-subscribed or incomplete */
static int build(canon *c, uint32_t *tab, unsigned bits, const uint8_t *lens, unsigned n, int dist) {
    unsigned off[17], i, len, code = 0, at = 0;
    int left = 1;
    memset(c->cnt, 0, sizeof c->cnt);
    for (i = 0; i < n; i++) c->cnt[lens[i]]++;
    c->cnt[0] = 0;
    off[1] = 0;
    for (len = 1; len < 16; len++) {
        left = left * 2 - c->cnt[len];
        if (left < 0) return -1;
        off[len + 1] = off[len] + c->cnt[len];
    }
    if (left && off[16] && !(off[16] == 1 && c->cnt[1])) return -1;
    for (i = 0; i < n; i++)
        if (lens[i]) c->sym[off[lens[i]]++] = (uint16_t)i;
    memset(tab, 0, sizeof *tab << bits);
    for (len = 1; len <= bits; len++, code <<= 1)
        for (i = c->cnt[len]; i > 0; i--, code++) {
            const uint32_t e = entry(dist, c->sym[at++]) | len;
            unsigned k = reverse(code, len);
            for (; k < 1u << bits; k += 1u << len) tab[k] = e;
        }
    return left != 0;
}

enum { MORE = 0 }; /* no entry is 0 */
/* the code at the bottom of bb, bit by bit; MORE when it needs more than have bits */
static APK_NOINLINE uint32_t slow_code(const canon *c, uint64_t bb, unsigned have, int dist) {
    int code = 0, first = 0, index = 0;
    unsigned len;
    for (len = 1; len < 16; len++) {
        if (len > have) return MORE;
        code |= (int)(bb & 1);
        bb >>= 1;
        if (code - c->cnt[len] < first) return entry(dist, c->sym[index + code - first]) | len;
        index += c->cnt[len];
        first = (first + c->cnt[len]) << 1;
        code <<= 1;
    }
    return E_BAD | 15;
}

/* ------------------------------------------------------------------ decoding: the state machine */

enum { S_BLOCK, S_STORED, S_COPY, S_DYN, S_CL, S_LENS, S_SYM, S_LEXT, S_DIST, S_DEXT, S_MATCH, S_END };
enum { NEED_IN = 2, NEED_OUT = 3 }; /* besides APACK_END and errors */

typedef struct inflater {
    const uint8_t *in, *in_end;
    uint8_t *base, *op, *oend; /* output so far is base..op: the farthest a distance may reach */
    uint64_t bb;               /* the next bn bits, zeros above them */
    unsigned bn;
    int st, last;
    unsigned len, dist, extra, nlen, ndist, ncl, have;
    uint8_t lens[320];
    canon lc, dc;
    uint32_t lt[1 << LT_BITS], dt[1 << DT_BITS];
} inflater;

static void fixed_tables(inflater *s) {
    memset(s->lens, 8, 144);
    memset(s->lens + 144, 9, 112);
    memset(s->lens + 256, 7, 24);
    memset(s->lens + 280, 8, 8);
    build(&s->lc, s->lt, LT_BITS, s->lens, 288, 0);
    memset(s->lens, 5, 32);
    build(&s->dc, s->dt, DT_BITS, s->lens, 32, 1);
}

/* symbols while 8 bytes of input and room for the longest match (and a wild copy) are left */
static int fast(inflater *s) {
    const uint8_t *in = s->in, *const in_fast = s->in_end - 8;
    uint8_t *op = s->op, *const op_fast = s->oend - 280;
    uint64_t bb = s->bb;
    unsigned bn = s->bn;
    int rc = APACK_OK;
#define REFILL() (bb |= apk_le64(in) << bn, in += (63 - bn) >> 3, bn |= 56)
#define DROP(k) (bb >>= (k), bn -= (k))
#define TAKE(k) ((unsigned)(bb & (((uint64_t)1 << (k)) - 1)))
    while (in <= in_fast && op <= op_fast) {
        uint32_t e;
        unsigned len, dist, k;
        REFILL();
        e = s->lt[bb & ((1 << LT_BITS) - 1)];
        for (k = 0; k < 2 && (e & E_LIT); k++) {
            DROP(e & 15);
            *op++ = (uint8_t)(e >> 16);
            e = s->lt[bb & ((1 << LT_BITS) - 1)];
        }
        if (APK_UNLIKELY(!e)) e = slow_code(&s->lc, bb, 15, 0);
        DROP(e & 15);
        if (e & (E_LIT | E_END | E_BAD)) {
            if (e & E_LIT) {
                *op++ = (uint8_t)(e >> 16);
                continue;
            }
            if (e & E_BAD) rc = APACK_ERR_CORRUPT;
            s->st = S_BLOCK;
            break;
        }
        k = e >> 8 & 15;
        len = (e >> 16) + TAKE(k);
        DROP(k);
        if (bn < 28) REFILL();
        e = s->dt[bb & ((1 << DT_BITS) - 1)];
        if (APK_UNLIKELY(!e)) e = slow_code(&s->dc, bb, 15, 1);
        DROP(e & 15);
        k = e >> 8 & 15;
        dist = (e >> 16) + TAKE(k);
        DROP(k);
        if (APK_UNLIKELY((e & E_BAD) || dist > (size_t)(op - s->base))) {
            rc = APACK_ERR_CORRUPT;
            break;
        }
        apk_copy_wild(op, dist, len);
        op += len;
    }
    in -= bn >> 3; /* whole bytes go back */
    bn &= 7;
    s->bb = bb & ((1u << bn) - 1);
    s->bn = bn;
    s->in = in;
    s->op = op;
    return rc;
}

/* n bits at the bottom of bb, or out of the function with NEED_IN */
#define NEED(n)                                      \
    while (s->bn < (n)) {                            \
        if (s->in == s->in_end) return NEED_IN;      \
        s->bb |= (uint64_t)*s->in++ << s->bn;        \
        s->bn += 8;                                  \
    }
#define BITS(n) ((unsigned)(s->bb & (((uint64_t)1 << (n)) - 1)))
#define EAT(n) (s->bb >>= (n), s->bn -= (n))

/* the next code of a table, its bits not yet taken; MORE: the input is used up */
static uint32_t next_code(inflater *s, const uint32_t *t, unsigned bits, const canon *c, int dist) {
    for (;;) {
        uint32_t e = t[s->bb & ((1u << bits) - 1)];
        if (!e) e = slow_code(c, s->bb, s->bn, dist);
        if (e != MORE && (e & 15) <= s->bn) return e;
        if (s->in == s->in_end) return MORE;
        s->bb |= (uint64_t)*s->in++ << s->bn;
        s->bn += 8;
    }
}

static int inflate(inflater *s) {
    uint32_t e;
    unsigned k;
    size_t n;
    int rc;
    for (;;) switch (s->st) {
        case S_BLOCK:
            if (s->last) {
                s->bb = 0; /* the padding of the last byte */
                s->bn = 0;
                s->st = S_END;
                break;
            }
            NEED(3);
            s->last = (int)BITS(1);
            k = BITS(3) >> 1;
            EAT(3);
            if (k == 3) return APACK_ERR_CORRUPT;
            if (k == 1) fixed_tables(s);
            s->st = k == 0 ? S_STORED : k == 1 ? S_SYM : S_DYN;
            break;
        case S_STORED:
            EAT(s->bn & 7);
            NEED(32);
            s->len = BITS(16);
            k = BITS(32) >> 16;
            if ((s->len ^ k) != 0xffff) return APACK_ERR_CORRUPT;
            EAT(32);
            s->st = S_COPY;
            break;
        case S_COPY:
            while (s->len) {
                n = (size_t)(s->in_end - s->in);
                if (!n) return NEED_IN;
                if (s->op == s->oend) return NEED_OUT;
                if (n > s->len) n = s->len;
                if (n > (size_t)(s->oend - s->op)) n = (size_t)(s->oend - s->op);
                memcpy(s->op, s->in, n);
                s->op += n, s->in += n, s->len -= (unsigned)n;
            }
            s->st = S_BLOCK;
            break;
        case S_DYN:
            NEED(14);
            s->nlen = 257 + BITS(5);
            s->ndist = 1 + (BITS(10) >> 5);
            s->ncl = 4 + (BITS(14) >> 10);
            EAT(14);
            if (s->nlen > 286 || s->ndist > 30) return APACK_ERR_CORRUPT;
            memset(s->lens, 0, sizeof s->lens);
            s->have = 0;
            s->st = S_CL;
            break;
        case S_CL:
            while (s->have < s->ncl) {
                NEED(3);
                s->lens[CL_ORDER[s->have++]] = (uint8_t)BITS(3);
                EAT(3);
            }
            /* the code of the code lengths borrows the distance table: 7 bits fit */
            if (build(&s->dc, s->dt, DT_BITS, s->lens, 19, 0)) return APACK_ERR_CORRUPT;
            memset(s->lens, 0, sizeof s->lens);
            s->have = 0;
            s->st = S_LENS;
            break;
        case S_LENS:
            while (s->have < s->nlen + s->ndist) {
                unsigned sym, rep, v = 0;
                if ((e = next_code(s, s->dt, DT_BITS, &s->dc, 0)) == MORE) return NEED_IN;
                if (e & E_BAD) return APACK_ERR_CORRUPT;
                sym = e >> 16;
                k = e & 15;
                if (sym < 16) {
                    EAT(k);
                    s->lens[s->have++] = (uint8_t)sym;
                    continue;
                }
                if (sym == 16) {
                    NEED(k + 2);
                    if (!s->have) return APACK_ERR_CORRUPT;
                    v = s->lens[s->have - 1];
                    rep = 3 + (BITS(k + 2) >> k);
                    EAT(k + 2);
                } else if (sym == 17) {
                    NEED(k + 3);
                    rep = 3 + (BITS(k + 3) >> k);
                    EAT(k + 3);
                } else {
                    NEED(k + 7);
                    rep = 11 + (BITS(k + 7) >> k);
                    EAT(k + 7);
                }
                if (rep > s->nlen + s->ndist - s->have) return APACK_ERR_CORRUPT;
                while (rep--) s->lens[s->have++] = (uint8_t)v;
            }
            if (!s->lens[256]) return APACK_ERR_CORRUPT; /* no end of block */
            if (build(&s->lc, s->lt, LT_BITS, s->lens, s->nlen, 0) < 0 || build(&s->dc, s->dt, DT_BITS, s->lens + s->nlen, s->ndist, 1) < 0)
                return APACK_ERR_CORRUPT;
            s->st = S_SYM;
            break;
        case S_SYM:
            if (s->in_end - s->in >= 8 && s->oend - s->op >= 280) {
                if ((rc = fast(s)) != 0) return rc;
                if (s->st != S_SYM) break;
            }
            if ((e = next_code(s, s->lt, LT_BITS, &s->lc, 0)) == MORE) return NEED_IN;
            if (e & E_LIT) {
                if (s->op == s->oend) return NEED_OUT;
                *s->op++ = (uint8_t)(e >> 16);
                EAT(e & 15);
                break;
            }
            if (e & E_BAD) return APACK_ERR_CORRUPT;
            EAT(e & 15);
            s->st = e & E_END ? S_BLOCK : S_LEXT;
            s->len = e >> 16;
            s->extra = e >> 8 & 15;
            break;
        case S_LEXT:
            NEED(s->extra);
            s->len += BITS(s->extra);
            EAT(s->extra);
            s->st = S_DIST;
            break;
        case S_DIST:
            if ((e = next_code(s, s->dt, DT_BITS, &s->dc, 1)) == MORE) return NEED_IN;
            if (e & E_BAD) return APACK_ERR_CORRUPT;
            EAT(e & 15);
            s->dist = e >> 16;
            s->extra = e >> 8 & 15;
            s->st = S_DEXT;
            break;
        case S_DEXT:
            NEED(s->extra);
            s->dist += BITS(s->extra);
            EAT(s->extra);
            if (s->dist > (size_t)(s->op - s->base)) return APACK_ERR_CORRUPT;
            s->st = S_MATCH;
            break;
        case S_MATCH:
            while (s->len) {
                n = (size_t)(s->oend - s->op);
                if (!n) return NEED_OUT;
                if (n > s->len) n = s->len;
                apk_copy_match(s->op, s->dist, n);
                s->op += n, s->len -= (unsigned)n;
            }
            s->st = S_SYM;
            break;
        default: return APACK_END;
        }
}

/* ------------------------------------------------------------------ decoding: zlib and gzip around it */

enum { Z_HEAD, Z_BODY, Z_TAIL, Z_GAP, Z_DONE };
enum { WSIZE = 32768, DEC_BUF = WSIZE + 65536 };

struct apack_zdec {
    inflater f;
    int want, format, st, lax; /* lax: other bytes after the end are left to the caller */
    uint64_t max_out, total;   /* total counts up to seen */
    uint8_t *seen;             /* checked output ends here */
    uint32_t check, isize, hcrc;
    unsigned hs, flags, skip; /* the header: step, FLG, bytes to skip or trailer bytes so far */
    uint8_t tail[8];
    uint8_t *win, *rd; /* streams: the window, and what the caller has of it */
    int err;
};

static void dec_reset(apack_zdec *z, int format, uint64_t max_out) {
    uint8_t *const win = z->win;
    memset(&z->f, 0, offsetof(inflater, lens));
    memset((uint8_t *)z + offsetof(apack_zdec, want), 0, sizeof *z - offsetof(apack_zdec, want));
    z->want = z->format = format;
    z->st = format == APACK_RAW ? Z_BODY : Z_HEAD;
    z->max_out = apk_or_default(max_out, APACK_MAX_OUT_DEFAULT);
    z->win = win;
}

/* one byte of a header; 1 when it is complete */
static int head_byte(apack_zdec *z, uint8_t c) {
    enum { XLEN = 10, XLEN2, XTRA, NAME, COMMENT, HCRC, HCRC2, READY };
    static const uint8_t GZ[3] = {0x1f, 0x8b, 8};
    if (z->format == APACK_AUTO) z->format = c == 0x1f ? APACK_GZIP : APACK_ZLIB;
    if (z->format == APACK_ZLIB) {
        if (z->hs++ == 0) {
            z->flags = c;
            return (c & 15) != 8 || c >> 4 > 7 ? APACK_ERR_CORRUPT : 0;
        }
        if ((z->flags << 8 | c) % 31) return APACK_ERR_CORRUPT;
        return c & 0x20 ? APACK_ERR_UNSUPPORTED : 1; /* a preset dictionary */
    }
    if (z->hs < XLEN) {
        if (z->hs < 3 && c != GZ[z->hs]) return APACK_ERR_CORRUPT;
        if (z->hs == 3) {
            z->flags = c;
            if (c & 0xe0) return APACK_ERR_CORRUPT;
        }
        z->hs++;
    } else if (z->hs == XLEN) {
        z->skip = c;
        z->hs++;
    } else if (z->hs == XLEN2) {
        z->skip |= (unsigned)c << 8;
        z->hs = z->skip ? XTRA : NAME;
    } else if (z->hs == XTRA) {
        if (!--z->skip) z->hs = NAME;
    } else if (z->hs == NAME || z->hs == COMMENT) {
        if (!c) z->hs++;
    } else if (z->hs == HCRC) {
        if (c != (z->hcrc & 255)) return APACK_ERR_CHECKSUM;
        z->hs++;
        return 0;
    } else {
        return c != (z->hcrc >> 8 & 255) ? APACK_ERR_CHECKSUM : 1;
    }
    z->hcrc = apack_crc32(z->hcrc, &c, 1);
    if (z->hs == XLEN && !(z->flags & 4)) z->hs = NAME;
    if (z->hs == NAME && !(z->flags & 8)) z->hs = COMMENT;
    if (z->hs == COMMENT && !(z->flags & 16)) z->hs = HCRC;
    return z->hs == HCRC && !(z->flags & 2) ? 1 : 0;
}

static void count_out(apack_zdec *z) {
    const size_t n = (size_t)(z->f.op - z->seen);
    if (!n) return;
    if (z->format == APACK_GZIP) z->check = apack_crc32(z->check, z->seen, n);
    else if (z->format == APACK_ZLIB) z->check = apack_adler32(z->check, z->seen, n);
    z->isize += (uint32_t)n;
    z->total += n;
    z->seen = z->f.op;
}

/* from f.in to f.op until something is missing: NEED_IN, NEED_OUT, APACK_END or an error */
static int dec_step(apack_zdec *z) {
    inflater *const f = &z->f;
    int rc;
    for (;;) switch (z->st) {
        case Z_HEAD:
            if (f->in == f->in_end) return NEED_IN;
            if ((rc = head_byte(z, *f->in++)) < 0) return rc;
            if (rc) z->st = Z_BODY;
            break;
        case Z_BODY:
            if (f->st == S_BLOCK && !f->last && !f->base) { /* a new member: distances start here */
                f->base = f->op;
                z->isize = 0;
                z->check = z->format == APACK_ZLIB;
            }
            rc = inflate(f);
            count_out(z);
            if (rc != APACK_END) return rc;
            z->skip = 0;
            z->st = z->format == APACK_RAW ? Z_DONE : Z_TAIL;
            break;
        case Z_TAIL:
            while (z->skip < (z->format == APACK_GZIP ? 8u : 4u)) {
                if (f->in == f->in_end) return NEED_IN;
                z->tail[z->skip++] = *f->in++;
            }
            if (z->format == APACK_ZLIB) {
                if (((uint32_t)z->tail[0] << 24 | (uint32_t)z->tail[1] << 16 | (uint32_t)z->tail[2] << 8 | z->tail[3]) != z->check)
                    return APACK_ERR_CHECKSUM;
                z->st = Z_DONE;
                break;
            }
            if (apk_le32(z->tail) != z->check || apk_le32(z->tail + 4) != z->isize) return APACK_ERR_CHECKSUM;
            z->st = Z_GAP;
            break;
        case Z_GAP: /* another member, zero bytes of padding, or the end */
            if (f->in == f->in_end) return NEED_IN;
            if (*f->in == 0) {
                f->in++;
                break;
            }
            if (*f->in != 0x1f) {
                if (!z->lax) return APACK_ERR_CORRUPT;
                z->st = Z_DONE;
                break;
            }
            z->hs = 0;
            z->hcrc = 0;
            f->st = S_BLOCK;
            f->last = 0;
            f->base = NULL;
            z->st = Z_HEAD;
            break;
        default: return APACK_END;
        }
}

static int bad_format(int format, int top) { return format < APACK_RAW || format > top; }

/* one call: into dst (cap bytes) or, with b, into a buffer that grows */
static int inflate_all(const void *src, size_t n, int format, uint64_t max_out, uint8_t *dst, size_t cap, apack_buf *b, size_t *out_n, size_t *used) {
    apack_zdec *z;
    uint8_t none[1];
    int rc;
    if (bad_format(format, APACK_AUTO) || (!src && n) || !out_n) return APACK_ERR_ARG;
    if (!(z = (apack_zdec *)apk_malloc(sizeof *z))) return APACK_ERR_NOMEM;
    z->win = NULL;
    dec_reset(z, format, max_out);
    z->lax = used != NULL;
    z->f.in = src ? (const uint8_t *)src : none;
    z->f.in_end = z->f.in + n;
    z->f.op = z->seen = dst ? dst : none;
    z->f.oend = z->f.op + (dst ? cap : 0);
    for (;;) {
        rc = dec_step(z);
        if (rc != NEED_OUT) break;
        if (!b || z->total >= z->max_out) { /* and another byte is waiting */
            rc = APACK_ERR_LIMIT;
            break;
        }
        {
            const size_t have = (size_t)z->total, base = z->f.base ? (size_t)(z->f.base - (b->p ? b->p : none)) : 0;
            const uint64_t room = z->max_out - z->total;
            size_t want = have ? have : n < 1024 ? 4096 : n > ((size_t)1 << 26) ? n : n * 4; /* double it */
            if (want > room) want = (size_t)room;
            b->n = have;
            if ((rc = apk_buf_room(b, want)) != 0) break;
            z->f.op = z->seen = b->p + have;
            z->f.oend = b->cap - have > room ? z->f.op + (size_t)room : b->p + b->cap;
            z->f.base = b->p + base;
        }
    }
    if (rc == NEED_IN) rc = z->st == Z_GAP ? APACK_END : APACK_ERR_CORRUPT;
    if (rc == APACK_END) {
        rc = APACK_OK;
        if (!used && z->f.in != z->f.in_end) rc = APACK_ERR_CORRUPT;
    }
    *out_n = rc ? 0 : (size_t)z->total;
    if (used) *used = (size_t)(z->f.in - (src ? (const uint8_t *)src : none));
    apk_free(z);
    return rc;
}

int apack_inflate(const void *src, size_t n, int format, uint64_t max_out, uint8_t **out, size_t *out_n, size_t *used) {
    apack_buf b;
    uint8_t *p;
    int rc;
    if (!out || !out_n) return APACK_ERR_ARG;
    *out = NULL;
    *out_n = 0;
    memset(&b, 0, sizeof b);
    rc = inflate_all(src, n, format, max_out, NULL, 0, &b, out_n, used);
    if (rc) {
        apk_free(b.p);
        return rc;
    }
    p = (uint8_t *)apk_realloc(b.p, *out_n ? *out_n : 1); /* give the spare room back */
    if (!p && !b.p) return APACK_ERR_NOMEM;
    *out = p ? p : b.p;
    return APACK_OK;
}

int apack_inflate_into(const void *src, size_t n, int format, void *dst, size_t cap, size_t *out_n, size_t *used) {
    if (!dst && cap) return APACK_ERR_ARG;
    return inflate_all(src, n, format, APACK_NO_LIMIT, (uint8_t *)dst, cap, NULL, out_n, used);
}

int apack_zdec_new(apack_zdec **out, int format, uint64_t max_out) {
    apack_zdec *z;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (bad_format(format, APACK_AUTO)) return APACK_ERR_ARG;
    if (!(z = (apack_zdec *)apk_malloc(sizeof *z))) return APACK_ERR_NOMEM;
    if (!(z->win = (uint8_t *)apk_malloc(DEC_BUF))) {
        apk_free(z);
        return APACK_ERR_NOMEM;
    }
    dec_reset(z, format, max_out);
    z->f.op = z->seen = z->rd = z->win;
    *out = z;
    return APACK_OK;
}

void apk_zdec_reset(apack_zdec *z, uint64_t max_out) {
    dec_reset(z, z->want, max_out);
    z->f.op = z->seen = z->rd = z->win;
}

void apack_zdec_free(apack_zdec *z) {
    if (!z) return;
    apk_free(z->win);
    apk_free(z);
}

int apack_zdec_run(apack_zdec *z, const void *in, size_t in_n, size_t *in_used, void *out, size_t out_cap, size_t *out_n, int finish) {
    uint8_t *o = (uint8_t *)out;
    size_t left = out_cap;
    static const uint8_t none[1] = {0};
    int rc = APACK_OK;
    if (!z || !in_used || !out_n || (!in && in_n) || (!out && out_cap)) return APACK_ERR_ARG;
    *in_used = *out_n = 0;
    if (z->err) return z->err;
    z->f.in = in ? (const uint8_t *)in : none;
    z->f.in_end = z->f.in + in_n;
    for (;;) {
        size_t k = (size_t)(z->f.op - z->rd);
        uint64_t room;
        if (k > left) k = left;
        if (k) {
            memcpy(o, z->rd, k);
            o += k, left -= k, z->rd += k;
        }
        if (z->rd != z->f.op || rc == APACK_END) break; /* no room, or all is out */
        if (rc < 0) break;
        if (rc == NEED_IN) {
            rc = APACK_OK;
            if (finish) rc = z->st == Z_GAP ? APACK_END : APACK_ERR_CORRUPT;
            break;
        }
        if (z->total >= z->max_out && rc == NEED_OUT) {
            rc = APACK_ERR_LIMIT;
            break;
        }
        if (z->f.op == z->win + DEC_BUF) { /* full, and everything is out: keep the last 32 KiB */
            const size_t cut = (size_t)(z->f.op - z->win) - WSIZE;
            memmove(z->win, z->win + cut, WSIZE);
            if (z->f.base) z->f.base = (size_t)(z->f.base - z->win) > cut ? z->f.base - cut : z->win;
            z->f.op = z->seen = z->rd = z->win + WSIZE;
        }
        room = z->max_out - z->total;
        z->f.oend = z->win + DEC_BUF;
        if (room < (uint64_t)(z->f.oend - z->f.op)) z->f.oend = z->f.op + (size_t)room;
        rc = dec_step(z);
    }
    *in_used = in_n - (size_t)(z->f.in_end - z->f.in);
    *out_n = out_cap - left;
    if (z->rd != z->f.op && rc >= 0) rc = APACK_OK;
    if (rc < 0) z->err = rc;
    return rc == NEED_OUT || rc == NEED_IN ? APACK_OK : rc;
}

/* ------------------------------------------------------------------ encoding */

enum { ENC_BUF = 8 * WSIZE, HASH_BITS = 15, HASH3_BITS = 12, MAX_TOK = 32768, AHEAD = 258 + 4, PEND = MAX_TOK * 4 + 1024 };

typedef struct level_params {
    uint16_t good, lazy, nice, chain; /* shorten the search at good, no lazy search from lazy on, stop at nice */
} level_params;
static const level_params LEVELS[10] = {{0, 0, 0, 0},     {4, 0, 16, 6},      {4, 0, 24, 14},      {4, 0, 48, 40},       {4, 5, 24, 18},
                                        {8, 12, 48, 36},  {8, 24, 128, 100}, {8, 48, 192, 220}, {32, 128, 258, 900}, {32, 258, 258, 3600}};

struct apack_zenc {
    uint8_t *buf;                      /* the window and what is ahead: data from index 1 on, 0 means "none" */
    uint32_t *head, *head3, *prev;     /* the newest position of a hash, and the one before each position */
    uint32_t *tok;                     /* distance << 9 | literal or length - 3 */
    uint8_t *pend;                     /* output not yet taken */
    size_t pos, end, bstart, blen;     /* bstart: where the block's data starts (0: slid out), blen: its bytes */
    size_t ntok, pn, pr;
    uint32_t lfreq[288], dfreq[32];
    uint32_t kinds[10], recent[10], nkinds, nrecent; /* what the block is made of, and its newest tokens */
    unsigned plen, pdist; /* the match one byte back, waiting for a better one here */
    int waiting, format, level, st, err;
    uint64_t bb;
    unsigned bn;
    uint32_t check, isize, mtime;
    char *name;
    uint8_t len_code[256]; /* length - 3 -> code - 257 */
};

enum { C_START, C_DATA, C_DONE };

static unsigned dist_code(unsigned d) {
    unsigned h;
    d--;
    if (d < 4) return d;
    h = apk_high(d);
    return h * 2 + (d >> (h - 1) & 1);
}

APK_INLINE void put_bits(apack_zenc *z, uint32_t v, unsigned n) { /* n <= 32 */
    z->bb |= (uint64_t)v << z->bn;
    z->bn += n;
    if (z->bn >= 32) {
        apk_put32(z->pend + z->pn, (uint32_t)z->bb);
        z->pn += 4;
        z->bb >>= 32;
        z->bn -= 32;
    }
}

static void align_bits(apack_zenc *z) {
    for (; z->bn > 0; z->bb >>= 8, z->bn = z->bn > 8 ? z->bn - 8 : 0) z->pend[z->pn++] = (uint8_t)z->bb;
    z->bb = 0;
}

static void codes_of(const uint8_t *lens, unsigned n, uint16_t *codes) {
    unsigned cnt[16], next[16], i, code = 0;
    memset(cnt, 0, sizeof cnt);
    for (i = 0; i < n; i++) cnt[lens[i]]++;
    cnt[0] = 0;
    for (i = 1; i < 16; i++) next[i] = code = (code + cnt[i - 1]) << 1;
    for (i = 0; i < n; i++) codes[i] = lens[i] ? (uint16_t)reverse(next[lens[i]]++, lens[i]) : 0;
}

/* at least two codes, so that every decoder takes the set */
static void two_codes(uint32_t *freq) {
    if (!freq[0]) freq[0] = 1;
    else if (!freq[1]) freq[1] = 1;
}
static void lengths(uint32_t *freq, unsigned n, unsigned max, uint8_t *lens) {
    unsigned i, used = 0;
    for (i = 0; i < n; i++) used += freq[i] != 0;
    for (; used < 2; used++) two_codes(freq);
    apk_huff_lengths(freq, n, max, lens);
}

static void stored(apack_zenc *z, const uint8_t *p, size_t n, int last) {
    do {
        const size_t k = n < 65535 ? n : 65535;
        n -= k;
        put_bits(z, last && !n, 3);
        align_bits(z);
        apk_put16(z->pend + z->pn, (uint32_t)k);
        apk_put16(z->pend + z->pn + 2, (uint32_t)k ^ 0xffff);
        if (k) memcpy(z->pend + z->pn + 4, p, k);
        z->pn += k + 4;
        p += k;
    } while (n);
}

/* the tokens so far as one block */
static void end_block(apack_zenc *z, int last) {
    uint8_t ll[320], dl[32], cl[19], run[320], arg[320];
    uint16_t lcode[288], dcode[32], ccode[19];
    uint32_t cfreq[19];
    uint64_t dyn, fix, sto;
    unsigned i, nl, nd, nc, nrun = 0, sum;
    size_t t;
    z->lfreq[256]++;
    /* the cost of the fixed codes, before the frequencies are touched */
    fix = 3;
    for (i = 0; i < 288; i++) fix += (uint64_t)z->lfreq[i] * (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
    dyn = 0;
    for (i = 0; i < 29; i++) dyn += (uint64_t)z->lfreq[257 + i] * LEN_EXTRA[i];
    for (i = 0; i < 30; i++) dyn += (uint64_t)z->dfreq[i] * dist_extra(i), fix += (uint64_t)z->dfreq[i] * 5;
    fix += dyn;
    lengths(z->lfreq, 286, 15, ll);
    lengths(z->dfreq, 30, 15, dl);
    for (nl = 286; nl > 257 && !ll[nl - 1]; nl--) {
    }
    for (nd = 30; nd > 1 && !dl[nd - 1]; nd--) {
    }
    for (i = 0; i < nl; i++) dyn += (uint64_t)z->lfreq[i] * ll[i];
    for (i = 0; i < nd; i++) dyn += (uint64_t)z->dfreq[i] * dl[i];
    /* the lengths, run by run */
    memcpy(ll + nl, dl, nd);
    memset(cfreq, 0, sizeof cfreq);
    for (i = 0, sum = nl + nd; i < sum;) {
        const uint8_t v = ll[i];
        unsigned r = 1;
        while (i + r < sum && ll[i + r] == v) r++;
        i += r;
        if (v) { /* the length itself, then copies of 3 to 6 */
            run[nrun] = v, arg[nrun++] = 0;
            r--;
            while (r >= 3) {
                const unsigned k = r > 6 ? (r < 9 ? r - 3 : 6) : r;
                run[nrun] = 16, arg[nrun++] = (uint8_t)(k - 3);
                r -= k;
            }
        } else {
            while (r >= 3) {
                const unsigned k = r > 138 ? 138 : r;
                run[nrun] = k > 10 ? 18 : 17, arg[nrun++] = (uint8_t)(k > 10 ? k - 11 : k - 3);
                r -= k;
            }
        }
        while (r--) run[nrun] = v, arg[nrun++] = 0;
    }
    for (i = 0; i < nrun; i++) cfreq[run[i]]++;
    lengths(cfreq, 19, 7, cl);
    for (nc = 19; nc > 4 && !cl[CL_ORDER[nc - 1]]; nc--) {
    }
    dyn += 3 + 14 + 3 * nc;
    for (i = 0; i < nrun; i++) dyn += cl[run[i]] + (run[i] < 16 ? 0u : run[i] == 16 ? 2u : run[i] == 17 ? 3u : 7u);
    sto = ~(uint64_t)0;
    if (z->bstart) sto = ((uint64_t)z->blen + 5 * (z->blen / 65535 + 1)) * 8;
    if (sto <= dyn && sto <= fix) {
        stored(z, z->buf + z->bstart, z->blen, last);
    } else {
        if (fix <= dyn) {
            put_bits(z, (uint32_t)last | 1 << 1, 3);
            memset(ll, 8, 288);
            memset(ll + 144, 9, 112);
            memset(ll + 256, 7, 24);
            memset(dl, 5, 32);
            nl = 288, nd = 30;
        } else {
            put_bits(z, (uint32_t)last | 2 << 1 | (nl - 257) << 3 | (nd - 1) << 8 | (nc - 4) << 13, 17);
            codes_of(cl, 19, ccode);
            for (i = 0; i < nc; i++) put_bits(z, cl[CL_ORDER[i]], 3);
            for (i = 0; i < nrun; i++) {
                put_bits(z, ccode[run[i]], cl[run[i]]);
                if (run[i] >= 16) put_bits(z, arg[i], run[i] == 16 ? 2 : run[i] == 17 ? 3 : 7);
            }
        }
        codes_of(ll, nl, lcode);
        codes_of(dl, nd, dcode);
        for (t = 0; t < z->ntok; t++) {
            const uint32_t k = z->tok[t];
            const unsigned d = k >> 9;
            if (!d) {
                put_bits(z, lcode[k & 255], ll[k & 255]);
            } else {
                const unsigned l = z->len_code[k & 255], c = dist_code(d);
                put_bits(z, lcode[257 + l] | (uint32_t)((k & 255) + 3 - LEN_BASE[l]) << ll[257 + l], ll[257 + l] + (unsigned)LEN_EXTRA[l]);
                put_bits(z, dcode[c] | (uint32_t)(d - DIST_BASE[c]) << dl[c], dl[c] + dist_extra(c));
            }
        }
        put_bits(z, lcode[256], ll[256]);
    }
    z->bstart = z->pos - (size_t)z->waiting;
    z->blen = 0;
    z->ntok = 0;
    memset(z->lfreq, 0, sizeof z->lfreq);
    memset(z->dfreq, 0, sizeof z->dfreq);
    memset(z->kinds, 0, sizeof z->kinds);
    memset(z->recent, 0, sizeof z->recent);
    z->nkinds = z->nrecent = 0;
}

/* every 512 tokens: does the data look different from the block so far? Tokens fall into ten kinds
 * (literals by their top two bits and the lowest one, short and long matches); a block ends where
 * the shares of the kinds have moved by a third or more, less in a long block. */
enum { SPLIT_EVERY = 512, SPLIT_MIN = 8192 };
static int differs(apack_zenc *z) {
    uint32_t i, delta = 0;
    int split = 0;
    if (z->nkinds) {
        for (i = 0; i < 10; i++) { /* at most 512 * 32768 */
            const uint32_t a = z->recent[i] * z->nkinds, b = z->kinds[i] * z->nrecent;
            delta += a > b ? a - b : b - a;
        }
        split = z->blen >= SPLIT_MIN && delta / z->nkinds + (uint32_t)(z->blen >> 12 < 64 ? z->blen >> 12 : 64) >= SPLIT_EVERY * 2 / 5;
    }
    for (i = 0; i < 10; i++) z->kinds[i] += z->recent[i];
    z->nkinds += z->nrecent;
    memset(z->recent, 0, sizeof z->recent);
    z->nrecent = 0;
    return split;
}

APK_INLINE void put_literal(apack_zenc *z, uint8_t c) {
    z->tok[z->ntok++] = c;
    z->lfreq[c]++;
    z->blen++;
    z->recent[(c >> 5 & 6) | (c & 1)]++;
    z->nrecent++;
}
APK_INLINE void put_match(apack_zenc *z, unsigned len, unsigned dist) {
    z->tok[z->ntok++] = (uint32_t)dist << 9 | (len - 3);
    z->lfreq[257 + z->len_code[len - 3]]++;
    z->dfreq[dist_code(dist)]++;
    z->blen += len;
    z->recent[8 + (len > 8)]++;
    z->nrecent++;
}

APK_INLINE uint32_t hash4(const uint8_t *p) { return apk_le32(p) * 0x9E3779B1u >> (32 - HASH_BITS); }
APK_INLINE uint32_t hash3(const uint8_t *p) { return (apk_le32(p) << 8) * 0x9E3779B1u >> (32 - HASH3_BITS); }

APK_INLINE void insert(apack_zenc *z, size_t pos) { /* needs 4 bytes at pos */
    const uint8_t *const p = z->buf + pos;
    const uint32_t h = hash4(p);
    z->prev[pos & (WSIZE - 1)] = z->head[h];
    z->head[h] = (uint32_t)pos;
    z->head3[hash3(p)] = (uint32_t)pos;
}

/* the longest match at pos longer than best, or best; pos is inserted */
static unsigned longest(apack_zenc *z, size_t pos, unsigned best, unsigned *dist, unsigned chain, unsigned nice) {
    const uint8_t *const p = z->buf + pos;
    const size_t avail = z->end - pos;
    const uint8_t *const e = p + (avail < 258 ? avail : 258);
    const size_t low = pos >= WSIZE ? pos - WSIZE + 1 : 1; /* distances up to 32767 */
    size_t c;
    if (avail < 4) return best;
    c = z->head3[hash3(p)];
    if (best < 3 && c >= low && pos - c <= 8192 && ((apk_le32(z->buf + c) ^ apk_le32(p)) & 0xffffff) == 0) {
        best = 3;
        *dist = (unsigned)(pos - c);
    }
    c = z->head[hash4(p)];
    insert(z, pos);
    if (best >= (size_t)(e - p)) return best;
    if (nice > (size_t)(e - p)) nice = (unsigned)(e - p);
    for (; c >= low && chain; chain--, c = z->prev[c & (WSIZE - 1)]) {
        const uint8_t *const q = z->buf + c;
        unsigned n;
        if (q[best] != p[best] || apk_le32(q) != apk_le32(p)) continue;
        n = 4 + (unsigned)apk_common(p + 4, q + 4, e);
        if (n <= best) continue;
        /* one or two bytes more are not worth a much longer distance */
        if (*dist && n == best + 1 && (pos - c) >> 7 > *dist) continue;
        best = n;
        *dist = (unsigned)(pos - c);
        if (n >= nice) break;
    }
    return best;
}

static void insert_run(apack_zenc *z, size_t from, size_t to) {
    if (to + 4 > z->end) to = z->end > 4 ? z->end - 4 + 1 : 0;
    for (; from < to; from++) insert(z, from);
}

/* tokens until a block is out or too little lies ahead: 1 when a block is out */
static int parse(apack_zenc *z, int final) {
    const level_params *const lp = &LEVELS[z->level];
    const int lazy = lp->lazy != 0;
    for (;;) {
        const size_t ahead = z->end - z->pos;
        unsigned len = 2, dist = 0;
        if (z->ntok >= MAX_TOK - 2 || (z->nrecent >= SPLIT_EVERY && differs(z))) {
            end_block(z, 0);
            return 1;
        }
        if (ahead < AHEAD && (!final || !ahead)) return 0;
        if (!lazy) {
            len = longest(z, z->pos, 2, &dist, lp->chain, lp->nice);
            if (len >= 3) {
                put_match(z, len, dist);
                insert_run(z, z->pos + 1, z->pos + (len > 32 && z->level == 1 ? 8 : len));
                z->pos += len;
            } else {
                put_literal(z, z->buf[z->pos++]);
            }
            continue;
        }
        if (z->plen < lp->lazy) {
            unsigned beat = z->plen > 2 ? z->plen : 2;
            len = longest(z, z->pos, beat, &dist, z->plen >= lp->good ? lp->chain >> 2 : lp->chain, lp->nice);
            if (!dist) len = 2;
            else if (z->plen >= 3 && len == z->plen + 1 && dist >> 5 > z->pdist) len = 2; /* a far one, one byte longer: no gain */
        } else if (ahead >= 4) {
            insert(z, z->pos);
        }
        if (z->plen >= 3 && len <= z->plen) { /* the match one byte back stands */
            const size_t to = z->pos - 1 + z->plen;
            put_match(z, z->plen, z->pdist);
            insert_run(z, z->pos + 1, to);
            z->pos = to;
            z->plen = 0;
            z->waiting = 0;
            continue;
        }
        if (z->waiting) put_literal(z, z->buf[z->pos - 1]);
        z->waiting = 1;
        z->plen = len >= 3 ? len : 0;
        z->pdist = dist;
        z->pos++;
    }
}

static void enc_start(apack_zenc *z) {
    memset(z->head, 0, sizeof *z->head << HASH_BITS);
    memset(z->head3, 0, sizeof *z->head3 << HASH3_BITS);
    memset(z->lfreq, 0, sizeof z->lfreq);
    memset(z->dfreq, 0, sizeof z->dfreq);
    memset(z->kinds, 0, sizeof z->kinds);
    memset(z->recent, 0, sizeof z->recent);
    z->nkinds = z->nrecent = 0;
    z->pos = z->end = z->bstart = 1;
    z->blen = z->ntok = z->pn = z->pr = 0;
    z->plen = z->pdist = 0;
    z->waiting = z->err = 0;
    z->st = C_START;
    z->bb = 0;
    z->bn = 0;
    z->isize = 0;
    z->check = z->format == APACK_ZLIB;
    z->mtime = 0;
    apk_free(z->name);
    z->name = NULL;
}

int apack_zenc_new(apack_zenc **out, int format, int level) {
    apack_zenc *z;
    unsigned i, k;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (bad_format(format, APACK_GZIP) || level < 0 || level > 9) return APACK_ERR_ARG;
    if (!(z = (apack_zenc *)apk_calloc(sizeof *z))) return APACK_ERR_NOMEM;
    z->buf = (uint8_t *)apk_malloc(ENC_BUF);
    z->head = (uint32_t *)apk_malloc((sizeof *z->head << HASH_BITS) + (sizeof *z->head3 << HASH3_BITS) + sizeof *z->prev * WSIZE);
    z->tok = (uint32_t *)apk_malloc(sizeof *z->tok * MAX_TOK);
    z->pend = (uint8_t *)apk_malloc(PEND);
    if (!z->buf || !z->head || !z->tok || !z->pend) {
        apack_zenc_free(z);
        return APACK_ERR_NOMEM;
    }
    z->head3 = z->head + ((size_t)1 << HASH_BITS);
    z->prev = z->head3 + ((size_t)1 << HASH3_BITS);
    z->buf[0] = 0;
    z->format = format;
    z->level = level;
    for (i = k = 0; i < 256; i++) {
        while (k < 27 && i + 3 >= LEN_BASE[k + 1]) k++;
        z->len_code[i] = (uint8_t)k;
    }
    z->len_code[255] = 28;
    enc_start(z);
    *out = z;
    return APACK_OK;
}

void apk_zenc_reset(apack_zenc *z) { enc_start(z); }

void apack_zenc_free(apack_zenc *z) {
    if (!z) return;
    apk_free(z->buf);
    apk_free(z->head);
    apk_free(z->tok);
    apk_free(z->pend);
    apk_free(z->name);
    apk_free(z);
}

int apack_zenc_gzip_meta(apack_zenc *z, uint32_t mtime, const char *name) {
    const size_t n = name ? strlen(name) : 0;
    char *copy = NULL;
    if (!z || z->format != APACK_GZIP || z->st != C_START || n > 512) return APACK_ERR_ARG; /* the header fits in pend */
    if (n) {
        if (!(copy = (char *)apk_malloc(n + 1))) return APACK_ERR_NOMEM;
        memcpy(copy, name, n + 1);
    }
    apk_free(z->name);
    z->name = copy;
    z->mtime = mtime;
    return APACK_OK;
}

static void enc_header(apack_zenc *z) {
    uint8_t *const p = z->pend;
    if (z->format == APACK_ZLIB) {
        const unsigned lv = z->level < 2 ? 0 : z->level < 6 ? 1 : z->level == 6 ? 2 : 3;
        const unsigned v = 0x7800 | lv << 6;
        p[0] = 0x78;
        p[1] = (uint8_t)((v & 255) + 31 - v % 31);
        z->pn = 2;
    } else if (z->format == APACK_GZIP) {
        const size_t n = z->name ? strlen(z->name) + 1 : 0;
        memset(p, 0, 10);
        p[0] = 0x1f, p[1] = 0x8b, p[2] = 8, p[3] = n ? 8 : 0;
        apk_put32(p + 4, z->mtime);
        p[8] = z->level == 9 ? 2 : z->level == 1 ? 4 : 0;
        p[9] = 255; /* no particular system: the same bytes everywhere */
        if (n) memcpy(p + 10, z->name, n);
        z->pn = 10 + n;
    }
}

static void enc_trailer(apack_zenc *z) {
    align_bits(z);
    if (z->format == APACK_ZLIB) {
        uint8_t *const p = z->pend + z->pn;
        p[0] = (uint8_t)(z->check >> 24), p[1] = (uint8_t)(z->check >> 16), p[2] = (uint8_t)(z->check >> 8), p[3] = (uint8_t)z->check;
        z->pn += 4;
    } else if (z->format == APACK_GZIP) {
        apk_put32(z->pend + z->pn, z->check);
        apk_put32(z->pend + z->pn + 4, z->isize);
        z->pn += 8;
    }
}

/* the buffer is full and used up: keep 32 KiB or more before pos (level 0: nothing). cut is a multiple
 * of the window: a chain link's place is its position modulo that */
static void slide(apack_zenc *z) {
    const size_t cut = z->level ? (z->pos - 1 - WSIZE) & ~(size_t)(WSIZE - 1) : z->pos - 1, tables = ((size_t)1 << HASH_BITS) + ((size_t)1 << HASH3_BITS) + WSIZE;
    size_t i;
    memmove(z->buf + 1, z->buf + 1 + cut, z->end - 1 - cut);
    z->pos -= cut;
    z->end -= cut;
    z->bstart = z->bstart > cut ? z->bstart - cut : 0;
    if (z->level)
        for (i = 0; i < tables; i++) z->head[i] = z->head[i] > cut ? z->head[i] - (uint32_t)cut : 0;
}

/* work on what is buffered; 1: output is pending (or the end is reached), 0: more input is needed */
static int enc_step(apack_zenc *z, int final) {
    if (z->level) {
        if (parse(z, final)) return 1;
    } else {
        if (z->end - z->pos >= 65535) {
            stored(z, z->buf + z->pos, 65535, 0);
            z->pos += 65535;
            return 1;
        }
    }
    if (!final) return 0;
    if (z->level) {
        if (z->waiting) put_literal(z, z->buf[z->pos - 1]); /* a match there would have been taken */
        z->waiting = 0;
        end_block(z, 1);
    } else {
        stored(z, z->buf + z->pos, z->end - z->pos, 1);
        z->pos = z->end;
    }
    enc_trailer(z);
    z->st = C_DONE;
    return 1;
}

int apack_zenc_run(apack_zenc *z, const void *in, size_t in_n, size_t *in_used, void *out, size_t out_cap, size_t *out_n, int finish) {
    const uint8_t *p = (const uint8_t *)in;
    uint8_t *o = (uint8_t *)out;
    size_t left = in_n, room = out_cap;
    int rc = APACK_OK;
    if (!z || !in_used || !out_n || (!in && in_n) || (!out && out_cap)) return APACK_ERR_ARG;
    if (z->st == C_START) {
        enc_header(z);
        z->st = C_DATA;
    }
    for (;;) {
        size_t k = z->pn - z->pr;
        if (k > room) k = room;
        if (k) {
            memcpy(o, z->pend + z->pr, k);
            o += k, room -= k, z->pr += k;
        }
        if (z->pr != z->pn) break;
        z->pr = z->pn = 0;
        if (z->st == C_DONE) {
            rc = APACK_END;
            break;
        }
        if (z->end == ENC_BUF && z->end - z->pos < (z->level ? (size_t)AHEAD : 65535u)) slide(z);
        k = ENC_BUF - z->end;
        if (k > left) k = left;
        if (k) {
            memcpy(z->buf + z->end, p, k);
            if (z->format == APACK_GZIP) z->check = apack_crc32(z->check, p, k);
            else if (z->format == APACK_ZLIB) z->check = apack_adler32(z->check, p, k);
            z->isize += (uint32_t)k;
            z->end += k;
            p += k, left -= k;
        }
        if (!enc_step(z, finish && !left) && !left) break;
    }
    *in_used = in_n - left;
    *out_n = out_cap - room;
    return rc;
}

int apack_deflate(const void *src, size_t n, int format, int level, uint8_t **out, size_t *out_n) {
    apack_zenc *z;
    apack_buf b;
    const uint8_t *p = (const uint8_t *)src;
    uint8_t *fit;
    int rc;
    if (!out || !out_n || (!src && n)) return APACK_ERR_ARG;
    *out = NULL;
    *out_n = 0;
    if ((rc = apack_zenc_new(&z, format, level)) != 0) return rc;
    memset(&b, 0, sizeof b);
    do {
        size_t used, got;
        if ((rc = apk_buf_room(&b, b.n ? b.n : 256 + (n > 65536 ? n / 4 : n))) != 0) break;
        rc = apack_zenc_run(z, p, n, &used, b.p + b.n, b.cap - b.n, &got, 1);
        if (used) p += used;
        n -= used;
        b.n += got;
    } while (rc == APACK_OK);
    apack_zenc_free(z);
    if (rc != APACK_END) {
        apk_free(b.p);
        return rc;
    }
    fit = (uint8_t *)apk_realloc(b.p, b.n);
    *out = fit ? fit : b.p;
    *out_n = b.n;
    return APACK_OK;
}

/* ------------------------------------------------------------------ predictors */

/* bytes in a row and per pixel (rounded up), or an error */
static int predict_row(int predictor, unsigned colors, unsigned bits, size_t columns, size_t *row, unsigned *bpp) {
    uint64_t b;
    if (!(predictor == 1 || predictor == 2 || (predictor >= 10 && predictor <= 15)) || colors < 1 || colors > 32 || !columns ||
        !(bits == 1 || bits == 2 || bits == 4 || bits == 8 || bits == 16))
        return APACK_ERR_ARG;
    if ((uint64_t)columns > (((uint64_t)1 << 62) - 7) / (colors * bits)) return APACK_ERR_LIMIT;
    b = ((uint64_t)columns * (colors * bits) + 7) / 8;
    if (b > APK_ALLOC_MAX) return APACK_ERR_LIMIT;
    *row = (size_t)b;
    *bpp = (colors * bits + 7) / 8;
    return APACK_OK;
}

int apack_predict_size(int predictor, unsigned colors, unsigned bits, size_t columns, size_t n, int encode, size_t *out_n) {
    size_t row, in_row, rows;
    unsigned bpp;
    const int rc = predict_row(predictor, colors, bits, columns, &row, &bpp);
    if (rc) return rc;
    if (!out_n) return APACK_ERR_ARG;
    in_row = predictor >= 10 && !encode ? row + 1 : row;
    if (predictor != 1 && n % in_row) return APACK_ERR_CORRUPT;
    rows = n / in_row;
    if (predictor < 10) {
        *out_n = n;
    } else if (encode) {
        if (rows > APK_ALLOC_MAX - n) return APACK_ERR_LIMIT;
        *out_n = n + rows;
    } else {
        *out_n = n - rows;
    }
    return APACK_OK;
}

/* horizontal differencing of one row, in place, or its undoing */
static void tiff_row(uint8_t *p, size_t row, size_t columns, unsigned colors, unsigned bits, int encode) {
    size_t i;
    if (bits == 8) {
        if (encode)
            for (i = row; i-- > colors;) p[i] = (uint8_t)(p[i] - p[i - colors]);
        else
            for (i = colors; i < row; i++) p[i] = (uint8_t)(p[i] + p[i - colors]);
    } else if (bits == 16) {
        const size_t c = 2 * (size_t)colors;
        size_t k;
        for (k = c; k + 1 < row; k += 2) {
            uint8_t *const x = encode ? p + (row - 2 - (k - c)) : p + k; /* encoding runs from the right */
            const unsigned v = (unsigned)x[0] << 8 | x[1], l = (unsigned)(x - c)[0] << 8 | (x - c)[1], r = encode ? v - l : v + l;
            x[0] = (uint8_t)(r >> 8), x[1] = (uint8_t)r;
        }
    } else { /* samples inside bytes, the first at the top */
        const unsigned mask = (1u << bits) - 1, per = 8 / bits;
        unsigned last[32];
        size_t s = 0, x;
        unsigned c;
        memset(last, 0, sizeof last);
        for (x = 0; x < columns; x++)
            for (c = 0; c < colors; c++, s++) {
                uint8_t *const q = p + s / per;
                const unsigned sh = 8 - bits - bits * (unsigned)(s % per), v = *q >> sh & mask;
                const unsigned r = (encode ? v - last[c] : v + last[c]) & mask;
                last[c] = encode ? v : r;
                *q = (uint8_t)((*q & ~(mask << sh)) | r << sh);
            }
    }
}

APK_INLINE unsigned png_guess(unsigned type, unsigned a, unsigned b, unsigned c) { /* left, up, up left */
    int p, pa, pb, pc;
    switch (type) {
    case 0: return 0;
    case 1: return a;
    case 2: return b;
    case 3: return (a + b) >> 1;
    default:
        p = (int)b - (int)c;
        pc = (int)a - (int)c;
        pa = p < 0 ? -p : p;
        pb = pc < 0 ? -pc : pc;
        pc = p + pc < 0 ? -(p + pc) : p + pc;
        return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
    }
}

APK_INLINE uint32_t png_row(unsigned type, const uint8_t *s, const uint8_t *up, uint8_t *d, size_t row, unsigned bpp) {
    size_t i;
    uint32_t sum = 0; /* of the magnitudes: the usual guess at what compresses best */
    for (i = 0; i < row; i++) {
        const unsigned a = i >= bpp ? s[i - bpp] : 0, b = up ? up[i] : 0, c = up && i >= bpp ? up[i - bpp] : 0;
        const uint8_t v = (uint8_t)(s[i] - png_guess(type, a, b, c));
        sum += v < 128 ? v : 256u - v;
        if (d) d[i] = v;
    }
    return sum;
}

static uint32_t png_encode(unsigned type, const uint8_t *s, const uint8_t *up, uint8_t *d, size_t row, unsigned bpp) {
    switch (type) { /* one loop for each type */
    case 0: return png_row(0, s, up, d, row, bpp);
    case 1: return png_row(1, s, up, d, row, bpp);
    case 2: return png_row(2, s, up, d, row, bpp);
    case 3: return png_row(3, s, up, d, row, bpp);
    default: return png_row(4, s, up, d, row, bpp);
    }
}

APK_INLINE void png_undo(unsigned type, const uint8_t *s, const uint8_t *up, uint8_t *d, size_t row, unsigned bpp) {
    size_t i;
    for (i = 0; i < row; i++) {
        const unsigned a = i >= bpp ? d[i - bpp] : 0, b = up ? up[i] : 0, c = up && i >= bpp ? up[i - bpp] : 0;
        d[i] = (uint8_t)(s[i] + png_guess(type, a, b, c));
    }
}

static int predict_args(int predictor, unsigned colors, unsigned bits, size_t columns, const void *src, size_t n, const void *dst, size_t cap,
                        size_t *out_n, int encode, size_t *row, unsigned *bpp) {
    int rc;
    if (!out_n) return APACK_ERR_ARG;
    *out_n = 0;
    if ((rc = apack_predict_size(predictor, colors, bits, columns, n, encode, out_n)) != 0) return rc;
    if (*out_n > cap || (!src && n) || (!dst && *out_n)) {
        rc = *out_n > cap ? APACK_ERR_LIMIT : APACK_ERR_ARG;
        *out_n = 0;
        return rc;
    }
    return predict_row(predictor, colors, bits, columns, row, bpp);
}

int apack_predict_encode(int predictor, unsigned colors, unsigned bits, size_t columns, const void *src, size_t n, void *dst, size_t cap,
                         size_t *out_n) {
    const uint8_t *s = (const uint8_t *)src, *up = NULL;
    uint8_t *d = (uint8_t *)dst;
    size_t row;
    unsigned bpp;
    const int rc = predict_args(predictor, colors, bits, columns, src, n, dst, cap, out_n, 1, &row, &bpp);
    if (rc) return rc;
    if (predictor < 10) {
        if (n && d != s) memmove(d, s, n);
        for (; predictor == 2 && n; n -= row, d += row) tiff_row(d, row, columns, colors, bits, 1);
        return APACK_OK;
    }
    for (; n; n -= row, up = s, s += row, d += row + 1) {
        unsigned type = (unsigned)predictor - 10, t;
        if (type == 5) {
            uint32_t least = 0xffffffffu;
            for (t = 0; t < 5; t++) {
                const uint32_t sum = png_encode(t, s, up, NULL, row, bpp);
                if (sum < least) least = sum, type = t;
            }
        }
        d[0] = (uint8_t)type;
        png_encode(type, s, up, d + 1, row, bpp);
    }
    return APACK_OK;
}

int apack_predict_decode(int predictor, unsigned colors, unsigned bits, size_t columns, const void *src, size_t n, void *dst, size_t cap,
                         size_t *out_n) {
    const uint8_t *s = (const uint8_t *)src, *up = NULL;
    uint8_t *d = (uint8_t *)dst;
    size_t row;
    unsigned bpp;
    const int rc = predict_args(predictor, colors, bits, columns, src, n, dst, cap, out_n, 0, &row, &bpp);
    if (rc) return rc;
    if (predictor < 10) {
        if (n && d != s) memmove(d, s, n);
        for (; predictor == 2 && n; n -= row, d += row) tiff_row(d, row, columns, colors, bits, 0);
        return APACK_OK;
    }
    for (; n; n -= row + 1, up = d, s += row + 1, d += row) {
        const unsigned type = s[0]; /* read first: d may be s */
        switch (type) {
        case 0: memmove(d, s + 1, row); break;
        case 1: png_undo(1, s + 1, up, d, row, bpp); break;
        case 2: png_undo(2, s + 1, up, d, row, bpp); break;
        case 3: png_undo(3, s + 1, up, d, row, bpp); break;
        case 4: png_undo(4, s + 1, up, d, row, bpp); break;
        default: *out_n = 0; return APACK_ERR_CORRUPT;
        }
    }
    return APACK_OK;
}
