/*
 * apk_tar.c - TAR: ustar, PAX (x, g) and GNU (L, K, base-256 numbers), plain or through gzip or
 * Zstandard in one pass, front to back, with no temporary file.
 *
 * Reading: headers must pass their checksum (summed signed or unsigned), what follows them comes
 * out of the decoder as it is asked for. Sparse files are refused, not extracted wrong. Writing:
 * plain ustar headers, and a PAX header in front only for what ustar cannot say: names that are not
 * ASCII or too long, more than 8 GiB, times before 1970, large owner numbers.
 */
#include "apk_internal.h"

enum { BLOCK = 512, BUF = 1 << 16, META_MAX = 1 << 20, TAIL_MAX = 1 << 24 };
#define OCTAL_MAX(digits) (((uint64_t)1 << 3 * (digits)) - 1)

/* fields of a header: offset and size */
#define F_NAME 0, 100
#define F_MODE 100, 8
#define F_UID 108, 8
#define F_GID 116, 8
#define F_SIZE 124, 12
#define F_MTIME 136, 12
#define F_SUM 148, 8
#define F_LINK 157, 100
#define F_PREFIX 345, 155
enum { AT_TYPE = 156, AT_MAGIC = 257 };

/* what x and g headers (and GNU's L and K) say about the entry behind them */
typedef struct pax {
    apack_buf name, link;
    uint64_t size;
    int64_t mtime;
    uint32_t uid, gid;
    uint8_t has_name, has_link, has_size, has_mtime, has_uid, has_gid, sparse;
} pax;

struct apack_tar {
    apack_io io;
    uint64_t off, max_entry, max_total, total;
    apk_codec c;
    int kind, ended, err, any; /* ended: no byte is left; any: a header was seen */
    uint8_t *in;
    size_t in_at, in_n;
    pax all, one; /* from g headers; for the next entry only */
    apack_buf name, link, meta;
    apack_entry e;
    uint64_t left; /* of the entry's data */
    unsigned pad;
};

/* ------------------------------------------------------------------ reading: bytes */

/* up to n bytes of the archive; fewer only at its end */
static int get(apack_tar *t, uint8_t *dst, size_t n, size_t *got) {
    *got = 0;
    if (t->kind == APACK_TAR_PLAIN) {
        const uint64_t left = t->io.size - t->off;
        if (n > left) n = (size_t)left;
        if (n > t->max_total - t->total) return APACK_ERR_LIMIT;
        t->total += n;
        t->off += n;
        *got = n;
        return apk_io_read(&t->io, t->off - n, dst, n);
    }
    while (*got < n && !t->ended) {
        size_t used, k;
        int rc;
        if (t->in_at == t->in_n && t->off < t->io.size) {
            t->in_n = t->io.size - t->off < BUF ? (size_t)(t->io.size - t->off) : BUF;
            t->in_at = 0;
            if ((rc = apk_io_read(&t->io, t->off, t->in, t->in_n)) != 0) return rc;
            t->off += t->in_n;
        }
        rc = apk_codec_run(&t->c, t->in + t->in_at, t->in_n - t->in_at, &used, dst + *got, n - *got, &k, t->off == t->io.size);
        if (rc < 0) return rc;
        t->in_at += used;
        *got += k;
        if (k > t->max_total - t->total) return APACK_ERR_LIMIT;
        t->total += k;
        t->ended = rc == APACK_END;
    }
    return APACK_OK;
}

static int get_all(apack_tar *t, uint8_t *dst, size_t n) {
    size_t got;
    const int rc = get(t, dst, n, &got);
    return rc ? rc : got < n ? APACK_ERR_CORRUPT : APACK_OK;
}

static int skip(apack_tar *t, uint64_t n) {
    uint8_t trash[4096];
    if (t->kind == APACK_TAR_PLAIN) {
        if (n > t->io.size - t->off) return APACK_ERR_CORRUPT;
        t->off += n;
        return APACK_OK;
    }
    while (n) {
        const size_t k = n < sizeof trash ? (size_t)n : sizeof trash;
        const int rc = get_all(t, trash, k);
        if (rc) return rc;
        n -= k;
    }
    return APACK_OK;
}

int apack_tar_open(apack_tar **out, const apack_io *io, int compression, const apack_limits *limits) {
    apack_tar *t;
    uint8_t m[4] = {0, 0, 0, 0};
    int rc;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (!io || !io->read_at || compression < APACK_TAR_AUTO || compression > APACK_TAR_ZSTD) return APACK_ERR_ARG;
    if (!(t = (apack_tar *)apk_calloc(sizeof *t))) return APACK_ERR_NOMEM;
    t->io = *io;
    t->max_entry = apk_or_default(limits ? limits->max_entry_bytes : 0, APACK_MAX_OUT_DEFAULT);
    t->max_total = apk_or_default(limits ? limits->max_total_bytes : 0, 16 * APACK_MAX_OUT_DEFAULT);
    if (compression == APACK_TAR_AUTO) {
        if ((rc = apk_io_read(io, 0, m, io->size < 4 ? (size_t)io->size : 4)) != 0) goto fail;
        compression = m[0] == 0x1f && m[1] == 0x8b                                                       ? APACK_TAR_GZIP
                      : apk_le32(m) == 0xFD2FB528u || (apk_le32(m) & 0xfffffff0u) == 0x184D2A50u ? APACK_TAR_ZSTD
                                                                                                 : APACK_TAR_PLAIN;
    }
    t->kind = compression;
    rc = APACK_ERR_NOMEM;
    if (compression != APACK_TAR_PLAIN && !(t->in = (uint8_t *)apk_malloc(BUF))) goto fail;
    rc = APACK_OK;
    if (compression == APACK_TAR_GZIP) rc = apack_zdec_new(&t->c.zd, APACK_GZIP, APACK_NO_LIMIT);
    if (compression == APACK_TAR_ZSTD) rc = apack_zstd_dec_new(&t->c.sd, NULL, limits ? limits->max_window : 0, APACK_NO_LIMIT);
    if (rc) goto fail;
    *out = t;
    return APACK_OK;
fail:
    apack_tar_close(t);
    return rc;
}

void apack_tar_close(apack_tar *t) {
    if (!t) return;
    apk_codec_free(&t->c);
    apk_free(t->in);
    apk_free(t->all.name.p);
    apk_free(t->all.link.p);
    apk_free(t->one.name.p);
    apk_free(t->one.link.p);
    apk_free(t->name.p);
    apk_free(t->link.p);
    apk_free(t->meta.p);
    apk_free(t);
}

int apack_tar_compression(const apack_tar *t) { return t ? t->kind : APACK_ERR_ARG; }

/* ------------------------------------------------------------------ reading: headers */

/* octal digits, or a big-endian two's complement number behind a byte 0x80 or 0xff; 0: well formed */
static int number(const uint8_t *h, size_t at, size_t n, int64_t *v) {
    const uint8_t *p = h + at;
    uint64_t x = 0;
    size_t i = 0;
    *v = 0;
    if (p[0] == 0x80 || p[0] == 0xff) {
        const uint64_t sign = p[0] == 0xff ? ~(uint64_t)0 : 0;
        for (x = sign, i = 1; i < n; i++) {
            if ((x >> 55 & 0x1ff) != (sign & 0x1ff)) return -1; /* 8 more bits would not fit */
            x = x << 8 | p[i];
        }
        *v = sign ? -(int64_t)~x - 1 : (int64_t)x;
        return 0;
    }
    while (i < n && p[i] == ' ') i++;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) x = x << 3 | (p[i] & 7); /* at most 12 digits */
    *v = (int64_t)x;
    return i < n && p[i] && p[i] != ' ' ? -1 : 0;
}

static int sum_ok(const uint8_t *h) {
    int64_t said;
    int32_t u = 8 * ' ', s = u;
    int i;
    for (i = 0; i < BLOCK; i++) {
        if (i >= 148 && i < 156) continue;
        u += h[i];
        s += h[i] < 128 ? h[i] : h[i] - 256;
    }
    return !number(h, F_SUM, &said) && (said == u || said == s);
}

static int set(apack_buf *b, const void *p, size_t n) { /* a string with a NUL behind it, not counted */
    int rc;
    b->n = 0;
    if ((rc = apk_buf_room(b, n + 1)) != 0) return rc;
    if (n) memcpy(b->p, p, n);
    b->p[n] = 0;
    b->n = n;
    return APACK_OK;
}
static size_t field_len(const uint8_t *p, size_t n) {
    size_t i = 0;
    while (i < n && p[i]) i++;
    return i;
}

/* a decimal number, its fraction dropped (towards minus infinity) */
static int decimal(const uint8_t *p, size_t n, int64_t *v) {
    const int minus = n && p[0] == '-';
    uint64_t x = 0;
    size_t i = (size_t)minus;
    int part = 0;
    if (i == n || p[i] < '0' || p[i] > '9') return -1;
    for (; i < n && p[i] >= '0' && p[i] <= '9'; i++) {
        if (x > (INT64_MAX - 9) / 10) return -1;
        x = x * 10 + (p[i] - '0');
    }
    if (i < n && p[i] == '.')
        for (i++; i < n && p[i] >= '0' && p[i] <= '9'; i++) part |= p[i] != '0';
    if (i != n) return -1;
    *v = minus ? -(int64_t)x - part : (int64_t)x;
    return 0;
}

static int is_key(const uint8_t *p, size_t n, const char *key) { return n == strlen(key) && !memcmp(p, key, n); }

/* the records of an x or g header: "length key=value\n" */
static int records(pax *x, const uint8_t *p, size_t n) {
    while (n) {
        size_t len = 0, i = 0, k, vn;
        const uint8_t *v;
        int64_t num = 0;
        int rc = APACK_OK, bad = 0;
        while (i < n && i < 8 && p[i] >= '0' && p[i] <= '9') len = len * 10 + (p[i++] - '0');
        if (!i || i >= n || p[i] != ' ' || len > n || len < i + 3 || p[len - 1] != '\n') {
            /* some writers fill the last block with NULs and count them */
            for (i = 0; i < n && !p[i]; i++) {
            }
            return i == n ? APACK_OK : APACK_ERR_CORRUPT;
        }
        i++;
        for (k = i; k < len - 1 && p[k] != '='; k++) {
        }
        if (k == len - 1) return APACK_ERR_CORRUPT;
        v = p + k + 1;
        vn = len - 1 - (k + 1);
        k -= i;
#define KEY(s) is_key(p + i, k, s)
        if (KEY("path")) {
            x->has_name = vn != 0; /* an empty value takes an earlier one back */
            rc = set(&x->name, v, vn);
        } else if (KEY("linkpath")) {
            x->has_link = vn != 0;
            rc = set(&x->link, v, vn);
        } else if (KEY("size")) {
            x->has_size = vn != 0;
            bad = vn && (decimal(v, vn, &num) || num < 0);
            x->size = (uint64_t)num;
        } else if (KEY("mtime")) {
            x->has_mtime = vn != 0;
            bad = vn && decimal(v, vn, &num);
            x->mtime = num;
        } else if (KEY("uid") || KEY("gid")) {
            bad = vn && (decimal(v, vn, &num) || num < 0);
            if (num > UINT32_MAX) num = 0;
            if (p[i] == 'u') x->has_uid = vn != 0, x->uid = (uint32_t)num;
            else x->has_gid = vn != 0, x->gid = (uint32_t)num;
        } else if (k > 10 && !memcmp(p + i, "GNU.sparse", 10)) {
            x->sparse = 1;
        }
#undef KEY
        if (rc || bad) return rc ? rc : APACK_ERR_CORRUPT;
        p += len, n -= len;
    }
    return APACK_OK;
}

static void forget(pax *x) { x->has_name = x->has_link = x->has_size = x->has_mtime = x->has_uid = x->has_gid = x->sparse = 0; }

/* the archive's end was reached: what is left of a compressed stream must be sound too */
static int tail(apack_tar *t) {
    uint8_t trash[4096];
    uint64_t seen = 0;
    size_t got = 1;
    if (t->kind == APACK_TAR_PLAIN) return APACK_END;
    while (got) {
        const int rc = get(t, trash, sizeof trash, &got);
        if (rc) return rc;
        if ((seen += got) > TAIL_MAX) return APACK_ERR_LIMIT;
    }
    return APACK_END;
}

static int next(apack_tar *t) {
    uint8_t h[BLOCK];
    apack_entry *const e = &t->e;
    int rc, i, type, data;
    int64_t size, v;
    const pax *x;
    if ((rc = skip(t, t->left)) != 0 || (rc = skip(t, t->pad)) != 0) return rc;
    t->left = t->pad = 0;
    forget(&t->one);
    for (;;) {
        size_t got;
        if ((rc = get(t, h, BLOCK, &got)) != 0) return rc;
        if (!got && t->any == 1) return APACK_END; /* no end mark: many writers forget it */
        if (got < BLOCK) return APACK_ERR_CORRUPT;
        for (i = 0; i < BLOCK && !h[i]; i++) {
        }
        if (i == BLOCK) return t->any == 2 ? APACK_ERR_CORRUPT : tail(t);
        if (!sum_ok(h) || number(h, F_SIZE, &size) || size < 0) return APACK_ERR_CORRUPT;
        type = h[AT_TYPE];
        t->any = 1;
        if (type != 'x' && type != 'g' && type != 'X' && type != 'L' && type != 'K') break;
        t->any = 2; /* an entry must follow */
        if (size > META_MAX) return APACK_ERR_LIMIT;
        t->meta.n = 0;
        if ((rc = apk_buf_room(&t->meta, (size_t)size + 1)) != 0 || (rc = get_all(t, t->meta.p, (size_t)size)) != 0 ||
            (rc = skip(t, -(uint64_t)size & (BLOCK - 1))) != 0)
            return rc;
        if (type == 'L') {
            t->one.has_name = 1;
            rc = set(&t->one.name, t->meta.p, field_len(t->meta.p, (size_t)size));
        } else if (type == 'K') {
            t->one.has_link = 1;
            rc = set(&t->one.link, t->meta.p, field_len(t->meta.p, (size_t)size));
        } else {
            rc = records(type == 'g' ? &t->all : &t->one, t->meta.p, (size_t)size);
        }
        if (type == 'g') t->any = 1;
        if (rc) return rc;
    }
    if (type == 'S' || t->one.sparse || t->all.sparse) return APACK_ERR_UNSUPPORTED;
    memset(e, 0, sizeof *e);
    /* the header's own values */
    t->name.n = 0;
    if (!memcmp(h + AT_MAGIC, "ustar", 6) && h[345]) { /* not GNU's "ustar  ", which has times there */
        const size_t pn = field_len(h + 345, 155), n = field_len(h, 100);
        uint8_t joined[257];
        memcpy(joined, h + 345, pn);
        joined[pn] = '/';
        memcpy(joined + pn + 1, h, n);
        rc = set(&t->name, joined, pn + 1 + n);
    } else {
        rc = set(&t->name, h, field_len(h, 100));
    }
    if (!rc) rc = set(&t->link, h + 157, field_len(h + 157, 100));
    if (rc) return rc;
    e->mode = number(h, F_MODE, &v) ? 0 : (uint32_t)v & 07777;
    e->uid = number(h, F_UID, &v) || v < 0 || v > UINT32_MAX ? 0 : (uint32_t)v;
    e->gid = number(h, F_GID, &v) || v < 0 || v > UINT32_MAX ? 0 : (uint32_t)v;
    e->mtime = number(h, F_MTIME, &v) ? 0 : v;
    /* what g headers say, then what the entry's own say */
    for (x = &t->all, i = 0; i < 2; i++, x = &t->one) {
        if (x->has_name && (rc = set(&t->name, x->name.p, x->name.n)) != 0) return rc;
        if (x->has_link && (rc = set(&t->link, x->link.p, x->link.n)) != 0) return rc;
        if (x->has_size) size = (int64_t)x->size;
        if (x->has_mtime) e->mtime = x->mtime;
        if (x->has_uid) e->uid = x->uid;
        if (x->has_gid) e->gid = x->gid;
    }
    data = type < '1' || type > '6'; /* links, devices and directories have none, whatever size says */
    e->type = type == '1' ? APACK_TYPE_HARDLINK : type == '2' ? APACK_TYPE_SYMLINK : type == '5' || type == 'D' ? APACK_TYPE_DIR
              : type == '3' || type == '4' || type == '6' || type == 'V' || type == 'M' ? APACK_TYPE_OTHER : APACK_TYPE_FILE;
    if (type == 0 && t->name.n && t->name.p[t->name.n - 1] == '/') e->type = APACK_TYPE_DIR; /* before ustar */
    t->left = data ? (uint64_t)size : 0;
    t->pad = (unsigned)(-t->left & (BLOCK - 1));
    if (t->kind == APACK_TAR_PLAIN && (t->left > t->io.size - t->off)) return APACK_ERR_CORRUPT;
    e->size = e->packed = t->left;
    e->name = (const char *)t->name.p;
    e->name_len = t->name.n;
    e->link = e->type == APACK_TYPE_SYMLINK || e->type == APACK_TYPE_HARDLINK ? (const char *)t->link.p : "";
    e->link_len = *e->link ? t->link.n : 0;
    e->unsafe = apack_path_check(e->name, e->name_len) != 0;
    return APACK_OK;
}

int apack_tar_next(apack_tar *t, apack_entry *e) {
    int rc;
    if (!t || !e) return APACK_ERR_ARG;
    memset(e, 0, sizeof *e);
    if (t->err) return t->err;
    if ((rc = next(t)) != 0) {
        t->left = t->pad = 0;
        t->e.name = NULL;
        return t->err = rc; /* the end stays the end */
    }
    *e = t->e;
    return APACK_OK;
}

int apack_tar_read(apack_tar *t, void *dst, size_t cap, size_t *n) {
    int rc;
    if (!t || !n || (!dst && cap)) return APACK_ERR_ARG;
    *n = 0;
    if (t->err) return t->err < 0 ? t->err : APACK_OK;
    if (t->e.size > t->max_entry) return APACK_ERR_LIMIT;
    if (cap > t->left) cap = (size_t)t->left;
    if (!cap) return APACK_OK;
    if ((rc = get_all(t, (uint8_t *)dst, cap)) != 0) return t->err = rc;
    t->left -= cap;
    *n = cap;
    return APACK_OK;
}

#if !APK_WASM
static int pull(void *ctx, void *dst, size_t cap, size_t *n) { return apack_tar_read((apack_tar *)ctx, dst, cap, n); }

int apack_tar_extract_to(apack_tar *t, const char *dir) {
    int rc, skipped;
    if (!t || !dir) return APACK_ERR_ARG;
    if (t->err || !t->e.name) return t->err < 0 ? t->err : APACK_ERR_ARG;
    rc = apk_place(dir, &t->e, t->e.link, t->e.link_len, pull, t, &skipped);
    return !rc && skipped ? APACK_ERR_UNSUPPORTED : rc;
}
#endif

/* ------------------------------------------------------------------ writing */

struct apack_tar_writer {
    apack_io out;
    int flags, err;
    apk_codec c;
    int coded;
    uint8_t *in, *tmp;
    apack_buf pax;
};

int apack_tar_writer_new(apack_tar_writer **out, const apack_io *io, int compression, int level, int flags) {
    apack_tar_writer *w;
    int rc = APACK_OK;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (!io || !io->write || (flags & ~APACK_DETERMINISTIC) || compression < APACK_TAR_PLAIN || compression > APACK_TAR_ZSTD || level < 0 || level > 9)
        return APACK_ERR_ARG;
    if (!(w = (apack_tar_writer *)apk_calloc(sizeof *w))) return APACK_ERR_NOMEM;
    w->out = *io;
    w->flags = flags;
    w->coded = compression != APACK_TAR_PLAIN;
    if (!(w->in = (uint8_t *)apk_malloc(2 * BUF))) rc = APACK_ERR_NOMEM;
    else if (compression == APACK_TAR_GZIP) rc = apack_zenc_new(&w->c.ze, APACK_GZIP, level);
    else if (compression == APACK_TAR_ZSTD) rc = apack_zstd_enc_new(&w->c.se, level, 1, APACK_NO_LIMIT, NULL);
    if (rc) {
        apack_tar_writer_free(w);
        return rc;
    }
    w->tmp = w->in + BUF;
    *out = w;
    return APACK_OK;
}

void apack_tar_writer_free(apack_tar_writer *w) {
    if (!w) return;
    apk_codec_free(&w->c);
    apk_free(w->in);
    apk_free(w->pax.p);
    apk_free(w);
}

static int emit(apack_tar_writer *w, const uint8_t *p, size_t n, int finish) {
    if (!w->coded) {
        const int rc = n ? w->out.write(w->out.ctx, p, n) : APACK_OK;
        return rc > 0 ? APACK_ERR_IO : rc;
    }
    for (;;) {
        size_t used, k;
        int rc = apk_codec_run(&w->c, p, n, &used, w->tmp, BUF, &k, finish), wrc;
        if (rc < 0) return rc;
        if (k && (wrc = w->out.write(w->out.ctx, w->tmp, k)) != 0) return wrc > 0 ? APACK_ERR_IO : wrc;
        p += used, n -= used;
        if (rc == APACK_END || (!finish && !n && k < BUF)) return APACK_OK;
    }
}

/* octal with a NUL behind it; what does not fit: base-256 */
static void put_number(uint8_t *h, size_t at, size_t n, int64_t v) {
    uint8_t *const p = h + at;
    size_t i;
    if (v >= 0 && (uint64_t)v <= OCTAL_MAX(n - 1)) {
        for (i = n - 1; i-- > 0; v >>= 3) p[i] = (uint8_t)('0' + (v & 7));
        return;
    }
    for (i = n; i-- > 1;) {
        const uint64_t u = (uint64_t)v;
        p[i] = (uint8_t)(n - 1 - i < 8 ? u >> 8 * (n - 1 - i) : v < 0 ? 0xff : 0);
    }
    p[0] = v < 0 ? 0xff : 0x80;
}

static int put_header(apack_tar_writer *w, uint8_t *h, int type) {
    unsigned sum = 0;
    int i;
    h[AT_TYPE] = (uint8_t)type;
    memcpy(h + AT_MAGIC, "ustar\0" "00", 8);
    memset(h + 148, ' ', 8);
    for (i = 0; i < BLOCK; i++) sum += h[i];
    put_number(h, 148, 7, sum); /* six digits, NUL, space */
    return emit(w, h, BLOCK, 0);
}

/* "length key=value\n", the length counting itself */
static int record(apack_buf *b, const char *key, const char *v, size_t vn) {
    char num[24];
    size_t body = strlen(key) + vn + 3, len = body, k, d;
    int rc;
    for (;;) { /* the number of digits may add one more digit */
        for (d = 1, k = len; k >= 10; k /= 10) d++;
        if (body + d == len) break;
        len = body + d;
    }
    for (k = len, num[d] = ' '; d-- > 0; k /= 10) num[d] = (char)('0' + k % 10);
    if ((rc = apk_buf_put(b, num, len - body + 1)) != 0 || (rc = apk_buf_put(b, key, strlen(key))) != 0 || (rc = apk_buf_put(b, "=", 1)) != 0 ||
        (rc = apk_buf_put(b, v, vn)) != 0)
        return rc;
    return apk_buf_put(b, "\n", 1);
}
static int record_number(apack_buf *b, const char *key, int64_t v) {
    char s[24];
    size_t i = sizeof s;
    uint64_t u = v < 0 ? 0 - (uint64_t)v : (uint64_t)v;
    do s[--i] = (char)('0' + u % 10);
    while (u /= 10);
    if (v < 0) s[--i] = '-';
    return record(b, key, s + i, sizeof s - i);
}

static int pad(apack_tar_writer *w, uint64_t n) {
    static const uint8_t zero[BLOCK];
    return emit(w, zero, (size_t)(-n & (BLOCK - 1)), 0);
}

/* a name of up to 256 bytes over the prefix and name fields, cut at a slash; 0: it does not fit */
static int split(uint8_t *h, const char *s, size_t n) {
    size_t i;
    if (n <= 100) {
        memcpy(h, s, n);
        return 1;
    }
    if (n <= 256)
        for (i = n - 101; i <= 155 && i < n - 1; i++)
            if (i && s[i] == '/') {
                memcpy(h + 345, s, i);
                memcpy(h, s + i + 1, n - i - 1);
                return 1;
            }
    memcpy(h, s, 100); /* a reader without PAX sees this much */
    return 0;
}

static int add(apack_tar_writer *w, const apack_entry *e, const apack_io *src) {
    const int fixed = w->flags & APACK_DETERMINISTIC, dir = e->type == APACK_TYPE_DIR, link = e->type == APACK_TYPE_SYMLINK || e->type == APACK_TYPE_HARDLINK;
    const uint64_t size = e->type == APACK_TYPE_FILE && src ? src->size : 0;
    const int64_t mtime = fixed ? 0 : e->mtime;
    const uint32_t uid = fixed ? 0 : e->uid, gid = fixed ? 0 : e->gid;
    uint32_t mode = e->mode & 07777;
    const size_t ln = link ? e->link_len : 0;
    uint8_t h[BLOCK];
    apack_buf name;
    uint64_t at;
    int rc = APACK_OK;
    memset(&name, 0, sizeof name);
    memset(h, 0, sizeof h);
    if (fixed || !mode) mode = dir ? 0755 : e->type == APACK_TYPE_SYMLINK ? 0777 : 0644;
    if ((rc = apk_buf_put(&name, e->name, e->name_len)) != 0) goto done;
    if (dir && e->name[e->name_len - 1] != '/' && (rc = apk_buf_put(&name, "/", 1)) != 0) goto done;
    w->pax.n = 0;
    if (!split(h, (const char *)name.p, name.n) || apk_utf8((const char *)name.p, name.n)) rc = record(&w->pax, "path", (const char *)name.p, name.n);
    if (ln) memcpy(h + 157, e->link, ln < 100 ? ln : 100);
    if (!rc && ln && (ln > 100 || apk_utf8(e->link, ln))) rc = record(&w->pax, "linkpath", e->link, ln);
    if (!rc && size > OCTAL_MAX(11)) rc = record_number(&w->pax, "size", (int64_t)size);
    if (!rc && (mtime < 0 || (uint64_t)mtime > OCTAL_MAX(11))) rc = record_number(&w->pax, "mtime", mtime);
    if (!rc && uid > OCTAL_MAX(7)) rc = record_number(&w->pax, "uid", uid);
    if (!rc && gid > OCTAL_MAX(7)) rc = record_number(&w->pax, "gid", gid);
    if (rc) goto done;
    if (w->pax.n) {
        uint8_t x[BLOCK];
        rc = APACK_ERR_LIMIT;
        if (w->pax.n > META_MAX) goto done; /* our own reader's limit */
        memset(x, 0, sizeof x);
        memcpy(x, "././@PaxHeader", 14);
        put_number(x, F_MODE, 0644), put_number(x, F_UID, 0), put_number(x, F_GID, 0);
        put_number(x, F_SIZE, (int64_t)w->pax.n), put_number(x, F_MTIME, 0);
        if ((rc = put_header(w, x, 'x')) != 0 || (rc = emit(w, w->pax.p, w->pax.n, 0)) != 0 || (rc = pad(w, w->pax.n)) != 0) goto done;
    }
    put_number(h, F_MODE, mode), put_number(h, F_UID, uid), put_number(h, F_GID, gid);
    put_number(h, F_SIZE, (int64_t)size), put_number(h, F_MTIME, mtime);
    rc = put_header(w, h, dir ? '5' : e->type == APACK_TYPE_SYMLINK ? '2' : e->type == APACK_TYPE_HARDLINK ? '1' : '0');
    for (at = 0; !rc && at < size;) {
        const size_t k = size - at < BUF ? (size_t)(size - at) : BUF;
        if (!(rc = apk_io_read(src, at, w->in, k))) rc = emit(w, w->in, k, 0);
        at += k;
    }
    if (!rc) rc = pad(w, size);
done:
    apk_free(name.p);
    return rc > 0 ? APACK_ERR_IO : rc;
}

int apack_tar_add(apack_tar_writer *w, const apack_entry *e, const apack_io *src) {
    if (!w || !e || !e->name || (src && src->size && !src->read_at)) return APACK_ERR_ARG;
    if (w->err) return w->err;
    if (e->type < APACK_TYPE_FILE || e->type > APACK_TYPE_HARDLINK) return APACK_ERR_UNSUPPORTED;
    if (apack_path_check(e->name, e->name_len)) return APACK_ERR_PATH;
    if (e->type == APACK_TYPE_SYMLINK || e->type == APACK_TYPE_HARDLINK) {
        size_t i;
        if (!e->link || !e->link_len) return APACK_ERR_ARG;
        for (i = 0; i < e->link_len; i++)
            if (!e->link[i]) return APACK_ERR_ARG;
    }
    if (src && src->size > INT64_MAX) return APACK_ERR_LIMIT;
    return w->err = add(w, e, src);
}

int apack_tar_finish(apack_tar_writer *w) {
    static const uint8_t zero[2 * BLOCK];
    int rc;
    if (!w) return APACK_ERR_ARG;
    if (w->err) return w->err;
    rc = emit(w, zero, sizeof zero, 1);
    w->err = rc ? rc : APACK_ERR_ARG; /* nothing can follow */
    return rc;
}
