/*
 * apk_zip.c - ZIP and ZIP64 (APPNOTE 6.3): Store, Deflate and Zstandard entries.
 *
 * Reading starts at the end record, whose comment must end where the file ends, and takes the
 * whole central directory into memory: names stay in it, one item per entry holds the rest. Bytes
 * in front of the archive (a self-extractor) shift every offset. Entries that share bytes, the
 * trick of quadratic zip bombs, are refused when the archive is opened.
 *
 * Writing needs no seek: entries up to 4 MiB are compressed in memory first (and stored when that
 * does not help), larger ones go out as they are compressed, with their sizes behind them (bit 3).
 */
#include "apk_internal.h"

enum { BUF = 1 << 16, SMALL = 1 << 22, LINK_MAX = 1 << 16, CD_MAX = 1 << 29 };
#define SIG_LOCAL 0x04034b50u
#define SIG_CENTRAL 0x02014b50u
#define SIG_DESC 0x08074b50u
#define SIG_END 0x06054b50u
#define SIG_END64 0x06064b50u
#define SIG_LOC64 0x07064b50u
#define FULL 0xffffffffu

typedef struct item {
    uint64_t off, packed, size; /* off: of the local header, from the start of the file */
    uint64_t limit;             /* where the next entry or the directory starts: its data ends before */
    int64_t mtime;
    size_t raw, name; /* in z->cd: the name as stored, and as UTF-8 */
    uint32_t name_len, crc, mode;
    uint16_t raw_len, method, flags;
    uint8_t type, unsafe;
} item;

struct apack_zip {
    apack_io io;
    uint64_t max_entry, max_total, max_window, total, dir_at; /* dir_at: the central directory's place */
    apack_buf cd;
    item *items;
    size_t n;
    apk_codec c; /* one Deflate and one Zstandard decoder, made when first needed */
    apack_zdec *zd;
    apack_zstd_dec *sd;
    uint8_t *in;
    /* the entry being read */
    const item *cur;
    uint64_t at, left, made;
    size_t in_at, in_n;
    uint32_t crc;
    int ended;
};

/* ------------------------------------------------------------------ names and times */

static const uint16_t CP437[128] = {
    0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7, 0x00ea, 0x00eb, 0x00e8, 0x00ef, 0x00ee, 0x00ec, 0x00c4, 0x00c5,
    0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9, 0x00ff, 0x00d6, 0x00dc, 0x00a2, 0x00a3, 0x00a5, 0x20a7, 0x0192,
    0x00e1, 0x00ed, 0x00f3, 0x00fa, 0x00f1, 0x00d1, 0x00aa, 0x00ba, 0x00bf, 0x2310, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557, 0x255d, 0x255c, 0x255b, 0x2510,
    0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x255e, 0x255f, 0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256b, 0x256a, 0x2518, 0x250c, 0x2588, 0x2584, 0x258c, 0x2590, 0x2580,
    0x03b1, 0x00df, 0x0393, 0x03c0, 0x03a3, 0x03c3, 0x00b5, 0x03c4, 0x03a6, 0x0398, 0x03a9, 0x03b4, 0x221e, 0x03c6, 0x03b5, 0x2229,
    0x2261, 0x00b1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00f7, 0x2248, 0x00b0, 0x2219, 0x00b7, 0x221a, 0x207f, 0x00b2, 0x25a0, 0x00a0};

/* a DOS date and time, which has no time zone: taken as UTC */
static int64_t from_dos(uint32_t time, uint32_t date) {
    int64_t c[6];
    c[0] = 1980 + (date >> 9), c[1] = date >> 5 & 15, c[2] = date & 31;
    c[3] = time >> 11, c[4] = time >> 5 & 63, c[5] = 2 * (time & 31);
    if (c[1] < 1 || c[1] > 12) c[1] = 1;
    if (!c[2]) c[2] = 1;
    return apk_seconds(c);
}
static uint32_t to_dos(int64_t t) { /* date << 16 | time, within 1980 to 2107 */
    int64_t c[6];
    apk_civil(t < 315532800 ? 315532800 : t > 4354819198 ? 4354819198 : t, c);
    return (uint32_t)((c[0] - 1980) << 25 | c[1] << 21 | c[2] << 16 | c[3] << 11 | c[4] << 5 | c[5] / 2);
}

/* ------------------------------------------------------------------ reading: the directory */

/* the extra fields of a central header; name: the Info-ZIP Unicode path, if it is there and valid */
static int extras(item *it, const uint8_t *p, size_t n, uint32_t name_crc, const uint8_t **name, size_t *name_n) {
    int need = (it->size == FULL) + (it->packed == FULL) + (it->off == FULL);
    while (n >= 4) {
        const uint32_t id = apk_le16(p);
        const size_t k = apk_le16(p + 2);
        const uint8_t *q = p + 4;
        if (k > n - 4) break; /* padding or damage: what was found so far counts */
        if (id == 1 && need) {
            size_t left = k;
            uint64_t *const f[3] = {&it->size, &it->packed, &it->off};
            int i;
            for (i = 0; i < 3; i++) {
                if (*f[i] != FULL) continue;
                if (left < 8) return APACK_ERR_CORRUPT;
                *f[i] = apk_le64(q);
                q += 8, left -= 8;
            }
            need = 0;
        } else if (id == 0x7075 && k > 5 && q[0] == 1 && apk_le32(q + 1) == name_crc && apk_utf8((const char *)q + 5, k - 5) >= 0) {
            *name = q + 5;
            *name_n = k - 5;
        } else if (id == 0x5455 && k >= 5 && (q[0] & 1)) {
            it->mtime = (int32_t)apk_le32(q + 1);
        } else if (id == 0x000a && k >= 32 && apk_le16(q + 4) == 1 && apk_le16(q + 6) >= 24) { /* NTFS: 100 ns since 1601 */
            it->mtime = (int64_t)(apk_le64(q + 8) / 10000000u) - 11644473600;
        }
        p += 4 + k, n -= 4 + k;
    }
    return APACK_OK; /* no ZIP64 field: the size is 4 GiB - 1, or an offset check fails */
}

/* the name as UTF-8 at the end of cd, for one that is something else in the header */
static int add_name(apack_zip *z, item *it, const uint8_t *p, size_t n, int cp437) {
    size_t i;
    int rc = APACK_OK;
    /* p may point into cd: room first, for all of it */
    const int inside = p >= z->cd.p && p < z->cd.p + z->cd.n;
    const size_t at = inside ? (size_t)(p - z->cd.p) : 0;
    if ((rc = apk_buf_room(&z->cd, 3 * n + 1)) != 0) return rc;
    if (inside) p = z->cd.p + at;
    it->name = z->cd.n;
    for (i = 0; i < n; i++) {
        uint8_t *const o = z->cd.p + z->cd.n;
        const unsigned c = cp437 && p[i] >= 128 ? CP437[p[i] - 128] : p[i];
        if (!cp437 || c < 0x80) {
            o[0] = (uint8_t)c;
            z->cd.n += 1;
        } else if (c < 0x800) {
            o[0] = (uint8_t)(0xc0 | c >> 6), o[1] = (uint8_t)(0x80 | (c & 63));
            z->cd.n += 2;
        } else {
            o[0] = (uint8_t)(0xe0 | c >> 12), o[1] = (uint8_t)(0x80 | (c >> 6 & 63)), o[2] = (uint8_t)(0x80 | (c & 63));
            z->cd.n += 3;
        }
    }
    it->name_len = (uint32_t)(z->cd.n - it->name);
    z->cd.p[z->cd.n++] = 0;
    return APACK_OK;
}

/* the central header at cd + at, of size bytes: its length, or an error */
static int64_t central(apack_zip *z, size_t at, size_t size, uint64_t base) {
    item *const it = &z->items[z->n];
    const uint8_t *p = z->cd.p + at, *uni = NULL;
    size_t nl, el, cl, uni_n = 0;
    uint32_t attr;
    unsigned host, kind;
    int rc, plain;
    if (size < 46 || apk_le32(p) != SIG_CENTRAL) return APACK_ERR_CORRUPT;
    nl = apk_le16(p + 28), el = apk_le16(p + 30), cl = apk_le16(p + 32);
    if (nl + el + cl > size - 46) return APACK_ERR_CORRUPT;
    memset(it, 0, sizeof *it);
    host = p[5];
    it->flags = (uint16_t)apk_le16(p + 8);
    it->method = (uint16_t)apk_le16(p + 10);
    it->mtime = from_dos(apk_le16(p + 12), apk_le16(p + 14));
    it->crc = apk_le32(p + 16);
    it->packed = apk_le32(p + 20);
    it->size = apk_le32(p + 24);
    it->off = apk_le32(p + 42);
    attr = apk_le32(p + 38);
    if (apk_le16(p + 34) != 0 && apk_le16(p + 34) != 0xffff) return APACK_ERR_UNSUPPORTED; /* on another disk */
    if ((rc = extras(it, p + 46 + nl, el, apack_crc32(0, p + 46, nl), &uni, &uni_n)) != 0) return rc;
    if (it->off > z->dir_at - base) return APACK_ERR_CORRUPT;
    it->off += base;
    if (it->off > z->dir_at || z->dir_at - it->off < 30 + nl || it->packed > z->dir_at - it->off - 30 - nl) return APACK_ERR_CORRUPT;
    if (it->method == APACK_STORE && it->packed != it->size && !(it->flags & 1)) return APACK_ERR_CORRUPT;
    /* the name moves down by one byte, over the header's last one: that makes room for a NUL */
    it->raw = it->name = at + 45;
    it->raw_len = (uint16_t)nl;
    it->name_len = (uint32_t)nl;
    plain = apk_utf8((const char *)p + 46, nl) >= 0;
    if (nl) memmove(z->cd.p + at + 45, p + 46, nl);
    /* well-formed UTF-8 counts as that without flag 11 too: CP437 text hardly ever is */
    if (uni) rc = add_name(z, it, uni, uni_n, 0);
    else if (!plain) rc = add_name(z, it, z->cd.p + it->raw, nl, 1);
    if (rc) return rc;
    z->cd.p[at + 45 + nl] = 0;
    kind = attr >> 28; /* Unix file type */
    it->mode = attr >> 16 & 07777;
    if ((host != 3 && host != 19) || !(attr >> 16)) kind = attr & 0x10 ? 4 : 8, it->mode = 0;
    if (it->name_len && z->cd.p[it->name + it->name_len - 1] == '/') kind = 4;
    it->type = kind == 4 ? APACK_TYPE_DIR : kind == 10 ? APACK_TYPE_SYMLINK : kind == 8 || !kind ? APACK_TYPE_FILE : APACK_TYPE_OTHER;
    if (!it->mode) it->mode = it->type == APACK_TYPE_DIR ? 0755 : 0644;
    it->unsafe = apack_path_check((const char *)z->cd.p + it->name, it->name_len) != 0;
    return (int64_t)(46 + nl + el + cl);
}

static int by_offset(const void *a, const void *b, void *ctx) {
    const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    (void)ctx;
    return x < y ? -1 : x > y;
}

/* No two entries may share a byte: by the directory's numbers here, and by each one's limit once
 * its local header has told how long the extra field in front of the data is. */
static int apart(apack_zip *z) {
    uint64_t *v;
    size_t i;
    int rc = APACK_OK;
#define SPAN(it) (30 + (it)->raw_len + (it)->packed)
    for (i = 1; i < z->n && z->items[i].off >= z->items[i - 1].off + SPAN(&z->items[i - 1]); i++) {
    }
    if (i >= z->n) { /* in order already, as nearly always */
        for (i = 0; i < z->n; i++) z->items[i].limit = i + 1 < z->n ? z->items[i + 1].off : z->dir_at;
        return APACK_OK;
    }
    if (z->n > APK_ALLOC_MAX / (2 * sizeof *v)) return APACK_ERR_LIMIT;
    if (!(v = (uint64_t *)apk_malloc(z->n * 2 * sizeof *v))) return APACK_ERR_NOMEM;
    for (i = 0; i < z->n; i++) v[2 * i] = z->items[i].off, v[2 * i + 1] = i;
    apk_sort(v, z->n, 2 * sizeof *v, by_offset, NULL);
    for (i = 0; i < z->n; i++) {
        item *const it = &z->items[(size_t)v[2 * i + 1]];
        it->limit = i + 1 < z->n ? v[2 * i + 2] : z->dir_at;
        if (it->limit < it->off + SPAN(it)) rc = APACK_ERR_CORRUPT;
    }
#undef SPAN
    apk_free(v);
    return rc;
}

/* the end record and, before it, ZIP64's: where the directory is, its size and number of entries */
static int find_end(apack_zip *z, uint64_t *dir, uint64_t *dir_n, uint64_t *count, uint64_t *base) {
    const uint64_t size = z->io.size;
    const size_t tail = size < 22 + 65535 + 20 ? (size_t)size : 22 + 65535 + 20;
    uint8_t *t, r[56];
    const uint8_t *e = NULL;
    uint64_t end, off;
    size_t i;
    int rc, big = 0;
    if (size < 22) return APACK_ERR_CORRUPT;
    if (!(t = (uint8_t *)apk_malloc(tail))) return APACK_ERR_NOMEM;
    if ((rc = apk_io_read(&z->io, size - tail, t, tail)) != 0) goto done;
    for (i = tail - 22 + 1; !e && i-- > 0;)
        if (apk_le32(t + i) == SIG_END && apk_le16(t + i + 20) == tail - 22 - i) e = t + i;
    rc = APACK_ERR_CORRUPT;
    if (!e) goto done;
    end = size - tail + (uint64_t)(e - t);
    *count = apk_le16(e + 10);
    *dir_n = apk_le32(e + 12);
    off = apk_le32(e + 16);
    if (e - t >= 20 && apk_le32(e - 20) == SIG_LOC64 && end >= 20 + 56) {
        const uint64_t said = apk_le64(e - 12);
        uint64_t at = said; /* as written; with bytes in front of the archive: right before the locator */
        if (apk_le32(e - 4) > 1) {
            rc = APACK_ERR_UNSUPPORTED;
            goto done;
        }
        for (i = 0; i < 2; i++, at = end - 20 - 56) {
            if (at > end - 20 - 56) continue;
            if ((rc = apk_io_read(&z->io, at, r, 56)) != 0) goto done;
            if (apk_le32(r) == SIG_END64 && apk_le64(r + 4) >= 44 && apk_le64(r + 4) == end - 20 - 12 - at) break;
        }
        rc = APACK_ERR_CORRUPT;
        if (i == 2) goto done;
        big = 1;
        if (apk_le32(r + 16) || apk_le32(r + 20) || apk_le64(r + 24) != apk_le64(r + 32)) {
            rc = APACK_ERR_UNSUPPORTED;
            goto done;
        }
        *count = apk_le64(r + 32);
        *dir_n = apk_le64(r + 40);
        off = apk_le64(r + 48);
        end = at;
    } else if (apk_le16(e + 4) || apk_le16(e + 6) || apk_le16(e + 8) != apk_le16(e + 10)) {
        rc = APACK_ERR_UNSUPPORTED; /* a part of a split archive */
        goto done;
    }
    if (*dir_n > end || off > end - *dir_n) goto done;
    *dir = end - *dir_n;
    *base = *dir - off;
    rc = *dir_n > CD_MAX || *dir_n > APK_ALLOC_MAX / 2 ? APACK_ERR_LIMIT : big;
done:
    apk_free(t);
    return rc;
}

int apack_zip_open(apack_zip **out, const apack_io *io, const apack_limits *limits) {
    apack_zip *z;
    uint64_t dir = 0, dir_n = 0, count = 0, base = 0;
    size_t at = 0, cap = 0;
    int rc, big;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (!io || !io->read_at) return APACK_ERR_ARG;
    if (!(z = (apack_zip *)apk_calloc(sizeof *z))) return APACK_ERR_NOMEM;
    z->io = *io;
    z->max_entry = apk_or_default(limits ? limits->max_entry_bytes : 0, APACK_MAX_OUT_DEFAULT);
    z->max_total = apk_or_default(limits ? limits->max_total_bytes : 0, 16 * APACK_MAX_OUT_DEFAULT);
    z->max_window = apk_or_default(limits ? limits->max_window : 0, APACK_MAX_WINDOW_DEFAULT);
    if ((rc = big = find_end(z, &dir, &dir_n, &count, &base)) < 0) goto fail;
    z->dir_at = dir;
    rc = APACK_ERR_NOMEM;
    if (!(z->in = (uint8_t *)apk_malloc(BUF)) || !(z->cd.p = (uint8_t *)apk_malloc((size_t)dir_n + 1))) goto fail;
    z->cd.n = (size_t)dir_n;
    z->cd.cap = (size_t)dir_n + 1;
    if ((rc = apk_io_read(io, dir, z->cd.p, z->cd.n)) != 0) goto fail;
    while (at < dir_n) {
        int64_t k;
        if (z->n == cap) { /* an entry takes 46 bytes of the directory at least */
            item *p;
            cap = cap ? 2 * cap : 16;
            if (cap > APK_ALLOC_MAX / sizeof *p) {
                rc = APACK_ERR_LIMIT;
                goto fail;
            }
            if (!(p = (item *)apk_realloc(z->items, cap * sizeof *p))) {
                rc = APACK_ERR_NOMEM;
                goto fail;
            }
            z->items = p;
        }
        if ((k = central(z, at, (size_t)dir_n - at, base)) < 0) {
            rc = (int)k;
            goto fail;
        }
        at += (size_t)k;
        z->n++;
    }
    rc = APACK_ERR_CORRUPT;
    if (big ? z->n != count : (z->n & 0xffff) != count) goto fail; /* some writers let 16 bits wrap instead of ZIP64 */
    if ((rc = apart(z)) != 0) goto fail;
    *out = z;
    return APACK_OK;
fail:
    apack_zip_close(z);
    return rc;
}

void apack_zip_close(apack_zip *z) {
    if (!z) return;
    apack_zdec_free(z->zd);
    apack_zstd_dec_free(z->sd);
    apk_free(z->cd.p);
    apk_free(z->items);
    apk_free(z->in);
    apk_free(z);
}

size_t apack_zip_count(const apack_zip *z) { return z ? z->n : 0; }

int apack_zip_entry(const apack_zip *z, size_t i, apack_entry *e) {
    const item *it;
    if (!z || !e || i >= z->n) return APACK_ERR_ARG;
    it = &z->items[i];
    memset(e, 0, sizeof *e);
    e->name = (const char *)z->cd.p + it->name;
    e->name_len = it->name_len;
    e->link = "";
    e->size = it->size;
    e->packed = it->packed;
    e->mtime = it->mtime;
    e->mode = it->mode;
    e->crc32 = it->crc;
    e->type = it->type;
    e->method = it->method;
    e->unsafe = it->unsafe;
    return APACK_OK;
}

/* ------------------------------------------------------------------ reading: an entry */

static int start(apack_zip *z, size_t i) {
    const item *const it = &z->items[i];
    const uint64_t most = it->size < APACK_NO_LIMIT ? it->size + 1 : APACK_NO_LIMIT; /* one more shows that it is too long */
    uint8_t h[30];
    size_t nl, k;
    int rc;
    z->cur = NULL;
    if (it->flags & (1 | 1 << 5 | 1 << 6 | 1 << 13)) return APACK_ERR_UNSUPPORTED; /* encrypted, or a patch */
    if (it->method != APACK_STORE && it->method != APACK_DEFLATE && it->method != APACK_ZSTD) return APACK_ERR_UNSUPPORTED;
    if (it->size > z->max_entry || it->size > z->max_total - z->total) return APACK_ERR_LIMIT;
    /* the local header must be there and say the same name and method */
    if ((rc = apk_io_read(&z->io, it->off, h, 30)) != 0) return rc;
    nl = apk_le16(h + 26);
    if (apk_le32(h) != SIG_LOCAL || apk_le16(h + 8) != it->method || nl != it->raw_len || (h[6] & 1)) return APACK_ERR_CORRUPT;
    for (k = 0; k < nl;) {
        const size_t m = nl - k < BUF ? nl - k : BUF;
        if ((rc = apk_io_read(&z->io, it->off + 30 + k, z->in, m)) != 0) return rc;
        if (memcmp(z->in, z->cd.p + it->raw + k, m)) return APACK_ERR_CORRUPT;
        k += m;
    }
    z->at = it->off + 30 + nl + apk_le16(h + 28);
    if (z->at > it->limit || it->packed > it->limit - z->at) return APACK_ERR_CORRUPT; /* into the next entry */
    memset(&z->c, 0, sizeof z->c);
    if (it->method == APACK_DEFLATE) {
        if (!z->zd && (rc = apack_zdec_new(&z->zd, APACK_RAW, 0)) != 0) return rc;
        apk_zdec_reset(z->zd, most);
        z->c.zd = z->zd;
    } else if (it->method == APACK_ZSTD) {
        if (!z->sd && (rc = apack_zstd_dec_new(&z->sd, NULL, z->max_window, 0)) != 0) return rc;
        apk_zstd_dec_reset(z->sd, most);
        z->c.sd = z->sd;
    }
    z->total += it->size;
    z->left = it->packed;
    z->made = 0;
    z->in_at = z->in_n = 0;
    z->crc = 0;
    z->ended = 0;
    z->cur = it;
    return APACK_OK;
}

/* the next bytes of the entry (an apk_pull); its size and CRC-32 are checked at the end */
static int pull(void *ctx, void *dst, size_t cap, size_t *n) {
    apack_zip *const z = (apack_zip *)ctx;
    const item *const it = z->cur;
    *n = 0;
    while (!*n && !z->ended) {
        size_t used;
        int rc;
        if (z->in_at == z->in_n && z->left) {
            z->in_n = z->left < BUF ? (size_t)z->left : BUF;
            z->in_at = 0;
            if ((rc = apk_io_read(&z->io, z->at, z->in, z->in_n)) != 0) return rc;
            z->at += z->in_n;
            z->left -= z->in_n;
        }
        rc = apk_codec_run(&z->c, z->in + z->in_at, z->in_n - z->in_at, &used, dst, cap, n, !z->left);
        if (rc < 0) return rc == APACK_ERR_LIMIT && !z->c.sd ? APACK_ERR_CORRUPT : rc; /* more data than the directory says */
        z->in_at += used;
        z->made += *n;
        if (z->made > it->size) return APACK_ERR_CORRUPT;
        z->crc = apack_crc32(z->crc, dst, *n);
        if (rc == APACK_END) {
            z->ended = 1;
            if (z->in_at != z->in_n || z->left || z->made != it->size) return APACK_ERR_CORRUPT;
            if (z->crc != it->crc) return APACK_ERR_CHECKSUM;
        }
    }
    return APACK_OK;
}

int apack_zip_extract(apack_zip *z, size_t i, const apack_io *out) {
    uint8_t *buf;
    size_t n;
    int rc;
    if (!z || i >= z->n || !out || !out->write) return APACK_ERR_ARG;
    if (z->items[i].unsafe) return APACK_ERR_PATH;
    if ((rc = start(z, i)) != 0) return rc;
    if (!(buf = (uint8_t *)apk_malloc(BUF))) return APACK_ERR_NOMEM;
    while (!(rc = pull(z, buf, BUF, &n)) && n)
        if ((rc = out->write(out->ctx, buf, n)) != 0) break;
    apk_free(buf);
    return rc > 0 ? APACK_ERR_IO : rc;
}

/* all of entry i, whatever its name, at most max bytes */
static int read_all(apack_zip *z, size_t i, uint64_t max, uint8_t **out, size_t *out_n) {
    apack_buf b;
    uint8_t *fit;
    size_t n;
    int rc;
    memset(&b, 0, sizeof b);
    if (z->items[i].size > max || z->items[i].size > APK_ALLOC_MAX - 1) return APACK_ERR_LIMIT;
    if ((rc = start(z, i)) != 0) return rc;
    do { /* room as data comes in, not as the directory promises */
        const uint64_t rest = z->cur->size - b.n + 1;
        if ((rc = apk_buf_room(&b, rest < BUF ? (size_t)rest : BUF)) != 0) break;
        rc = pull(z, b.p + b.n, b.cap - b.n, &n);
        b.n += n;
    } while (!rc && n);
    if (rc) {
        apk_free(b.p);
        return rc;
    }
    fit = (uint8_t *)apk_realloc(b.p, b.n);
    *out = fit ? fit : b.p;
    *out_n = b.n;
    return APACK_OK;
}

int apack_zip_read(apack_zip *z, size_t i, uint8_t **out, size_t *out_n) {
    if (!out || !out_n) return APACK_ERR_ARG;
    *out = NULL;
    *out_n = 0;
    if (!z || i >= z->n) return APACK_ERR_ARG;
    if (z->items[i].unsafe) return APACK_ERR_PATH;
    return read_all(z, i, APACK_NO_LIMIT, out, out_n);
}

#if !APK_WASM
int apack_zip_extract_to(apack_zip *z, size_t i, const char *dir) {
    apack_entry e;
    uint8_t *link = NULL;
    size_t link_n = 0;
    int rc, skipped;
    if (!z || !dir || i >= z->n) return APACK_ERR_ARG;
    if ((rc = apack_zip_entry(z, i, &e)) != 0) return rc;
    if (e.unsafe) return APACK_ERR_PATH;
    if (e.type == APACK_TYPE_SYMLINK) rc = read_all(z, i, LINK_MAX, &link, &link_n);
    else if (e.type == APACK_TYPE_FILE) rc = start(z, i);
    if (!rc) rc = apk_place(dir, &e, (const char *)link, link_n, pull, z, &skipped);
    apk_free(link);
    return !rc && skipped ? APACK_ERR_UNSUPPORTED : rc;
}
#endif

/* ------------------------------------------------------------------ writing */

struct apack_zip_writer {
    apack_io out;
    int flags, err, level;
    uint64_t off, count;
    apack_buf cd, mem;
    apack_zenc *ze; /* kept from entry to entry, for one level */
    uint8_t *in, *tmp;
};

int apack_zip_writer_new(apack_zip_writer **out, const apack_io *io, int flags) {
    apack_zip_writer *w;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (!io || !io->write || (flags & ~APACK_DETERMINISTIC)) return APACK_ERR_ARG;
    if (!(w = (apack_zip_writer *)apk_calloc(sizeof *w))) return APACK_ERR_NOMEM;
    w->out = *io;
    w->flags = flags;
    if (!(w->in = (uint8_t *)apk_malloc(2 * BUF))) {
        apk_free(w);
        return APACK_ERR_NOMEM;
    }
    w->tmp = w->in + BUF;
    *out = w;
    return APACK_OK;
}

void apack_zip_writer_free(apack_zip_writer *w) {
    if (!w) return;
    apack_zenc_free(w->ze);
    apk_free(w->cd.p);
    apk_free(w->mem.p);
    apk_free(w->in);
    apk_free(w);
}

static int put(apack_zip_writer *w, const void *p, size_t n) {
    const int rc = n ? w->out.write(w->out.ctx, p, n) : APACK_OK;
    w->off += n;
    return rc > 0 ? APACK_ERR_IO : rc;
}

/* all of src through c, to the output or (mem) to w->mem while that is below max bytes */
static int send(apack_zip_writer *w, const apk_codec *c, const apack_io *src, int mem, uint64_t max, uint32_t *crc, uint64_t *packed) {
    uint64_t at = 0;
    size_t in_at = 0, in_n = 0;
    *crc = 0;
    *packed = 0;
    for (;;) {
        size_t used, n;
        int rc, end;
        if (in_at == in_n && at < src->size) {
            in_n = src->size - at < BUF ? (size_t)(src->size - at) : BUF;
            in_at = 0;
            if ((rc = apk_io_read(src, at, w->in, in_n)) != 0) return rc;
            *crc = apack_crc32(*crc, w->in, in_n);
            at += in_n;
        }
        rc = apk_codec_run(c, w->in + in_at, in_n - in_at, &used, w->tmp, BUF, &n, at == src->size);
        if (rc < 0) return rc;
        end = rc == APACK_END;
        in_at += used;
        *packed += n;
        if (!mem) rc = put(w, w->tmp, n);
        else rc = *packed < max ? apk_buf_put(&w->mem, w->tmp, n) : APACK_OK;
        if (rc) return rc;
        if (end) return APACK_OK;
    }
}

static int add(apack_zip_writer *w, const apack_entry *e, const apack_io *src, int method, int level) {
    const int fixed = w->flags & APACK_DETERMINISTIC, dir = e->type == APACK_TYPE_DIR;
    const int slash = dir && (!e->name_len || e->name[e->name_len - 1] != '/'), utf8 = apk_utf8(e->name, e->name_len) == 1;
    const int stamped = !fixed && e->mtime >= INT32_MIN && e->mtime <= INT32_MAX;
    const uint64_t at = w->off;
    const size_t nl = e->name_len + (size_t)slash;
    uint8_t h[46], x[32], *q;
    uint32_t crc = 0, dos = to_dos(fixed ? 0 : e->mtime), mode = e->mode & 07777, type = dir ? 4 : e->type == APACK_TYPE_SYMLINK ? 10 : 8;
    uint64_t size = src ? src->size : 0, packed = 0;
    size_t xn;
    int rc = APACK_OK, big, later = 0, mem = 0, need;
    apk_codec c, copy;
    if (fixed || !mode) mode = dir ? 0755 : type == 10 ? 0777 : 0644;
    if (dir || !size) method = APACK_STORE;
    memset(&c, 0, sizeof c);
    memset(&copy, 0, sizeof copy);
    if (method == APACK_DEFLATE) {
        if (w->ze && w->level != level) {
            apack_zenc_free(w->ze);
            w->ze = NULL;
        }
        if (w->ze) apk_zenc_reset(w->ze);
        else if ((rc = apack_zenc_new(&w->ze, APACK_RAW, level)) != 0) return rc;
        w->level = level;
        c.ze = w->ze;
    } else if (method == APACK_ZSTD) {
        if ((rc = apack_zstd_enc_new(&c.se, level, 0, size, NULL)) != 0) return rc;
    }
    if (method != APACK_STORE && size > SMALL) {
        later = 1; /* CRC and sizes come after the data */
    } else if (size) { /* read before the header, which needs the CRC; to store: once more after it */
        w->mem.n = 0;
        rc = send(w, method == APACK_STORE ? &copy : &c, src, 1, method == APACK_STORE ? 0 : size, &crc, &packed);
        mem = packed < size;
        if (!mem) method = APACK_STORE, packed = size;
    }
    if (rc) goto done;
    big = size >= FULL - (later ? 1u << 24 : 0); /* later: it may grow a little */
    need = big ? 45 : 20;
    if (method == APACK_ZSTD) need = 63;
    /* the local header */
    apk_put32(h, SIG_LOCAL);
    apk_put16(h + 4, (uint32_t)need);
    apk_put16(h + 6, (later ? 1u << 3 : 0) | (utf8 ? 1u << 11 : 0));
    apk_put16(h + 8, (uint32_t)method);
    apk_put32(h + 10, dos);
    apk_put32(h + 14, crc);
    apk_put32(h + 18, big ? FULL : (uint32_t)packed);
    apk_put32(h + 22, big ? FULL : later ? 0 : (uint32_t)size);
    apk_put16(h + 26, (uint32_t)nl);
    q = x;
    if (big) {
        apk_put16(q, 1), apk_put16(q + 2, 16);
        apk_put64(q + 4, later ? 0 : size), apk_put64(q + 12, packed);
        q += 20;
    }
    if (stamped) {
        apk_put16(q, 0x5455), apk_put16(q + 2, 5);
        q[4] = 1;
        apk_put32(q + 5, (uint32_t)e->mtime);
        q += 9;
    }
    apk_put16(h + 28, (uint32_t)(q - x));
    if ((rc = put(w, h, 30)) != 0 || (rc = put(w, e->name, e->name_len)) != 0 || (slash && (rc = put(w, "/", 1)) != 0) ||
        (rc = put(w, x, (size_t)(q - x))) != 0)
        goto done;
    /* the data */
    if (mem) rc = put(w, w->mem.p, w->mem.n);
    else if (size) {
        uint32_t again;
        rc = send(w, later ? &c : &copy, src, 0, 0, &again, &packed);
        if (later) crc = again;
        else if (!rc && again != crc) rc = APACK_ERR_IO; /* the file changed meanwhile */
    }
    if (!rc && later) {
        apk_put32(h, SIG_DESC);
        apk_put32(h + 4, crc);
        if (big) apk_put64(h + 8, packed), apk_put64(h + 16, size);
        else apk_put32(h + 8, (uint32_t)packed), apk_put32(h + 12, (uint32_t)size);
        rc = !big && packed >= FULL ? APACK_ERR : put(w, h, big ? 24 : 16);
    }
    if (rc) goto done;
    /* the central header */
    q = x;
    if (size >= FULL || packed >= FULL || at >= FULL) {
        q += 4;
        if (size >= FULL) apk_put64(q, size), q += 8;
        if (packed >= FULL) apk_put64(q, packed), q += 8;
        if (at >= FULL) apk_put64(q, at), q += 8;
        apk_put16(x, 1), apk_put16(x + 2, (uint32_t)(q - x - 4));
        if (need < 45) need = 45;
    }
    if ((rc = apk_buf_room(&w->cd, 46 + nl + sizeof x + 9)) != 0) goto done;
    memset(h, 0, sizeof h);
    apk_put32(h, SIG_CENTRAL);
    apk_put16(h + 4, 3 << 8 | 63); /* Unix; APPNOTE 6.3 */
    apk_put16(h + 6, (uint32_t)need);
    apk_put16(h + 8, (later ? 1u << 3 : 0) | (utf8 ? 1u << 11 : 0));
    apk_put16(h + 10, (uint32_t)method);
    apk_put32(h + 12, dos);
    apk_put32(h + 16, crc);
    apk_put32(h + 20, packed >= FULL ? FULL : (uint32_t)packed);
    apk_put32(h + 24, size >= FULL ? FULL : (uint32_t)size);
    apk_put16(h + 28, (uint32_t)nl);
    xn = (size_t)(q - x) + (stamped ? 9 : 0);
    apk_put16(h + 30, (uint32_t)xn);
    apk_put32(h + 38, (type << 12 | mode) << 16 | (dir ? 0x10u : 0));
    apk_put32(h + 42, at >= FULL ? FULL : (uint32_t)at);
    apk_buf_put(&w->cd, h, 46); /* there is room for all of it */
    apk_buf_put(&w->cd, e->name, e->name_len);
    if (slash) apk_buf_put(&w->cd, "/", 1);
    apk_buf_put(&w->cd, x, (size_t)(q - x));
    if (stamped) {
        apk_put16(x, 0x5455), apk_put16(x + 2, 5);
        x[4] = 1;
        apk_put32(x + 5, (uint32_t)e->mtime);
        apk_buf_put(&w->cd, x, 9);
    }
    w->count++;
done:
    apack_zstd_enc_free(c.se);
    return rc;
}

int apack_zip_add(apack_zip_writer *w, const apack_entry *e, const apack_io *src, int method, int level) {
    if (!w || !e || !e->name || (src && src->size && !src->read_at) || level < 0 || level > 9) return APACK_ERR_ARG;
    if (method != APACK_STORE && method != APACK_DEFLATE && method != APACK_ZSTD) return APACK_ERR_ARG;
    if (w->err) return w->err;
    if (e->type != APACK_TYPE_FILE && e->type != APACK_TYPE_DIR && e->type != APACK_TYPE_SYMLINK) return APACK_ERR_UNSUPPORTED;
    if (apack_path_check(e->name, e->name_len)) return APACK_ERR_PATH;
    if (e->type != APACK_TYPE_DIR && e->name[e->name_len - 1] == '/') return APACK_ERR_ARG;
    if (e->name_len > 65534) return APACK_ERR_LIMIT;
    return w->err = add(w, e, e->type == APACK_TYPE_DIR ? NULL : src, method, level);
}

int apack_zip_finish(apack_zip_writer *w) {
    uint8_t h[56 + 20 + 22], *p = h;
    uint64_t dir, n;
    int rc;
    if (!w) return APACK_ERR_ARG;
    if (w->err) return w->err;
    dir = w->off;
    n = w->cd.n;
    if ((rc = put(w, w->cd.p, w->cd.n)) != 0) return w->err = rc;
    memset(h, 0, sizeof h);
    if (w->count >= 0xffff || n >= FULL || dir >= FULL) {
        apk_put32(p, SIG_END64);
        apk_put64(p + 4, 44);
        apk_put16(p + 12, 3 << 8 | 63), apk_put16(p + 14, 45);
        apk_put64(p + 24, w->count), apk_put64(p + 32, w->count);
        apk_put64(p + 40, n), apk_put64(p + 48, dir);
        p += 56;
        apk_put32(p, SIG_LOC64);
        apk_put64(p + 8, w->off);
        apk_put32(p + 16, 1);
        p += 20;
    }
    apk_put32(p, SIG_END);
    apk_put16(p + 8, w->count >= 0xffff ? 0xffff : (uint32_t)w->count);
    apk_put16(p + 10, w->count >= 0xffff ? 0xffff : (uint32_t)w->count);
    apk_put32(p + 12, n >= FULL ? FULL : (uint32_t)n);
    apk_put32(p + 16, dir >= FULL ? FULL : (uint32_t)dir);
    rc = put(w, h, (size_t)(p + 22 - h));
    w->err = rc ? rc : APACK_ERR_ARG; /* nothing can follow */
    return rc;
}
