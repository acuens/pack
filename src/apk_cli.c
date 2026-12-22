/*
 * apk_cli.c - the acuens-pack program.
 *
 * With --json, anywhere on the command line, stdout gets exactly one line: an RFC 8259 object with
 * "schema", "version", "command", "ok" and, when that is false, "error"; stderr stays empty.
 * Without it results are text on stdout and errors "acuens-pack: ..." on stderr. Exit codes: 0 done,
 * 1 a file, its data, a checksum or a limit, 2 the command line. After "--" every argument is a path.
 *
 * Windows: UTF-8 arguments through wmain, UTF-8 output, LF line ends. No printf anywhere.
 */
#include "apk_internal.h"

#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#endif

enum { BUF = 1 << 16 };
#define GIB ((uint64_t)1 << 30)
#define CLI_MAX_OUT (16 * GIB)   /* one output or one extracted entry, unless --max-out */
#define CLI_MAX_TOTAL (64 * GIB) /* one archive, unless --max-total */

/* ------------------------------------------------------------------ the command line */

enum { C_COMPRESS, C_DECOMPRESS, C_LIST, C_EXTRACT, C_CREATE, C_HASH, C_CHUNK, C_SELFTEST, C_BENCH, NCMD };
static const char CMDS[NCMD][12] = {"compress", "decompress", "list", "extract", "create", "hash", "chunk", "--selftest", "--bench"};

enum { F_AUTO, F_ZSTD, F_GZIP, F_ZLIB, F_DEFLATE, F_ZIP, F_TAR, F_TGZ, F_TZST, NFMT };
static const char FMTS[NFMT][8] = {"auto", "zstd", "gzip", "zlib", "deflate", "zip", "tar", "tar.gz", "tar.zst"};

enum { A_BLAKE3, A_CRC32, A_CRC32C, A_ADLER32, A_XXH64, NALG };
static const char ALGS[NALG][8] = {"blake3", "crc32", "crc32c", "adler32", "xxh64"};
static const char METHODS[3][8] = {"store", "deflate", "zstd"};

enum { O_OUT, O_FORMAT, O_LEVEL, O_DICT, O_NOSUM, O_FIXED, O_MAXOUT, O_MAXTOTAL, O_DIR, O_METHOD, O_ALG, O_XOF, O_MIN, O_AVG, O_MAX, O_JSON, NOPT };
enum { V_NONE, V_TEXT, V_NUMBER, V_FORMAT, V_METHOD, V_ALG };
#define ON(c) (1u << (c))
static const struct {
    char name[16], brief[4];
    uint8_t value;
    uint16_t cmds;
    uint32_t lo;
    uint64_t hi;
} OPTS[NOPT] = {
    {"--output", "-o", V_TEXT, ON(C_COMPRESS) | ON(C_DECOMPRESS) | ON(C_CREATE), 0, 0},
    {"--format", "-f", V_FORMAT, ON(C_COMPRESS) | ON(C_DECOMPRESS) | ON(C_LIST) | ON(C_EXTRACT) | ON(C_CREATE), 0, 0},
    {"--level", "-l", V_NUMBER, ON(C_COMPRESS) | ON(C_CREATE), 0, 9},
    {"--dict", "", V_TEXT, ON(C_COMPRESS) | ON(C_DECOMPRESS), 0, 0},
    {"--no-checksum", "", V_NONE, ON(C_COMPRESS), 0, 0},
    {"--deterministic", "", V_NONE, ON(C_COMPRESS) | ON(C_CREATE), 0, 0},
    {"--max-out", "", V_NUMBER, ON(C_DECOMPRESS) | ON(C_EXTRACT), 1, INT64_MAX},
    {"--max-total", "", V_NUMBER, ON(C_EXTRACT), 1, INT64_MAX},
    {"--directory", "-C", V_TEXT, ON(C_EXTRACT), 0, 0},
    {"--method", "", V_METHOD, ON(C_CREATE), 0, 0},
    {"--algorithm", "-a", V_ALG, ON(C_HASH), 0, 0},
    {"--xof", "", V_NUMBER, ON(C_HASH), 1, 1 << 20},
    {"--min", "", V_NUMBER, ON(C_CHUNK), 64, 1 << 30},
    {"--avg", "", V_NUMBER, ON(C_CHUNK), 256, 1 << 30},
    {"--max", "", V_NUMBER, ON(C_CHUNK), 64, 1 << 30},
    {"--json", "", V_NONE, 0xffff, 0, 0},
};

typedef struct cli {
    int cmd, json, npath, no_mem; /* no_mem: some output did not fit into memory */
    uint32_t given;               /* bit per option */
    const char *text[NOPT];
    uint64_t num[NOPT];
    const char **path;
    apack_buf out, err;
} cli;

static int has(const cli *c, int o) { return c->given >> o & 1; }

/* ------------------------------------------------------------------ output */

static void put(apack_buf *b, const char *s) { apk_buf_put(b, s, strlen(s)); }
static void putn(cli *c, const void *s, size_t n) {
    if (apk_buf_put(&c->out, s, n)) c->no_mem = 1;
}
static void out(cli *c, const char *s) { putn(c, s, strlen(s)); }

static size_t digits(char *end, uint64_t v) {
    size_t n = 0;
    do end[-(ptrdiff_t)++n] = (char)('0' + v % 10);
    while (v /= 10);
    return n;
}
static void out_num(cli *c, uint64_t v, unsigned width) { /* right-aligned; width 0: as it is */
    char s[40];
    size_t n = digits(s + 40, v);
    while (n < width) s[40 - ++n] = ' ';
    putn(c, s + 40 - n, n);
}
static void out_int(cli *c, int64_t v) {
    if (v < 0) out(c, "-");
    out_num(c, v < 0 ? 0 - (uint64_t)v : (uint64_t)v, 0);
}
static void out_tenths(cli *c, uint64_t v) { /* v / 10 with one decimal */
    char s[2];
    out_num(c, v / 10, 0);
    s[0] = '.', s[1] = (char)('0' + v % 10);
    putn(c, s, 2);
}
static void out_hex(cli *c, const uint8_t *p, size_t n) {
    static const char H[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        char s[2];
        s[0] = H[p[i] >> 4], s[1] = H[p[i] & 15];
        putn(c, s, 2);
    }
}

/* n bytes that may be anything: in JSON escaped, on a terminal without control characters; bytes
 * that are not UTF-8 become U+FFFD */
static void out_text(cli *c, const char *s, size_t n) {
    size_t i = 0;
    if (c->json) out(c, "\"");
    while (i < n) {
        const uint8_t b = (uint8_t)s[i];
        size_t k = b < 0x80 ? 1 : b < 0xe0 ? 2 : b < 0xf0 ? 3 : 4;
        if (k > n - i || apk_utf8(s + i, k) < 0) {
            out(c, "\xef\xbf\xbd");
            k = 1;
        } else if (b < 0x20 || b == 0x7f) {
            if (c->json) {
                out(c, "\\u00");
                out_hex(c, &b, 1);
            } else {
                out(c, "?");
            }
        } else {
            if (c->json && (b == '"' || b == '\\')) out(c, "\\");
            putn(c, s + i, k);
        }
        i += k;
    }
    if (c->json) out(c, "\"");
}
static void out_path(cli *c, const char *s) { out_text(c, s, strlen(s)); }

/* ,"key": */
static void key(cli *c, const char *k) {
    out(c, ",\"");
    out(c, k);
    out(c, "\":");
}
static void key_num(cli *c, const char *k, uint64_t v) {
    key(c, k);
    out_num(c, v, 0);
}
static void key_text(cli *c, const char *k, const char *v) {
    key(c, k);
    out_path(c, v);
}

static void head(cli *c, int ok) {
    const char *const name = c->cmd < NCMD ? CMDS[c->cmd] : "";
    out(c, "{\"schema\":\"" APACK_SCHEMA "\",\"version\":\"" APACK_VERSION "\",\"command\":\"");
    out(c, *name == '-' ? name + 2 : name);
    out(c, ok ? "\",\"ok\":true" : "\",\"ok\":false");
}

/* "what 'path': why" for the user; the exit code comes from rc */
static int fail(cli *c, const char *what, const char *path, int rc) {
    c->err.n = 0;
    put(&c->err, what);
    if (path) {
        put(&c->err, " '");
        put(&c->err, path);
        put(&c->err, "'");
    }
    if (rc) {
        put(&c->err, ": ");
        put(&c->err, apack_strerror(rc));
    }
    return 1;
}
static int usage_error(cli *c, const char *what, const char *arg) {
    fail(c, what, arg, 0);
    return 2;
}

/* ------------------------------------------------------------------ arguments */

static const char HELP[] =
    "acuens-pack " APACK_VERSION " - compression, archives, hashes and chunking in one file\n"
    "\n"
    "  acuens-pack compress INPUT -o OUT [-f auto|zstd|gzip|zlib|deflate] [-l 0..9] [--dict DICT]\n"
    "                       [--no-checksum] [--deterministic]\n"
    "  acuens-pack decompress INPUT -o OUT [-f auto|zstd|gzip|zlib|deflate] [--dict DICT] [--max-out BYTES]\n"
    "  acuens-pack list ARCHIVE [-f auto|zip|tar|tar.gz|tar.zst]\n"
    "  acuens-pack extract ARCHIVE -C DIR [-f FORMAT] [--max-out BYTES] [--max-total BYTES] [MEMBER ...]\n"
    "  acuens-pack create -o ARCHIVE [-f FORMAT] [-l 0..9] [--method store|deflate|zstd] [--deterministic] PATH ...\n"
    "  acuens-pack hash INPUT [-a blake3|crc32|crc32c|adler32|xxh64] [--xof N]\n"
    "  acuens-pack chunk INPUT [--min N] [--avg N] [--max N]\n"
    "  acuens-pack --selftest | --bench | --version | --help\n"
    "\n"
    "-f auto (default) goes by the output's extension when writing (compress: else zstd), by the data when\n"
    "reading. Levels: 3 for Zstandard, 6 for Deflate. --max-out is the most one output or entry may have\n"
    "(default 16 GiB), --max-total one archive (64 GiB). Archives never extract outside DIR.\n"
    "All but --version and --help take --json (one JSON object on stdout, errors too). After -- every\n"
    "argument is a path. Exit codes: 0 done, 1 file, data or limit error, 2 command line error.\n";

static int find(const char *table, size_t row, int n, const char *s) {
    int i;
    for (i = 0; i < n && strcmp(table + (size_t)i * row, s); i++) {
    }
    return i;
}
#define FIND(t, s) find(t[0], sizeof t[0], (int)(sizeof t / sizeof t[0]), s)

static int parse(cli *c, int argc, char **argv) {
    int i, paths = 0;
    c->cmd = NCMD;
    for (i = 1; i < argc && strcmp(argv[i], "--"); i++) c->json |= !strcmp(argv[i], "--json");
    for (i = 1; i < argc; i++) {
        const char *const s = argv[i], *v;
        int o;
        if (c->cmd == NCMD && !paths && strcmp(s, "--json")) {
            if ((c->cmd = FIND(CMDS, s)) == NCMD) return usage_error(c, s[0] == '-' ? "unknown option" : "unknown command", s);
            continue;
        }
        if (paths || s[0] != '-') {
            c->path[c->npath++] = s;
            continue;
        }
        if (!strcmp(s, "--")) {
            paths = 1;
            continue;
        }
        for (o = 0; o < NOPT && strcmp(OPTS[o].name, s) && (!OPTS[o].brief[0] || strcmp(OPTS[o].brief, s)); o++) {
        }
        if (o == NOPT || (c->cmd < NCMD && !(OPTS[o].cmds >> c->cmd & 1))) return usage_error(c, "unknown option", s);
        if (has(c, o)) return usage_error(c, "option given twice:", s);
        c->given |= 1u << o;
        if (OPTS[o].value == V_NONE) continue;
        v = i + 1 < argc ? argv[++i] : NULL;
        if (!v || !*v || *v == '-') return usage_error(c, "missing value after", s);
        c->text[o] = v;
        if (OPTS[o].value == V_NUMBER) {
            uint64_t n = 0;
            const char *p = v;
            for (; *p >= '0' && *p <= '9' && n <= (UINT64_MAX - 9) / 10; p++) n = n * 10 + (uint64_t)(*p - '0');
            if (*p || n < OPTS[o].lo || n > OPTS[o].hi) return usage_error(c, "bad number", v);
            c->num[o] = n;
        } else if (OPTS[o].value != V_TEXT) {
            const int k = OPTS[o].value == V_FORMAT ? FIND(FMTS, v) : OPTS[o].value == V_ALG ? FIND(ALGS, v) : FIND(METHODS, v);
            const int end = OPTS[o].value == V_FORMAT ? NFMT : OPTS[o].value == V_ALG ? (int)NALG : 3;
            /* a stream's formats for compress and decompress, an archive's for the others */
            if (k == end || (o == O_FORMAT && k && (k <= F_DEFLATE) != (c->cmd <= C_DECOMPRESS))) return usage_error(c, "unknown value", v);
            c->num[o] = (uint64_t)k;
        }
    }
    if (c->cmd == NCMD) return usage_error(c, "no command (see --help)", NULL);
    if (c->cmd < C_SELFTEST && !c->npath) return usage_error(c, c->cmd == C_CREATE ? "no PATH given" : "no input given", NULL);
    if (c->npath > (c->cmd < C_SELFTEST ? c->cmd == C_EXTRACT || c->cmd == C_CREATE ? argc : 1 : 0))
        return usage_error(c, "unexpected argument", c->path[c->cmd < C_SELFTEST]);
    for (i = 0; i < c->npath; i++)
        if (!*c->path[i]) return usage_error(c, "an empty path", NULL);
    if ((OPTS[O_OUT].cmds >> c->cmd & 1) && !has(c, O_OUT)) return usage_error(c, "-o is missing", NULL);
    if (c->cmd == C_EXTRACT && !has(c, O_DIR)) return usage_error(c, "-C is missing", NULL);
    if (has(c, O_XOF) && c->num[O_ALG] != A_BLAKE3) return usage_error(c, "--xof needs blake3", NULL);
    return 0;
}

/* ------------------------------------------------------------------ streams */

static int ends(const char *s, const char *end) { /* case does not matter */
    const size_t n = strlen(s), k = strlen(end);
    size_t i;
    if (n <= k) return 0;
    for (i = 0; i < k; i++) {
        const char ch = s[n - k + i];
        if ((ch >= 'A' && ch <= 'Z' ? ch + 32 : ch) != end[i]) return 0;
    }
    return 1;
}

static int format_of_name(const char *s) {
    static const struct {
        char ext[9], format;
    } T[] = {{".zst", F_ZSTD}, {".zstd", F_ZSTD}, {".gz", F_GZIP}, {".zz", F_ZLIB}, {".zlib", F_ZLIB}, {".deflate", F_DEFLATE}};
    size_t i;
    for (i = 0; i < sizeof T / sizeof *T; i++)
        if (ends(s, T[i].ext)) return T[i].format;
    return F_AUTO;
}

static int archive_of_name(const char *s) {
    static const struct {
        char ext[9], format;
    } T[] = {{".zip", F_ZIP}, {".tar", F_TAR}, {".tar.gz", F_TGZ}, {".tgz", F_TGZ}, {".tar.zst", F_TZST}, {".tzst", F_TZST}};
    size_t i;
    for (i = 0; i < sizeof T / sizeof *T; i++)
        if (ends(s, T[i].ext)) return T[i].format;
    return F_AUTO;
}

/* all of in through z to out; made: the bytes written */
static int through(const apk_codec *z, const apack_io *in, const apack_io *to, uint64_t *made) {
    uint8_t *const b = (uint8_t *)apk_malloc(2 * BUF);
    uint64_t at = 0;
    size_t i = 0, n = 0;
    int rc = b ? APACK_OK : APACK_ERR_NOMEM;
    *made = 0;
    while (!rc) {
        size_t used, got;
        int end;
        if (i == n && at < in->size) {
            n = in->size - at < BUF ? (size_t)(in->size - at) : BUF;
            i = 0;
            if ((rc = apk_io_read(in, at, b, n)) != 0) break;
            at += n;
        }
        rc = apk_codec_run(z, b + i, n - i, &used, b + BUF, BUF, &got, at == in->size);
        if (rc < 0) break;
        end = rc == APACK_END;
        i += used;
        *made += got;
        rc = got ? to->write(to->ctx, b + BUF, got) : APACK_OK;
        if (end) break;
    }
    apk_free(b);
    return rc;
}

static int load_dict(cli *c, apack_zstd_dict **d) {
    apack_file *f = NULL;
    uint8_t *p = NULL;
    const char *const path = c->text[O_DICT];
    uint64_t n;
    int rc;
    *d = NULL;
    if (!path) return 0;
    if ((rc = apack_file_open(&f, path)) != 0) return fail(c, "cannot open", path, rc);
    n = apack_file_io(f)->size;
    if (!n) rc = APACK_ERR_CORRUPT;
    else if (n > GIB) rc = APACK_ERR_LIMIT;
    else if (!(p = (uint8_t *)apk_malloc((size_t)n))) rc = APACK_ERR_NOMEM;
    else if (!(rc = apk_io_read(apack_file_io(f), 0, p, (size_t)n))) rc = apack_zstd_dict_new(d, p, (size_t)n);
    apk_free(p);
    apack_file_close(f);
    return rc ? fail(c, "cannot use the dictionary", path, rc) : 0;
}

static void ratio(cli *c, uint64_t in, uint64_t made) {
    out_path(c, c->path[0]);
    out(c, " -> ");
    out_path(c, c->text[O_OUT]);
    out(c, ": ");
    out_num(c, in, 0);
    out(c, " -> ");
    out_num(c, made, 0);
    out(c, " bytes");
}

/* the answer is composed: only then does the output get its name, so that exit code 1 always means
 * an old file is still there */
static int commit(cli *c, apack_file *to) {
    const int rc = c->no_mem ? APACK_ERR_NOMEM : apack_file_commit(to);
    return rc ? fail(c, "cannot write", c->text[O_OUT], rc) : 0;
}

/* compress and decompress */
static int recode(cli *c) {
    const char *const in_path = c->path[0], *const out_path_ = c->text[O_OUT];
    const int pack = c->cmd == C_COMPRESS;
    int f = (int)c->num[O_FORMAT], level = 0, rc = 0, code = 0;
    apack_file *in = NULL, *to = NULL;
    apack_zstd_dict *dict = NULL;
    apk_codec z;
    uint64_t size = 0, made = 0;
    memset(&z, 0, sizeof z);
    if (pack && f == F_AUTO && (f = format_of_name(out_path_)) == F_AUTO) f = F_ZSTD;
    if (pack && f != F_ZSTD && (has(c, O_DICT) || has(c, O_NOSUM)))
        return usage_error(c, has(c, O_DICT) ? "--dict needs zstd" : "--no-checksum needs zstd", NULL);
    if (!pack && f != F_AUTO && f != F_ZSTD && has(c, O_DICT)) return usage_error(c, "--dict needs zstd", NULL);
    if ((rc = apack_file_open(&in, in_path)) != 0) return fail(c, "cannot open", in_path, rc);
    size = apack_file_io(in)->size;
    if (!pack && f == F_AUTO) {
        uint8_t m[4] = {0, 0, 0, 0};
        if ((rc = apk_io_read(apack_file_io(in), 0, m, size < 4 ? (size_t)size : 4)) != 0) {
            code = fail(c, "cannot read", in_path, rc);
            goto done;
        }
        if (apk_le32(m) == 0xFD2FB528u || (apk_le32(m) & 0xfffffff0u) == 0x184D2A50u) f = F_ZSTD;
        else if (m[0] == 0x1f && m[1] == 0x8b) f = F_GZIP;
        else if ((m[0] & 15) == 8 && m[0] >> 4 <= 7 && (m[0] << 8 | m[1]) % 31 == 0) f = F_ZLIB;
        else if (format_of_name(in_path) == F_DEFLATE) f = F_DEFLATE; /* has no magic number */
        else {
            code = fail(c, "not a zstd, gzip or zlib file (raw Deflate: -f deflate):", in_path, 0);
            goto done;
        }
        if (f != F_ZSTD && has(c, O_DICT)) {
            code = fail(c, "--dict, but not a zstd file:", in_path, 0);
            goto done;
        }
    }
    if ((code = load_dict(c, &dict)) != 0) goto done;
    level = has(c, O_LEVEL) ? (int)c->num[O_LEVEL] : f == F_ZSTD ? 3 : 6;
    if (pack && f == F_ZSTD) {
        rc = apack_zstd_enc_new(&z.se, level, !has(c, O_NOSUM), size, dict);
    } else if (pack) {
        rc = apack_zenc_new(&z.ze, f == F_GZIP ? APACK_GZIP : f == F_ZLIB ? APACK_ZLIB : APACK_RAW, level);
        if (!rc && f == F_GZIP && !has(c, O_FIXED)) {
            const char *base = in_path, *p;
            apk_stat s;
            for (p = in_path; *p; p++)
                if (*p == '/' || *p == '\\') base = p + 1;
            if ((rc = apk_lstat(in_path, &s)) == 0) rc = apack_zenc_gzip_meta(z.ze, s.mtime > 0 && s.mtime <= UINT32_MAX ? (uint32_t)s.mtime : 0, base);
        }
    } else {
        const uint64_t most = has(c, O_MAXOUT) ? c->num[O_MAXOUT] : CLI_MAX_OUT;
        if (f == F_ZSTD) rc = apack_zstd_dec_new(&z.sd, dict, 0, most);
        else rc = apack_zdec_new(&z.zd, f == F_GZIP ? APACK_GZIP : f == F_ZLIB ? APACK_ZLIB : APACK_RAW, most);
    }
    if (rc) {
        code = fail(c, "cannot start", in_path, rc);
        goto done;
    }
    if ((rc = apack_file_create(&to, out_path_)) != 0) {
        code = fail(c, "cannot create", out_path_, rc);
        goto done;
    }
    if ((rc = through(&z, apack_file_io(in), apack_file_io(to), &made)) != 0) {
        code = fail(c, pack ? "cannot compress" : "cannot decompress", in_path, rc);
        goto done;
    }
    apack_file_close(in); /* the output may replace the input */
    in = NULL;
    if (c->json) {
        head(c, 1);
        key_text(c, "input", in_path);
        key_text(c, "output", out_path_);
        key_text(c, "format", FMTS[f]);
        if (pack) key_num(c, "level", (uint64_t)level);
        key_num(c, "input_bytes", size);
        key_num(c, "output_bytes", made);
        out(c, "}\n");
    } else {
        ratio(c, size, made);
        if (pack && size) {
            out(c, " (");
            out_tenths(c, size > UINT64_MAX / 2000 ? made / (size / 1000) : (made * 1000 + size / 2) / size);
            out(c, "%)");
        }
        out(c, ", ");
        out(c, FMTS[f]);
        if (pack) out(c, " level "), out_num(c, (uint64_t)level, 0);
        out(c, "\n");
    }
    code = commit(c, to);
done:
    apack_file_close(to);
    apack_file_close(in);
    apk_codec_free(&z);
    apack_zstd_dict_free(dict);
    return code;
}

/* ------------------------------------------------------------------ archives: reading */

typedef struct reader {
    apack_file *f;
    apack_zip *zip;
    apack_tar *tar;
    size_t i;
    int format;
} reader;

static int open_archive(cli *c, reader *r, const apack_limits *lim) {
    const char *const path = c->path[0];
    const apack_io *io;
    uint8_t m[4] = {0, 0, 0, 0};
    int rc, f = (int)c->num[O_FORMAT];
    memset(r, 0, sizeof *r);
    if ((rc = apack_file_open(&r->f, path)) != 0) return fail(c, "cannot open", path, rc);
    io = apack_file_io(r->f);
    if (f == F_AUTO) {
        /* a TAR starts with a name, never with these; a self-extracting ZIP only ends like one */
        if ((rc = apk_io_read(io, 0, m, io->size < 4 ? (size_t)io->size : 4)) != 0) return fail(c, "cannot read", path, rc);
        if (m[0] == 'P' && m[1] == 'K' && ((m[2] == 3 && m[3] == 4) || (m[2] == 5 && m[3] == 6) || (m[2] == 6 && m[3] == 6))) f = F_ZIP;
        else if (archive_of_name(path) == F_ZIP || (m[0] == 'M' && m[1] == 'Z') || (m[0] == 0x7f && m[1] == 'E')) f = F_ZIP;
    }
    if (f == F_ZIP) {
        rc = apack_zip_open(&r->zip, io, lim);
    } else {
        rc = apack_tar_open(&r->tar, io, f == F_TAR ? APACK_TAR_PLAIN : f == F_TGZ ? APACK_TAR_GZIP : f == F_TZST ? APACK_TAR_ZSTD : APACK_TAR_AUTO, lim);
        if (!rc) f = F_TAR + apack_tar_compression(r->tar) - APACK_TAR_PLAIN;
    }
    r->format = f;
    return rc ? fail(c, "cannot read", path, rc) : 0;
}
static void close_archive(reader *r) {
    apack_zip_close(r->zip);
    apack_tar_close(r->tar);
    apack_file_close(r->f);
}
static int next_entry(reader *r, apack_entry *e) {
    if (r->tar) return apack_tar_next(r->tar, e);
    if (r->i == apack_zip_count(r->zip)) return APACK_END;
    return apack_zip_entry(r->zip, r->i++, e);
}

static void out_time(cli *c, int64_t t) {
    int64_t v[6];
    int i;
    apk_civil(t, v);
    for (i = 0; i < 6; i++) {
        if (i) out(c, i == 3 ? " " : i < 3 ? "-" : ":");
        if (v[i] >= 0 && v[i] < 10) out(c, "0");
        out_int(c, v[i]);
    }
}

static const char TYPES[5][9] = {"file", "dir", "symlink", "hardlink", "other"};

static const char *method_name(int m) { return m == APACK_STORE ? "store" : m == APACK_DEFLATE ? "deflate" : m == APACK_ZSTD ? "zstd" : "other"; }

static int cmd_list(cli *c) {
    apack_limits lim;
    apack_entry e;
    reader r;
    uint64_t n = 0, bytes = 0;
    int rc, code, i;
    memset(&lim, 0, sizeof lim);
    lim.max_total_bytes = CLI_MAX_TOTAL;
    code = open_archive(c, &r, &lim);
    if (!code && c->json) {
        head(c, 1);
        key_text(c, "archive", c->path[0]);
        key_text(c, "format", FMTS[r.format]);
        out(c, ",\"entries\":[");
    }
    while (!code) {
        if ((rc = next_entry(&r, &e)) != 0) {
            if (rc != APACK_END) code = fail(c, "cannot read", c->path[0], rc);
            break;
        }
        bytes += e.size;
        if (c->json) {
            uint8_t crc[4];
            out(c, n ? ",{\"name\":" : "{\"name\":");
            out_text(c, e.name, e.name_len);
            key_text(c, "type", TYPES[e.type]);
            key_num(c, "size", e.size);
            if (r.zip) {
                key_num(c, "packed", e.packed);
                key_text(c, "method", method_name(e.method));
                for (i = 0; i < 4; i++) crc[i] = (uint8_t)(e.crc32 >> (24 - 8 * i));
                key(c, "crc32");
                out(c, "\"");
                out_hex(c, crc, 4);
                out(c, "\"");
            }
            key(c, "mtime");
            out_int(c, e.mtime);
            key_num(c, "mode", e.mode);
            if (e.link_len) {
                key(c, "link");
                out_text(c, e.link, e.link_len);
            }
            key(c, "unsafe");
            out(c, e.unsafe ? "true}" : "false}");
        } else {
            char mode[11] = "?rwxrwxrwx ";
            mode[0] = "-dlh?"[e.type];
            for (i = 0; i < 9; i++)
                if (!(e.mode >> (8 - i) & 1)) mode[1 + i] = '-';
            putn(c, mode, 10);
            out(c, " ");
            out_num(c, e.size, 12);
            if (r.zip) out(c, " "), out_num(c, e.packed, 12);
            out(c, "  ");
            out_time(c, e.mtime);
            out(c, "  ");
            out_text(c, e.name, e.name_len);
            if (e.link_len) out(c, " -> "), out_text(c, e.link, e.link_len);
            if (e.unsafe) out(c, "  (unsafe path)");
            out(c, "\n");
        }
        n++;
        if (c->no_mem) code = fail(c, "cannot list", c->path[0], APACK_ERR_NOMEM);
    }
    if (!code && c->json) {
        out(c, "]");
        key_num(c, "count", n);
        key_num(c, "total_bytes", bytes);
        out(c, "}\n");
    } else if (!code) {
        out_num(c, n, 0);
        out(c, n == 1 ? " entry, " : " entries, ");
        out_num(c, bytes, 0);
        out(c, " bytes, ");
        out(c, FMTS[r.format]);
        out(c, "\n");
    }
    close_archive(&r);
    return code;
}

/* is the entry a member asked for, or below one? marks the member as found */
static int wanted(const cli *c, const apack_entry *e, uint8_t *found) {
    size_t n = e->name_len;
    int i, hit = c->npath == 1;
    while (n && e->name[n - 1] == '/') n--;
    for (i = 1; i < c->npath; i++) {
        size_t k = strlen(c->path[i]);
        while (k && c->path[i][k - 1] == '/') k--;
        if (k > n || memcmp(c->path[i], e->name, k) || (k < n && e->name[k] != '/')) continue;
        hit = found[i] = 1;
    }
    return hit;
}

static int cmd_extract(cli *c) {
    const char *const dir = c->text[O_DIR];
    apack_limits lim;
    apack_entry e;
    reader r;
    apack_buf dirs; /* times of directories, set last: struct { mtime, mode, length }, name */
    uint8_t *found;
    uint64_t n[5] = {0, 0, 0, 0, 0}, bytes = 0, skipped = 0;
    size_t at;
    int rc = 0, code, i;
    struct {
        int64_t mtime;
        uint32_t mode, n;
    } d;
    memset(&lim, 0, sizeof lim);
    memset(&dirs, 0, sizeof dirs);
    lim.max_entry_bytes = has(c, O_MAXOUT) ? c->num[O_MAXOUT] : CLI_MAX_OUT;
    lim.max_total_bytes = has(c, O_MAXTOTAL) ? c->num[O_MAXTOTAL] : CLI_MAX_TOTAL;
    found = (uint8_t *)apk_calloc((size_t)c->npath);
    code = open_archive(c, &r, &lim);
    if (!found && !code) code = fail(c, "cannot extract", c->path[0], APACK_ERR_NOMEM);
    /* a ZIP's directory is known: refuse a bad path before anything is written */
    while (!code && r.zip && !(rc = next_entry(&r, &e)))
        if (e.unsafe && wanted(c, &e, found)) code = fail(c, "refused to extract", e.name, APACK_ERR_PATH);
    r.i = 0;
    while (!code) {
        if ((rc = next_entry(&r, &e)) != 0) {
            if (rc != APACK_END) code = fail(c, "cannot read", c->path[0], rc);
            break;
        }
        if (!wanted(c, &e, found)) continue;
        rc = r.zip ? apack_zip_extract_to(r.zip, r.i - 1, dir) : apack_tar_extract_to(r.tar, dir);
        if (rc == APACK_ERR_UNSUPPORTED && e.type != APACK_TYPE_FILE && !(r.zip && e.method != APACK_STORE && e.method != APACK_DEFLATE)) {
            skipped++; /* a device, or a symbolic link on Windows */
            continue;
        }
        if (rc) {
            code = fail(c, rc == APACK_ERR_PATH ? "refused to extract" : "cannot extract", e.name, rc);
            break;
        }
        n[e.type]++;
        bytes += e.size;
        if (e.type != APACK_TYPE_DIR) continue;
        memset(&d, 0, sizeof d);
        d.mtime = e.mtime, d.mode = e.mode, d.n = (uint32_t)e.name_len;
        if ((rc = apk_buf_put(&dirs, &d, sizeof d)) != 0 || (rc = apk_buf_put(&dirs, e.name, e.name_len + 1)) != 0)
            code = fail(c, "cannot extract", c->path[0], rc);
    }
    for (at = 0; !code && at < dirs.n; at += sizeof d + d.n + 1) { /* files made in them changed their times */
        memcpy(&d, dirs.p + at, sizeof d);
        memset(&e, 0, sizeof e);
        e.type = APACK_TYPE_DIR, e.mtime = d.mtime, e.mode = d.mode;
        e.name = (const char *)dirs.p + at + sizeof d, e.name_len = d.n;
        apk_place(dir, &e, NULL, 0, NULL, NULL, &i);
    }
    for (i = 1; !code && i < c->npath; i++)
        if (!found[i]) code = fail(c, "not in the archive:", c->path[i], 0);
    if (!code && c->json) {
        head(c, 1);
        key_text(c, "archive", c->path[0]);
        key_text(c, "format", FMTS[r.format]);
        key_text(c, "directory", dir);
        key_num(c, "files", n[APACK_TYPE_FILE]);
        key_num(c, "directories", n[APACK_TYPE_DIR]);
        key_num(c, "links", n[APACK_TYPE_SYMLINK] + n[APACK_TYPE_HARDLINK]);
        key_num(c, "skipped", skipped);
        key_num(c, "bytes", bytes);
        out(c, "}\n");
    } else if (!code) {
        out_num(c, n[APACK_TYPE_FILE], 0);
        out(c, " files, ");
        out_num(c, n[APACK_TYPE_DIR], 0);
        out(c, " directories, ");
        out_num(c, n[APACK_TYPE_SYMLINK] + n[APACK_TYPE_HARDLINK], 0);
        out(c, " links, ");
        out_num(c, bytes, 0);
        out(c, " bytes");
        if (skipped) out(c, ", "), out_num(c, skipped, 0), out(c, " skipped (links or devices this system does not make)");
        out(c, "\n");
    }
    close_archive(&r);
    apk_free(dirs.p);
    apk_free(found);
    return code;
}

/* ------------------------------------------------------------------ archives: writing */

typedef struct source {
    size_t path, name; /* in the pool; both NUL-terminated */
    int64_t mtime;
    uint64_t dev, ino;
    uint32_t mode;
    int type;
} source;

typedef struct sources {
    apack_buf pool, v; /* v: of source */
    uint64_t skipped;
} sources;

#define SOURCE(s, i) (&((source *)(void *)(s)->v.p)[i])
#define SOURCES(s) ((s)->v.n / sizeof(source))

/* what is at path, to be stored as name; an empty name is the root of a tree: only what is in it */
static int add_source(sources *s, const char *path, const char *name, size_t name_n, int must) {
    apk_stat st;
    source x;
    int rc = apk_lstat(path, &st);
    if (rc) return rc;
    if (st.type < 0) return must ? APACK_ERR_IO : APACK_OK; /* gone meanwhile */
    memset(&x, 0, sizeof x);
    x.path = s->pool.n;
    if ((rc = apk_buf_put(&s->pool, path, strlen(path) + 1)) != 0) return rc;
    x.name = s->pool.n;
    if ((rc = apk_buf_put(&s->pool, name, name_n)) != 0) return rc;
    if (st.type == APACK_TYPE_DIR && name_n && (rc = apk_buf_put(&s->pool, "/", 1)) != 0) return rc;
    if ((rc = apk_buf_put(&s->pool, "", 1)) != 0) return rc;
    x.mtime = st.mtime, x.mode = st.mode, x.type = st.type, x.dev = st.dev, x.ino = st.ino;
    return apk_buf_put(&s->v, &x, sizeof x);
}

/* an argument's name in the archive: relative, "." and ".." worked out, no drive */
static int clean_name(const char *p, apack_buf *b) {
    b->n = 0;
#if defined(_WIN32)
    if (p[0] && p[1] == ':') p += 2;
#endif
    while (*p) {
        const char *e = p;
        int rc = APACK_OK;
#if defined(_WIN32)
        while (*e && *e != '/' && *e != '\\') e++;
#else
        while (*e && *e != '/') e++;
#endif
        if (e - p == 2 && p[0] == '.' && p[1] == '.') {
            while (b->n && b->p[b->n - 1] != '/') b->n--;
            if (b->n) b->n--;
        } else if (e != p && !(e - p == 1 && *p == '.')) {
            if (b->n) rc = apk_buf_put(b, "/", 1);
            if (!rc) rc = apk_buf_put(b, p, (size_t)(e - p));
        }
        if (rc) return rc;
        p = *e ? e + 1 : e;
    }
    return APACK_OK;
}

/* everything in the directories of s, breadth first: s grows while this runs */
static int add_children(sources *s, const char **where) {
    apack_buf names, path, name;
    size_t i, k;
    int rc = APACK_OK;
    memset(&names, 0, sizeof names);
    memset(&path, 0, sizeof path);
    memset(&name, 0, sizeof name);
    for (i = 0; !rc && i < SOURCES(s); i++) {
        size_t pn, nn;
        if (SOURCE(s, i)->type != APACK_TYPE_DIR) continue;
        path.n = name.n = names.n = 0;
        if ((rc = apk_buf_put(&path, s->pool.p + SOURCE(s, i)->path, strlen((char *)s->pool.p + SOURCE(s, i)->path))) != 0 ||
            (rc = apk_buf_put(&name, s->pool.p + SOURCE(s, i)->name, strlen((char *)s->pool.p + SOURCE(s, i)->name))) != 0 ||
            (rc = apk_buf_put(&path, "", 1)) != 0)
            break;
        if ((rc = apk_listdir((char *)path.p, &names)) != 0) {
            *where = (char *)s->pool.p + SOURCE(s, i)->path;
            break;
        }
        path.n--;
        if (path.n && path.p[path.n - 1] != '/' && path.p[path.n - 1] != '\\' && (rc = apk_buf_put(&path, "/", 1)) != 0) break;
        pn = path.n, nn = name.n;
        for (k = 0; !rc && k < names.n; k += strlen((char *)names.p + k) + 1) {
            const size_t n = strlen((char *)names.p + k);
            path.n = pn, name.n = nn;
            if ((rc = apk_buf_put(&path, names.p + k, n + 1)) != 0 || (rc = apk_buf_put(&name, names.p + k, n)) != 0) break;
            rc = add_source(s, (char *)path.p, (char *)name.p, name.n, 0);
        }
    }
    apk_free(names.p);
    apk_free(path.p);
    apk_free(name.p);
    return rc;
}

static int by_name(const void *a, const void *b, void *ctx) {
    const sources *const s = (const sources *)ctx;
    const source *const x = (const source *)a, *const y = (const source *)b;
    const int k = strcmp((char *)s->pool.p + x->name, (char *)s->pool.p + y->name);
    return k ? k : strcmp((char *)s->pool.p + x->path, (char *)s->pool.p + y->path);
}

typedef struct writer {
    apack_zip_writer *zip;
    apack_tar_writer *tar;
    int method, level;
} writer;

/* one source into the archive; a link's target is its data in a ZIP */
static int store(const writer *w, const sources *s, const source *x, uint64_t *bytes, int *skipped) {
    apack_file *f = NULL;
    apack_buf link;
    apack_entry e;
    apack_io io;
    const apack_io *src = NULL;
    int rc = APACK_OK;
    const char *const path = (const char *)s->pool.p + x->path;
    memset(&e, 0, sizeof e);
    memset(&link, 0, sizeof link);
    e.name = (const char *)s->pool.p + x->name;
    e.name_len = strlen(e.name);
    e.link = "";
    e.type = x->type;
    e.mode = x->mode & 0777;
    e.mtime = x->mtime;
    *skipped = 0;
    if (x->type == APACK_TYPE_FILE) {
        if ((rc = apack_file_open(&f, path)) != 0) return rc;
        src = apack_file_io(f);
        *bytes += src->size;
    } else if (x->type == APACK_TYPE_SYMLINK) {
        if ((rc = apk_readlink(path, &link)) == APACK_ERR_UNSUPPORTED) {
            *skipped = 1;
            return APACK_OK;
        }
        apack_io_memory(&io, link.p, link.n);
        src = &io;
        e.link = (const char *)link.p, e.link_len = link.n;
    }
    if (!rc) rc = w->zip ? apack_zip_add(w->zip, &e, src, w->method, w->level) : apack_tar_add(w->tar, &e, src);
    apk_free(link.p);
    apack_file_close(f);
    return rc;
}

static int cmd_create(cli *c) {
    const char *const to = c->text[O_OUT], *where = NULL;
    const int flags = has(c, O_FIXED) ? APACK_DETERMINISTIC : 0;
    int f = (int)c->num[O_FORMAT], rc = 0, code = 0, i, known;
    uint64_t n[5] = {0, 0, 0, 0, 0}, bytes = 0;
    apack_file *file = NULL;
    apack_buf name;
    apk_stat old;
    sources s;
    writer w;
    size_t k;
    memset(&s, 0, sizeof s);
    memset(&w, 0, sizeof w);
    memset(&name, 0, sizeof name);
    if (f == F_AUTO && (f = archive_of_name(to)) == F_AUTO)
        return usage_error(c, "no format in the archive's name (.zip, .tar, .tar.gz, .tar.zst; or -f):", to);
    if (f != F_ZIP && has(c, O_METHOD)) return usage_error(c, "--method needs zip", NULL);
    w.method = !has(c, O_METHOD) || c->num[O_METHOD] == 1 ? APACK_DEFLATE : c->num[O_METHOD] ? APACK_ZSTD : APACK_STORE;
    w.level = has(c, O_LEVEL) ? (int)c->num[O_LEVEL] : f == F_TZST || w.method == APACK_ZSTD ? 3 : 6;
    for (i = 0; !rc && i < c->npath; i++) {
        where = c->path[i];
        if (!(rc = clean_name(where, &name))) rc = add_source(&s, where, name.n ? (char *)name.p : "", name.n, 1);
    }
    if (!rc) {
        where = NULL;
        rc = add_children(&s, &where);
    }
    if (!rc && !(rc = apk_lstat(to, &old))) apk_sort(s.v.p, SOURCES(&s), sizeof(source), by_name, &s);
    if (rc) {
        code = fail(c, "cannot read", where ? where : to, rc);
        goto done;
    }
    if ((rc = apack_file_create(&file, to)) != 0) {
        code = fail(c, "cannot create", to, rc);
        goto done;
    }
    if (f == F_ZIP) rc = apack_zip_writer_new(&w.zip, apack_file_io(file), flags);
    else rc = apack_tar_writer_new(&w.tar, apack_file_io(file), f - F_TAR + APACK_TAR_PLAIN, w.level, flags);
    known = old.type >= 0 && (old.dev || old.ino);
    for (k = 0; !rc && k < SOURCES(&s); k++) {
        const source *const x = SOURCE(&s, k);
        const char *const nm = (char *)s.pool.p + x->name;
        int skipped = 0;
        if (!*nm) continue; /* a tree's root */
        if (known && x->dev == old.dev && x->ino == old.ino) continue; /* the archive's old self */
        if (k + 1 < SOURCES(&s) && !strcmp(nm, (char *)s.pool.p + SOURCE(&s, k + 1)->name)) {
            const source *const y = x + 1;
            if (x->dev == y->dev && x->ino == y->ino) continue; /* named twice */
            code = fail(c, "two files for one name in the archive:", nm, 0);
            goto done;
        }
        if (x->type == APACK_TYPE_OTHER) skipped = 1;
        else rc = store(&w, &s, x, &bytes, &skipped);
        if (rc) {
            code = fail(c, "cannot add", (char *)s.pool.p + x->path, rc);
            goto done;
        }
        if (skipped) s.skipped++;
        else n[x->type]++;
    }
    if (!rc) rc = w.zip ? apack_zip_finish(w.zip) : apack_tar_finish(w.tar);
    if (rc) {
        code = fail(c, "cannot write", to, rc);
        goto done;
    }
    if (c->json) {
        head(c, 1);
        key_text(c, "archive", to);
        key_text(c, "format", FMTS[f]);
        key_num(c, "files", n[APACK_TYPE_FILE]);
        key_num(c, "directories", n[APACK_TYPE_DIR]);
        key_num(c, "links", n[APACK_TYPE_SYMLINK]);
        key_num(c, "skipped", s.skipped);
        key_num(c, "bytes", bytes);
    } else {
        out_path(c, to);
        out(c, ": ");
        out_num(c, n[APACK_TYPE_FILE], 0);
        out(c, " files, ");
        out_num(c, n[APACK_TYPE_DIR], 0);
        out(c, " directories, ");
        out_num(c, n[APACK_TYPE_SYMLINK], 0);
        out(c, " links, ");
        out_num(c, bytes, 0);
        out(c, " bytes");
        if (s.skipped) out(c, ", "), out_num(c, s.skipped, 0), out(c, " skipped (links or devices this system does not store)");
    }
    if (c->json) key_num(c, "archive_bytes", apack_file_io(file)->size);
    else out(c, " -> "), out_num(c, apack_file_io(file)->size, 0), out(c, " bytes");
    out(c, c->json ? "}\n" : "\n");
    code = commit(c, file);
done:
    apack_zip_writer_free(w.zip);
    apack_tar_writer_free(w.tar);
    apack_file_close(file);
    apk_free(s.pool.p);
    apk_free(s.v.p);
    apk_free(name.p);
    return code;
}

/* ------------------------------------------------------------------ hashes and chunks */

/* hash and chunk read their input the same way; with is called for every piece */
static int each_piece(cli *c, uint64_t *size, void (*with)(void *ctx, const uint8_t *p, size_t n), void *ctx) {
    const char *const path = c->path[0];
    apack_file *f = NULL;
    uint8_t *const b = (uint8_t *)apk_malloc(4 * BUF);
    uint64_t at = 0;
    int rc = b ? apack_file_open(&f, path) : APACK_ERR_NOMEM, code = 0;
    if (rc) code = fail(c, "cannot open", path, rc);
    if (!rc) *size = apack_file_io(f)->size;
    while (!rc && at < *size) {
        const size_t k = *size - at < 4 * BUF ? (size_t)(*size - at) : 4 * BUF;
        if ((rc = apk_io_read(apack_file_io(f), at, b, k)) != 0) code = fail(c, "cannot read", path, rc);
        else with(ctx, b, k);
        at += k;
    }
    apack_file_close(f);
    apk_free(b);
    return code;
}

typedef struct hasher {
    int alg;
    uint32_t v;
    apack_blake3_state b;
    apack_xxh64_state x;
} hasher;

static void hash_piece(void *ctx, const uint8_t *p, size_t n) {
    hasher *const h = (hasher *)ctx;
    switch (h->alg) {
    case A_BLAKE3: apack_blake3_update(&h->b, p, n); break;
    case A_CRC32: h->v = apack_crc32(h->v, p, n); break;
    case A_CRC32C: h->v = apack_crc32c(h->v, p, n); break;
    case A_ADLER32: h->v = apack_adler32(h->v, p, n); break;
    default: apack_xxh64_update(&h->x, p, n); break;
    }
}

static int cmd_hash(cli *c) {
    hasher h;
    uint8_t v[1024];
    uint64_t size = 0, x;
    size_t n = 4, i, at;
    int code;
    memset(&h, 0, sizeof h);
    h.alg = (int)c->num[O_ALG];
    h.v = h.alg == A_ADLER32;
    apack_blake3_init(&h.b);
    apack_xxh64_init(&h.x, 0);
    if ((code = each_piece(c, &size, hash_piece, &h)) != 0) return code;
    if (c->json) {
        head(c, 1);
        key_text(c, "input", c->path[0]);
        key_text(c, "algorithm", ALGS[h.alg]);
        key(c, "hash");
        out(c, "\"");
    }
    if (h.alg == A_BLAKE3) {
        n = has(c, O_XOF) ? (size_t)c->num[O_XOF] : 32;
        for (at = 0; at < n; at += i) {
            i = n - at < sizeof v ? n - at : sizeof v;
            apack_blake3_final_xof(&h.b, at, v, i);
            out_hex(c, v, i);
        }
    } else {
        x = h.alg == A_XXH64 ? apack_xxh64_final(&h.x) : h.v;
        n = h.alg == A_XXH64 ? 8 : 4;
        for (i = 0; i < n; i++) v[i] = (uint8_t)(x >> 8 * (n - 1 - i));
        out_hex(c, v, n);
    }
    if (c->json) {
        out(c, "\"");
        key_num(c, "bytes", size);
        out(c, "}\n");
    } else {
        out(c, "  ");
        out_path(c, c->path[0]);
        out(c, "\n");
    }
    return 0;
}

typedef struct chunker {
    cli *c;
    apack_cdc cdc;
    apack_blake3_state b;
    uint64_t at, n, count;
} chunker;

static void chunk_done(chunker *k) {
    cli *const c = k->c;
    uint8_t h[32];
    apack_blake3_final(&k->b, h);
    if (c->json) {
        out(c, k->count ? ",{\"offset\":" : "{\"offset\":");
        out_num(c, k->at, 0);
        key_num(c, "length", k->n);
        out(c, ",\"blake3\":\"");
        out_hex(c, h, 32);
        out(c, "\"}");
    } else {
        out_num(c, k->at, 12);
        out(c, " ");
        out_num(c, k->n, 10);
        out(c, "  ");
        out_hex(c, h, 32);
        out(c, "\n");
    }
    k->at += k->n;
    k->n = 0;
    k->count++;
    apack_blake3_init(&k->b);
}

static void chunk_piece(void *ctx, const uint8_t *p, size_t n) {
    chunker *const k = (chunker *)ctx;
    while (n) {
        size_t used;
        int cut;
        apack_cdc_feed(&k->cdc, p, n, &used, &cut);
        apack_blake3_update(&k->b, p, used);
        k->n += used;
        p += used, n -= used;
        if (cut) chunk_done(k);
    }
}

static int cmd_chunk(cli *c) {
    chunker k;
    apack_cdc_params p;
    uint64_t size = 0;
    int code;
    memset(&k, 0, sizeof k);
    p.min_size = has(c, O_MIN) ? (uint32_t)c->num[O_MIN] : 4096;
    p.avg_size = has(c, O_AVG) ? (uint32_t)c->num[O_AVG] : 16384;
    p.max_size = has(c, O_MAX) ? (uint32_t)c->num[O_MAX] : 65536;
    if (apack_cdc_init(&k.cdc, &p)) return usage_error(c, "chunk sizes must be min <= avg <= max", NULL);
    k.c = c;
    apack_blake3_init(&k.b);
    if (c->json) {
        head(c, 1);
        key_text(c, "input", c->path[0]);
        out(c, ",\"chunks\":[");
    }
    if ((code = each_piece(c, &size, chunk_piece, &k)) != 0) return code;
    if (k.n) chunk_done(&k);
    if (c->json) {
        out(c, "]");
        key_num(c, "count", k.count);
        key_num(c, "bytes", size);
        key_num(c, "min", p.min_size);
        key_num(c, "avg", p.avg_size);
        key_num(c, "max", p.max_size);
        out(c, "}\n");
    } else {
        out_num(c, k.count, 0);
        out(c, " chunks, ");
        out_num(c, size, 0);
        out(c, " bytes\n");
    }
    return 0;
}

/* ------------------------------------------------------------------ self-test and benchmark */

static int cmd_selftest(cli *c) {
    char r[1000], *p, *e;
    const int rc = apack_selftest(r, sizeof r);
    if (!c->json) {
        out(c, r);
        out(c, rc ? "self-test FAILED\n" : "self-test passed\n");
        return rc != 0;
    }
    if (rc) return fail(c, "self-test failed", NULL, 0);
    head(c, 1);
    out(c, ",\"tests\":[");
    for (p = r; *p; p = e + 1) {
        for (e = p; *e != '\n'; e++) {
        }
        if (p != r) out(c, ",");
        out_text(c, p + 5, (size_t)(e - p - 5));
    }
    out(c, "]}\n");
    return 0;
}

/* n bytes much like text, records and source code: words by Zipf's law, numbers, repeated lines */
static void bench_data(uint8_t *p, size_t n) {
    uint32_t x = 2463534242u;
    size_t i = 0, line = 0;
    while (i < n) {
        uint32_t r, w, k;
        x ^= x << 13, x ^= x >> 17, x ^= x << 5;
        r = x >> 8;
        if (r % 11 == 0 && i > 40000) { /* a phrase from before */
            const size_t from = i - 200 - r / 11 % 39000;
            for (k = 0; k < 12 + (r >> 5) % 40 && i < n; k++, i++) p[i] = p[from + k];
            continue;
        }
        w = 1u << (r % 11); /* the word's rank: small ones come up most */
        w = w + (r >> 4) % w;
        for (k = 0, r = w * 2654435761u; k < 2 + w % 7 && i < n; k++, r = r * 69069u + 1)
            p[i++] = (uint8_t)"etaoinshrdlucmfwypvbgkjqxz"[(r >> 24) % 26];
        if (w % 29 == 5)
            for (k = 0; k < 6 && i < n; k++) p[i++] = (uint8_t)('0' + (x >> (3 * k)) % 10);
        if (i == n) break;
        p[i] = ' ';
        if (i - line > 70) p[i] = '\n', line = i;
        i++;
    }
}

enum { BENCH_N = 8 << 20 };
typedef struct bench {
    uint8_t *data, *z, *back;
    size_t zn;
    int sum;
} bench;

static int b_blake3(bench *b) {
    apack_blake3(b->data, BENCH_N, b->back);
    b->sum += b->back[0];
    return 0;
}
static int b_deflate(bench *b) {
    apk_free(b->z);
    b->z = NULL;
    return apack_deflate(b->data, BENCH_N, APACK_ZLIB, 6, &b->z, &b->zn);
}
static int b_inflate(bench *b) {
    size_t n;
    return apack_inflate_into(b->z, b->zn, APACK_ZLIB, b->back, BENCH_N, &n, NULL);
}
static int b_zstd(bench *b) {
    apk_free(b->z);
    b->z = NULL;
    return apack_zstd_compress(b->data, BENCH_N, 3, 1, NULL, &b->z, &b->zn);
}
static int b_unzstd(bench *b) {
    size_t n;
    return apack_zstd_decompress_into(b->z, b->zn, NULL, b->back, BENCH_N, &n);
}
static int b_cdc(bench *b) {
    size_t at, cut;
    for (at = 0; at < BENCH_N; at += cut)
        if (apack_fastcdc(b->data + at, BENCH_N - at, NULL, &cut)) return APACK_ERR;
    return 0;
}

static int cmd_bench(cli *c) {
    /* in this order: each decoder reads what the encoder before it made. least: the MB/s asked for */
    static const struct {
        char name[18];
        uint16_t least;
        int (*run)(bench *b);
    } T[] = {{"blake3", 150, b_blake3}, {"deflate-6", 15, b_deflate}, {"inflate", 120, b_inflate},
             {"zstd-3", 30, b_zstd}, {"unzstd", 150, b_unzstd}, {"fastcdc", 200, b_cdc}};
    bench b;
    size_t i;
    int rc = 0, good = 1;
    memset(&b, 0, sizeof b);
    b.data = (uint8_t *)apk_malloc(2 * (size_t)BENCH_N);
    if (!b.data) return fail(c, "benchmark", NULL, APACK_ERR_NOMEM);
    b.back = b.data + BENCH_N;
    bench_data(b.data, BENCH_N);
    if (c->json) head(c, 1), out(c, ",\"results\":[");
    for (i = 0; !rc && i < sizeof T / sizeof *T; i++) {
        double best = 1e9, sum = 0;
        uint64_t rate;
        int runs;
        for (runs = 0; !rc && (runs < 3 || sum < 0.4); runs++) { /* the best of a few: others use this CPU too */
            const double t = apk_now();
            double d;
            rc = T[i].run(&b);
            d = apk_now() - t;
            if (d < 1e-6) d = 1e-6;
            if (d < best) best = d;
            sum += d;
        }
        if (rc) break;
        rate = (uint64_t)(BENCH_N / 1e5 / best); /* tenths of 10^6 bytes a second */
        good &= rate >= 10u * T[i].least;
        if (c->json) {
            out(c, i ? ",{\"name\":" : "{\"name\":");
            out_path(c, T[i].name);
            out(c, ",\"mb_per_s\":");
            out_tenths(c, rate);
            key_num(c, "gate", T[i].least);
            if (i == 1 || i == 3) key(c, "ratio_percent"), out_tenths(c, (uint64_t)b.zn * 1000 / BENCH_N);
            out(c, "}");
        } else {
            out(c, T[i].name);
            out(c, &"            "[strlen(T[i].name)]);
            out_num(c, rate / 10, 6);
            out(c, " MB/s  (gate ");
            out_num(c, T[i].least, 0);
            out(c, rate >= 10u * T[i].least ? ")" : ", MISSED)");
            if (i == 1 || i == 3) out(c, "  to "), out_tenths(c, (uint64_t)b.zn * 1000 / BENCH_N), out(c, "%");
            out(c, "\n");
        }
    }
    apk_free(b.z);
    apk_free(b.data);
    if (rc) return fail(c, "benchmark", NULL, rc);
    if (c->json) {
        out(c, "],\"gates_met\":");
        out(c, good ? "true}\n" : "false}\n");
    } else {
        out(c, good ? "all gates met\n" : "a gate was MISSED\n");
    }
    return 0;
}

/* ------------------------------------------------------------------ main */

static int run_main(int argc, char **argv) {
    static int (*const RUN[NCMD])(cli *) = {recode, recode, cmd_list, cmd_extract, cmd_create, cmd_hash, cmd_chunk, cmd_selftest, cmd_bench};
    cli c;
    int i, code;
    for (i = 1; i < argc && !strcmp(argv[i], "--json"); i++) {
    }
    if (i < argc && (!strcmp(argv[i], "--version") || !strcmp(argv[i], "-V"))) return fputs("acuens-pack " APACK_VERSION "\n", stdout) < 0 || fflush(stdout);
    if (i < argc && (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h"))) return fputs(HELP, stdout) < 0 || fflush(stdout);
    memset(&c, 0, sizeof c);
    c.path = (const char **)apk_malloc(((size_t)argc + 1) * sizeof *c.path);
    if (!c.path) {
        c.cmd = NCMD;
        for (i = 1; i < argc && strcmp(argv[i], "--"); i++) c.json |= !strcmp(argv[i], "--json");
        code = fail(&c, apack_strerror(APACK_ERR_NOMEM), NULL, 0);
    } else if (!(code = parse(&c, argc, argv))) {
        code = RUN[c.cmd](&c);
        if (!code && c.no_mem) code = fail(&c, apack_strerror(APACK_ERR_NOMEM), NULL, 0);
    }
    if (code && c.json) {
        c.out.n = 0;
        c.no_mem = 0;
        head(&c, 0);
        key(&c, "error");
        out_text(&c, (const char *)c.err.p, c.err.n);
        out(&c, "}\n");
        if (c.no_mem) /* not even room for that */
            fputs("{\"schema\":\"" APACK_SCHEMA "\",\"version\":\"" APACK_VERSION "\",\"command\":\"\",\"ok\":false,\"error\":\"out of memory\"}\n", stdout), c.out.n = 0;
    } else if (code) {
        cli e;
        memset(&e, 0, sizeof e);
        out(&e, "acuens-pack: ");
        out_text(&e, (const char *)c.err.p, c.err.n);
        out(&e, "\n");
        if (e.no_mem) fputs("acuens-pack: out of memory\n", stderr);
        else fwrite(e.out.p, 1, e.out.n, stderr);
        apk_free(e.out.p);
        c.out.n = 0;
    }
    if (c.out.n && fwrite(c.out.p, 1, c.out.n, stdout) != c.out.n && !code) code = 1;
    if (fflush(stdout) && !code) code = 1;
    apk_free(c.path);
    apk_free(c.out.p);
    apk_free(c.err.p);
    return code;
}

#if defined(APK_CLI_NO_MAIN) /* test/cli_fault_test.c calls run_main itself */
#elif defined(_WIN32)
int wmain(int argc, wchar_t **wargv);
int wmain(int argc, wchar_t **wargv) {
    char **const argv = (char **)calloc((size_t)argc + 1, sizeof *argv);
    int i, code = 1;
    if (!argv) return 1;
    for (i = 0; i < argc; i++) {
        const int n = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, NULL, 0, NULL, NULL);
        if (n <= 0 || !(argv[i] = (char *)malloc((size_t)n))) goto done;
        WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, argv[i], n, NULL, NULL);
    }
    SetConsoleOutputCP(CP_UTF8);
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    code = run_main(argc, argv);
done:
    for (i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    return code;
}
#else
int main(int argc, char **argv) { return run_main(argc, argv); }
#endif
