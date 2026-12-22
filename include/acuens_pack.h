/*
 * acuens_pack.h - acuens/pack: compression, archives, checksums and content-defined chunking in
 * pure C99. No dependency, no libm, no network, no global state: every function may be called from
 * any thread as long as one object is used by one thread at a time.
 *
 *   hashes      CRC-32, CRC-32C, Adler-32, XXH64, BLAKE3 (hash, keyed, derive_key, XOF)
 *   Deflate     raw, zlib (RFC 1950), gzip (RFC 1952): levels 0 to 9, one call or streams
 *   predictors  TIFF 2 and PNG 10 to 15 (PNG images, PDF /FlateDecode)
 *   Zstandard   RFC 8878: levels 0 to 9, dictionaries, one call or streams
 *   archives    ZIP / ZIP64 (Store, Deflate, Zstandard), TAR (ustar, PAX, GNU), .tar.gz, .tar.zst
 *   chunking    FastCDC with normalized chunking
 *
 * Every function that can fail returns APACK_OK (0) or a negative error; apack_strerror() names it.
 * Buffers returned through `uint8_t **out` are freed with apack_free(). Lengths of data that may
 * pass 4 GiB are uint64_t on every target, 32-bit ones and WebAssembly included.
 *
 * Limits against decompression bombs: max_out is the most a decoder may produce. 0 selects
 * APACK_MAX_OUT_DEFAULT, APACK_NO_LIMIT switches the check off; past it: APACK_ERR_LIMIT.
 *
 * MIT License. https://github.com/acuens/pack
 */
#ifndef ACUENS_PACK_H
#define ACUENS_PACK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define APACK_VERSION "1.0.0"
#define APACK_SCHEMA "acuens-pack/1"

enum {
    APACK_END = 1, /* a stream or an archive is complete (not an error) */
    APACK_OK = 0,
    APACK_ERR = -1,
    APACK_ERR_ARG = -2,         /* a bad argument */
    APACK_ERR_NOMEM = -3,       /* out of memory */
    APACK_ERR_CORRUPT = -4,     /* damaged or truncated data */
    APACK_ERR_LIMIT = -5,       /* over max_out, max_window or another limit */
    APACK_ERR_UNSUPPORTED = -6, /* valid, but not supported (a preset or missing dictionary, encryption, a method) */
    APACK_ERR_IO = -7,          /* reading or writing failed */
    APACK_ERR_PATH = -8,        /* an entry's path would leave the target directory (Zip-Slip, Tar-Slip) */
    APACK_ERR_CHECKSUM = -9     /* the data does not match its checksum */
};

#define APACK_NO_LIMIT (~(uint64_t)0)
#define APACK_MAX_OUT_DEFAULT ((uint64_t)1 << 30)    /* 1 GiB */
#define APACK_MAX_WINDOW_DEFAULT ((uint64_t)1 << 27) /* 128 MiB */

const char *apack_version(void);
const char *apack_strerror(int code);
void *apack_alloc(size_t n);
void apack_free(void *p);

/* ------------------------------------------------------------------ hashes */

/* Checksums continue: pass the last result with the next bytes. Start with 0 (Adler-32: with 1). */
uint32_t apack_crc32(uint32_t crc, const void *p, size_t n);      /* ISO 3309: ZIP, gzip, PNG */
uint32_t apack_crc32c(uint32_t crc, const void *p, size_t n);     /* Castagnoli: storage pages, iSCSI */
uint32_t apack_adler32(uint32_t adler, const void *p, size_t n);  /* RFC 1950 */

typedef struct apack_xxh64_state {
    uint64_t v[4], total, seed;
    uint8_t buf[32];
    uint32_t fill;
} apack_xxh64_state;

uint64_t apack_xxh64(const void *p, size_t n, uint64_t seed);
void apack_xxh64_init(apack_xxh64_state *s, uint64_t seed);
void apack_xxh64_update(apack_xxh64_state *s, const void *p, size_t n);
uint64_t apack_xxh64_final(const apack_xxh64_state *s);

typedef struct apack_blake3_state {
    uint32_t key[8], cv[8];
    uint64_t chunk;
    uint8_t buf[64], buf_len, blocks, flags, depth;
    uint32_t stack[54][8];
} apack_blake3_state;

void apack_blake3(const void *p, size_t n, uint8_t out[32]);
void apack_blake3_keyed(const uint8_t key[32], const void *p, size_t n, uint8_t out[32]);
/* context: a hard-coded, globally unique string that names the application and the purpose */
void apack_blake3_derive_key(const char *context, const void *material, size_t n, uint8_t *out, size_t out_n);
void apack_blake3_init(apack_blake3_state *s);
void apack_blake3_init_keyed(apack_blake3_state *s, const uint8_t key[32]);
void apack_blake3_init_derive_key(apack_blake3_state *s, const char *context);
void apack_blake3_update(apack_blake3_state *s, const void *p, size_t n);
void apack_blake3_final(const apack_blake3_state *s, uint8_t out[32]);
/* out_n bytes of the endless output, from byte `seek` on */
void apack_blake3_final_xof(const apack_blake3_state *s, uint64_t seek, uint8_t *out, size_t out_n);

/* ------------------------------------------------------------------ Deflate, zlib, gzip */

enum {
    APACK_RAW = 0,  /* RFC 1951, no wrapper */
    APACK_ZLIB = 1, /* RFC 1950 */
    APACK_GZIP = 2, /* RFC 1952; members one after another decode as one stream */
    APACK_AUTO = 3  /* decoders only: gzip or zlib by the first byte */
};

/* level 0: stored blocks; 1 to 3: greedy; 4 to 9: lazy matching */
int apack_deflate(const void *src, size_t n, int format, int level, uint8_t **out, size_t *out_n);

/* used != NULL: takes the bytes read, bytes after the stream are left alone; NULL: they are an error */
int apack_inflate(const void *src, size_t n, int format, uint64_t max_out, uint8_t **out, size_t *out_n, size_t *used);
/* into a buffer of the caller: APACK_ERR_LIMIT when it is too small */
int apack_inflate_into(const void *src, size_t n, int format, void *dst, size_t cap, size_t *out_n, size_t *used);

/*
 * Streams. The four *_run() functions work alike: they take up to in_n bytes, give up to out_cap,
 * and report both counts. Any split of input and output works, one byte at a time too, and the
 * split never changes the result. `finish` says that this input is the last (repeat it until the
 * end). APACK_OK: call again with more input or more room; APACK_END: complete; an error is final.
 */
typedef struct apack_zenc apack_zenc;
typedef struct apack_zdec apack_zdec;

int apack_zenc_new(apack_zenc **z, int format, int level);
int apack_zenc_gzip_meta(apack_zenc *z, uint32_t mtime, const char *name); /* before the first run; name may be NULL */
int apack_zenc_run(apack_zenc *z, const void *in, size_t in_n, size_t *in_used, void *out, size_t out_cap, size_t *out_n, int finish);
void apack_zenc_free(apack_zenc *z);

int apack_zdec_new(apack_zdec **z, int format, uint64_t max_out);
int apack_zdec_run(apack_zdec *z, const void *in, size_t in_n, size_t *in_used, void *out, size_t out_cap, size_t *out_n, int finish);
void apack_zdec_free(apack_zdec *z);

/* ------------------------------------------------------------------ predictors */

/*
 * predictor: 1 none, 2 TIFF horizontal differencing, 10 to 15 PNG (encoding: 10 None, 11 Sub,
 * 12 Up, 13 Average, 14 Paeth, 15 the best filter for each row; decoding: each row's first byte
 * says it). colors 1 to 32 and bits 1, 2, 4, 8 or 16 per component (16: big-endian), columns
 * pixels in a row. n must be whole rows. Decoding in place (dst == src) is allowed.
 */
int apack_predict_size(int predictor, unsigned colors, unsigned bits, size_t columns, size_t n, int encode, size_t *out_n);
int apack_predict_encode(int predictor, unsigned colors, unsigned bits, size_t columns, const void *src, size_t n, void *dst, size_t cap,
                         size_t *out_n);
int apack_predict_decode(int predictor, unsigned colors, unsigned bits, size_t columns, const void *src, size_t n, void *dst, size_t cap,
                         size_t *out_n);

/* ------------------------------------------------------------------ Zstandard */

typedef struct apack_zstd_dict apack_zstd_dict;
typedef struct apack_zstd_enc apack_zstd_enc;
typedef struct apack_zstd_dec apack_zstd_dec;

/* a formatted dictionary (magic 0xEC30A437, `zstd --train`) or any bytes (raw content); copied */
int apack_zstd_dict_new(apack_zstd_dict **d, const void *p, size_t n);
uint32_t apack_zstd_dict_id(const apack_zstd_dict *d); /* 0: raw content */
void apack_zstd_dict_free(apack_zstd_dict *d);

/* level 0: raw and RLE blocks; 1 to 3: hash matching; 4 to 9: hash chains, lazy matching. checksum
 * != 0 appends the XXH64 content checksum. dict may be NULL; it must outlive the streams using it. */
int apack_zstd_compress(const void *src, size_t n, int level, int checksum, const apack_zstd_dict *dict, uint8_t **out, size_t *out_n);
/* all frames and skippable frames of src; max_window as max_out (0: APACK_MAX_WINDOW_DEFAULT) */
int apack_zstd_decompress(const void *src, size_t n, const apack_zstd_dict *dict, uint64_t max_window, uint64_t max_out, uint8_t **out,
                          size_t *out_n);
int apack_zstd_decompress_into(const void *src, size_t n, const apack_zstd_dict *dict, void *dst, size_t cap, size_t *out_n);

/* content_size: written to the frame header; APACK_NO_LIMIT when it is not known */
int apack_zstd_enc_new(apack_zstd_enc **z, int level, int checksum, uint64_t content_size, const apack_zstd_dict *dict);
int apack_zstd_enc_run(apack_zstd_enc *z, const void *in, size_t in_n, size_t *in_used, void *out, size_t out_cap, size_t *out_n, int finish);
void apack_zstd_enc_free(apack_zstd_enc *z);

int apack_zstd_dec_new(apack_zstd_dec **z, const apack_zstd_dict *dict, uint64_t max_window, uint64_t max_out);
int apack_zstd_dec_run(apack_zstd_dec *z, const void *in, size_t in_n, size_t *in_used, void *out, size_t out_cap, size_t *out_n, int finish);
void apack_zstd_dec_free(apack_zstd_dec *z);

/* ------------------------------------------------------------------ input and output */

/* Random reads and sequential writes, whatever is behind them: a file, memory, a browser's Blob.
 * Both functions move all n bytes and return APACK_OK, or a negative error that the caller of the
 * library gets back. A reader fills in size and read_at, a writer write; the other may be NULL. */
typedef struct apack_io {
    void *ctx;
    int (*read_at)(void *ctx, uint64_t off, void *dst, size_t n);
    int (*write)(void *ctx, const void *src, size_t n);
    uint64_t size;
} apack_io;

/* Memory as input; p stays the caller's. */
void apack_io_memory(apack_io *io, const void *p, size_t n);

/* A growing buffer as output, at most max bytes: zero it, set max (0: no limit), free p with apack_free. */
typedef struct apack_buf {
    uint8_t *p;
    size_t n, cap, max;
} apack_buf;
void apack_io_buffer(apack_io *io, apack_buf *b);

/* Files by UTF-8 path (not in the WebAssembly build). Windows: long paths too. A created file is
 * written under a temporary name next to it; commit renames it into place, closing without a
 * commit removes it: never a half-written file, and an old one stays until the new one is complete.
 * Its size is what was written to it so far. */
typedef struct apack_file apack_file;
int apack_file_open(apack_file **f, const char *path);
int apack_file_create(apack_file **f, const char *path);
const apack_io *apack_file_io(const apack_file *f);
int apack_file_commit(apack_file *f); /* call apack_file_close after it all the same */
void apack_file_close(apack_file *f);

/* ------------------------------------------------------------------ archives */

enum { APACK_TYPE_FILE = 0, APACK_TYPE_DIR = 1, APACK_TYPE_SYMLINK = 2, APACK_TYPE_HARDLINK = 3, APACK_TYPE_OTHER = 4 };
enum { APACK_STORE = 0, APACK_DEFLATE = 8, APACK_ZSTD = 93 }; /* ZIP methods */
enum { APACK_DETERMINISTIC = 1 };                             /* writer flag: fixed times, owners and permissions */

typedef struct apack_entry {
    const char *name; /* UTF-8, NUL-terminated; may hold more NULs (then unsafe is set) */
    size_t name_len;
    const char *link; /* TAR links: the target; "" otherwise (in a ZIP a symbolic link's data is its target) */
    size_t link_len;
    uint64_t size;   /* of the data */
    uint64_t packed; /* ZIP: compressed size; TAR: size */
    int64_t mtime;   /* seconds since 1970, UTC */
    uint32_t mode;   /* Unix permissions, 0 to 07777 */
    uint32_t uid, gid;
    uint32_t crc32; /* ZIP */
    int type;       /* APACK_TYPE_* */
    int method;     /* ZIP */
    int unsafe;     /* the path fails apack_path_check: listed, never extracted */
} apack_entry;

typedef struct apack_limits { /* 0: the default, APACK_NO_LIMIT: none */
    uint64_t max_entry_bytes; /* one entry: APACK_MAX_OUT_DEFAULT */
    uint64_t max_total_bytes; /* everything read from the archive: 16 * APACK_MAX_OUT_DEFAULT */
    uint64_t max_window;      /* Zstandard windows: APACK_MAX_WINDOW_DEFAULT */
} apack_limits;

/* APACK_OK for a relative path that stays below its directory on every system: APACK_ERR_PATH for
 * an empty one, "/x", "\x", "C:x", any ".." component (between / or \) and NUL bytes. */
int apack_path_check(const char *name, size_t n);
/* A symbolic link `name` to `target`: relative, ".." only in front, and never above the root, whether
 * a backslash separates (Windows) or is part of a name (POSIX). */
int apack_link_check(const char *name, size_t n, const char *target, size_t target_n);

/* --- ZIP. Entries are read in any order. The io object is copied; its ctx must outlive the archive. */
typedef struct apack_zip apack_zip;
typedef struct apack_zip_writer apack_zip_writer;

int apack_zip_open(apack_zip **z, const apack_io *io, const apack_limits *limits);
size_t apack_zip_count(const apack_zip *z);
int apack_zip_entry(const apack_zip *z, size_t i, apack_entry *e);
/* the data of entry i to out->write, checked against its size and CRC-32; APACK_ERR_PATH when unsafe */
int apack_zip_extract(apack_zip *z, size_t i, const apack_io *out);
int apack_zip_read(apack_zip *z, size_t i, uint8_t **out, size_t *out_n);
/* below directory dir on disk (created when missing), never outside it, never through a link in it */
int apack_zip_extract_to(apack_zip *z, size_t i, const char *dir);
void apack_zip_close(apack_zip *z);

int apack_zip_writer_new(apack_zip_writer **w, const apack_io *out, int flags);
/* name, type (file, directory, symbolic link), mode and mtime are read from e; src gives the data
 * (a link's is its target), NULL: none. method APACK_*, level 0 to 9. ZIP64 where it is needed. */
int apack_zip_add(apack_zip_writer *w, const apack_entry *e, const apack_io *src, int method, int level);
int apack_zip_finish(apack_zip_writer *w);
void apack_zip_writer_free(apack_zip_writer *w);

/* --- TAR. Read front to back, plain or compressed, without a temporary file. */
enum { APACK_TAR_AUTO = 0, APACK_TAR_PLAIN = 1, APACK_TAR_GZIP = 2, APACK_TAR_ZSTD = 3 };
typedef struct apack_tar apack_tar;
typedef struct apack_tar_writer apack_tar_writer;

int apack_tar_open(apack_tar **t, const apack_io *io, int compression, const apack_limits *limits);
int apack_tar_compression(const apack_tar *t); /* what AUTO found */
/* the next entry (its strings live until the next call), APACK_END after the last: the rest of the
 * compressed stream is then read and checked too */
int apack_tar_next(apack_tar *t, apack_entry *e);
int apack_tar_read(apack_tar *t, void *dst, size_t cap, size_t *n); /* *n == 0: the entry's end */
int apack_tar_extract_to(apack_tar *t, const char *dir);            /* the current entry, as apack_zip_extract_to */
void apack_tar_close(apack_tar *t);

int apack_tar_writer_new(apack_tar_writer **w, const apack_io *out, int compression, int level, int flags);
int apack_tar_add(apack_tar_writer *w, const apack_entry *e, const apack_io *src); /* src->size bytes of data */
int apack_tar_finish(apack_tar_writer *w);
void apack_tar_writer_free(apack_tar_writer *w);

/* ------------------------------------------------------------------ content-defined chunking */

typedef struct apack_cdc_params { /* 64 <= min <= avg <= max <= 1 GiB, avg >= 256 */
    uint32_t min_size, avg_size, max_size;
} apack_cdc_params;

typedef struct apack_cdc {
    uint64_t hash, mask_s, mask_l;
    uint32_t min_size, avg_size, max_size, len;
} apack_cdc;

/* params NULL: 4 KiB, 16 KiB, 64 KiB. No allocation anywhere. */
int apack_fastcdc(const void *p, size_t n, const apack_cdc_params *params, size_t *cut); /* length of the first chunk of p */
int apack_cdc_init(apack_cdc *c, const apack_cdc_params *params);
/* takes bytes until a chunk ends (*cut = 1, *used bytes taken; call again with the rest) or until
 * the input is used up (*cut = 0). The last chunk ends where the data ends. */
void apack_cdc_feed(apack_cdc *c, const void *p, size_t n, size_t *used, int *cut);

/* ------------------------------------------------------------------ self-test */

/* known answers and round trips of every part, one line each into report (may be NULL); 0: all passed */
int apack_selftest(char *report, size_t cap);

#ifdef __cplusplus
}
#endif
#endif /* ACUENS_PACK_H */
