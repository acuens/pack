/*
 * apk_os.c - what needs an operating system: memory, files by UTF-8 path, entries written below a
 * directory, directory listings, a clock.
 *
 * Every file is written under a temporary name in its own directory and renamed into place when it
 * is complete. Extraction walks the entry's path one component at a time and refuses a link in it:
 * POSIX by openat with O_NOFOLLOW, Windows by looking for reparse points; names Windows would
 * bend (devices, streams, trailing dots) are refused there.
 *
 * Windows: kernel32 only, \\?\ paths, 64-bit offsets. Linux, macOS: POSIX 2008, no GNU extension.
 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#endif
#endif

#include "apk_internal.h"

#include <stdlib.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0601
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
typedef HANDLE os_file;
typedef wchar_t pchar; /* a path's characters */
#define NO_FILE INVALID_HANDLE_VALUE
#else
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
typedef int os_file;
typedef char pchar;
#define NO_FILE (-1)
#endif

enum { BUF = 1 << 16, TMP_LEN = 24 }; /* ".apk-", 16 digits, ".t", a NUL */

void *apk_sys_malloc(size_t n) { return malloc(n); }
void *apk_sys_realloc(void *p, size_t n) { return realloc(p, n); }
void apk_sys_free(void *p) { free(p); }

/* ------------------------------------------------------------------ one open file */

#if defined(_WIN32)

static int os_read_at(os_file f, uint64_t off, void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n) {
        OVERLAPPED o;
        DWORD got = 0;
        const DWORD k = n > (1u << 30) ? 1u << 30 : (DWORD)n;
        memset(&o, 0, sizeof o);
        o.Offset = (DWORD)off;
        o.OffsetHigh = (DWORD)(off >> 32);
        if (!ReadFile(f, p, k, &got, &o) || !got) return APACK_ERR_IO;
        p += got, n -= got, off += got;
    }
    return APACK_OK;
}
static int os_write(os_file f, const uint8_t *p, size_t n) {
    while (n) {
        DWORD put = 0;
        const DWORD k = n > (1u << 30) ? 1u << 30 : (DWORD)n;
        if (!WriteFile(f, p, k, &put, NULL) || !put) return APACK_ERR_IO;
        p += put, n -= put;
    }
    return APACK_OK;
}
static int os_close(os_file f) { return CloseHandle(f) ? APACK_OK : APACK_ERR_IO; }

/* n bytes of UTF-8 as UTF-16 with room for more characters behind it, or NULL (*rc says why) */
static wchar_t *widen(const char *s, size_t n, size_t more, int *rc) {
    wchar_t *w;
    int k = 0;
    *rc = APACK_ERR_PATH;
    if (n > 65535 || (n && !(k = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, (int)n, NULL, 0)))) return NULL;
    *rc = APACK_ERR_NOMEM;
    if (!(w = (wchar_t *)apk_malloc(((size_t)k + 1 + more) * sizeof *w))) return NULL;
    if (n) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, (int)n, w, k);
    w[k] = 0;
    *rc = APACK_OK;
    return w;
}

/* the absolute path with \\?\ in front, which lifts MAX_PATH; devices (NUL) stay \\.\NUL */
static wchar_t *full_path(const char *path, size_t more, int *rc) {
    wchar_t *w = widen(path, strlen(path), 0, rc), *full;
    DWORD n, k, pre = 4;
    if (!w) return NULL;
    *rc = APACK_ERR_IO;
    n = w[0] ? GetFullPathNameW(w, 0, NULL, NULL) : 0;
    if (!n) {
        apk_free(w);
        return NULL;
    }
    if (!(full = (wchar_t *)apk_malloc(((size_t)n + 8 + more) * sizeof *full))) {
        apk_free(w);
        *rc = APACK_ERR_NOMEM;
        return NULL;
    }
    k = GetFullPathNameW(w, n, full + 8, NULL); /* n may have been more than "." and ".." leave */
    apk_free(w);
    if (!k || k >= n) { /* the current directory changed meanwhile */
        apk_free(full);
        return NULL;
    }
    if (full[8] == '\\' && full[9] == '\\') {
        pre = 0;
        if (full[10] != '?' && full[10] != '.') pre = 7; /* \\server\share: \\?\UNC\server\share */
    }
    if (pre == 7) {
        memcpy(full, L"\\\\?\\UNC", 7 * sizeof *full);
        memmove(full + 7, full + 9, (size_t)k * sizeof *full); /* without one of the two, with the NUL */
    } else {
        if (pre) memcpy(full, L"\\\\?\\", 4 * sizeof *full);
        memmove(full + pre, full + 8, ((size_t)k + 1) * sizeof *full);
    }
    *rc = APACK_OK;
    return full;
}
static size_t plen(const wchar_t *s) { return (size_t)lstrlenW(s); }
static int is_dirsep(wchar_t c) { return c == '\\' || c == '/'; }

static uint64_t noise(void) {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (uint64_t)t.QuadPart ^ (uint64_t)GetCurrentProcessId() << 40 ^ (uint64_t)GetCurrentThreadId() << 20;
}

static int is_dir(const wchar_t *path) {
    const DWORD a = GetFileAttributesW(path);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

/* the name of a finished file, over an old one. A virus scanner may hold a new file for a moment. */
static int os_rename(const wchar_t *from, const wchar_t *to) {
    int i;
    if (is_dir(to)) return APACK_ERR_IO;
    for (i = 0; i < 12; i++) {
        DWORD e;
        if (MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING)) return APACK_OK;
        e = GetLastError();
        if (e != ERROR_ACCESS_DENIED && e != ERROR_SHARING_VIOLATION) break;
        Sleep(15);
    }
    return APACK_ERR_IO;
}
static void os_remove(const wchar_t *path) { DeleteFileW(path); }

#else

static int os_read_at(os_file f, uint64_t off, void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n) {
        const ssize_t k = pread(f, p, n > (1u << 30) ? 1u << 30 : n, (off_t)off);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return APACK_ERR_IO;
        p += k, n -= (size_t)k, off += (uint64_t)k;
    }
    return APACK_OK;
}
static int os_write(os_file f, const uint8_t *p, size_t n) {
    while (n) {
        const ssize_t k = write(f, p, n > (1u << 30) ? 1u << 30 : n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return APACK_ERR_IO;
        p += k, n -= (size_t)k;
    }
    return APACK_OK;
}
static int os_close(os_file f) { return close(f) ? APACK_ERR_IO : APACK_OK; }

static char *full_path(const char *path, size_t more, int *rc) {
    const size_t n = strlen(path);
    char *p = (char *)apk_malloc(n + 1 + more);
    *rc = p ? APACK_OK : APACK_ERR_NOMEM;
    if (p) memcpy(p, path, n + 1);
    return p;
}
static size_t plen(const char *s) { return strlen(s); }
static int is_dirsep(char c) { return c == '/'; }

static uint64_t noise(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec << 30 ^ (uint64_t)t.tv_nsec ^ (uint64_t)getpid() << 40;
}
static int os_rename(const char *from, const char *to) { return rename(from, to) ? APACK_ERR_IO : APACK_OK; }
static void os_remove(const char *path) { unlink(path); }

#endif

/* a temporary file's name; the number changes with every try */
static void temp_name(pchar *p, uint64_t x) {
    static const char pre[] = ".apk-", post[] = ".t";
    int i;
    x = (x ^ x >> 31) * 0x9E3779B97F4A7C15ull;
    for (i = 0; i < 5; i++) *p++ = (pchar)pre[i];
    for (i = 60; i >= 0; i -= 4) *p++ = (pchar)"0123456789abcdef"[x >> i & 15];
    for (i = 0; i < 3; i++) *p++ = (pchar)post[i];
}

/* ------------------------------------------------------------------ files */

struct apack_file {
    apack_io io;
    os_file h;
    pchar *path, *tmp; /* tmp NULL: a device, written directly */
    uint8_t *buf;
    size_t n;
    int err;
};

static int file_read_at(void *ctx, uint64_t off, void *dst, size_t n) { return os_read_at(((apack_file *)ctx)->h, off, dst, n); }

static int file_put(apack_file *f, const uint8_t *p, size_t n) {
#ifdef APK_TRACK_ALLOC
    if (apk_write_fails()) return f->err = APACK_ERR_IO;
#endif
    return f->err = os_write(f->h, p, n);
}
static int file_flush(apack_file *f) {
    const size_t n = f->n;
    f->n = 0;
    return f->err || !n ? f->err : file_put(f, f->buf, n);
}
static int file_write(void *ctx, const void *src, size_t n) {
    apack_file *const f = (apack_file *)ctx;
    if (f->err) return f->err;
    f->io.size += n;
    if (n > BUF - f->n) {
        if (file_flush(f)) return f->err;
        if (n >= BUF) return file_put(f, (const uint8_t *)src, n);
    }
    if (n) memcpy(f->buf + f->n, src, n);
    f->n += n;
    return APACK_OK;
}

const apack_io *apack_file_io(const apack_file *f) { return &f->io; }

int apack_file_open(apack_file **out, const char *path) {
    apack_file *f;
    int rc;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (!path) return APACK_ERR_ARG;
    if (!(f = (apack_file *)apk_calloc(sizeof *f))) return APACK_ERR_NOMEM;
    f->h = NO_FILE;
    f->io.ctx = f;
    f->io.read_at = file_read_at;
    if (!(f->path = full_path(path, 0, &rc))) goto fail;
    rc = APACK_ERR_IO;
#if defined(_WIN32)
    {
        LARGE_INTEGER size;
        f->h = CreateFileW(f->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f->h == NO_FILE || GetFileType(f->h) != FILE_TYPE_DISK || !GetFileSizeEx(f->h, &size)) goto fail;
        f->io.size = (uint64_t)size.QuadPart;
    }
#else
    {
        struct stat s;
        f->h = open(f->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (f->h < 0 || fstat(f->h, &s) || !S_ISREG(s.st_mode)) goto fail; /* its size must be known */
        f->io.size = (uint64_t)s.st_size;
    }
#endif
    *out = f;
    return APACK_OK;
fail:
    apack_file_close(f);
    return rc;
}

int apack_file_create(apack_file **out, const char *path) {
    apack_file *f;
    int rc, device = 0, i;
    size_t dir;
    if (!out) return APACK_ERR_ARG;
    *out = NULL;
    if (!path) return APACK_ERR_ARG;
    if (!(f = (apack_file *)apk_calloc(sizeof *f))) return APACK_ERR_NOMEM;
    f->h = NO_FILE;
    f->io.ctx = f;
    f->io.write = file_write;
    if (!(f->path = full_path(path, 0, &rc))) goto fail;
    rc = APACK_ERR_NOMEM;
    if (!(f->buf = (uint8_t *)apk_malloc(BUF))) goto fail;
    rc = APACK_ERR_IO;
#if defined(_WIN32)
    if (is_dir(f->path)) goto fail;
    device = f->path[0] == '\\' && f->path[1] == '\\' && f->path[2] == '.';
    if (device) f->h = CreateFileW(f->path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
#else
    {
        struct stat s;
        if (!stat(f->path, &s)) {
            if (S_ISDIR(s.st_mode)) goto fail;
            device = !S_ISREG(s.st_mode);
            if (device) f->h = open(f->path, O_WRONLY | O_CLOEXEC);
        }
    }
#endif
    if (!device) {
        for (dir = plen(f->path); dir && !is_dirsep(f->path[dir - 1]); dir--) {
        }
        if (!(f->tmp = (pchar *)apk_malloc((dir + TMP_LEN) * sizeof *f->tmp))) {
            rc = APACK_ERR_NOMEM;
            goto fail;
        }
        if (dir) memcpy(f->tmp, f->path, dir * sizeof *f->tmp);
        for (i = 0; i < 16 && f->h == NO_FILE; i++) {
            temp_name(f->tmp + dir, noise() + (uint64_t)i);
#if defined(_WIN32)
            f->h = CreateFileW(f->tmp, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f->h == NO_FILE && GetLastError() != ERROR_FILE_EXISTS) break;
#else
            f->h = open(f->tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
            if (f->h < 0 && errno != EEXIST) break;
#endif
        }
        if (f->h == NO_FILE) { /* nothing to remove */
            apk_free(f->tmp);
            f->tmp = NULL;
        }
    }
    if (f->h == NO_FILE) goto fail;
    *out = f;
    return APACK_OK;
fail:
    apack_file_close(f);
    return rc;
}

int apack_file_commit(apack_file *f) {
    int rc;
    if (!f || !f->io.write || f->h == NO_FILE) return APACK_ERR_ARG;
    if (file_flush(f)) return f->err;
    rc = os_close(f->h);
    f->h = NO_FILE;
    if (!rc && f->tmp && !(rc = os_rename(f->tmp, f->path))) {
        apk_free(f->tmp);
        f->tmp = NULL;
    }
    return f->err = rc;
}

void apack_file_close(apack_file *f) {
    if (!f) return;
    if (f->h != NO_FILE) os_close(f->h);
    if (f->tmp) os_remove(f->tmp);
    apk_free(f->tmp);
    apk_free(f->path);
    apk_free(f->buf);
    apk_free(f);
}

/* ------------------------------------------------------------------ entries below a directory */

/* everything pull gives, to h */
static int pour(os_file h, apk_pull pull, void *ctx) {
    uint8_t *const buf = (uint8_t *)apk_malloc(BUF);
    int rc = APACK_OK;
    if (!buf) return APACK_ERR_NOMEM;
    while (pull) {
        size_t n = 0;
        if ((rc = pull(ctx, buf, BUF, &n)) != 0 || !n) break;
#ifdef APK_TRACK_ALLOC
        if (apk_write_fails()) rc = APACK_ERR_IO;
        if (rc) break;
#endif
        if ((rc = os_write(h, buf, n)) != 0) break;
    }
    apk_free(buf);
    return rc;
}

/* the next component of a checked path, "." and empty ones left out; 0 at the end ("./" has none:
 * the directory itself) */
static int next_name(const char *s, size_t n, size_t *at, size_t *a, size_t *len) {
    size_t i = *at;
    for (;;) {
        while (i < n && is_dirsep((pchar)s[i])) i++;
        *a = i;
        while (i < n && !is_dirsep((pchar)s[i])) i++;
        *len = i - *a;
        *at = i;
        if (!*len) return 0;
        if (*len != 1 || s[*a] != '.') return 1;
    }
}

static int has_name(const apack_entry *e) {
    size_t at = 0, a, len;
    return next_name(e->name, e->name_len, &at, &a, &len);
}

#if defined(_WIN32)

/* a name every part of Windows takes literally: no device (CON, COM1.txt), stream (a:b) or wildcard */
static int plain_name(const wchar_t *s, size_t n) {
    static const char *const DEV[] = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM", "LPT"};
    char stem[8];
    size_t i, k;
    if (!n || n > 255 || s[n - 1] == '.' || s[n - 1] == ' ') return 0;
    for (i = 0; i < n; i++)
        if (s[i] < 32 || (s[i] < 127 && strchr("<>:\"|?*/\\", (char)s[i]))) return 0;
    for (k = 0; k < n && s[k] != '.'; k++) {
    }
    while (k && s[k - 1] == ' ') k--;
    if (k > 7) return 1;
    for (i = 0; i < k; i++) /* superscript 1 to 3 count as digits */
        stem[i] = s[i] == 0xb9 || s[i] == 0xb2 || s[i] == 0xb3 ? '1' : s[i] > 126 ? '?' : (char)(s[i] >= 'a' && s[i] <= 'z' ? s[i] - 32 : s[i]);
    stem[k] = 0;
    for (i = 0; i < 8; i++) {
        if (i < 6 ? !strcmp(stem, DEV[i]) : k == 4 && !strncmp(stem, DEV[i], 3) && stem[3] >= '0' && stem[3] <= '9') return 0;
    }
    return 1;
}

static int make_dirs(wchar_t *p) { /* p and what is missing above it */
    size_t i = plen(p);
    if (is_dir(p)) return APACK_OK;
    while (i && !is_dirsep(p[i - 1])) i--;
    if (i > 4) {
        const wchar_t c = p[i - 1];
        int rc;
        p[i - 1] = 0;
        rc = i - 1 > 4 && p[i - 2] != ':' ? make_dirs(p) : APACK_OK;
        p[i - 1] = c;
        if (rc) return rc;
    }
    return CreateDirectoryW(p, NULL) || is_dir(p) ? APACK_OK : APACK_ERR_IO;
}

static void set_time(HANDLE h, int64_t mtime) {
    FILETIME t;
    uint64_t v;
    if (mtime < -11644473600 || mtime > 900000000000) return;
    v = (uint64_t)(mtime + 11644473600) * 10000000u;
    t.dwLowDateTime = (DWORD)v;
    t.dwHighDateTime = (DWORD)(v >> 32);
    SetFileTime(h, NULL, NULL, &t);
}

/* p (with room behind its n characters) + the path s: all but the last component must be real
 * directories, made as needed. The length, or an error; make 0: nothing is created. */
static int64_t walk(wchar_t *p, size_t n, const char *s, size_t sn, int make) {
    size_t at = 0, a, len;
    int more = next_name(s, sn, &at, &a, &len);
    if (!more) return APACK_ERR_PATH;
    while (more) {
        int k;
        const size_t a0 = a, len0 = len;
        if (!is_dirsep(p[n - 1])) p[n++] = '\\';
        k = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s + a0, (int)len0, p + n, (int)len0);
        if (k <= 0 || !plain_name(p + n, (size_t)k)) return APACK_ERR_PATH;
        n += (size_t)k;
        p[n] = 0;
        more = next_name(s, sn, &at, &a, &len);
        if (more) {
            DWORD attr;
            if (make && !CreateDirectoryW(p, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return APACK_ERR_IO;
            attr = GetFileAttributesW(p);
            if (attr == INVALID_FILE_ATTRIBUTES) return APACK_ERR_IO;
            if (!(attr & FILE_ATTRIBUTE_DIRECTORY) || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) return APACK_ERR_PATH;
        }
    }
    return (int64_t)n;
}

int apk_place(const char *dir, const apack_entry *e, const char *link, size_t link_n, apk_pull pull, void *ctx, int *skipped) {
    wchar_t *p, *t = NULL, *from = NULL;
    size_t root;
    int64_t n;
    int rc;
    *skipped = 0;
    if (!dir || e->name_len > 32767 || link_n > 32767) return APACK_ERR_ARG;
    if (apack_path_check(e->name, e->name_len)) return APACK_ERR_PATH;
    if (e->type == APACK_TYPE_SYMLINK && apack_link_check(e->name, e->name_len, link, link_n)) return APACK_ERR_PATH;
    if (e->type == APACK_TYPE_HARDLINK && apack_path_check(link, link_n)) return APACK_ERR_PATH;
    if (e->type == APACK_TYPE_SYMLINK || e->type == APACK_TYPE_OTHER) { /* links need a privilege here */
        *skipped = 1;
        return APACK_OK;
    }
    if (!(p = full_path(dir, e->name_len + 2, &rc))) return rc;
    root = plen(p);
    if ((rc = make_dirs(p)) != 0 || (e->type == APACK_TYPE_DIR && !has_name(e))) goto done;
    if ((n = walk(p, root, e->name, e->name_len, 1)) < 0) {
        rc = (int)n;
        goto done;
    }
    if (e->type == APACK_TYPE_DIR) {
        HANDLE h;
        const DWORD attr = CreateDirectoryW(p, NULL) || GetLastError() == ERROR_ALREADY_EXISTS ? GetFileAttributesW(p) : INVALID_FILE_ATTRIBUTES;
        if (attr == INVALID_FILE_ATTRIBUTES) rc = APACK_ERR_IO;
        else if (!(attr & FILE_ATTRIBUTE_DIRECTORY) || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) rc = APACK_ERR_PATH;
        if (rc) goto done;
        h = CreateFileW(p, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                        NULL);
        if (h != INVALID_HANDLE_VALUE) {
            set_time(h, e->mtime);
            CloseHandle(h);
        }
        goto done;
    }
    {
        size_t at = (size_t)n;
        HANDLE h = INVALID_HANDLE_VALUE;
        int i;
        while (!is_dirsep(p[at - 1])) at--;
        rc = APACK_ERR_NOMEM;
        if (!(t = (wchar_t *)apk_malloc((at + TMP_LEN) * sizeof *t))) goto done;
        memcpy(t, p, at * sizeof *t);
        if (e->type == APACK_TYPE_HARDLINK) {
            DWORD attr;
            if (!(from = (wchar_t *)apk_malloc((root + link_n + 3) * sizeof *from))) goto done;
            memcpy(from, p, root * sizeof *from);
            if ((n = walk(from, root, link, link_n, 0)) < 0) {
                rc = (int)n;
                goto done;
            }
            attr = GetFileAttributesW(from);
            rc = attr == INVALID_FILE_ATTRIBUTES                                         ? APACK_ERR_IO
                 : attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) ? APACK_ERR_PATH
                                                                                         : APACK_OK;
            if (rc) goto done;
        }
        rc = APACK_ERR_IO;
        for (i = 0; i < 16; i++) {
            temp_name(t + at, noise() + (uint64_t)i);
            if (from ? CreateHardLinkW(t, from, NULL) != 0
                     : (h = CreateFileW(t, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL)) != INVALID_HANDLE_VALUE) {
                rc = APACK_OK;
                break;
            }
            if (GetLastError() != ERROR_FILE_EXISTS && GetLastError() != ERROR_ALREADY_EXISTS) break;
        }
        if (rc) goto done;
        if (!from) {
            rc = pour(h, pull, ctx);
            if (!rc) set_time(h, e->mtime);
            if (os_close(h) && !rc) rc = APACK_ERR_IO;
        }
        if (!rc) rc = os_rename(t, p);
        /* renaming a link onto the same file does nothing and leaves it: remove it then too */
        if (rc || from) os_remove(t);
    }
done:
    apk_free(from);
    apk_free(t);
    apk_free(p);
    return rc;
}

int apk_lstat(const char *path, apk_stat *s) {
    int rc;
    wchar_t *const w = full_path(path, 0, &rc);
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION i;
    FILE_ATTRIBUTE_TAG_INFO tag;
    memset(s, 0, sizeof *s);
    s->type = -1;
    if (!w) return rc;
    h = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    apk_free(w);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ? APACK_OK : APACK_ERR_IO;
    }
    if (GetFileType(h) != FILE_TYPE_DISK) {
        s->type = APACK_TYPE_OTHER;
    } else if (!GetFileInformationByHandle(h, &i)) {
        rc = APACK_ERR_IO;
    } else {
        s->type = i.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ? APACK_TYPE_DIR : APACK_TYPE_FILE;
        s->mode = s->type == APACK_TYPE_DIR ? 0755 : 0644;
        /* links and junctions, not the cloud's placeholders: tags that name another place */
        if ((i.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof tag) &&
            (tag.ReparseTag & 0x20000000u))
            s->type = APACK_TYPE_SYMLINK;
        s->mtime = (int64_t)(((uint64_t)i.ftLastWriteTime.dwHighDateTime << 32 | i.ftLastWriteTime.dwLowDateTime) / 10000000u) - 11644473600;
        s->size = (uint64_t)i.nFileSizeHigh << 32 | i.nFileSizeLow;
        s->dev = i.dwVolumeSerialNumber;
        s->ino = (uint64_t)i.nFileIndexHigh << 32 | i.nFileIndexLow;
    }
    CloseHandle(h);
    return rc;
}

int apk_readlink(const char *path, apack_buf *target) {
    (void)path, (void)target;
    return APACK_ERR_UNSUPPORTED;
}

int apk_listdir(const char *path, apack_buf *names) {
    int rc;
    wchar_t *const w = full_path(path, 3, &rc);
    WIN32_FIND_DATAW d;
    HANDLE h;
    size_t n;
    if (!w) return rc;
    n = plen(w);
    if (!is_dirsep(w[n - 1])) w[n++] = '\\';
    w[n] = '*', w[n + 1] = 0;
    h = FindFirstFileW(w, &d);
    apk_free(w);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND ? APACK_OK : APACK_ERR_IO;
    do {
        const wchar_t *const s = d.cFileName;
        int k;
        if (s[0] == '.' && (!s[1] || (s[1] == '.' && !s[2]))) continue;
        if ((k = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s, -1, NULL, 0, NULL, NULL)) <= 0) rc = APACK_ERR_IO;
        else if (!(rc = apk_buf_room(names, (size_t)k))) {
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s, -1, (char *)names->p + names->n, k, NULL, NULL);
            names->n += (size_t)k;
        }
    } while (!rc && FindNextFileW(h, &d));
    if (!rc && GetLastError() != ERROR_NO_MORE_FILES) rc = APACK_ERR_IO;
    FindClose(h);
    return rc;
}

double apk_now(void) {
    LARGE_INTEGER t, f;
    QueryPerformanceCounter(&t);
    QueryPerformanceFrequency(&f);
    return (double)t.QuadPart / (double)f.QuadPart;
}

#else

static int make_dirs(char *p) {
    size_t i;
    struct stat s;
    if (!stat(p, &s)) return S_ISDIR(s.st_mode) ? APACK_OK : APACK_ERR_IO;
    for (i = 1; p[i]; i++) {
        if (p[i] != '/') continue;
        p[i] = 0;
        if (mkdir(p, 0777) && errno != EEXIST && stat(p, &s)) {
            p[i] = '/';
            return APACK_ERR_IO;
        }
        p[i] = '/';
    }
    if (mkdir(p, 0777) && errno != EEXIST) return APACK_ERR_IO;
    return APACK_OK;
}

/* s below the open directory fd (which is closed): the directory of its last component, that name
 * in last. No link is followed; make 0: nothing is created. */
static int walk(int fd, const char *s, size_t sn, int make, char last[256]) {
    size_t at = 0, a, len;
    int more = next_name(s, sn, &at, &a, &len), rc = APACK_ERR_PATH;
    while (more) {
        int next, made;
        if (len > 255) break;
        memcpy(last, s + a, len);
        last[len] = 0;
        if (!(more = next_name(s, sn, &at, &a, &len))) return fd;
        rc = APACK_ERR_IO;
        made = make && !mkdirat(fd, last, 0777);
        if (make && !made && errno != EEXIST) break;
        next = openat(fd, last, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            if (errno == ELOOP || errno == ENOTDIR || errno == EMLINK) rc = APACK_ERR_PATH;
            break;
        }
        close(fd);
        fd = next;
        rc = APACK_ERR_PATH;
    }
    close(fd);
    return rc;
}

static void set_time(int fd, const char *name, int64_t mtime) { /* name NULL: fd itself */
    struct timespec t[2];
    memset(t, 0, sizeof t);
    t[0].tv_sec = t[1].tv_sec = (time_t)mtime;
    if ((int64_t)t[1].tv_sec != mtime) return;
    /* not every file system can: no error */
    if (name) utimensat(fd, name, t, AT_SYMLINK_NOFOLLOW);
    else futimens(fd, t);
}

int apk_place(const char *dir, const apack_entry *e, const char *link, size_t link_n, apk_pull pull, void *ctx, int *skipped) {
    char name[256], tmp[TMP_LEN], from[256], *p, *target = NULL;
    struct stat st;
    int rc, root, fd = -1, src = -1, i;
    *skipped = 0;
    if (!dir) return APACK_ERR_ARG;
    if (apack_path_check(e->name, e->name_len)) return APACK_ERR_PATH;
    if (e->type == APACK_TYPE_SYMLINK && apack_link_check(e->name, e->name_len, link, link_n)) return APACK_ERR_PATH;
    if (e->type == APACK_TYPE_HARDLINK && apack_path_check(link, link_n)) return APACK_ERR_PATH;
    if (e->type == APACK_TYPE_OTHER) {
        *skipped = 1;
        return APACK_OK;
    }
    if (!(p = full_path(*dir ? dir : ".", 0, &rc))) return rc;
    rc = make_dirs(p);
    root = rc ? -1 : open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    apk_free(p);
    if (root < 0) return APACK_ERR_IO;
    if (e->type == APACK_TYPE_DIR && !has_name(e)) {
        close(root);
        return APACK_OK;
    }
    if (e->type == APACK_TYPE_HARDLINK) {
        const int again = fcntl(root, F_DUPFD_CLOEXEC, 0);
        if (again < 0 || (src = walk(again, link, link_n, 0, from)) < 0) {
            close(root);
            return again < 0 ? APACK_ERR_IO : src;
        }
        /* a second name for a symbolic link would take its target to another depth */
        rc = fstatat(src, from, &st, AT_SYMLINK_NOFOLLOW) ? APACK_ERR_IO : S_ISREG(st.st_mode) ? APACK_OK : APACK_ERR_PATH;
        if (rc) {
            close(src);
            close(root);
            return rc;
        }
    }
    if ((fd = walk(root, e->name, e->name_len, 1, name)) < 0) {
        if (src >= 0) close(src);
        return fd;
    }
    if (e->type == APACK_TYPE_DIR) {
        int d;
        rc = mkdirat(fd, name, (mode_t)(e->mode & 0777) | 0700) && errno != EEXIST ? APACK_ERR_IO : APACK_OK;
        if (!rc) {
            if ((d = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0) {
                rc = errno == ELOOP || errno == ENOTDIR || errno == EMLINK ? APACK_ERR_PATH : APACK_ERR_IO;
            } else {
                set_time(d, NULL, e->mtime);
                close(d);
            }
        }
        close(fd);
        return rc;
    }
    rc = APACK_ERR_IO;
    if (e->type == APACK_TYPE_SYMLINK) {
        if (!(target = (char *)apk_malloc(link_n + 1))) {
            close(fd);
            return APACK_ERR_NOMEM;
        }
        memcpy(target, link, link_n);
        target[link_n] = 0;
    }
    for (i = 0; i < 16; i++) {
        int h = -1, k;
        temp_name(tmp, noise() + (uint64_t)i);
        if (target) k = symlinkat(target, fd, tmp);
        else if (src >= 0) k = linkat(src, from, fd, tmp, 0);
        else k = h = openat(fd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)(e->mode & 0777) | 0600);
        if (k < 0) {
            if (errno == EEXIST) continue;
            break;
        }
        rc = APACK_OK;
        if (h >= 0) {
            rc = pour(h, pull, ctx);
            if (!rc) set_time(h, NULL, e->mtime);
            if (close(h) && !rc) rc = APACK_ERR_IO;
        } else if (target) {
            set_time(fd, tmp, e->mtime);
        }
        if (!rc && renameat(fd, tmp, fd, name)) rc = APACK_ERR_IO;
        /* renaming a link onto the same file does nothing and leaves it: remove it then too */
        if (rc || src >= 0) unlinkat(fd, tmp, 0);
        break;
    }
    apk_free(target);
    if (src >= 0) close(src);
    close(fd);
    return rc;
}

int apk_lstat(const char *path, apk_stat *s) {
    struct stat t;
    memset(s, 0, sizeof *s);
    s->type = -1;
    if (lstat(path, &t)) return errno == ENOENT || errno == ENOTDIR ? APACK_OK : APACK_ERR_IO;
    s->type = S_ISREG(t.st_mode) ? APACK_TYPE_FILE : S_ISDIR(t.st_mode) ? APACK_TYPE_DIR : S_ISLNK(t.st_mode) ? APACK_TYPE_SYMLINK : APACK_TYPE_OTHER;
    s->mode = (uint32_t)t.st_mode & 07777;
    s->mtime = (int64_t)t.st_mtime;
    s->size = (uint64_t)t.st_size;
    s->dev = (uint64_t)t.st_dev;
    s->ino = (uint64_t)t.st_ino;
    return APACK_OK;
}

int apk_readlink(const char *path, apack_buf *target) {
    size_t cap = 256;
    for (;; cap *= 2) {
        ssize_t k;
        int rc;
        target->n = 0;
        if ((rc = apk_buf_room(target, cap)) != 0) return rc;
        if ((k = readlink(path, (char *)target->p, cap)) < 0) return APACK_ERR_IO;
        if ((size_t)k < cap) {
            target->n = (size_t)k;
            return APACK_OK;
        }
        if (cap > 1 << 20) return APACK_ERR_LIMIT;
    }
}

int apk_listdir(const char *path, apack_buf *names) {
    DIR *const d = opendir(path);
    struct dirent *e;
    int rc = APACK_OK;
    if (!d) return APACK_ERR_IO;
    while (!rc) {
        errno = 0;
        if (!(e = readdir(d))) {
            if (errno) rc = APACK_ERR_IO;
            break;
        }
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        rc = apk_buf_put(names, e->d_name, strlen(e->d_name) + 1);
    }
    closedir(d);
    return rc;
}

double apk_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}

#endif
