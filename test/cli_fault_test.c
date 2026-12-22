/*
 * cli_fault_test.c - the CLI when the disk or the memory fails. It runs in process (apk_cli.c with
 * its main left out, a test build with APK_TRACK_ALLOC); in turn every file write fails, then every
 * allocation. A run that fails exits 1, leaves the file that was there before as it was, no
 * half-written and no temporary file, and no allocation; past the last failure it succeeds.
 *
 *   cli_fault_test WORK
 */
#define APK_CLI_NO_MAIN
#include "../src/apk_cli.c"

static int g_n, g_bad, g_runs;
static char g_dir[300];

static void check(int ok, const char *what, int k, const char *why) {
    g_n++;
    if (ok) return;
    if (g_bad++ < 20) fprintf(stderr, "FAIL cli_fault_test: %s, failure %d: %s\n", what, k, why);
}

static const char *at(const char *name) { /* name in WORK, for good */
    static char s[8][700];
    static const char *of[8];
    int i = 0;
    while (of[i] && strcmp(of[i], name)) i++;
    of[i] = name;
    snprintf(s[i], sizeof s[i], "%s/%s", g_dir, name);
    return s[i];
}

static uint8_t *load(const char *path, size_t *n) {
    apack_file *f;
    uint8_t *p = NULL;
    *n = 0;
    if (apack_file_open(&f, path)) return NULL;
    *n = (size_t)apack_file_io(f)->size;
    p = (uint8_t *)malloc(*n + 1);
    if (p && apk_io_read(apack_file_io(f), 0, p, *n)) free(p), p = NULL;
    apack_file_close(f);
    return p;
}

static int same(const char *a, const char *b) { /* 1 the same content, 0 not, -1: a does not exist */
    size_t an, bn;
    uint8_t *const p = load(a, &an), *const q = load(b, &bn);
    const int r = !p ? -1 : q && an == bn && !memcmp(p, q, an);
    free(p);
    free(q);
    return r;
}

static void save(const char *path, const void *p, size_t n) {
    apack_file *f;
    const int rc = apack_file_create(&f, path);
    check(!rc && !apack_file_io(f)->write(apack_file_io(f)->ctx, p, n) && !apack_file_commit(f), path, 0, "cannot be made");
    if (!rc) apack_file_close(f);
}

static int litter(const char *dir) { /* temporary files left in dir */
    apack_buf b;
    size_t i;
    int n = 0;
    memset(&b, 0, sizeof b);
    if (!apk_listdir(dir, &b))
        for (i = 0; i < b.n; i += strlen((char *)b.p + i) + 1) n += !strncmp((char *)b.p + i, ".apk-", 5);
    apk_free(b.p);
    return n;
}

/* argv in process with write (kind 0) or allocation (kind 1) k failing */
static int go(const char *what, const char *const *a, int kind, int k) {
    char *argv[16];
    int argc = 0, rc;
    int64_t live;
    for (; a[argc]; argc++) argv[argc] = (char *)(uintptr_t)a[argc];
    argv[argc] = NULL;
    if (kind) apk_alloc_fail_at(k);
    else apk_write_fail_at(k);
    rc = run_main(argc, argv);
    apk_alloc_fail_at(-1);
    apk_write_fail_at(-1);
    apk_alloc_stats(&live, NULL, NULL, NULL);
    check(live == 0, what, k, "memory left allocated");
    check(rc == 0 || rc == 1, what, k, "the exit code");
    g_runs++;
    return rc;
}

/* a command that writes out: until it succeeds, out stays what it was; then it is good */
static void to_file(const char *what, const char *const *a, const char *out, const char *good) {
    int kind, k, rc;
    for (kind = 0; kind < 2; kind++) {
        for (k = 0, rc = 1; rc && k < 3000; k++) {
            save(out, "before", 6);
            rc = go(what, a, kind, k);
            check(same(out, rc ? at("before") : good) == 1, what, k, rc ? "the old file is gone" : "the new file is wrong");
            check(!litter(g_dir), what, k, "a temporary file is left");
        }
        check(!rc && k > 1, what, k, "never succeeded, or nothing failed");
    }
}

int main(int argc, char **argv) {
    static uint8_t data[(4 << 20) + 50000];
    size_t i, k;
    if (argc < 2) return 2;
    snprintf(g_dir, sizeof g_dir, "%s", argv[1]);
    {
        char log[320];
        snprintf(log, sizeof log, "%s.out", g_dir);
        if (!freopen(log, "wb", stdout)) return 1; /* the CLI's answers: not on the console */
    }
    { /* the folder: an archive with a directory, extracted */
        apack_buf b;
        apack_io io;
        apack_tar_writer *w;
        apack_tar *t;
        apack_entry e;
        memset(&b, 0, sizeof b);
        memset(&e, 0, sizeof e);
        apack_io_buffer(&io, &b);
        e.name = "x", e.name_len = 1, e.type = APACK_TYPE_DIR;
        check(!apack_tar_writer_new(&w, &io, APACK_TAR_PLAIN, 0, 0) && !apack_tar_add(w, &e, NULL) && !apack_tar_finish(w), "mkdir", 0, "a TAR");
        apack_tar_writer_free(w);
        apack_io_memory(&io, b.p, b.n);
        check(!apack_tar_open(&t, &io, 0, NULL) && !apack_tar_next(t, &e) && !apack_tar_extract_to(t, g_dir), "mkdir", 0, "extracted");
        apack_tar_close(t);
        apack_free(b.p);
    }
    bench_data(data, sizeof data);
    save(at("small"), data, 100000);
    save(at("large"), data, sizeof data); /* over 4 MiB: a ZIP entry that streams */
    save(at("medium"), data, 700000);
    save(at("before"), "before", 6);
    {
        static const char *const F[4] = {"zstd", "gzip", "zlib", "deflate"};
        for (i = 0; i < 4; i++) {
            const char *const good = at("good"), *const out = at("out"), *const back = at("back"), *const medium = at("medium");
            const char *const a[] = {"acuens-pack", "compress", medium, "-o", good, "-f", F[i], "-l", "1", "--json", NULL};
            const char *const b[] = {"acuens-pack", "compress", medium, "-o", out, "-f", F[i], "-l", "1", "--json", NULL};
            const char *const c[] = {"acuens-pack", "decompress", "--json", good, "-o", back, "-f", F[i], NULL};
            check(!go(F[i], a, 0, -1), F[i], 0, "without a failure");
            to_file(F[i], b, out, good);
            to_file(F[i], c, back, medium);
        }
    }
    {
        static const char *const F[4] = {"zip", "tar", "tar.gz", "tar.zst"};
        for (i = 0; i < 4; i++) {
            const char *const good = at("good"), *const out = at("out"), *const large = at("large"), *const small = at("small");
            const char *const a[] = {"acuens-pack", "create", "-o", good, "-f", F[i], "-l", "1", "--deterministic", "--json", large, small, NULL};
            const char *const b[] = {"acuens-pack", "create", "-o", out, "-f", F[i], "-l", "1", "--deterministic", "--json", large, small, NULL};
            int kind, rc;
            check(!go(F[i], a, 0, -1), F[i], 0, "without a failure");
            to_file(F[i], b, out, good);
            for (kind = 0; kind < 2; kind++) { /* extract: every file whole, or as it was */
                static const char *const N[2] = {"large", "small"};
                char dir[400], got[2][900] = {"/", "/"};
                apack_entry e;
                snprintf(dir, sizeof dir, "%s/x", g_dir);
                {
                    apack_file *f; /* the names as the archive has them */
                    apack_zip *z;
                    apack_tar *t;
                    size_t m;
                    check(!apack_file_open(&f, good), F[i], 0, "the archive");
                    if (i == 0) {
                        check(!apack_zip_open(&z, apack_file_io(f), NULL), F[i], 0, "zip_open");
                        for (m = 0; m < 2 && !apack_zip_entry(z, m, &e); m++) snprintf(got[m], sizeof got[m], "%s/%s", dir, e.name);
                        apack_zip_close(z);
                    } else {
                        check(!apack_tar_open(&t, apack_file_io(f), 0, NULL), F[i], 0, "tar_open");
                        for (m = 0; m < 2 && !apack_tar_next(t, &e); m++) snprintf(got[m], sizeof got[m], "%s/%s", dir, e.name);
                        apack_tar_close(t);
                    }
                    apack_file_close(f);
                }
                for (k = 0, rc = 1; rc && k < 3000; k++) {
                    const char *const x[] = {"acuens-pack", "extract", good, "-C", dir, "--json", NULL};
                    int m;
                    rc = go(F[i], x, kind, k ? (int)k - 1 : -1); /* first without a failure: the files are there */
                    if (!k) {
                        check(!rc, F[i], 0, "extract");
                        for (m = 0; m < 2; m++) save(got[m], "before", 6);
                        rc = 1;
                        continue;
                    }
                    for (m = 0; m < 2; m++) {
                        const int s = same(got[m], at(N[m]));
                        char *const slash = strrchr(got[m], '/');
                        check(s == 1 || (rc && same(got[m], at("before")) == 1), F[i], (int)k, "an extracted file is neither old nor whole");
                        if (s == 1 && rc) save(got[m], "before", 6);
                        *slash = 0;
                        check(!litter(got[m]), F[i], (int)k, "a temporary file is left");
                        *slash = '/';
                    }
                }
                check(!rc && k > 2, F[i], (int)k, "extract never succeeded, or nothing failed");
            }
        }
    }
    { /* commands that only answer */
        const char *const small = at("small"), *const good = at("good");
        const char *const A[5][10] = {{"acuens-pack", "hash", small, "--json", NULL}, {"acuens-pack", "chunk", small, "--json", NULL},
                                      {"acuens-pack", "list", good, "--json", NULL},
                                      {"acuens-pack", "hash", "no such file", "--json", NULL}, {"acuens-pack", "--wrong", "--json", NULL}};
        for (i = 0; i < 5; i++) {
            int rc = 1;
            for (k = 0; rc && k < 200; k++) {
                if (i >= 3) { /* fails anyway: an answer, no crash, no leak */
                    int64_t live;
                    char *v[10];
                    int n = 0;
                    for (; A[i][n]; n++) v[n] = (char *)(uintptr_t)A[i][n];
                    apk_alloc_fail_at((int)k);
                    rc = run_main(n, v);
                    apk_alloc_fail_at(-1);
                    apk_alloc_stats(&live, NULL, NULL, NULL);
                    check(!live && (rc == 1 || rc == (i == 4 ? 2 : 1)), A[i][1], (int)k, "a failing command");
                    rc = k < 20;
                } else {
                    rc = go(A[i][1], A[i], 1, (int)k);
                }
            }
            check(!rc, A[i][1], (int)k, "never succeeded");
        }
    }
    fprintf(stderr, "cli_fault_test: %d checks, %d failures; %d runs, every file write and every allocation failing in turn: no half-written, "
                    "changed or temporary file, 0 bytes left\n", g_n, g_bad, g_runs);
    return g_bad != 0;
}
