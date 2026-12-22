/*
 * apk_wasm.c - what the library needs from a C library, for wasm32 without one: the memory
 * functions the compiler calls, and an allocator over linear memory. Nothing is imported.
 *
 * The module exports the public functions of acuens_pack.h (but for files on disk), the memory
 * and the function table. A page allocates with apack_alloc, copies bytes in, calls, copies out;
 * archives in memory go through apack_io_memory and apack_io_buffer. For a reader over a Blob or
 * an OPFS file, put functions of its own into the table and their indices into an apack_io.
 */
#include "apk_internal.h"

#if APK_WASM

void *memcpy(void *d, const void *s, size_t n) { return __builtin_memcpy(d, s, n); } /* the memory.copy instruction */
void *memmove(void *d, const void *s, size_t n) { return __builtin_memmove(d, s, n); }
void *memset(void *d, int c, size_t n) { return __builtin_memset(d, c, n); }

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    for (; n; n--, x++, y++)
        if (*x != *y) return *x - *y;
    return 0;
}

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

/* free blocks in a list by address, neighbours merged; the rest of memory is above g_top */
typedef struct block {
    size_t size; /* with this header, a multiple of 16 */
    struct block *next;
    size_t pad[2]; /* data starts at a multiple of 16 */
} block;

extern uint8_t __heap_base;
static block *g_free;
static uintptr_t g_top, g_end;  /* at 4 GiB both wrap to 0: that is no sign of a first call */
static int g_init, g_exhausted; /* exhausted: g_top is at 4 GiB, only the list has memory */

void *apk_sys_malloc(size_t n) {
    block **at, *b;
    size_t need;
    if (n > 0x7ffe0000u) return NULL;
    need = (n + sizeof(block) + 15) & ~(size_t)15;
    for (at = &g_free; (b = *at) != NULL; at = &b->next) {
        if (b->size < need) continue;
        if (b->size - need >= 64) { /* the front of it; the rest stays free */
            block *const rest = (block *)(void *)((uint8_t *)b + need);
            rest->size = b->size - need;
            rest->next = b->next;
            *at = rest;
            b->size = need;
        } else {
            *at = b->next;
        }
        return b + 1;
    }
    if (g_exhausted) return NULL;
    if (!g_init) {
        g_init = 1;
        g_top = ((uintptr_t)&__heap_base + 15) & ~(uintptr_t)15;
        g_end = (uintptr_t)__builtin_wasm_memory_size(0) << 16;
    }
    if (need > (uintptr_t)0 - g_top) return NULL; /* past 4 GiB */
    if (g_end - g_top < need) { /* right with a g_end of 0 too */
        const size_t pages = (need - (g_end - g_top) + 65535) >> 16;
        if (__builtin_wasm_memory_grow(0, pages) == (size_t)-1) return NULL;
        g_end += pages << 16;
    }
    b = (block *)g_top;
    b->size = need;
    g_top += need;
    if (!g_top) g_exhausted = 1;
    return b + 1;
}

void apk_sys_free(void *p) {
    block *b, *before = NULL, *after;
    if (!p) return;
    b = (block *)p - 1;
    for (after = g_free; after && after < b; after = after->next) before = after;
    b->next = after;
    if (after && (uint8_t *)b + b->size == (uint8_t *)after) b->size += after->size, b->next = after->next;
    if (!before) {
        g_free = b;
    } else if ((uint8_t *)before + before->size == (uint8_t *)b) {
        before->size += b->size;
        before->next = b->next;
    } else {
        before->next = b;
    }
}

void *apk_sys_realloc(void *p, size_t n) {
    size_t have;
    void *q;
    if (!p) return apk_sys_malloc(n);
    have = ((block *)p - 1)->size - sizeof(block);
    if (n <= have && have - n < 65536) return p;
    if (!(q = apk_sys_malloc(n))) return n <= have ? p : NULL;
    memcpy(q, p, n < have ? n : have);
    apk_sys_free(p);
    return q;
}

#else
typedef int apk_wasm_only; /* an empty file is not C */
#endif
