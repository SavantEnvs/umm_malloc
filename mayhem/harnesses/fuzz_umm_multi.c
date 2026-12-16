/*
 * fuzz_umm_multi: the multi-heap API (umm_multi_init_heap, umm_multi_malloc,
 * umm_multi_calloc, umm_multi_realloc, umm_multi_free, umm_multi_info,
 * umm_multi_integrity_check) over two independent heaps, built with
 * UMM_FIRST_FIT.
 *
 * Input header: for each heap a u24 size (masked to 18 bits, so it can exceed
 * the 32767-block maximum and fall below the 8-block minimum) and a u8 start
 * offset (0..7, unaligned heaps allowed). umm_multi_init_heap() rejects such
 * sizes by leaving heap->pheap NULL (the API has no other error return), and
 * the default UMM_CHECK_INITIALIZED() is empty, so ops on a rejected heap are
 * skipped. Slots 0-15 use heap A, 16-31 heap B. Both heaps are re-initialised
 * per input.
 */
#include <stdint.h>
#include <stddef.h>

#include "umm_malloc_cfg.h"
#include "umm_malloc.h"
#include "umm_fuzz_ops.h"

#define BUF_BYTES (0x40000 + 8)
static char buf_a[BUF_BYTES];
static char buf_b[BUF_BYTES];
static umm_heap heap_a, heap_b;

/* Referenced by umm_init() (single-heap API, unused here). */
void *UMM_MALLOC_CFG_HEAP_ADDR = buf_a;
uint32_t UMM_MALLOC_CFG_HEAP_SIZE = 0x2000 * 8;

static void *m(void *h, size_t n) { return umm_multi_malloc((umm_heap *)h, n); }
static void *c(void *h, size_t a, size_t b) { return umm_multi_calloc((umm_heap *)h, a, b); }
static void *r(void *h, void *p, size_t n) { return umm_multi_realloc((umm_heap *)h, p, n); }
static void f(void *h, void *p) { umm_multi_free((umm_heap *)h, p); }
static bool chk(void *h) { return umm_multi_integrity_check((umm_heap *)h); }
static void info(void *h) {
    umm_heap *heap = (umm_heap *)h;
    umm_multi_info(heap, NULL, false);
    (void)umm_multi_free_heap_size(heap);
    (void)umm_multi_max_free_block_size(heap);
    (void)umm_multi_usage_metric(heap);
    (void)umm_multi_fragmentation_metric(heap);
}
static void *slot_ctx(unsigned slot) {
    umm_heap *h = slot < UMM_FUZZ_SLOTS / 2 ? &heap_a : &heap_b;
    return h->pheap ? h : NULL;
}

static const umm_fuzz_api api = {m, c, r, f, chk, info, slot_ctx};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    umm_fuzz_in in = {data, size};
    size_t size_a = (size_t)umm_fuzz_get(&in, 3) & 0x3FFFF;
    size_t off_a = (size_t)umm_fuzz_get(&in, 1) & 7;
    size_t size_b = (size_t)umm_fuzz_get(&in, 3) & 0x3FFFF;
    size_t off_b = (size_t)umm_fuzz_get(&in, 1) & 7;
    umm_multi_init_heap(&heap_a, buf_a + off_a, size_a);
    umm_multi_init_heap(&heap_b, buf_b + off_b, size_b);
    umm_fuzz_run(&api, in.d, in.n);
    return 0;
}
