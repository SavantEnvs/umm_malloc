/*
 * fuzz_umm_poison: the poisoning wrappers (umm_poison_malloc/calloc/realloc/
 * free and umm_poison_check) over the default best-fit allocator, with the
 * integrity checker. The harness writes only inside the requested size, so a
 * poison check failure means the library itself broke its own bookkeeping
 * (stored length, poison placement, block reuse).
 */
#include <stdint.h>
#include <stddef.h>

#include "umm_malloc_cfg.h"
#include "umm_malloc.h"
#include "umm_fuzz_ops.h"

#define HEAP_BYTES (0x2000 * 8)
static char heap_mem[HEAP_BYTES];

void *UMM_MALLOC_CFG_HEAP_ADDR = heap_mem;
uint32_t UMM_MALLOC_CFG_HEAP_SIZE = HEAP_BYTES;

static void *m(void *ctx, size_t n) { (void)ctx; return umm_poison_malloc(n); }
static void *c(void *ctx, size_t a, size_t b) { (void)ctx; return umm_poison_calloc(a, b); }
static void *r(void *ctx, void *p, size_t n) { (void)ctx; return umm_poison_realloc(p, n); }
static void f(void *ctx, void *p) { (void)ctx; umm_poison_free(p); }
static bool chk(void *ctx) {
    (void)ctx;
    return umm_integrity_check() && umm_poison_check();
}
static void info(void *ctx) {
    (void)ctx;
    umm_info(NULL, false);
    (void)umm_free_heap_size();
    (void)umm_max_free_block_size();
}
static void *slot_ctx(unsigned slot) { (void)slot; return heap_mem; }

static const umm_fuzz_api api = {m, c, r, f, chk, info, slot_ctx};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    umm_init_heap(heap_mem, HEAP_BYTES);
    umm_fuzz_run(&api, data, size);
    return 0;
}
