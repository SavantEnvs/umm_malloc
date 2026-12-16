/*
 * fuzz_umm_malloc: the single-heap umm_malloc API (umm_init_heap, umm_malloc,
 * umm_calloc, umm_realloc, umm_free) in the default best-fit build, plus
 * umm_info / inline metrics and umm_integrity_check.
 *
 * The heap is a 64 KiB static array re-initialised for every input. Sizes are
 * up to 24 bits, so requests past the 15-bit block index (> 32767 blocks,
 * UMM-62) are reachable; a block shorter than requested is then overrun by the
 * harness's fill and ASan reports the write past heap_mem.
 */
#include <stdint.h>
#include <stddef.h>

#include "umm_malloc_cfg.h"
#include "umm_malloc.h"
#include "umm_fuzz_ops.h"

#define HEAP_BYTES (0x2000 * 8)
static char heap_mem[HEAP_BYTES];

/* Referenced by umm_init(); the harness initialises explicitly with umm_init_heap(). */
void *UMM_MALLOC_CFG_HEAP_ADDR = heap_mem;
uint32_t UMM_MALLOC_CFG_HEAP_SIZE = HEAP_BYTES;

static void *m(void *ctx, size_t n) { (void)ctx; return umm_malloc(n); }
static void *c(void *ctx, size_t a, size_t b) { (void)ctx; return umm_calloc(a, b); }
static void *r(void *ctx, void *p, size_t n) { (void)ctx; return umm_realloc(p, n); }
static void f(void *ctx, void *p) { (void)ctx; umm_free(p); }
static bool chk(void *ctx) { (void)ctx; return umm_integrity_check(); }
static void info(void *ctx) {
    (void)ctx;
    umm_info(NULL, false);
    (void)umm_free_heap_size();
    (void)umm_max_free_block_size();
    (void)umm_usage_metric();
    (void)umm_fragmentation_metric();
}
static void *slot_ctx(unsigned slot) { (void)slot; return heap_mem; }

static const umm_fuzz_api api = {m, c, r, f, chk, info, slot_ctx};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    umm_init_heap(heap_mem, HEAP_BYTES);
    umm_fuzz_run(&api, data, size);
    return 0;
}
