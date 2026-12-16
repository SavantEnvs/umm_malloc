/*
 * Shared op-sequence decoder for the umm_malloc harnesses.
 *
 * The fuzz input is a stream of allocator calls. Each op starts with one byte:
 * bits 0-2 pick the call, bits 3-7 pick one of 32 slots. Operands follow:
 *   0 malloc   size:u24        4 info/metrics
 *   1 free                     5 integrity (and poison) check
 *   2 realloc  size:u24        6 malloc   size:u8
 *   3 calloc   num:u16 item:u64 7 realloc size:u8
 * A short read yields zero bytes, so every input is a valid sequence.
 *
 * Every live allocation is filled with a per-slot byte over its full requested
 * size and re-verified before free/realloc and at the end, so an allocator
 * that hands out overlapping blocks, loses data on realloc, or returns a block
 * smaller than requested (e.g. UMM-62) shows up as a data mismatch or as an
 * ASan overflow past the static heap.
 *
 * All state is reset per input: the harness re-initialises the heap (which
 * memsets it) before calling umm_fuzz_run(), and the slot table lives on the
 * stack.
 */
#ifndef UMM_FUZZ_OPS_H
#define UMM_FUZZ_OPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UMM_FUZZ_SLOTS 32

typedef struct {
    void *(*malloc_fn)(void *ctx, size_t size);
    void *(*calloc_fn)(void *ctx, size_t num, size_t size);
    void *(*realloc_fn)(void *ctx, void *ptr, size_t size);
    void (*free_fn)(void *ctx, void *ptr);
    bool (*check_fn)(void *ctx);  /* false = the library reports corruption */
    void (*info_fn)(void *ctx);
    void *(*ctx_for_slot)(unsigned slot); /* NULL = this slot's heap is unusable */
} umm_fuzz_api;

typedef struct {
    const uint8_t *d;
    size_t n;
} umm_fuzz_in;

static inline uint64_t umm_fuzz_get(umm_fuzz_in *in, unsigned bytes) {
    uint64_t v = 0;
    for (unsigned i = 0; i < bytes; i++) {
        uint64_t b = 0;
        if (in->n) {
            b = *in->d++;
            in->n--;
        }
        v |= b << (8 * i);
    }
    return v;
}

typedef struct {
    uint8_t *p;
    size_t size;
    uint8_t fill;
} umm_fuzz_slot;

static void umm_fuzz_fail(const char *what, unsigned slot) {
    fprintf(stderr, "umm_fuzz: %s (slot %u)\n", what, slot);
    abort();
}

static void umm_fuzz_verify(const umm_fuzz_slot *s, size_t n, unsigned slot) {
    for (size_t i = 0; i < n; i++) {
        if (s->p[i] != s->fill) {
            umm_fuzz_fail("live allocation was modified by the allocator", slot);
        }
    }
}

static void umm_fuzz_fill(umm_fuzz_slot *s, size_t from) {
    if (s->size > from) {
        memset(s->p + from, s->fill, s->size - from);
    }
}

static void umm_fuzz_do_malloc(const umm_fuzz_api *api, void *ctx, umm_fuzz_slot *s,
                               unsigned slot, size_t size, uint8_t gen) {
    if (s->p) {
        umm_fuzz_verify(s, s->size, slot);
        api->free_fn(ctx, s->p);
        s->p = NULL;
    }
    s->p = (uint8_t *)api->malloc_fn(ctx, size);
    if (s->p) {
        s->size = size;
        s->fill = (uint8_t)(slot * 37u + gen) | 1u;
        umm_fuzz_fill(s, 0);
    }
}

static void umm_fuzz_do_realloc(const umm_fuzz_api *api, void *ctx, umm_fuzz_slot *s,
                                unsigned slot, size_t size, uint8_t gen) {
    if (s->p) {
        umm_fuzz_verify(s, s->size, slot);
    }
    uint8_t *q = (uint8_t *)api->realloc_fn(ctx, s->p, size);
    if (q) {
        size_t keep = s->p ? (s->size < size ? s->size : size) : 0;
        uint8_t fill = s->p ? s->fill : (uint8_t)((slot * 37u + gen) | 1u);
        s->p = q;
        s->fill = fill;
        umm_fuzz_verify(s, keep, slot); /* realloc must preserve the common prefix */
        s->size = size;
        umm_fuzz_fill(s, keep);
    } else if (size == 0 || s->p == NULL) {
        /* realloc(p, 0) frees p; realloc(NULL, n) failing leaves nothing. */
        s->p = NULL;
        s->size = 0;
    }
    /* else: a failed realloc leaves the old block valid (C semantics). */
}

static void umm_fuzz_do_calloc(const umm_fuzz_api *api, void *ctx, umm_fuzz_slot *s,
                               unsigned slot, size_t num, size_t item, uint8_t gen) {
    if (s->p) {
        umm_fuzz_verify(s, s->size, slot);
        api->free_fn(ctx, s->p);
        s->p = NULL;
    }
    size_t total;
    bool overflow = __builtin_mul_overflow(num, item, &total);
    uint8_t *q = (uint8_t *)api->calloc_fn(ctx, num, item);
    if (!q) {
        return;
    }
    if (overflow) {
        /* calloc must fail when num*size does not fit in size_t; a block was
         * returned that is far smaller than the caller asked for. */
        umm_fuzz_fail("calloc returned a block for an overflowing num*size", slot);
    }
    for (size_t i = 0; i < total; i++) {
        if (q[i] != 0) {
            umm_fuzz_fail("calloc returned non-zeroed memory", slot);
        }
    }
    s->p = q;
    s->size = total;
    s->fill = (uint8_t)(slot * 37u + gen) | 1u;
    umm_fuzz_fill(s, 0);
}

static void umm_fuzz_run(const umm_fuzz_api *api, const uint8_t *data, size_t size) {
    umm_fuzz_slot slots[UMM_FUZZ_SLOTS];
    memset(slots, 0, sizeof(slots));
    umm_fuzz_in in = {data, size};
    uint8_t gen = 0;

    while (in.n) {
        unsigned b = (unsigned)umm_fuzz_get(&in, 1);
        unsigned op = b & 7u;
        unsigned slot = b >> 3;
        umm_fuzz_slot *s = &slots[slot];
        void *ctx = api->ctx_for_slot(slot);
        gen++;
        size_t a, c;
        switch (op) {
        case 0:
            a = (size_t)umm_fuzz_get(&in, 3);
            if (ctx) umm_fuzz_do_malloc(api, ctx, s, slot, a, gen);
            break;
        case 1:
            if (ctx) {
                if (s->p) umm_fuzz_verify(s, s->size, slot);
                api->free_fn(ctx, s->p); /* free(NULL) is a no-op */
                s->p = NULL;
                s->size = 0;
            }
            break;
        case 2:
            a = (size_t)umm_fuzz_get(&in, 3);
            if (ctx) umm_fuzz_do_realloc(api, ctx, s, slot, a, gen);
            break;
        case 3:
            a = (size_t)umm_fuzz_get(&in, 2);
            c = (size_t)umm_fuzz_get(&in, 8);
            if (ctx) umm_fuzz_do_calloc(api, ctx, s, slot, a, c, gen);
            break;
        case 4:
            if (ctx) api->info_fn(ctx);
            break;
        case 5:
            if (ctx && !api->check_fn(ctx)) umm_fuzz_fail("heap check failed", slot);
            break;
        case 6:
            a = (size_t)umm_fuzz_get(&in, 1);
            if (ctx) umm_fuzz_do_malloc(api, ctx, s, slot, a, gen);
            break;
        default:
            a = (size_t)umm_fuzz_get(&in, 1);
            if (ctx) umm_fuzz_do_realloc(api, ctx, s, slot, a, gen);
            break;
        }
    }

    for (unsigned i = 0; i < UMM_FUZZ_SLOTS; i++) {
        if (slots[i].p) {
            umm_fuzz_verify(&slots[i], slots[i].size, i);
        }
    }
    /* Slot 0 and the last slot cover every heap (multi-heap splits slots in halves). */
    void *first = api->ctx_for_slot(0), *last = api->ctx_for_slot(UMM_FUZZ_SLOTS - 1);
    if (first && !api->check_fn(first)) umm_fuzz_fail("heap check failed at end", 0);
    if (last && last != first && !api->check_fn(last))
        umm_fuzz_fail("heap check failed at end", UMM_FUZZ_SLOTS - 1);
    for (unsigned i = 0; i < UMM_FUZZ_SLOTS; i++) {
        void *ctx = api->ctx_for_slot(i);
        if (slots[i].p && ctx) api->free_fn(ctx, slots[i].p);
    }
}

#endif
