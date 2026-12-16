/* umm_malloc configuration for fuzz_umm_malloc: default best-fit allocator with
 * umm_info, inline metrics and the heap integrity checker. Selected with
 * -DUMM_MALLOC_CFGFILE='"fuzz_default.h"' (see umm_malloc_cfg.h). */
#include <stdio.h> /* UMM_HEAP_CORRUPTION_CB() is printf */
#define UMM_INFO
#define UMM_INLINE_METRICS
#define UMM_INTEGRITY_CHECK
