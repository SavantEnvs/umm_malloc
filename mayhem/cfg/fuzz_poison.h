/* umm_malloc configuration for fuzz_umm_poison: poison wrappers on top of the
 * default best-fit allocator, plus umm_info and the integrity checker. */
#include <stdio.h>
#define UMM_INFO
#define UMM_INTEGRITY_CHECK
#define UMM_POISON_CHECK
