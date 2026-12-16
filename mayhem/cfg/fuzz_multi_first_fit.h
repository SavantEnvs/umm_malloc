/* umm_malloc configuration for fuzz_umm_multi: the multi-heap API built with the
 * first-fit search (compiled out of the default best-fit build), umm_info and the
 * integrity checker. UMM_INLINE_METRICS is left off: with it, umm_multi_init_heap()
 * updates the metrics through the global umm_heap_current instead of the heap it
 * was given, which dereferences a NULL heap on every input when only the multi API
 * is used (fuzz_umm_malloc covers inline metrics on the single-heap API). */
#include <stdio.h>
#define UMM_FIRST_FIT
#define UMM_INFO
#define UMM_INTEGRITY_CHECK
