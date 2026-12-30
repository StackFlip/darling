// glibc's malloc has a heap for nearly every thread. Large buffers get pages of their own, which go back to Linux when
// they are freed. But the first time such a buffer is freed, glibc takes its size (up to 32 MB) as the new limit: from
// then on, buffers up to that size come from the thread's heap, and each heap keeps up to twice as much when they are
// freed. The programs of a simulator have dozens of threads each, and some kept hundreds of megabytes this way.
// Setting the limits ourselves also stops glibc from moving them.
#include "host_memory.h"
#include <malloc.h>

enum {
	OWN_PAGES_FROM = 256 * 1024,  // buffers of this size and more get pages of their own
	KEPT_PER_HEAP = 256 * 1024,   // free memory that a heap may keep at its end
};

void mldr_return_freed_memory(void)
{
#ifdef __GLIBC__
	mallopt(M_MMAP_THRESHOLD, OWN_PAGES_FROM);
	mallopt(M_TRIM_THRESHOLD, KEPT_PER_HEAP);
#endif
}
