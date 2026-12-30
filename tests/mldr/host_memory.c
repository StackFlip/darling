// Host-side test of host_memory.c: threads that use large buffers for a moment do not keep them. With glibc's own limits,
// the 32 threads here keep more than 500 MB after everything was freed.
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "host_memory.h"

#define CHECK(condition) do { if (!(condition)) { \
	fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); exit(1); } } while (0)

enum { THREADS = 32, ROUNDS = 4, LARGE = 16 * 1024 * 1024, LIMIT_KB = 32 * 1024 };

static pthread_barrier_t freed, measured;

static long anonymous_memory(void)
{
	FILE* file = fopen("/proc/self/status", "r");
	CHECK(file);
	char line[128];
	long kilobytes = -1;
	while (fgets(line, sizeof(line), file))
		sscanf(line, "RssAnon: %ld", &kilobytes);
	fclose(file);
	CHECK(kilobytes >= 0);
	return kilobytes;
}

static void* use_large_buffers(void* unused)
{
	(void)unused;
	void* small[ROUNDS];
	// Like real threads, use something small first: glibc makes a thread's heap as large as its first buffer.
	void* const first = malloc(100);
	CHECK(first);
	explicit_bzero(first, 100); // or the compiler leaves this buffer out
	for (unsigned i = 0; i < ROUNDS; ++i) {
		void* const large = malloc(LARGE);
		CHECK(large);
		explicit_bzero(large, LARGE); // uses the pages; the compiler could leave out a memset
		// Something small that stays in use lies after the large buffer in the heap.
		small[i] = malloc(100);
		CHECK(small[i]);
		free(large);
	}
	pthread_barrier_wait(&freed);
	pthread_barrier_wait(&measured);
	for (unsigned i = 0; i < ROUNDS; ++i)
		free(small[i]);
	free(first);
	return NULL;
}

int main(void)
{
	mldr_return_freed_memory();
	CHECK(pthread_barrier_init(&freed, NULL, THREADS + 1) == 0 && pthread_barrier_init(&measured, NULL, THREADS + 1) == 0);
	const long before = anonymous_memory();
	pthread_t threads[THREADS];
	for (unsigned i = 0; i < THREADS; ++i)
		CHECK(pthread_create(&threads[i], NULL, use_large_buffers, NULL) == 0);
	pthread_barrier_wait(&freed);
	const long kept = anonymous_memory() - before;
	pthread_barrier_wait(&measured);
	for (unsigned i = 0; i < THREADS; ++i)
		CHECK(pthread_join(threads[i], NULL) == 0);
	printf("%d threads keep %ld KB\n", THREADS, kept);
	CHECK(kept < LIMIT_KB);
	return 0;
}
