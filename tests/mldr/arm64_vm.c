/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "emu_arm64_vm.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/userfaultfd.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
		exit(1); \
	} \
} while (0)

struct invalidation {
	uint64_t address;
	size_t size;
	unsigned count;
};

static void invalidate(void* context, uint64_t address, size_t size)
{
	struct invalidation* event = context;
	event->address = address;
	event->size = size;
	++event->count;
}

struct copy_test {
	struct emu_arm64_vm* vm;
	uintptr_t address;
	size_t size;
};

static void* toggle_protection(void* context)
{
	const struct copy_test* test = context;
	for (unsigned i = 0; i < 2000; ++i) {
		CHECK(emu_arm64_vm_protect(test->vm, test->address, test->size, PROT_NONE) == 0);
		CHECK(emu_arm64_vm_protect(test->vm, test->address, test->size, PROT_READ | PROT_WRITE) == 0);
	}
	return NULL;
}

static void test_concurrent_access(size_t page)
{
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	const long mapped = emu_arm64_vm_map(&vm, 0, page, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mapped > 0);
	struct copy_test copy = {&vm, (uintptr_t)mapped, page};
	uint64_t expected = 0x0123456789abcdef;
	const uint64_t replacement = 0xfedcba9876543210;
	CHECK(emu_arm64_vm_write(&vm, copy.address, &expected, sizeof(expected)));
	CHECK(emu_arm64_vm_exchange(&vm, copy.address, &expected, &replacement, sizeof(expected)) ==
		DARLING_EMU_ARM64_EXCHANGED);
	CHECK(emu_arm64_vm_exchange(&vm, copy.address, &expected, &replacement, sizeof(expected)) ==
		DARLING_EMU_ARM64_MISMATCH);
	CHECK(expected == replacement);
	CHECK(emu_arm64_vm_exchange(&vm, copy.address + 1, &expected, &replacement, sizeof(expected)) ==
		DARLING_EMU_ARM64_EXCHANGE_FAULT);

	pthread_t writer;
	CHECK(pthread_create(&writer, NULL, toggle_protection, &copy) == 0);
	for (unsigned i = 0; i < 20000; ++i) {
		uint64_t current = 0;
		if (emu_arm64_vm_read(&vm, copy.address, &current, sizeof(current), false))
			CHECK(current == replacement);
		else
			CHECK(current == 0);
	}
	CHECK(pthread_join(writer, NULL) == 0);
	CHECK(emu_arm64_vm_unmap(&vm, copy.address, page) == 0);
	uint64_t current;
	CHECK(!emu_arm64_vm_read(&vm, copy.address, &current, sizeof(current), false));
	emu_arm64_vm_destroy(&vm);
}

// Compare-exchanges of several threads on one word while another thread changes the protection of the next page:
// each increment is an atomic of its own (the exchange holds the VM lock shared, as a write does), so none is lost.
enum { EXCHANGE_THREADS = 4, EXCHANGE_INCREMENTS = 20000 };

static void* add_by_exchange(void* context)
{
	const struct copy_test* test = context;
	for (unsigned i = 0; i < EXCHANGE_INCREMENTS; ++i) {
		uint64_t expected = 0;
		CHECK(emu_arm64_vm_read(test->vm, test->address, &expected, sizeof(expected), false));
		for (;;) {
			const uint64_t replacement = expected + 1;
			const enum darling_emu_arm64_exchange result =
				emu_arm64_vm_exchange(test->vm, test->address, &expected, &replacement, sizeof(expected));
			if (result == DARLING_EMU_ARM64_EXCHANGED)
				break;
			CHECK(result == DARLING_EMU_ARM64_MISMATCH);
		}
	}
	return NULL;
}

static void test_concurrent_exchanges(size_t page)
{
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	const long mapped = emu_arm64_vm_map(&vm, 0, 2 * page, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mapped > 0);
	struct copy_test counter = {&vm, (uintptr_t)mapped, sizeof(uint64_t)};
	struct copy_test next = {&vm, (uintptr_t)mapped + page, page};
	pthread_t threads[EXCHANGE_THREADS], writer;
	CHECK(pthread_create(&writer, NULL, toggle_protection, &next) == 0);
	for (unsigned i = 0; i < EXCHANGE_THREADS; ++i)
		CHECK(pthread_create(&threads[i], NULL, add_by_exchange, &counter) == 0);
	for (unsigned i = 0; i < EXCHANGE_THREADS; ++i)
		CHECK(pthread_join(threads[i], NULL) == 0);
	CHECK(pthread_join(writer, NULL) == 0);
	uint64_t total = 0;
	CHECK(emu_arm64_vm_read(&vm, counter.address, &total, sizeof(total), false));
	CHECK(total == (uint64_t)EXCHANGE_THREADS * EXCHANGE_INCREMENTS);
	CHECK(emu_arm64_vm_unmap(&vm, counter.address, 2 * page) == 0);
	emu_arm64_vm_destroy(&vm);
}

struct futex_test {
	struct emu_arm64_vm* vm;
	uintptr_t address;
	struct timespec deadline;
	long result;
};

static void* wait_on_guest_word(void* context)
{
	struct futex_test* test = context;
	test->result = emu_arm64_vm_futex_wait(test->vm, test->address, FUTEX_PRIVATE_FLAG, 0, &test->deadline,
		CLOCK_MONOTONIC);
	return NULL;
}

static void test_futex_unmap(size_t page)
{
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	long mapped = emu_arm64_vm_map(&vm, 0, page, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mapped > 0);
	struct futex_test test = { .vm = &vm, .address = mapped };
	CHECK(clock_gettime(CLOCK_MONOTONIC, &test.deadline) == 0);
	test.deadline.tv_sec += 4;
	const long mismatch = emu_arm64_vm_futex_wait(&vm, mapped, FUTEX_PRIVATE_FLAG, 1, &test.deadline, CLOCK_MONOTONIC);
	if (mismatch != -ENOSYS) {
		CHECK(mismatch == -EAGAIN);
		pthread_t thread;
		CHECK(pthread_create(&thread, NULL, wait_on_guest_word, &test) == 0);

		for (;;) {
			pthread_mutex_lock(&vm.wait_lock);
			bool registered = vm.waiters != NULL;
			pthread_mutex_unlock(&vm.wait_lock);
			if (registered)
				break;
			struct timespec now;
			CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
			CHECK(now.tv_sec < test.deadline.tv_sec);
			sched_yield();
		}
		CHECK(emu_arm64_vm_unmap(&vm, mapped, page) == 0);
		CHECK(pthread_join(thread, NULL) == 0);
		CHECK(test.result == -EINTR);
	} else {
		CHECK(emu_arm64_vm_unmap(&vm, mapped, page) == 0);
	}
	CHECK(emu_arm64_vm_futex_wake(&vm, mapped, FUTEX_PRIVATE_FLAG, 1, FUTEX_BITSET_MATCH_ANY) == -EFAULT);
	emu_arm64_vm_destroy(&vm);
}

static void test_syscall_buffers(size_t page)
{
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	const int rw = PROT_READ | PROT_WRITE;
	const long mapped = emu_arm64_vm_map(&vm, 0, page * 2, rw,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mapped > 0);
	const uintptr_t address = (uintptr_t)mapped;
	const uintptr_t boundary = address + page;
	const char path[] = "abc";
	char copy[sizeof(path)];
	CHECK(emu_arm64_vm_write(&vm, boundary - 1, path, sizeof(path)));
	CHECK(emu_arm64_vm_protect(&vm, boundary, page, PROT_READ) == 0);
	CHECK(emu_arm64_vm_read_string(&vm, boundary - 1, copy, sizeof(copy)) == 0);
	CHECK(memcmp(copy, path, sizeof(copy)) == 0);
	CHECK(emu_arm64_vm_read_string(&vm, boundary - 1, copy, sizeof(copy) - 1) == -ENAMETOOLONG);

	const struct emu_arm64_vm_output outputs[] = {
		{ boundary - 1, "x", 1 },
		{ boundary, "y", 1 },
	};
	CHECK(!emu_arm64_vm_write_outputs(&vm, outputs, 2));
	CHECK(emu_arm64_vm_read(&vm, boundary - 1, copy, 2, false));
	CHECK(memcmp(copy, "ab", 2) == 0);
	CHECK(emu_arm64_vm_protect(&vm, boundary, page, rw) == 0);
	CHECK(emu_arm64_vm_write_outputs(&vm, outputs, 2));
	CHECK(emu_arm64_vm_read(&vm, boundary - 1, copy, 2, false));
	CHECK(memcmp(copy, "xy", 2) == 0);
	CHECK(emu_arm64_vm_unmap(&vm, boundary, page) == 0);
	CHECK(emu_arm64_vm_read_string(&vm, boundary - 1, copy, sizeof(copy)) == -EFAULT);
	CHECK(emu_arm64_vm_unmap(&vm, address, page) == 0);
	emu_arm64_vm_destroy(&vm);
}

static void test_anonymous_placement(void)
{
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	const size_t page = EMU_ARM64_PAGE_SIZE;
	const int flags = MAP_PRIVATE | MAP_ANONYMOUS;
	const long first = emu_arm64_vm_map(&vm, 0, page, PROT_READ | PROT_WRITE, flags, -1, 0);
	CHECK(first > 0 && (uint64_t)first < EMU_ARM64_ANON_LIMIT);
	CHECK(((uintptr_t)first & (page - 1)) == 0);
	const uint64_t marker = UINT64_C(0x7f61726d36347f00);
	CHECK(emu_arm64_vm_write(&vm, first, &marker, sizeof(marker)));

	const long other = emu_arm64_vm_map(&vm, first, page, PROT_READ | PROT_WRITE, flags, -1, 0);
	CHECK(other > 0 && other != first && (uint64_t)other < EMU_ARM64_ANON_LIMIT);
	CHECK(((uintptr_t)other & (page - 1)) == 0);
	uint64_t saved = 0;
	CHECK(emu_arm64_vm_read(&vm, first, &saved, sizeof(saved), false) && saved == marker);

	CHECK(emu_arm64_vm_unmap(&vm, first, page) == 0);
	CHECK(emu_arm64_vm_map(&vm, first, page, PROT_READ, flags, -1, 0) == first);
	CHECK(emu_arm64_vm_unmap(&vm, first, page) == 0);
	CHECK(emu_arm64_vm_unmap(&vm, other, page) == 0);

	uint64_t* native = mmap(NULL, page, PROT_READ | PROT_WRITE, flags, -1, 0);
	CHECK(native != MAP_FAILED);
	*native = marker;
	const long relocated = emu_arm64_vm_map(&vm, (uintptr_t)native, page, PROT_READ, flags, -1, 0);
	CHECK(relocated > 0 && (uintptr_t)relocated != (uintptr_t)native);
	CHECK((uint64_t)relocated < EMU_ARM64_ANON_LIMIT && *native == marker);
	CHECK(emu_arm64_vm_unmap(&vm, relocated, page) == 0);
	CHECK(munmap(native, page) == 0);
	emu_arm64_vm_destroy(&vm);
}

// Two programs that start from the same random number get the same addresses for the same requests, which their saved
// translations need, also at the end of the range, where the search begins again at its start.
static void test_same_places_from_the_same_number(void)
{
	const uint64_t slots = (EMU_ARM64_ANON_LIMIT - EMU_ARM64_ANON_BASE) / EMU_ARM64_PAGE_SIZE;
	const uint64_t numbers[] = {0, 12345, UINT64_C(0xfedcba9876543210), slots - 1};
	const size_t sizes[] = {1, 40000, 3 * EMU_ARM64_PAGE_SIZE, 1 << 20};
	enum { COUNT = sizeof(sizes) / sizeof(sizes[0]) };
	const int flags = MAP_PRIVATE | MAP_ANONYMOUS;
	for (size_t n = 0; n < sizeof(numbers) / sizeof(numbers[0]); ++n) {
		long places[2][COUNT];
		for (int run = 0; run < 2; ++run) {
			struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
			emu_arm64_vm_start_anonymous(&vm, numbers[n]);
			for (size_t i = 0; i < COUNT; ++i) {
				places[run][i] = emu_arm64_vm_map(&vm, 0, sizes[i], PROT_READ, flags, -1, 0);
				CHECK((uint64_t)places[run][i] >= EMU_ARM64_ANON_BASE);
				CHECK((uint64_t)places[run][i] + sizes[i] <= EMU_ARM64_ANON_LIMIT);
			}
			for (size_t i = 0; i < COUNT; ++i)
				CHECK(emu_arm64_vm_unmap(&vm, places[run][i], sizes[i]) == 0);
			emu_arm64_vm_destroy(&vm);
		}
		CHECK((uint64_t)places[0][0] == EMU_ARM64_ANON_BASE + numbers[n] % slots * EMU_ARM64_PAGE_SIZE);
		CHECK(memcmp(places[0], places[1], sizeof(places[0])) == 0);
	}
}

// SHARED_REGION_BASE_ARM64 and SHARED_REGION_SIZE_ARM64 (osfmk/mach/shared_region.h): dyld maps its cache there at
// fixed addresses, after the program has allocated memory.
static void test_anonymous_memory_leaves_the_shared_region_free(void)
{
	const uint64_t region = UINT64_C(0x180000000), region_end = region + UINT64_C(0x100000000);
	const int flags = MAP_PRIVATE | MAP_ANONYMOUS;
	// The first address of a process is random.
	for (int i = 0; i < 2000; ++i) {
		struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
		const long address = emu_arm64_vm_map(&vm, 0, EMU_ARM64_PAGE_SIZE, PROT_READ, flags, -1, 0);
		CHECK(address > 0);
		CHECK((uint64_t)address >= region_end || (uint64_t)address + EMU_ARM64_PAGE_SIZE <= region);
		CHECK(emu_arm64_vm_unmap(&vm, address, EMU_ARM64_PAGE_SIZE) == 0);
		emu_arm64_vm_destroy(&vm);
	}
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	const long cache = emu_arm64_vm_map(&vm, region, EMU_ARM64_PAGE_SIZE, PROT_READ, flags | MAP_FIXED, -1, 0);
	CHECK((uint64_t)cache == region);
	CHECK(emu_arm64_vm_unmap(&vm, cache, EMU_ARM64_PAGE_SIZE) == 0);
	emu_arm64_vm_destroy(&vm);
}

static void test_fork_advice(size_t page)
{
	struct invalidation event = {0};
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	vm.invalidate = invalidate;
	vm.context = &event;
	const int flags = MAP_PRIVATE | MAP_ANONYMOUS;
	const long mapped = emu_arm64_vm_map(&vm, 0, 5 * page, PROT_READ | PROT_WRITE, flags, -1, 0);
	CHECK(mapped > 0);
	const uintptr_t address = (uintptr_t)mapped;
	const uintptr_t excluded = address + page;
	CHECK(emu_arm64_vm_advise(&vm, excluded + 1, page, MADV_DONTFORK) == -EINVAL);
	CHECK(emu_arm64_vm_advise(&vm, address + 5 * page, page, MADV_DONTFORK) == -ENOMEM);
	CHECK(emu_arm64_vm_advise(&vm, excluded, 3 * page - 1, MADV_DONTFORK) == 0);
	CHECK(emu_arm64_vm_protect(&vm, address, 5 * page, PROT_READ) == 0);
	CHECK(emu_arm64_vm_advise(&vm, address + 2 * page, page, MADV_DOFORK) == 0);
	CHECK(emu_arm64_vm_map(&vm, address + 3 * page, page, PROT_READ,
		flags | MAP_FIXED, -1, 0) == (long)(address + 3 * page));
	CHECK(emu_arm64_vm_access(&vm, address, 5 * page, PROT_READ));
	const unsigned invalidations = event.count;

	emu_arm64_vm_fork_lock(&vm);
	const pid_t child = fork();
	emu_arm64_vm_fork_finish(&vm, child == 0);
	CHECK(child >= 0);
	if (child == 0) {
		unsigned char residency;
		CHECK(mincore((void*)excluded, page, &residency) == -1 && errno == ENOMEM);
		CHECK(!emu_arm64_vm_access(&vm, excluded, page, PROT_NONE));
		CHECK(emu_arm64_vm_access(&vm, address, page, PROT_READ));
		CHECK(emu_arm64_vm_access(&vm, address + 2 * page, 3 * page, PROT_READ));
		CHECK(event.count == invalidations + 1 && event.address == excluded && event.size == page);
		_exit(0);
	}
	int status;
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(emu_arm64_vm_access(&vm, address, 5 * page, PROT_READ));
	CHECK(event.count == invalidations);
	CHECK(emu_arm64_vm_unmap(&vm, address, 5 * page) == 0);
	emu_arm64_vm_destroy(&vm);
}

static void test_remap(void)
{
	struct invalidation event = {0};
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	vm.invalidate = invalidate;
	vm.context = &event;
	const size_t size = EMU_ARM64_PAGE_SIZE;
	const int flags = MAP_PRIVATE | MAP_ANONYMOUS;
	const int rw = PROT_READ | PROT_WRITE;
	const uintptr_t from = emu_arm64_vm_map(&vm, 0, size, rw, flags, -1, 0);
	const uintptr_t to = emu_arm64_vm_map(&vm, 0, 3 * size, PROT_READ, flags, -1, 0);
	CHECK((intptr_t)from > 0 && (intptr_t)to > 0);
	*(int*)from = 31;

	// Move onto the middle of another guest mapping, with the protection of the source.
	CHECK(emu_arm64_vm_remap(&vm, from, size, size, MREMAP_FIXED, to + size) == -EINVAL);
	CHECK(emu_arm64_vm_remap(&vm, from, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, from) == -EINVAL);
	CHECK(emu_arm64_vm_remap(&vm, from, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, to + size) == (long)(to + size));
	CHECK(!emu_arm64_vm_access(&vm, from, 1, PROT_NONE) && *(int*)(to + size) == 31);
	CHECK(emu_arm64_vm_access(&vm, to + size, size, rw) && !emu_arm64_vm_access(&vm, to, 1, PROT_WRITE));
	CHECK(!emu_arm64_vm_access(&vm, to + 2 * size, 1, PROT_WRITE) && emu_arm64_vm_access(&vm, to, 3 * size, PROT_READ));
	CHECK(emu_arm64_vm_remap(&vm, from, size, size, MREMAP_MAYMOVE, 0) == -EFAULT);

	// Grow by moving, then shrink in place.
	const long grown = emu_arm64_vm_remap(&vm, to + size, size, 4 * size, MREMAP_MAYMOVE, 0);
	CHECK(grown > 0 && grown % size == 0 && *(int*)grown == 31);
	CHECK(emu_arm64_vm_access(&vm, grown, 4 * size, rw) && !emu_arm64_vm_access(&vm, to + size, 1, PROT_NONE));
	CHECK(emu_arm64_vm_remap(&vm, grown, 4 * size, size, 0, 0) == grown);
	CHECK(emu_arm64_vm_access(&vm, grown, size, rw) && !emu_arm64_vm_access(&vm, grown + size, 1, PROT_NONE));

	// A host mapping in a guest hole is not a target.
	int* host = mmap((void*)from, size, rw, flags | MAP_FIXED_NOREPLACE, -1, 0);
	CHECK((uintptr_t)host == from);
	*host = 27;
	CHECK(emu_arm64_vm_remap(&vm, grown, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, from) == -EEXIST);
	CHECK(*host == 27 && *(int*)grown == 31 && emu_arm64_vm_access(&vm, grown, size, rw));
	CHECK(munmap(host, size) == 0);

	// A size of zero makes a second view of a shared mapping.
	const long shared = emu_arm64_vm_map(&vm, 0, size, rw, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	const long view = emu_arm64_vm_remap(&vm, shared, 0, size, MREMAP_MAYMOVE, 0);
	CHECK(shared > 0 && view > 0 && view != shared);
	*(int*)shared = 8;
	CHECK(*(int*)view == 8 && emu_arm64_vm_access(&vm, shared, size, rw) && emu_arm64_vm_access(&vm, view, size, rw));

	// Discarding memory also discards its translations.
	const unsigned int before = event.count;
	CHECK(emu_arm64_vm_advise(&vm, grown, size, MADV_DONTNEED) == 0 && *(int*)grown == 0);
	CHECK(event.count == before + 1);
	CHECK(emu_arm64_vm_advise(&vm, grown, size, MADV_WILLNEED) == 0 && event.count == before + 1);
	CHECK(emu_arm64_vm_advise(&vm, grown, size, 12345) == -EINVAL);
	CHECK(emu_arm64_vm_unmap(&vm, grown, size) == 0 && emu_arm64_vm_unmap(&vm, to, 3 * size) == 0);
	CHECK(emu_arm64_vm_unmap(&vm, shared, size) == 0 && emu_arm64_vm_unmap(&vm, view, size) == 0);
	emu_arm64_vm_destroy(&vm);
}

// The system calls of the guest act on whole 16 KiB pages, like those of a kernel with such pages. A program that asks for
// 88560 bytes may use, share, protect and free 0x18000 of them.
static void test_guest_pages(void)
{
	const size_t guest = EMU_ARM64_PAGE_SIZE, page = (size_t)sysconf(_SC_PAGESIZE);
	if (page >= guest)
		return;
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	const int flags = MAP_PRIVATE | MAP_ANONYMOUS, rw = PROT_READ | PROT_WRITE;
	const size_t size = 88560, span = 0x18000;
	const long mapped = emu_arm64_vm_syscall_map(&vm, 0, size, rw, flags, -1, 0);
	CHECK(mapped > 0 && mapped % guest == 0);
	const uintptr_t address = (uintptr_t)mapped;
	CHECK(emu_arm64_vm_access(&vm, address, span, rw) && !emu_arm64_vm_access(&vm, address + span, 1, PROT_NONE));

	CHECK(emu_arm64_vm_syscall_protect(&vm, address, size, PROT_READ) == 0);
	CHECK(emu_arm64_vm_access(&vm, address, span, PROT_READ) && !emu_arm64_vm_access(&vm, address + span - 1, 1, PROT_WRITE));
	// one page of the guest, and nothing after it
	CHECK(emu_arm64_vm_syscall_protect(&vm, address, 1, rw) == 0);
	CHECK(emu_arm64_vm_access(&vm, address, guest, rw) && !emu_arm64_vm_access(&vm, address + guest, 1, PROT_WRITE));
	CHECK(emu_arm64_vm_syscall_unmap(&vm, address, size) == 0);
	CHECK(vm.count == 0);

	// a moved mapping leaves nothing behind
	const long source = emu_arm64_vm_syscall_map(&vm, 0, page, rw, flags, -1, 0);
	const long target = emu_arm64_vm_syscall_map(&vm, 0, guest, rw, flags, -1, 0);
	CHECK(source > 0 && target > 0);
	CHECK(emu_arm64_vm_syscall_remap(&vm, source, page, page, MREMAP_MAYMOVE | MREMAP_FIXED, target) == target);
	CHECK(!emu_arm64_vm_access(&vm, source, 1, PROT_NONE) && !emu_arm64_vm_access(&vm, source + page, 1, PROT_NONE));
	CHECK(emu_arm64_vm_access(&vm, target, guest, rw));
	CHECK(emu_arm64_vm_syscall_unmap(&vm, target, guest) == 0 && vm.count == 0);

	// A file has no host pages after its end, and a fixed mapping must not replace its neighbour: both keep their size.
	char name[] = "/tmp/arm64-vm-XXXXXX";
	const int file = mkstemp(name);
	CHECK(file >= 0 && unlink(name) == 0 && ftruncate(file, page) == 0);
	const long view = emu_arm64_vm_syscall_map(&vm, 0, page, PROT_READ, MAP_PRIVATE, file, 0);
	CHECK(view > 0 && emu_arm64_vm_access(&vm, view, page, PROT_READ) && !emu_arm64_vm_access(&vm, view + page, 1, PROT_NONE));
	CHECK(emu_arm64_vm_syscall_protect(&vm, view, page, rw) == 0);
	CHECK(emu_arm64_vm_syscall_unmap(&vm, view, page) == 0 && vm.count == 0 && close(file) == 0);
	const long whole = emu_arm64_vm_syscall_map(&vm, 0, guest, rw, flags, -1, 0);
	const uint64_t kept = 0x1122334455667788;
	CHECK(whole > 0 && emu_arm64_vm_write(&vm, whole + page, &kept, sizeof(kept)));
	CHECK(emu_arm64_vm_syscall_map(&vm, whole, page, rw, flags | MAP_FIXED, -1, 0) == whole);
	CHECK(*(uint64_t*)(whole + page) == kept);
	CHECK(emu_arm64_vm_syscall_unmap(&vm, whole, guest) == 0);

	CHECK(emu_arm64_vm_syscall_map(&vm, 0, 0, rw, flags, -1, 0) == -EINVAL);
	CHECK(emu_arm64_vm_syscall_map(&vm, 0, SIZE_MAX, rw, flags, -1, 0) < 0);
	CHECK(emu_arm64_vm_syscall_unmap(&vm, guest, 0) == -EINVAL);
	CHECK(emu_arm64_vm_syscall_unmap(&vm, guest + 1, guest) == -EINVAL);
	CHECK(emu_arm64_vm_syscall_unmap(&vm, guest, SIZE_MAX) == -EINVAL);
	emu_arm64_vm_destroy(&vm);
}

struct guarded_write {
	struct emu_arm64_vm* vm;
	uintptr_t address;
	_Atomic int done;
};

static void* write_guarded(void* context)
{
	struct guarded_write* write = context;
	CHECK(emu_arm64_vm_write(write->vm, write->address, "new", 4));
	atomic_store(&write->done, 1);
	return NULL;
}

// A program copies a page, moves the copy to its place, and with userfaultfd keeps other threads from writing to the page
// meanwhile. The loader's writes for those threads must wait too, without holding up the move, and must reach the new page.
static void test_write_protected_by_userfaultfd(void)
{
	const int rw = PROT_READ | PROT_WRITE, flags = MAP_PRIVATE | MAP_ANONYMOUS;
	const size_t page = EMU_ARM64_PAGE_SIZE;
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	const int fd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | UFFD_USER_MODE_ONLY);
	if (fd < 0 && (errno == ENOSYS || errno == EPERM)) {
		puts("no userfaultfd here (a container's seccomp filter can refuse it): its test is skipped");
		return;
	}
	CHECK(fd >= 0);
	struct uffdio_api api = {.api = UFFD_API, .features = UFFD_FEATURE_WP_UNPOPULATED};
	CHECK(ioctl(fd, UFFDIO_API, &api) == 0);

	const uintptr_t old = (uintptr_t)emu_arm64_vm_map(&vm, 0, 2 * page, rw, flags, -1, 0);
	const uintptr_t copy = (uintptr_t)emu_arm64_vm_map(&vm, 0, page, rw, flags, -1, 0);
	CHECK(emu_arm64_vm_write(&vm, old, "old", 4) && emu_arm64_vm_write(&vm, copy, "copy", 5));

	static char loader[2 * EMU_ARM64_PAGE_SIZE] __attribute__((aligned(EMU_ARM64_PAGE_SIZE)));
	CHECK(emu_arm64_vm_userfault_register(&vm, fd, (uintptr_t)loader, page) == -EFAULT);
	CHECK(emu_arm64_vm_write_protect(&vm, fd, (uintptr_t)loader, page, true) == -EFAULT);
	CHECK(emu_arm64_vm_write_protect(&vm, fd, old, page, true) == -ENOENT); // not registered
	CHECK(emu_arm64_vm_userfault_register(&vm, fd, old, page) == 0);
	CHECK(emu_arm64_vm_write_protect(&vm, fd, old, page, true) == 0);

	struct guarded_write write = {.vm = &vm, .address = old + 8};
	pthread_t thread;
	CHECK(pthread_create(&thread, NULL, write_guarded, &write) == 0);
	usleep(50000);
	CHECK(!atomic_load(&write.done) && emu_arm64_vm_access(&vm, old, page, rw));
	CHECK(emu_arm64_vm_write(&vm, old + page, "next", 5)); // the page after it is free
	CHECK(emu_arm64_vm_remap(&vm, copy, page, page, MREMAP_MAYMOVE | MREMAP_FIXED, old) == (long)old);
	CHECK(pthread_join(thread, NULL) == 0);
	CHECK(strcmp((char*)old, "copy") == 0 && strcmp((char*)old + 8, "new") == 0);
	CHECK(!emu_arm64_vm_close_userfault(&vm, fd) && close(fd) == 0); // it protects nothing now: the caller closes it

	// Closing the descriptor ends the protection where nothing was moved, and so does asking for that.
	for (int i = 0; i < 2; ++i) {
		const int next = (int)syscall(SYS_userfaultfd, O_CLOEXEC | UFFD_USER_MODE_ONLY);
		api = (struct uffdio_api){.api = UFFD_API, .features = UFFD_FEATURE_WP_UNPOPULATED};
		CHECK(next >= 0 && ioctl(next, UFFDIO_API, &api) == 0);
		CHECK(emu_arm64_vm_userfault_register(&vm, next, old, page) == 0);
		CHECK(emu_arm64_vm_write_protect(&vm, next, old, page, true) == 0);
		write.done = 0;
		CHECK(pthread_create(&thread, NULL, write_guarded, &write) == 0);
		usleep(20000);
		CHECK(!atomic_load(&write.done));
		if (i)
			CHECK(emu_arm64_vm_write_protect(&vm, next, old, page, false) == 0 && pthread_join(thread, NULL) == 0);
		CHECK(emu_arm64_vm_close_userfault(&vm, next) == !i);
		if (!i)
			CHECK(pthread_join(thread, NULL) == 0 && fcntl(next, F_GETFD) == -1);
		else
			close(next);
	}
	emu_arm64_vm_destroy(&vm);
}

static void test_owned_memory(size_t page)
{
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	const int rw = PROT_READ | PROT_WRITE;
	uint64_t owner;
	const long start = emu_arm64_vm_map_owned(&vm, 2 * page, NULL, rw, &owner);
	CHECK(start > 0);
	const int value = 42;
	int readback;
	CHECK(emu_arm64_vm_write_owned(&vm, start, &value, sizeof(value), owner));
	CHECK(emu_arm64_vm_read_owned(&vm, start, &readback, sizeof(readback), owner) && readback == value);

	const uintptr_t replacement = start + page;
	CHECK(emu_arm64_vm_map(&vm, replacement, page, rw, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) ==
		(long)replacement);
	CHECK(!emu_arm64_vm_read_owned(&vm, replacement, &readback, sizeof(readback), owner));
	CHECK(!emu_arm64_vm_write_owned(&vm, replacement, &value, sizeof(value), owner));
	CHECK(emu_arm64_vm_unmap_owned(&vm, start, 2 * page, owner) == 0);
	CHECK(!emu_arm64_vm_access(&vm, start, page, PROT_READ));
	CHECK(emu_arm64_vm_read(&vm, replacement, &readback, sizeof(readback), false) && readback == 0);
	CHECK(emu_arm64_vm_unmap(&vm, replacement, page) == 0);
	emu_arm64_vm_destroy(&vm);
}

// Darwin lets a program read what it may write: a writable mapping is always readable.
static void test_writable_is_readable(size_t page)
{
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	FILE* file = tmpfile();
	CHECK(file && ftruncate(fileno(file), (off_t)page) == 0);
	const long shared = emu_arm64_vm_map(&vm, 0, page, PROT_WRITE, MAP_SHARED, fileno(file), 0);
	const long memory = emu_arm64_vm_map(&vm, 0, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(shared > 0 && memory > 0);
	CHECK(emu_arm64_vm_protect(&vm, memory, page, PROT_WRITE) == 0);
	const uintptr_t places[] = { (uintptr_t)shared, (uintptr_t)memory };
	for (size_t i = 0; i < 2; ++i) {
		char copy[4];
		CHECK(emu_arm64_vm_write(&vm, places[i], "abc", 4));
		CHECK(emu_arm64_vm_read(&vm, places[i], copy, 4, false) && memcmp(copy, "abc", 4) == 0);
		CHECK(emu_arm64_vm_access(&vm, places[i], page, PROT_READ | PROT_WRITE));
	}
	CHECK(emu_arm64_vm_protect(&vm, shared, page, PROT_NONE) == 0 && !emu_arm64_vm_access(&vm, shared, page, PROT_READ));
	CHECK(emu_arm64_vm_protect(&vm, memory, page, PROT_READ) == 0 && !emu_arm64_vm_access(&vm, memory, page, PROT_WRITE));
	CHECK(emu_arm64_vm_unmap(&vm, shared, page) == 0 && emu_arm64_vm_unmap(&vm, memory, page) == 0);
	fclose(file);
	emu_arm64_vm_destroy(&vm);
}

int main(void)
{
	test_guest_pages();
	test_remap();
	test_anonymous_placement();
	test_same_places_from_the_same_number();
	test_anonymous_memory_leaves_the_shared_region_free();
	struct invalidation event = {0};
	struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
	vm.invalidate = invalidate;
	vm.context = &event;
	const size_t page = (size_t)sysconf(_SC_PAGESIZE);
	const int flags = MAP_PRIVATE | MAP_ANONYMOUS;
	const int rw = PROT_READ | PROT_WRITE;

	long mapped = emu_arm64_vm_map(&vm, 0, page * 3, rw, flags, -1, 0);
	CHECK(mapped > 0 && mapped % EMU_ARM64_PAGE_SIZE == 0);
	uintptr_t addr = (uintptr_t)mapped;
	CHECK(emu_arm64_vm_access(&vm, addr, page * 3, rw));
	CHECK(!emu_arm64_vm_access(&vm, addr, page, PROT_EXEC));
	CHECK(!emu_arm64_vm_access(&vm, UINTPTR_MAX - 2, 8, rw));
	CHECK(event.count == 0);

	CHECK(emu_arm64_vm_protect(&vm, addr + page, page, PROT_EXEC) == 0);
	CHECK(event.count == 1 && event.address == addr + page && event.size == page);
	CHECK(emu_arm64_vm_access(&vm, addr + page, page, PROT_EXEC));
	CHECK(!emu_arm64_vm_access(&vm, addr + page, page, PROT_READ));
	CHECK(!emu_arm64_vm_access(&vm, addr, page * 3, rw));
	CHECK(emu_arm64_vm_access(&vm, addr + 2 * page, page, rw));

	CHECK(emu_arm64_vm_map(&vm, addr + page, page, rw, flags | MAP_FIXED_NOREPLACE, -1, 0) == -EEXIST);
	CHECK(emu_arm64_vm_map(&vm, addr + page, page, rw, flags | MAP_FIXED, -1, 0) == (long)(addr + page));
	CHECK(event.count == 2 && emu_arm64_vm_access(&vm, addr, page * 3, rw));

	CHECK(emu_arm64_vm_unmap(&vm, addr + page, page) == 0);
	CHECK(event.count == 3 && !emu_arm64_vm_access(&vm, addr, page * 3, PROT_NONE));
	CHECK(emu_arm64_vm_protect(&vm, addr, page * 3, PROT_READ) == -ENOMEM);
	CHECK(event.count == 3 && emu_arm64_vm_access(&vm, addr, page, rw));

	// Occupy a guest hole from the host and prove guest MAP_FIXED and
	// munmap cannot replace or free that host page.
	int* host = mmap((void*)(addr + page), page, rw, flags | MAP_FIXED_NOREPLACE, -1, 0);
	CHECK((uintptr_t)host == addr + page);
	*host = 27;
	CHECK(emu_arm64_vm_map(&vm, (uintptr_t)host, page, rw, flags | MAP_FIXED, -1, 0) == -EEXIST);
	CHECK(emu_arm64_vm_unmap(&vm, addr, page * 3) == 0);
	CHECK(!emu_arm64_vm_access(&vm, addr, page, PROT_NONE));
	CHECK(event.count == 5 && *host == 27);
	CHECK(munmap(host, page) == 0);
	emu_arm64_vm_destroy(&vm);
	test_concurrent_access(page);
	test_concurrent_exchanges(page);
	test_futex_unmap(page);
	test_syscall_buffers(page);
	test_writable_is_readable(page);
	test_fork_advice(page);
	test_write_protected_by_userfaultfd();
	test_owned_memory(page);
	return 0;
}
