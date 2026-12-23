/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// mach_make_memory_entry_64 with MAP_MEM_VM_SHARE on memory from mach_vm_allocate: the entry names the memory itself, so a
// mapping of it and the original show each other's writes. Contract: mach/memory_object_types.h ("make a memory entry of a
// range of VM, sharing it") and XNU's mach_make_memory_entry_share. Meanwhile other threads write to the memory, directly and
// through a system call; none of their writes may get lost.

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
		return 1; \
	} \
} while (0)

enum { ROUNDS = 50 };

struct writer {
	volatile uint32_t* counter;
	_Atomic int stop;
	uint32_t written;
	int lost;
	int pipe[2];
};

static void* write_directly(void* context)
{
	struct writer* w = context;
	while (!atomic_load(&w->stop)) {
		w->lost |= *w->counter != w->written;
		*w->counter = ++w->written;
	}
	return NULL;
}

static void* write_by_system_call(void* context)
{
	struct writer* w = context;
	while (!atomic_load(&w->stop)) {
		const uint32_t next = w->written + 1;
		if (write(w->pipe[1], &next, sizeof(next)) != sizeof(next) || read(w->pipe[0], (void*)w->counter, sizeof(next)) != sizeof(next))
			w->lost = 2;
		else
			w->written = next;
		w->lost |= *w->counter != w->written;
	}
	return NULL;
}

static int share(int round)
{
	const mach_port_t self = mach_task_self();
	mach_vm_address_t memory = 0, view = 0;
	CHECK(mach_vm_allocate(self, &memory, vm_page_size, VM_FLAGS_ANYWHERE) == KERN_SUCCESS);
	char* const page = (char*)memory;
	strcpy(page + 64, "before");

	void* (*const writers[2])(void*) = {write_directly, write_by_system_call};
	struct writer w = {.counter = (uint32_t*)page};
	pthread_t thread;
	CHECK(pipe(w.pipe) == 0 && pthread_create(&thread, NULL, writers[round % 2], &w) == 0);

	memory_object_size_t size = 6;
	mach_port_t entry = MACH_PORT_NULL;
	const kern_return_t made = mach_make_memory_entry_64(self, &size, memory,
		VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_VM_SHARE | MAP_MEM_USE_DATA_ADDR, &entry, MACH_PORT_NULL);
	usleep(1000);
	atomic_store(&w.stop, 1);
	CHECK(pthread_join(thread, NULL) == 0);
	CHECK(made == KERN_SUCCESS && entry != MACH_PORT_NULL && size >= 6);
	CHECK(!w.lost && *w.counter == w.written);

	CHECK(mach_vm_map(self, &view, vm_page_size, 0, VM_FLAGS_ANYWHERE, entry, 0, FALSE,
		VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_SHARE) == KERN_SUCCESS);
	char* const other = (char*)view;
	CHECK(other != page && strcmp(other + 64, "before") == 0);
	strcpy(other + 64, "through the entry");
	CHECK(strcmp(page + 64, "through the entry") == 0);
	strcpy(page + 64, "at the source");
	CHECK(strcmp(other + 64, "at the source") == 0);

	// As QuartzCore maps it: only the bytes it wants, read-only, with a mask for the start of a page.
	mach_vm_address_t bytes = 0;
	CHECK(mach_vm_map(self, &bytes, 6, vm_page_mask, VM_FLAGS_ANYWHERE | VM_FLAGS_RETURN_DATA_ADDR, entry, 0, FALSE,
		VM_PROT_READ, VM_PROT_READ, VM_INHERIT_SHARE) == KERN_SUCCESS);
	CHECK((bytes & vm_page_mask) == 0 && strcmp((char*)bytes + 64, "at the source") == 0);
	CHECK(mach_vm_deallocate(self, bytes, vm_page_size) == KERN_SUCCESS);

	CHECK(mach_port_deallocate(self, entry) == KERN_SUCCESS);
	CHECK(mach_vm_deallocate(self, view, vm_page_size) == KERN_SUCCESS);
	CHECK(mach_vm_deallocate(self, memory, vm_page_size) == KERN_SUCCESS);
	close(w.pipe[0]);
	close(w.pipe[1]);
	return 0;
}

int main(void)
{
	for (int round = 0; round < ROUNDS; ++round) {
		if (share(round)) {
			printf("in round %d\n", round);
			return 1;
		}
	}
	printf("PASS %d rounds\n", ROUNDS);
	return 0;
}
