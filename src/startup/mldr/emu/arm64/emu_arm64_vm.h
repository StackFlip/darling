/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef DARLING_MLDR_ARM64_VM_H
#define DARLING_MLDR_ARM64_VM_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>
#include "emu_arm64_backend.h"

#define EMU_ARM64_PAGE_SIZE 16384UL
// Preferred range for anonymous mappings without a usable hint. It starts above
// the shared region at 0x180000000, where dyld maps its cache at fixed addresses,
// with 2 GiB to spare for a larger region than the 4 GiB of
// SHARED_REGION_SIZE_ARM64. The upper bound matches the default non-extended
// iPhoneOS ARM64 Mach VM limit.
#define EMU_ARM64_ANON_BASE UINT64_C(0x300000000)
#define EMU_ARM64_ANON_LIMIT UINT64_C(0xfc0000000)

struct emu_arm64_region;
struct emu_arm64_waiter;
struct iovec;

// Every system call of the guest checks or copies its memory, so all threads take this
// lock all the time. Each one takes its own part. A change of the mappings takes all.
enum { EMU_ARM64_VM_LOCK_PARTS = 16 };
struct emu_arm64_vm_lock {
	_Alignas(64) pthread_rwlock_t part;
};

struct emu_arm64_vm {
	struct emu_arm64_vm_lock lock[EMU_ARM64_VM_LOCK_PARTS];
	bool changing; // the lock is held for a change; only its holder sees this set
	pthread_mutex_t wait_lock;
	pthread_cond_t wait_changed;
	struct emu_arm64_waiter* waiters;
	struct emu_arm64_region* regions;
	size_t count;
	size_t capacity;
	uintptr_t next_anonymous;
	uint64_t next_owner;
	void (*invalidate)(void* context, uint64_t address, size_t size);
	// Optional. Replaces `invalidate` when it is known what the range holds now: the file
	// fd at offset, or without a file (fd is -1) something else.
	void (*mapped)(void* context, uint64_t address, size_t size, int prot, int fd, int64_t offset);
	void* context;
};

#define EMU_ARM64_VM_INITIALIZER { .lock = {[0 ... EMU_ARM64_VM_LOCK_PARTS - 1] = {PTHREAD_RWLOCK_INITIALIZER}}, \
	.wait_lock = PTHREAD_MUTEX_INITIALIZER, .wait_changed = PTHREAD_COND_INITIALIZER }

// The caller has stopped all CPUs and released the mappings before teardown.
void emu_arm64_vm_destroy(struct emu_arm64_vm* vm);
bool emu_arm64_vm_register(struct emu_arm64_vm* vm, uintptr_t start, size_t size, int prot);

// Pin the mappings and futex registry across the host fork.
void emu_arm64_vm_fork_lock(struct emu_arm64_vm* vm);
void emu_arm64_vm_fork_finish(struct emu_arm64_vm* vm, bool child);

// Access checks are snapshots. Use the copy operations when address-space
// changes can run concurrently with the memory access itself.
bool emu_arm64_vm_access(struct emu_arm64_vm* vm, uintptr_t address, size_t size, int prot);
bool emu_arm64_vm_read(struct emu_arm64_vm* vm, uintptr_t address, void* data, size_t size, bool execute);
// Copies a NUL-terminated guest string or returns a negative Linux errno.
int emu_arm64_vm_read_string(struct emu_arm64_vm* vm, uintptr_t address, char* data, size_t capacity);
bool emu_arm64_vm_write(struct emu_arm64_vm* vm, uintptr_t address, const void* data, size_t size);
long emu_arm64_vm_read_vectors(struct emu_arm64_vm* vm, const struct iovec* local, size_t local_count,
	const struct iovec* remote, size_t remote_count, size_t limit);
struct emu_arm64_vm_output {
	uintptr_t address;
	const void* data;
	size_t size;
};

// Publish every output together, or leave guest memory untouched.
bool emu_arm64_vm_write_outputs(struct emu_arm64_vm* vm, const struct emu_arm64_vm_output* outputs,
	size_t count);
enum darling_emu_arm64_exchange emu_arm64_vm_exchange(struct emu_arm64_vm* vm, uintptr_t address,
	void* expected, const void* replacement, size_t size);

// Write protection of guest memory with userfaultfd. A thread that writes to such memory waits in the kernel, so the writes
// above wait for its end before they lock the address space: the thread that ends it may need to change a mapping first.
// The file descriptor is one the guest opened. Results are 0 or a negative Linux errno.
long emu_arm64_vm_userfault_register(struct emu_arm64_vm* vm, int fd, uintptr_t address, size_t size);
long emu_arm64_vm_write_protect(struct emu_arm64_vm* vm, int fd, uintptr_t address, size_t size, bool protect);
// Closes a descriptor that protects memory, which ends that. False for any other: the caller closes it.
bool emu_arm64_vm_close_userfault(struct emu_arm64_vm* vm, int fd);

// Only the wait keeps a reference to the mapping across a blocking syscall.
long emu_arm64_vm_futex_wait(struct emu_arm64_vm* vm, uintptr_t address, int flags, uint32_t expected,
	const struct timespec* limit);
long emu_arm64_vm_futex_wake(struct emu_arm64_vm* vm, uintptr_t address, int flags, int count);

// Linux AArch64 mmap family, with raw Linux return values.
long emu_arm64_vm_map(struct emu_arm64_vm* vm, uintptr_t addr, size_t size, int prot, int flags, int fd, off_t offset);
// Host-library storage has a mapping identity so teardown cannot unmap a replacement.
long emu_arm64_vm_map_owned(struct emu_arm64_vm* vm, size_t size, const void* initial, int prot, uint64_t* owner);
bool emu_arm64_vm_owns(struct emu_arm64_vm* vm, uintptr_t address, size_t size, uint64_t owner);
bool emu_arm64_vm_read_owned(struct emu_arm64_vm* vm, uintptr_t address, void* data, size_t size, uint64_t owner);
bool emu_arm64_vm_write_owned(struct emu_arm64_vm* vm, uintptr_t address, const void* data, size_t size, uint64_t owner);
long emu_arm64_vm_unmap_owned(struct emu_arm64_vm* vm, uintptr_t addr, size_t size, uint64_t owner);
long emu_arm64_vm_protect(struct emu_arm64_vm* vm, uintptr_t addr, size_t size, int prot);
long emu_arm64_vm_advise(struct emu_arm64_vm* vm, uintptr_t addr, size_t size, int advice);
long emu_arm64_vm_remap(struct emu_arm64_vm* vm, uintptr_t addr, size_t old_size, size_t new_size,
	int flags, uintptr_t new_addr);
long emu_arm64_vm_unmap(struct emu_arm64_vm* vm, uintptr_t addr, size_t size);

// The same operations as system calls of the guest. They act on whole EMU_ARM64_PAGE_SIZE pages, as on a kernel with such
// pages, where the host's are smaller. File and MAP_FIXED mappings keep the host's granularity: a file has no pages after
// its end, and what follows a fixed mapping may be in use.
long emu_arm64_vm_syscall_map(struct emu_arm64_vm* vm, uintptr_t addr, size_t size, int prot, int flags, int fd, off_t offset);
long emu_arm64_vm_syscall_protect(struct emu_arm64_vm* vm, uintptr_t addr, size_t size, int prot);
long emu_arm64_vm_syscall_remap(struct emu_arm64_vm* vm, uintptr_t addr, size_t old_size, size_t new_size,
	int flags, uintptr_t new_addr);
long emu_arm64_vm_syscall_unmap(struct emu_arm64_vm* vm, uintptr_t addr, size_t size);

#endif
