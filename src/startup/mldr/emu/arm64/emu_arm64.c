/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "emu_arm64.h"
#include "emu_arm64_backend.h"
#include "emu_arm64_hostlib.h"
#include "emu_arm64_signals.h"
#include "emu_arm64_syscall.h"
#include "emu_arm64_vm.h"
#include "../../commpage.h"
#include "../../loader.h"
#include "../../elfcalls/thread_stack.h"
#include "../emu_bridge.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <linux/limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/xattr.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <sys/sysinfo.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#if defined(SYS_openat2) && __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define MLDR_HAS_OPENAT2 1
#endif

#define PRIVATE
#include <arm/cpu_capabilities.h>
#undef PRIVATE

#define BACKEND_LIB "libdarling-dynarmic.so"

// The instruction sets that the translator implements, as Linux ARM64 AT_HWCAP bits and as Darwin commpage bits.
// They describe the backend, not the x86 host, so both lists change only together with it. FHM,
// FCMA, SSBS and SB are absent because the backend does not decode all of their instructions.
enum {
	LINUX_HWCAP_FP = 0, LINUX_HWCAP_ASIMD = 1, LINUX_HWCAP_AES = 3, LINUX_HWCAP_PMULL = 4, LINUX_HWCAP_SHA1 = 5,
	LINUX_HWCAP_SHA2 = 6, LINUX_HWCAP_CRC32 = 7, LINUX_HWCAP_ATOMICS = 8, LINUX_HWCAP_LRCPC = 15,
	LINUX_HWCAP_FPHP = 9, LINUX_HWCAP_ASIMDHP = 10, LINUX_HWCAP_ASIMDRDM = 12, LINUX_HWCAP_SHA3 = 17,
	LINUX_HWCAP_ASIMDDP = 20, LINUX_HWCAP_SHA512 = 21, LINUX_HWCAP_ILRCPC = 26,
	LINUX_HWCAP_JSCVT = 13,
	LINUX_HWCAP2_FRINT = 8,
};
#define HWCAP_BIT(name) (UINT64_C(1) << LINUX_HWCAP_##name)
#define GUEST_ARM64_HWCAP (HWCAP_BIT(FP) | HWCAP_BIT(ASIMD) | HWCAP_BIT(AES) | HWCAP_BIT(PMULL) | HWCAP_BIT(SHA1) | \
	HWCAP_BIT(SHA2) | HWCAP_BIT(CRC32) | HWCAP_BIT(ATOMICS) | HWCAP_BIT(LRCPC) | HWCAP_BIT(SHA3) | \
	HWCAP_BIT(ASIMDDP) | HWCAP_BIT(SHA512) | HWCAP_BIT(ILRCPC) | HWCAP_BIT(FPHP) | HWCAP_BIT(ASIMDHP) | \
	HWCAP_BIT(ASIMDRDM) | HWCAP_BIT(JSCVT))
#define GUEST_ARM64_HWCAP2 (UINT64_C(1) << LINUX_HWCAP2_FRINT)
#define GUEST_ARM64_COMMPAGE_CAPS (kHasNeon | kHasVfp | kHasFMA | kCache64 | kHasARMv8Crypto | kHasARMv81Atomics | \
	kHasARMv8Crc32 | kHasARMv82SHA512 | kHasARMv82SHA3 | kHasNeonFP16 | kHasNeonHPFP)

static uint8_t online_cpus(void)
{
	const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
	return cpus < 1 ? 1 : cpus > UINT8_MAX ? UINT8_MAX : (uint8_t)cpus;
}

static struct emu_arm64_vm guest_vm = EMU_ARM64_VM_INITIALIZER;

void emu_arm64_register_memory(uintptr_t start, size_t size, int prot)
{
	if (!emu_arm64_vm_register(&guest_vm, start, size, prot)) {
		fputs("mldr: invalid ARM64 guest mapping\n", stderr);
		exit(1);
	}
}

struct emu_arm64_thread {
	struct darling_emu_arm64* cpu;
	// The guest libsystem_kernel keeps its Darwin TSD base here, and the CPU
	// reads the word as TPIDRRO_EL0.
	uintptr_t tsd_slot;
	uintptr_t tpidr;
	uintptr_t sp;
	uint64_t tpidrro;
	struct darling_thread_create_callbacks callbacks;
	struct emu_arm64_signals signals;
	// The host errno of the last elf_calls function, for get_errno.
	int elfcall_errno;
	bool worker;
};

static __thread struct emu_arm64_thread* current_thread;
static struct darling_emu_arm64_process* process;
static __typeof__(darling_emu_arm64_create)* create_cpu;
static __typeof__(darling_emu_arm64_run)* run_cpu;
static __typeof__(darling_emu_arm64_interrupt)* interrupt_cpu;
static __typeof__(darling_emu_arm64_destroy)* destroy_cpu;
static __typeof__(darling_emu_arm64_invalidate)* invalidate_cpu;
static __typeof__(darling_emu_arm64_fork_prepare)* prepare_cpu_fork;
static __typeof__(darling_emu_arm64_fork_lock)* lock_cpu_fork;
static __typeof__(darling_emu_arm64_fork_finish)* finish_cpu_fork;
static __typeof__(darling_emu_arm64_cache_open)* open_code_cache;
static __typeof__(darling_emu_arm64_map_image)* map_code_image;
static __typeof__(darling_emu_arm64_cache_save)* save_code_cache;
static __typeof__(darling_emu_arm64_aot_open)* open_aot_store;

// The loader's executable mappings (the main executable and dyld), reported to the backend once it is loaded.
#define EARLY_IMAGES 8
static struct darling_emu_arm64_image early_images[EARLY_IMAGES];
static size_t early_image_count;
static bool code_cache_open;
static bool aot_store_open;

// Describes an executable mapping of a file for the persistent translation cache: the file's identity, and the UUID
// and CPU type of the Mach-O header at the start of the mapping (a mapping of an image's __TEXT starts with it).
// False when the mapping has no such header with a UUID: its translations are never kept.
static bool describe_image(uintptr_t start, size_t size, int fd, off_t offset, struct darling_emu_arm64_image* image)
{
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
		return false;
	uint8_t buffer[16384];
	const ssize_t length = pread(fd, buffer, sizeof(buffer), offset);
	struct mach_header_64 header;
	if (length < (ssize_t)sizeof(header))
		return false;
	memcpy(&header, buffer, sizeof(header));
	if (header.magic != MH_MAGIC_64 || header.cputype != CPU_TYPE_ARM64 ||
		header.sizeofcmds > (size_t)length - sizeof(header))
		return false;
	memset(image, 0, sizeof(*image));
	for (uint32_t i = 0, p = sizeof(header); i < header.ncmds && p + sizeof(struct load_command) <= sizeof(header) + header.sizeofcmds; i++) {
		struct load_command lc;
		memcpy(&lc, buffer + p, sizeof(lc));
		if (lc.cmdsize < sizeof(lc) || lc.cmdsize > sizeof(header) + header.sizeofcmds - p)
			return false;
		if (lc.cmd == LC_UUID && lc.cmdsize >= sizeof(struct uuid_command)) {
			struct uuid_command uuid;
			memcpy(&uuid, buffer + p, sizeof(uuid));
			memcpy(image->uuid, uuid.uuid, sizeof(image->uuid));
			break;
		}
		p += lc.cmdsize;
	}
	static const uint8_t no_uuid[16];
	if (memcmp(image->uuid, no_uuid, sizeof(no_uuid)) == 0)
		return false;
	image->address = start;
	image->size = size;
	image->cputype = (uint32_t)header.cputype;
	image->cpusubtype = (uint32_t)header.cpusubtype;
	image->file_offset = (uint64_t)offset;
	image->inode = st.st_ino;
	image->file_size = (uint64_t)st.st_size;
	image->mtime_sec = st.st_mtim.tv_sec;
	image->mtime_nsec = st.st_mtim.tv_nsec;
	return true;
}

// The process ends: what it translated is kept for the next time the program runs.
static void exit_process(int status) __attribute__((noreturn));
static void exit_process(int status)
{
	if (code_cache_open)
		save_code_cache(process);
	_exit(status);
}

void emu_arm64_note_image(uintptr_t start, size_t size, int fd, off_t offset)
{
	if (early_image_count < EARLY_IMAGES && describe_image(start, size, fd, offset, &early_images[early_image_count]))
		early_image_count++;
}

static bool fast_svc(void* context, uint64_t address, uint32_t immediate, uint64_t x[9]);

static pthread_mutex_t fork_lock = PTHREAD_MUTEX_INITIALIZER;

static bool read_guest(void* context, uint64_t address, void* data, size_t size, bool execute)
{
	(void)context;
	return emu_arm64_vm_read(&guest_vm, address, data, size, execute);
}

static bool write_guest(void* context, uint64_t address, const void* data, size_t size)
{
	(void)context;
	return emu_arm64_vm_write(&guest_vm, address, data, size);
}

static enum darling_emu_arm64_exchange exchange_guest(void* context, uint64_t address,
	void* expected, const void* replacement, size_t size)
{
	(void)context;
	return emu_arm64_vm_exchange(&guest_vm, address, expected, replacement, size);
}

uintptr_t emu_arm64_setup_commpage(void)
{
	const uint8_t page_shift = 14; // Darwin ARM64 ABI uses 16 KiB guest pages.
	uint8_t* const address = (void*)_COMM_PAGE64_BASE_ADDRESS;
	const size_t size = _COMM_PAGE64_AREA_LENGTH;
	uint8_t* page = mmap(address, size, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	if (page != address) {
		fputs("mldr: cannot map ARM64 commpage at its ABI address\n", stderr);
		exit(1);
	}

	// Guest threads are host threads, so they run on every host CPU.
	const uint8_t cpus = online_cpus();
	const uint64_t caps = GUEST_ARM64_COMMPAGE_CAPS | (uint64_t)cpus << kNumCPUsShift | (cpus == 1 ? kUP : 0);
	const uint32_t caps32 = (uint32_t)caps;
	const uint16_t version = _COMM_PAGE_THIS_VERSION;
#define FIELD(name) (page + (_COMM_PAGE_##name - _COMM_PAGE64_BASE_ADDRESS))
	memcpy(FIELD(SIGNATURE), "commpage 64-bit", sizeof("commpage 64-bit"));
	memcpy(FIELD(VERSION), &version, sizeof(version));
	memcpy(FIELD(CPU_CAPABILITIES64), &caps, sizeof(caps));
	memcpy(FIELD(CPU_CAPABILITIES), &caps32, sizeof(caps32));
	*FIELD(ACTIVE_CPUS) = *FIELD(PHYSICAL_CPUS) = *FIELD(LOGICAL_CPUS) = cpus;
	*FIELD(CACHE_LINESIZE) = 64;
	*FIELD(USER_PAGE_SHIFT_64) = *FIELD(KERNEL_PAGE_SHIFT) = page_shift;
	// User space reads the backend's counter, which counts mach time (ABI 11), and adds TIMEBASE_OFFSET (zero).
	*FIELD(USER_TIMEBASE) = USER_TIMEBASE_SPEC;
	struct sysinfo info;
	if (sysinfo(&info) == 0) {
		const uint64_t bytes = (uint64_t)info.totalram * info.mem_unit;
		memcpy(FIELD(MEMORY_SIZE), &bytes, sizeof(bytes));
	}
	const uint64_t boottime = commpage_boottime_usec();
	memcpy(FIELD(BOOTTIME_USEC), &boottime, sizeof(boottime));
#undef FIELD

	if (mprotect(page, size, PROT_READ) != 0) {
		perror("mldr: cannot protect ARM64 commpage");
		exit(1);
	}
	emu_arm64_register_memory((uintptr_t)page, size, PROT_READ);
	return (uintptr_t)page;
}

static char** copy_strings(char* const* strings, size_t count, uintptr_t* top, uintptr_t limit)
{
	char** copy = calloc(count + 1, sizeof(*copy));
	if (!copy) {
		perror("mldr: copying ARM64 guest arguments");
		exit(1);
	}
	for (size_t i = 0; i < count; ++i) {
		const size_t len = strlen(strings[i]) + 1;
		if (len > *top - limit) {
			fputs("mldr: ARM64 guest argument list exceeds its initial stack\n", stderr);
			exit(1);
		}
		*top -= len;
		copy[i] = memcpy((void*)*top, strings[i], len);
	}
	return copy;
}

void emu_arm64_copy_arguments(struct load_results* lr)
{
	const uintptr_t bottom = lr->stack_top - lr->stack_map_size;
	// Reserve space for the common stack builder's pointer and apple vectors.
	const uintptr_t vectors = (lr->argc + lr->envc) * sizeof(uintptr_t) + 2 * PATH_MAX;
	if (vectors >= lr->stack_map_size) {
		fputs("mldr: ARM64 guest argument vectors exceed its initial stack\n", stderr);
		exit(1);
	}
	const uintptr_t limit = bottom + vectors;
	lr->argv = copy_strings(lr->argv, lr->argc, &lr->stack_top, limit);
	lr->envp = copy_strings(lr->envp, lr->envc, &lr->stack_top, limit);
	lr->stack_map_size = lr->stack_top - bottom;
}

#ifndef DARLING_EMU_ARM64_LINKED_BACKEND
static void* open_backend(void)
{
	const char* override = getenv("DARLING_EMU_BACKEND_ARM64");
	if (override && *override)
		return dlopen(override, RTLD_LOCAL | RTLD_NOW);

	// Both installed mldr paths share the library directory, as for PPC.
	char self[PATH_MAX];
	const ssize_t len = readlink("/proc/self/exe", self, sizeof(self) - 1);
	if (len > 0) {
		self[len] = '\0';
		char* slash = strrchr(self, '/');
		if (slash) {
			*slash = '\0';
			const char* relative[] = {"../lib/" BACKEND_LIB, "../../../lib/" BACKEND_LIB};
			for (size_t i = 0; i < sizeof(relative) / sizeof(relative[0]); ++i) {
				char path[PATH_MAX];
				const int n = snprintf(path, sizeof(path), "%s/%s", self, relative[i]);
				if (n > 0 && (size_t)n < sizeof(path)) {
					void* handle = dlopen(path, RTLD_LOCAL | RTLD_NOW);
					if (handle)
						return handle;
				}
			}
		}
	}
	return dlopen(BACKEND_LIB, RTLD_LOCAL | RTLD_NOW);
}
#endif

#define ELFCALL_INDEX(member) (offsetof(struct elf_calls, member) / sizeof(void*))
#define ELFCALL_BASE DARLING_EMU_ELFCALL_SYSCALL_BASE
#define ELFCALL_COUNT (sizeof(struct arm64_elf_calls) / sizeof(void*))
#define ELFCALL_GUEST_HWCAP (offsetof(struct arm64_elf_calls, guest_hwcap) / sizeof(void*))

struct arm64_elfcall_page {
	uintptr_t table[ELFCALL_COUNT];
	struct sockaddr_un socket_address;
	uint32_t stubs[ELFCALL_COUNT][4];
	uint32_t callback_return;
	uint32_t signal_return[2];
};

static const struct elf_calls* host_elfcalls;
static struct arm64_elfcall_page* elfcalls;

uintptr_t emu_arm64_elfcalls(const struct elf_calls* calls)
{
	const size_t size = EMU_ARM64_PAGE_SIZE;
	_Static_assert(sizeof(*elfcalls) <= EMU_ARM64_PAGE_SIZE, "elf calls must fit in one page");
	long guest = emu_arm64_vm_map(&guest_vm, 0, size, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guest < 0) {
		fprintf(stderr, "mldr: cannot allocate ARM64 elf_calls: %s\n", strerror(-guest));
		exit(1);
	}

	host_elfcalls = calls;
	elfcalls = (void*)guest;
	memcpy(&elfcalls->socket_address, calls->dserver_socket_address(), sizeof(elfcalls->socket_address));
	for (size_t i = 0; i < ELFCALL_COUNT; ++i) {
		if (emu_native_only_elfcall(i))
			continue;
#ifndef DARLING_ARM64_HOST_LIBRARIES
		// The ARM64 CPU cannot call native ELF symbol addresses. The guest
		// libsystem_kernel tests these slots before opting into vDSO calls.
		if (i == ELFCALL_INDEX(dlopen) || i == ELFCALL_INDEX(dlsym))
			continue;
#endif
		const uint32_t number = ELFCALL_BASE + i;
		emu_arm64_write_call_stub(elfcalls->stubs[i], number);
		elfcalls->table[i] = (uintptr_t)elfcalls->stubs[i];
	}

	elfcalls->callback_return = 0xd4000001; // svc #0
	elfcalls->signal_return[0] = 0xd2801168; // mov x8, #139 (rt_sigreturn)
	elfcalls->signal_return[1] = 0xd4000001; // svc #0

	long error = emu_arm64_vm_protect(&guest_vm, guest, size, PROT_READ | PROT_EXEC);
	if (error < 0) {
		fprintf(stderr, "mldr: cannot protect ARM64 elf_calls: %s\n", strerror(-error));
		exit(1);
	}
	return (uintptr_t)elfcalls->table;
}

static struct emu_arm64_thread* make_thread(bool tls)
{
	struct emu_arm64_thread* thread = calloc(1, sizeof(*thread));
	if (!thread)
		return NULL;
	if (tls) {
		const long address = emu_arm64_vm_map(&guest_vm, 0, EMU_ARM64_PAGE_SIZE, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (address < 0) {
			free(thread);
			errno = -address;
			return NULL;
		}
		thread->tpidr = (uintptr_t)address;
		thread->tsd_slot = thread->tpidr + EMU_ARM64_TSD_SLOT_OFFSET;
	}

	const struct darling_emu_arm64_memory memory = {
		.read = read_guest, .write = write_guest, .compare_exchange = exchange_guest,
		.tpidrro_address = thread->tsd_slot, .fast_svc = fast_svc,
	};
	thread->cpu = create_cpu(process, &memory);
	if (thread->cpu) {
		atomic_init(&thread->signals.interruption.captured, 0);
		thread->signals.cpu = thread->cpu;
		thread->signals.interrupt = interrupt_cpu;
		return thread;
	}
	if (thread->tsd_slot)
		emu_arm64_vm_unmap(&guest_vm, thread->tsd_slot - EMU_ARM64_TSD_SLOT_OFFSET, EMU_ARM64_PAGE_SIZE);
	free(thread);
	errno = EAGAIN;
	return NULL;
}

static void release_thread(struct emu_arm64_thread* thread)
{
	destroy_cpu(thread->cpu);
	if (thread->tsd_slot)
		emu_arm64_vm_unmap(&guest_vm, thread->tsd_slot - EMU_ARM64_TSD_SLOT_OFFSET, EMU_ARM64_PAGE_SIZE);
	free(thread);
}

static long allocate_workqueue_thread(size_t stack_size, size_t object_size,
	uintptr_t* guest_pth, size_t* mapping_size)
{
	const size_t guard_size = EMU_ARM64_PAGE_SIZE;
	if (!stack_size || (stack_size & (guard_size - 1)))
		return -EINVAL;
	if (stack_size > SIZE_MAX - guard_size || object_size > SIZE_MAX - stack_size - guard_size)
		return -ENOMEM;
	*mapping_size = guard_size + stack_size + object_size;
	long base = emu_arm64_vm_map(&guest_vm, 0, *mapping_size, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base < 0)
		return base;
	long result = emu_arm64_vm_protect(&guest_vm, (uintptr_t)base, guard_size, PROT_NONE);
	if (!result) {
		*guest_pth = (uintptr_t)base + guard_size + stack_size;
		struct _dthread state = {0};
		dthread_structure_init(&state, (dthread_t)*guest_pth, guard_size, (void*)*guest_pth,
			stack_size, (void*)base, *mapping_size);
		if (emu_arm64_vm_write(&guest_vm, *guest_pth, &state, sizeof(state)))
			return base;
		result = -EFAULT;
	}
	emu_arm64_vm_unmap(&guest_vm, (uintptr_t)base, *mapping_size);
	return result;
}

static long create_thread(const struct darling_emu_arm64_state* state)
{
	const uint64_t* x = state->x;
	uintptr_t guest_pth;
	if (!emu_arm64_vm_read(&guest_vm, state->sp, &guest_pth, sizeof(guest_pth), false)) {
		errno = EFAULT;
		return 0;
	}
	const bool workqueue = !x[3];
	if ((!workqueue && !guest_pth) || (workqueue && guest_pth)) {
		errno = ENOTSUP;
		return 0;
	}
	if (x[1] < sizeof(struct _dthread) || !emu_arm64_vm_access(&guest_vm, x[2], 4, PROT_EXEC)) {
		errno = EFAULT;
		return 0;
	}
	// Ordinary pthreads supply their object and stack. The first and sixth
	// arguments both hold the stack's upper bound in that case.
	size_t stack_size = x[0];
	if (!workqueue) {
		uintptr_t bottom;
		if (!emu_arm64_vm_access(&guest_vm, guest_pth, x[1], PROT_READ | PROT_WRITE) ||
			!emu_arm64_vm_read(&guest_vm, guest_pth + offsetof(struct _dthread, stackbottom),
				&bottom, sizeof(bottom), false) ||
			bottom >= x[5] || !emu_arm64_vm_access(&guest_vm, bottom, x[5] - bottom, PROT_WRITE)) {
			errno = EFAULT;
			return 0;
		}
		stack_size = x[5] - bottom;
	}
	struct darling_thread_create_callbacks callbacks;
	if (!emu_arm64_vm_read(&guest_vm, x[7], &callbacks, sizeof(callbacks), false)) {
		errno = EFAULT;
		return 0;
	}
	struct emu_arm64_thread* thread = make_thread(true);
	if (!thread)
		return 0;
	thread->worker = true;
	thread->callbacks = callbacks;
	long mapping = 0;
	size_t mapping_size = 0;
	if (workqueue) {
		mapping = allocate_workqueue_thread(stack_size, x[1], &guest_pth, &mapping_size);
		if (mapping < 0) {
			release_thread(thread);
			errno = -mapping;
			return 0;
		}
	}
	void* pth = emu_arm64_host_thread_create(stack_size, x[1], (void*)x[2],
		x[3], x[4], x[5], x[6], thread, (void*)guest_pth);
	if (!pth) {
		const int error = errno;
		if (mapping)
			emu_arm64_vm_unmap(&guest_vm, (uintptr_t)mapping, mapping_size);
		release_thread(thread);
		errno = error;
	}
	return (uintptr_t)pth;
}

static long fork_guest(void)
{
	pthread_mutex_lock(&fork_lock);
	if (!emu_arm64_signal_fork_lock()) {
		const int error = errno;
		pthread_mutex_unlock(&fork_lock);
		return -error;
	}

	// Drain JIT callbacks before freezing the mappings. VM invalidation
	// takes the backend lock, so take it only after locking the VM.
	prepare_cpu_fork(process);
#ifdef DARLING_ARM64_HOST_LIBRARIES
	emu_arm64_hostlib_fork_lock();
#endif
	emu_arm64_vm_fork_lock(&guest_vm);
	lock_cpu_fork(process);
	const long result = host_elfcalls->native_fork();
	const bool child = result == 0;
	finish_cpu_fork(current_thread->cpu, child);
	emu_arm64_vm_fork_finish(&guest_vm, child);
#ifdef DARLING_ARM64_HOST_LIBRARIES
	emu_arm64_hostlib_fork_unlock(child);
#endif
	if (child)
		fork_lock = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
	else
		pthread_mutex_unlock(&fork_lock);
	emu_arm64_signal_fork_finish(&current_thread->signals, child);
	return result;
}

// POSIX semaphores and shared memory live in the host libc. A semaphore is an address that the guest only hands back.
// The guest already checked and prefixed the names; their length limit is the host's own file name limit.
static bool ipc_name(uint64_t address, char name[NAME_MAX + 2])
{
	const int error = emu_arm64_vm_read_string(&guest_vm, address, name, NAME_MAX + 2);
	if (error == 0)
		return true;
	errno = -error;
	return false;
}

static long posix_ipc_elfcall(uint32_t index, const uint64_t* x)
{
	char name[NAME_MAX + 2];
	switch (index) {
	case ELFCALL_INDEX(sem_open):
		return ipc_name(x[0], name) ? (long)(uintptr_t)host_elfcalls->sem_open(name,
			emu_arm64_swap_open_flags((int)x[1]), (unsigned short)x[2], (unsigned int)x[3]) : 0;
	case ELFCALL_INDEX(sem_unlink):
		return ipc_name(x[0], name) ? host_elfcalls->sem_unlink(name) : -1;
	case ELFCALL_INDEX(shm_open):
		return ipc_name(x[0], name) ? host_elfcalls->shm_open(name, emu_arm64_swap_open_flags((int)x[1]),
			(unsigned short)x[2]) : -1;
	case ELFCALL_INDEX(shm_unlink):
		return ipc_name(x[0], name) ? host_elfcalls->shm_unlink(name) : -1;
	case ELFCALL_INDEX(sem_wait):
		return host_elfcalls->sem_wait((int*)x[0]);
	case ELFCALL_INDEX(sem_trywait):
		return host_elfcalls->sem_trywait((int*)x[0]);
	case ELFCALL_INDEX(sem_post):
		return host_elfcalls->sem_post((int*)x[0]);
	default:
		return host_elfcalls->sem_close((int*)x[0]);
	}
}

#ifdef DARLING_ARM64_HOST_LIBRARIES
static void abort_host_lookup(const char* operation, uintptr_t address)
{
	char name[PATH_MAX];
	if (emu_arm64_vm_read_string(&guest_vm, address, name, sizeof(name)) != 0)
		strcpy(name, "<invalid guest string>");
	fprintf(stderr, "mldr: ARM64 ELF %s failed for %s\n", operation, name);
	abort();
}
#endif

static long call_elfcall(uint32_t index, struct darling_emu_arm64_state* state)
{
	const uint64_t* x = state->x;
	switch (index) {
	case ELFCALL_INDEX(sem_open):
	case ELFCALL_INDEX(sem_wait):
	case ELFCALL_INDEX(sem_trywait):
	case ELFCALL_INDEX(sem_post):
	case ELFCALL_INDEX(sem_close):
	case ELFCALL_INDEX(sem_unlink):
	case ELFCALL_INDEX(shm_open):
	case ELFCALL_INDEX(shm_unlink):
		return posix_ipc_elfcall(index, x);
#ifdef DARLING_ARM64_HOST_LIBRARIES
	case ELFCALL_INDEX(dlopen):
		return emu_arm64_hostlib_open(&guest_vm, x[0]);
	case ELFCALL_INDEX(dlsym):
		return emu_arm64_hostlib_symbol(&guest_vm, x[0], x[1]);
	case ELFCALL_INDEX(dlerror):
		return emu_arm64_hostlib_error(&guest_vm);
	case ELFCALL_INDEX(dlopen_fatal): {
		const uintptr_t token = emu_arm64_hostlib_open(&guest_vm, x[0]);
		if (!token)
			abort_host_lookup("library load", x[0]);
		return token;
	}
	case ELFCALL_INDEX(dlsym_fatal): {
		const uintptr_t stub = emu_arm64_hostlib_symbol(&guest_vm, x[0], x[1]);
		if (!stub)
			abort_host_lookup("symbol lookup", x[1]);
		return stub;
	}
#endif
	case ELFCALL_INDEX(darling_thread_create):
		return create_thread(state);
	case ELFCALL_INDEX(darling_thread_terminate):
		if (current_thread->worker) {
			emu_arm64_signal_adopt(NULL);
			release_thread(current_thread);
			current_thread = NULL;
		}
		return host_elfcalls->darling_thread_terminate((void*)x[0], x[1], x[2]);
	case ELFCALL_INDEX(get_errno):
		return current_thread->elfcall_errno;
	case ELFCALL_INDEX(dserver_socket_address):
		return (uintptr_t)&elfcalls->socket_address;
	case ELFCALL_INDEX(dserver_per_thread_socket):
		return host_elfcalls->dserver_per_thread_socket();
	case ELFCALL_INDEX(dserver_per_thread_socket_refresh):
		host_elfcalls->dserver_per_thread_socket_refresh();
		return 0;
	case ELFCALL_INDEX(dserver_close_socket):
		host_elfcalls->dserver_close_socket((int)x[0]);
		return 0;
	case ELFCALL_INDEX(dserver_get_process_lifetime_pipe):
		return host_elfcalls->dserver_get_process_lifetime_pipe();
	case ELFCALL_INDEX(dserver_process_lifetime_pipe_refresh):
		return host_elfcalls->dserver_process_lifetime_pipe_refresh();
	case ELFCALL_INDEX(dserver_close_process_lifetime_pipe):
		host_elfcalls->dserver_close_process_lifetime_pipe((int)x[0]);
		return 0;
	case ELFCALL_INDEX(native_fork):
		return fork_guest();
	case ELFCALL_INDEX(postfork_child):
		host_elfcalls->postfork_child();
		return 0;
	case ELFCALL_INDEX(memory_written): // not offered: the caller looks at its memory itself
		return -1;
	case ELFCALL_INDEX(darling_thread_get_stack):
		return (uintptr_t)host_elfcalls->darling_thread_get_stack();
	case ELFCALL_INDEX(exit):
		exit_process((int)x[0]);
	case ELFCALL_INDEX(inherited_nofile_limit): {
		unsigned int limits[2];
		if (!emu_arm64_vm_access(&guest_vm, x[0], sizeof(limits), PROT_WRITE))
			return -1;
		const int result = host_elfcalls->inherited_nofile_limit(limits);
		if (result == 0 && !emu_arm64_vm_write(&guest_vm, x[0], limits, sizeof(limits)))
			return -1;
		return result;
	}
	case ELFCALL_INDEX(sysconf):
		return host_elfcalls->sysconf((int)x[0]);
	case ELFCALL_GUEST_HWCAP:
		return x[0] == 0 ? GUEST_ARM64_HWCAP : x[0] == 1 ? GUEST_ARM64_HWCAP2 : 0;
	default:
		fprintf(stderr, "mldr: ARM64 elf_calls slot %u is unsupported\n", index);
		_exit(1);
	}
}

static long dispatch_elfcall(uint32_t index, struct darling_emu_arm64_state* state)
{
	const long result = call_elfcall(index, state);
	// The guest asks for errno with a second call. Between the two calls this thread may
	// deliver a signal or translate code, which can change the host's errno.
	if (current_thread && index != ELFCALL_INDEX(get_errno))
		current_thread->elfcall_errno = errno;
	return result;
}

static long io_result(long result)
{
	return result == -1 ? -errno : result;
}

static long fd_pair_result(int result, uintptr_t address, const int fds[2])
{
	_Static_assert(sizeof(int[2]) == 8, "Linux AArch64 descriptor pair");
	if (result < 0)
		return -errno;
	if (emu_arm64_vm_write(&guest_vm, address, fds, sizeof(int[2])))
		return 0;
	close(fds[0]);
	close(fds[1]);
	return -EFAULT;
}

enum arm64_file_op { ARM64_READ, ARM64_PREAD, ARM64_WRITE, ARM64_GETDENTS64 };

static size_t max_rw_count(void)
{
	return INT_MAX & ~((size_t)sysconf(_SC_PAGESIZE) - 1);
}

static long file_io(enum arm64_file_op operation, const uint64_t* x)
{
	const int fd = (int)x[0];
	// Linux caps a single read or write at the largest page-aligned int.
	const size_t max_io = max_rw_count();
	const uint64_t count = operation == ARM64_GETDENTS64 ? (uint32_t)x[2] : x[2];
	const size_t size = count > max_io ? max_io : (size_t)count;
	const bool writing = operation == ARM64_WRITE;
	if (!emu_arm64_vm_access(&guest_vm, x[1], size, writing ? PROT_READ : PROT_WRITE))
		return -EFAULT;

	// An I/O syscall may block. Use a host-owned buffer so other guest
	// CPUs can change their mappings while the kernel has the buffer.
	// Keep the guest pointer's page offset for direct I/O alignment checks.
	void* storage = NULL;
	char* buffer = NULL;
	if (size) {
		const size_t offset = x[1] & (EMU_ARM64_PAGE_SIZE - 1);
		const int error = posix_memalign(&storage, EMU_ARM64_PAGE_SIZE, size + offset);
		if (error)
			return -error;
		buffer = (char*)storage + offset;
	}
	long result;
	if (writing) {
		if (!emu_arm64_vm_read(&guest_vm, x[1], buffer, size, false))
			result = -EFAULT;
		else
			result = emu_arm64_host_syscall(SYS_write, fd, (long)buffer, size, 0, 0, 0);
	} else {
		if (operation == ARM64_GETDENTS64) {
			// The two Linux ABIs share the linux_dirent64 layout.
			// The kernel can leave record padding unwritten.
			if (size)
				memset(buffer, 0, size);
			result = io_result(syscall(SYS_getdents64, fd, buffer, (unsigned int)size));
		} else {
			result = operation == ARM64_READ ? emu_arm64_host_syscall(SYS_read, fd, (long)buffer, size, 0, 0, 0) :
				io_result(pread(fd, buffer, size, (off_t)x[3]));
		}
		if (result > 0 && !emu_arm64_vm_write(&guest_vm, x[1], buffer, (size_t)result))
			result = -EFAULT;
	}
	free(storage);
	return result;
}

static void close_received_descriptors(struct msghdr* msg)
{
	for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(msg); cmsg; cmsg = CMSG_NXTHDR(msg, cmsg)) {
		if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_len < CMSG_LEN(0))
			continue;
		if (cmsg->cmsg_type == SCM_RIGHTS
#ifdef SCM_PIDFD
			|| cmsg->cmsg_type == SCM_PIDFD
#endif
		) {
			const int* fds = (const int*)CMSG_DATA(cmsg);
			const size_t count = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(*fds);
			for (size_t i = 0; i < count; ++i)
				close(fds[i]);
		}
	}
}

static long socket_message(const uint64_t* x, bool receive)
{
	// AArch64 and x86_64 use the same Linux LP64 message and iovec layouts.
	struct msghdr guest;
	if (!emu_arm64_vm_read(&guest_vm, x[1], &guest, sizeof(guest), false))
		return -EFAULT;
	if (guest.msg_iovlen > IOV_MAX || guest.msg_controllen > INT_MAX)
		return -EMSGSIZE;
	struct sockaddr_storage name;
	if (guest.msg_name && ((int32_t)guest.msg_namelen < 0 ||
		(!receive && guest.msg_namelen > sizeof(name))))
		return -EINVAL;
	const size_t name_size = !guest.msg_name ? 0 :
		guest.msg_namelen > sizeof(name) ? sizeof(name) : guest.msg_namelen;
	const size_t count = guest.msg_iovlen;
	struct iovec guest_iov[count ? count : 1], host_iov[count ? count : 1];
	if (!emu_arm64_vm_read(&guest_vm, (uintptr_t)guest.msg_iov, guest_iov,
			count * sizeof(*guest_iov), false))
		return -EFAULT;
	const int data_prot = receive ? PROT_WRITE : PROT_READ;
	const size_t limit = max_rw_count();
	size_t total = 0;
	for (size_t i = 0; i < count; ++i) {
		const size_t size = guest_iov[i].iov_len;
		if (size > SSIZE_MAX)
			return -EINVAL;
		host_iov[i].iov_len = size > limit - total ? limit - total : size;
		total += host_iov[i].iov_len;
		if (!emu_arm64_vm_access(&guest_vm, (uintptr_t)guest_iov[i].iov_base,
				host_iov[i].iov_len, data_prot))
			return -EFAULT;
	}
	if (!emu_arm64_vm_access(&guest_vm, (uintptr_t)guest.msg_name, name_size, data_prot) ||
		!emu_arm64_vm_access(&guest_vm, (uintptr_t)guest.msg_control, guest.msg_controllen, data_prot))
		return -EFAULT;

	// The kernel can block in the socket syscall while another guest CPU
	// protects or unmaps its original buffers.
	char* payload = total ? malloc(total) : NULL;
	void* control = guest.msg_controllen ? calloc(1, guest.msg_controllen) : NULL;
	long result = -ENOMEM;
	if ((total && !payload) || (guest.msg_controllen && !control))
		goto done;
	struct msghdr host = guest;
	host.msg_name = guest.msg_name ? &name : NULL;
	host.msg_namelen = name_size;
	host.msg_iov = host_iov;
	host.msg_control = control;
	result = -EFAULT;
	if (!receive &&
		(!emu_arm64_vm_read(&guest_vm, (uintptr_t)guest.msg_name, &name, name_size, false) ||
		 !emu_arm64_vm_read(&guest_vm, (uintptr_t)guest.msg_control, control, guest.msg_controllen, false)))
		goto done;

	size_t offset = 0;
	for (size_t i = 0; i < count; ++i) {
		host_iov[i].iov_base = payload ? payload + offset : NULL;
		offset += host_iov[i].iov_len;
		if (!receive && !emu_arm64_vm_read(&guest_vm, (uintptr_t)guest_iov[i].iov_base,
				host_iov[i].iov_base, host_iov[i].iov_len, false))
			goto done;
	}

	result = emu_arm64_host_syscall(receive ? SYS_recvmsg : SYS_sendmsg, (int)x[0], (long)&host, (int)x[2], 0, 0, 0);
	if (receive && result >= 0) {
		struct emu_arm64_vm_output outputs[count + 5];
		size_t remaining = result;
		for (size_t i = 0; i < count; ++i) {
			const size_t copied = remaining < host_iov[i].iov_len ? remaining : host_iov[i].iov_len;
			outputs[i] = (struct emu_arm64_vm_output) {
				(uintptr_t)guest_iov[i].iov_base, host_iov[i].iov_base, copied,
			};
			remaining -= copied;
		}
		outputs[count] = (struct emu_arm64_vm_output) {
			(uintptr_t)guest.msg_name, &name, host.msg_namelen < name_size ? host.msg_namelen : name_size,
		};
		outputs[count + 1] = (struct emu_arm64_vm_output) {
			(uintptr_t)guest.msg_control, control, host.msg_controllen,
		};
		outputs[count + 2] = (struct emu_arm64_vm_output) {
			x[1] + offsetof(struct msghdr, msg_namelen), &host.msg_namelen, sizeof(host.msg_namelen),
		};
		outputs[count + 3] = (struct emu_arm64_vm_output) {
			x[1] + offsetof(struct msghdr, msg_controllen), &host.msg_controllen, sizeof(host.msg_controllen),
		};
		outputs[count + 4] = (struct emu_arm64_vm_output) {
			x[1] + offsetof(struct msghdr, msg_flags), &host.msg_flags, sizeof(host.msg_flags),
		};
		if (!emu_arm64_vm_write_outputs(&guest_vm, outputs, count + 5)) {
			close_received_descriptors(&host);
			result = -EFAULT;
		}
	}

done:
	free(control);
	free(payload);
	return result;
}

static long socket_sendto(const uint64_t* x)
{
	struct sockaddr_storage address;
	const socklen_t address_size = (socklen_t)x[5];
	if (x[4] && address_size > sizeof(address))
		return -EINVAL;
	if (x[4] && !emu_arm64_vm_read(&guest_vm, x[4], &address, address_size, false))
		return -EFAULT;

	const size_t limit = max_rw_count();
	const size_t size = x[2] > limit ? limit : (size_t)x[2];
	if (!emu_arm64_vm_access(&guest_vm, x[1], size, PROT_READ))
		return -EFAULT;
	// Keep the datagram in host memory while sendto may block.
	void* payload = size ? malloc(size) : NULL;
	if (size && !payload)
		return -ENOMEM;
	long result = -EFAULT;
	if (emu_arm64_vm_read(&guest_vm, x[1], payload, size, false))
		result = emu_arm64_host_syscall(SYS_sendto, (int)x[0], (long)payload, size, (int)x[3],
			x[4] ? (long)&address : 0, address_size);
	free(payload);
	return result;
}

static long socket_recvfrom(const uint64_t* x)
{
	struct sockaddr_storage address;
	socklen_t address_size = sizeof(address);
	socklen_t guest_address_size = 0;
	if (x[4]) {
		if (!emu_arm64_vm_read(&guest_vm, x[5], &guest_address_size, sizeof(guest_address_size), false) ||
			!emu_arm64_vm_access(&guest_vm, x[5], sizeof(guest_address_size), PROT_WRITE))
			return -EFAULT;
		if (guest_address_size > INT_MAX)
			return -EINVAL;
	}

	const size_t limit = max_rw_count();
	const size_t size = x[2] > limit ? limit : (size_t)x[2];
	if (!emu_arm64_vm_access(&guest_vm, x[1], size, PROT_WRITE))
		return -EFAULT;
	void* payload = size ? malloc(size) : NULL;
	if (size && !payload)
		return -ENOMEM;

	long result = emu_arm64_host_syscall(SYS_recvfrom, (int)x[0], (long)payload, size, (int)x[3],
		x[4] ? (long)&address : 0, x[4] ? (long)&address_size : 0);
	if (result >= 0) {
		size_t copied = address_size < guest_address_size ? address_size : guest_address_size;
		const struct emu_arm64_vm_output outputs[] = {
			{x[1], payload, (size_t)result < size ? (size_t)result : size},
			{x[4], &address, copied < sizeof(address) ? copied : sizeof(address)},
			{x[5], &address_size, x[4] ? sizeof(address_size) : 0},
		};
		if (!emu_arm64_vm_write_outputs(&guest_vm, outputs, 3))
			result = -EFAULT;
	}
	free(payload);
	return result;
}

// The Linux asm-generic/stat.h LP64 wire layout used by AArch64.
struct arm64_linux_stat {
	uint64_t dev, ino;
	uint32_t mode, nlink, uid, gid;
	uint64_t rdev, pad1;
	int64_t size;
	int32_t blksize, pad2;
	int64_t blocks, atime_sec, atime_nsec, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec;
	uint32_t unused[2];
};
_Static_assert(sizeof(struct arm64_linux_stat) == 128, "AArch64 stat layout");

static long file_stat(const uint64_t* x, bool by_fd)
{
	const uint64_t dest = by_fd ? x[1] : x[2];
	if (!emu_arm64_vm_access(&guest_vm, dest, sizeof(struct arm64_linux_stat), PROT_WRITE))
		return -EFAULT;
	struct stat st;
	if (by_fd) {
		if (fstat((int)x[0], &st) < 0)
			return -errno;
	} else {
		char path[PATH_MAX];
		int error = emu_arm64_vm_read_string(&guest_vm, x[1], path, sizeof(path));
		if (error)
			return error;
		if (fstatat((int)x[0], path, &st, (int)x[3]) < 0)
			return -errno;
	}
	if (st.st_nlink > UINT32_MAX || st.st_blksize > INT32_MAX)
		return -EOVERFLOW;
	const struct arm64_linux_stat guest = {
		.dev = st.st_dev, .ino = st.st_ino, .mode = st.st_mode, .nlink = st.st_nlink,
		.uid = st.st_uid, .gid = st.st_gid, .rdev = st.st_rdev, .size = st.st_size,
		.blksize = st.st_blksize, .blocks = st.st_blocks,
		.atime_sec = st.st_atim.tv_sec, .atime_nsec = st.st_atim.tv_nsec,
		.mtime_sec = st.st_mtim.tv_sec, .mtime_nsec = st.st_mtim.tv_nsec,
		.ctime_sec = st.st_ctim.tv_sec, .ctime_nsec = st.st_ctim.tv_nsec,
	};
	return emu_arm64_vm_write(&guest_vm, dest, &guest, sizeof(guest)) ? 0 : -EFAULT;
}

static long guest_futex(const uint64_t* x)
{
	const int flags = x[1] & FUTEX_PRIVATE_FLAG;
	const bool realtime = x[1] & FUTEX_CLOCK_REALTIME;
	const int op = x[1] & FUTEX_CMD_MASK;
	switch (op) {
	case FUTEX_WAKE:
	case FUTEX_WAKE_BITSET: {
		const uint32_t bitset = op == FUTEX_WAKE ? FUTEX_BITSET_MATCH_ANY : (uint32_t)x[5];
		if (realtime)
			return -ENOSYS;
		if (!bitset)
			return -EINVAL;
		return emu_arm64_vm_futex_wake(&guest_vm, x[0], flags, (int)x[2], bitset);
	}
	case FUTEX_WAIT:
	case FUTEX_WAIT_BITSET: {
		if (op == FUTEX_WAIT_BITSET && !(uint32_t)x[5])
			return -EINVAL;
		struct timespec absolute;
		if (x[3]) {
			struct timespec timeout;
			if (!emu_arm64_vm_read(&guest_vm, x[3], &timeout, sizeof(timeout), false))
				return -EFAULT;
			if (timeout.tv_sec < 0 || timeout.tv_nsec < 0 || timeout.tv_nsec >= 1000000000)
				return -EINVAL;
			if (op == FUTEX_WAIT_BITSET) {
				absolute = timeout;
			} else {
				if (clock_gettime(CLOCK_MONOTONIC, &absolute) < 0)
					return -errno;
				absolute.tv_nsec += timeout.tv_nsec;
				const time_t seconds = absolute.tv_sec + absolute.tv_nsec / 1000000000;
				absolute.tv_nsec %= 1000000000;
				if (__builtin_add_overflow(seconds, timeout.tv_sec, &absolute.tv_sec))
					return -EOVERFLOW;
			}
		}
		// A relative timeout is measured the same on either clock.
		const clockid_t clock = op == FUTEX_WAIT_BITSET && realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC;
		const long result = emu_arm64_vm_futex_wait(&guest_vm, x[0], flags, x[2], x[3] ? &absolute : NULL, clock);
		return op == FUTEX_WAIT && x[3] && result == EMU_ARM64_RESTART_SYSCALL ? -EINTR : result;
	}
	case FUTEX_REQUEUE:
	case FUTEX_CMP_REQUEUE:
	case FUTEX_WAKE_OP:
		// x3 is a count here, and x4 a second futex.
		if (!emu_arm64_vm_access(&guest_vm, x[4], sizeof(uint32_t), PROT_READ | PROT_WRITE))
			return -EFAULT;
		break;
	case FUTEX_LOCK_PI:
		if (x[3] && !emu_arm64_vm_access(&guest_vm, x[3], sizeof(struct timespec), PROT_READ))
			return -EFAULT;
		break;
	case FUTEX_UNLOCK_PI:
	case FUTEX_TRYLOCK_PI:
		break;
	default:
		return -ENOSYS;
	}
	if (!emu_arm64_vm_access(&guest_vm, x[0], sizeof(uint32_t), PROT_READ))
		return -EFAULT;
	return emu_arm64_host_syscall(SYS_futex, x[0], (int)x[1], x[2], x[3], x[4], x[5]);
}

struct arm64_linux_epoll_event {
	uint32_t events;
	uint32_t padding;
	uint64_t data;
};

_Static_assert(sizeof(struct arm64_linux_epoll_event) == 16 &&
	offsetof(struct arm64_linux_epoll_event, data) == 8, "Linux ARM64 epoll_event layout");

static long epoll_ctl_guest(const uint64_t* x)
{
	const int operation = (int)x[1];
	struct epoll_event host;
	if (operation == EPOLL_CTL_ADD || operation == EPOLL_CTL_MOD) {
		struct arm64_linux_epoll_event guest;
		if (!emu_arm64_vm_read(&guest_vm, x[3], &guest, sizeof(guest), false))
			return -EFAULT;
		host.events = guest.events;
		host.data.u64 = guest.data;
		return io_result(epoll_ctl((int)x[0], operation, (int)x[2], &host));
	}
	return io_result(epoll_ctl((int)x[0], operation, (int)x[2], NULL));
}

// A syscall that waits with a temporary signal mask, or with none.
typedef long (*masked_wait)(const uint64_t* x, void* buffer, const uint64_t* mask);

static long wait_with_mask(masked_wait wait, const uint64_t* x, void* buffer, uintptr_t mask_address,
	size_t mask_size, struct emu_arm64_signals* thread, struct emu_arm64_sigaction* action, siginfo_t* info)
{
	uint64_t mask;
	if (!mask_address)
		return wait(x, buffer, NULL);
	if (mask_size != sizeof(mask))
		return -EINVAL;
	if (!emu_arm64_vm_read(&guest_vm, mask_address, &mask, sizeof(mask), false))
		return -EFAULT;

	// Use a single host wait with the temporary mask. Keep signals already
	// captured by the emulator blocked in the kernel until they are consumed.
	const uint64_t previous = thread->interruption.mask;
	const uint64_t all = UINT64_MAX;
	if (syscall(SYS_rt_sigprocmask, SIG_SETMASK, &all, NULL, sizeof(all)) < 0)
		return -errno;
	thread->interruption.mask = mask & ~((UINT64_C(1) << (SIGKILL - 1)) | (UINT64_C(1) << (SIGSTOP - 1)));
	const uint64_t captured = atomic_load(&thread->interruption.captured);
	const uint64_t host_mask = thread->interruption.mask | captured;
	long result = -EINTR;
	if (!(captured & ~thread->interruption.mask))
		result = wait(x, buffer, &host_mask);

	if (result == -EINTR) {
		while (emu_arm64_signal_pending(thread, info)) {
			if (emu_arm64_signal_get_action(info->si_signo, action))
				return result;
			if (!action->handler)
				emu_arm64_signal_default(info->si_signo);
		}
	}
	return emu_arm64_signal_set_mask(thread, previous) ? result : -errno;
}

static long wait_epoll(const uint64_t* x, void* events, const uint64_t* mask)
{
	return emu_arm64_host_syscall(SYS_epoll_pwait, (int)x[0], (long)events, (int)x[2], (int)x[3], (long)mask, sizeof(*mask));
}

static long wait_ppoll(const uint64_t* x, void* buffer, const uint64_t* mask)
{
	(void)buffer;
	return emu_arm64_host_syscall(SYS_ppoll, x[0], (unsigned int)x[1], x[2], (long)mask, sizeof(*mask), 0);
}

static long wait_pselect(const uint64_t* x, void* buffer, const uint64_t* mask)
{
	(void)buffer;
	const struct { const uint64_t* mask; size_t size; } sixth = {mask, sizeof(*mask)};
	return emu_arm64_host_syscall(SYS_pselect6, (int)x[0], x[1], x[2], x[3], x[4], mask ? (long)&sixth : 0);
}

static bool optional_access(uintptr_t address, size_t size, int prot)
{
	return !address || emu_arm64_vm_access(&guest_vm, address, size, prot);
}

static long ppoll_guest(const uint64_t* x, struct emu_arm64_signals* thread,
	struct emu_arm64_sigaction* action, siginfo_t* info)
{
	const int access = PROT_READ | PROT_WRITE;
	const size_t size = (unsigned int)x[1] * sizeof(struct pollfd);
	// The kernel copies the timeout back if it can, and ignores a failure to.
	if ((size && !emu_arm64_vm_access(&guest_vm, x[0], size, access)) ||
		!optional_access(x[2], sizeof(struct timespec), PROT_READ))
		return -EFAULT;
	return wait_with_mask(wait_ppoll, x, NULL, x[3], x[4], thread, action, info);
}

static long pselect_guest(const uint64_t* x, struct emu_arm64_signals* thread,
	struct emu_arm64_sigaction* action, siginfo_t* info)
{
	if ((int)x[0] < 0)
		return -EINVAL;
	const size_t set_size = ((size_t)(int)x[0] + 63) / 64 * sizeof(uint64_t);
	for (int i = 1; i <= 3; ++i) {
		if (!optional_access(x[i], set_size, PROT_READ | PROT_WRITE))
			return -EFAULT;
	}
	struct { uint64_t mask, size; } sixth = {0};
	if (!optional_access(x[4], sizeof(struct timespec), PROT_READ) ||
		(x[5] && !emu_arm64_vm_read(&guest_vm, x[5], &sixth, sizeof(sixth), false)))
		return -EFAULT;
	return wait_with_mask(wait_pselect, x, NULL, sixth.mask, sixth.size, thread, action, info);
}

static long epoll_pwait_guest(const uint64_t* x, struct emu_arm64_signals* thread,
	struct emu_arm64_sigaction* action, siginfo_t* info)
{
	const int count = (int)x[2];
	if (count <= 0 || count > INT_MAX / (int)sizeof(struct arm64_linux_epoll_event))
		return -EINVAL;
	if (!emu_arm64_vm_access(&guest_vm, x[1], count * sizeof(struct arm64_linux_epoll_event), PROT_WRITE))
		return -EFAULT;

	struct epoll_event* host = malloc(count * sizeof(*host));
	if (!host)
		return -ENOMEM;
	long result = wait_with_mask(wait_epoll, x, host, x[4], x[5], thread, action, info);
	if (result > 0) {
		const size_t size = result * sizeof(struct arm64_linux_epoll_event);
		struct arm64_linux_epoll_event* guest = malloc(size);
		if (!guest) {
			result = -ENOMEM;
		} else {
			for (long i = 0; i < result; i++) {
				guest[i] = (struct arm64_linux_epoll_event){
					.events = host[i].events,
					.data = host[i].data.u64,
				};
			}
			if (!emu_arm64_vm_write(&guest_vm, x[1], guest, size))
				result = -EFAULT;
			free(guest);
		}
	}
	free(host);
	return result;
}

// The waits that can replace the guest's signal mask. When a handler is to run,
// action holds it and the caller enters it with the original mask to return to.
static bool is_masked_wait(uint64_t number)
{
	return number == 22 || number == 72 || number == 73;
}

static long masked_wait_guest(const uint64_t* x, struct emu_arm64_signals* thread,
	struct emu_arm64_sigaction* action, siginfo_t* info)
{
	switch (x[8]) {
	case 22:
		return epoll_pwait_guest(x, thread, action, info);
	case 72:
		return pselect_guest(x, thread, action, info);
	default:
		return ppoll_guest(x, thread, action, info);
	}
}

static long process_vm_readv_guest(const uint64_t* x)
{
	if (x[5] || x[2] > IOV_MAX || x[4] > IOV_MAX)
		return -EINVAL;
	const size_t local_count = x[2], remote_count = x[4];
	struct iovec local[local_count ? local_count : 1];
	if (!emu_arm64_vm_read(&guest_vm, x[1], local, local_count * sizeof(*local), false))
		return -EFAULT;
	bool has_destination = false;
	for (size_t i = 0; i < local_count; i++) {
		if (local[i].iov_len > SSIZE_MAX)
			return -EINVAL;
		has_destination |= local[i].iov_len != 0;
	}
	if (!has_destination)
		return 0;

	struct iovec remote[remote_count ? remote_count : 1];
	if (!emu_arm64_vm_read(&guest_vm, x[3], remote, remote_count * sizeof(*remote), false))
		return -EFAULT;
	for (size_t i = 0; i < remote_count; i++) {
		if (remote[i].iov_len > SSIZE_MAX)
			return -EINVAL;
	}
	return emu_arm64_vm_read_vectors(&guest_vm, local, local_count, remote, remote_count, max_rw_count());
}

struct arm64_exec_vector {
	char** entries;
	size_t count;
};

static void free_exec_vector(struct arm64_exec_vector* vector)
{
	for (size_t i = 0; i < vector->count; ++i)
		free(vector->entries[i]);
	free(vector->entries);
}

static long copy_exec_vector(uintptr_t address, char* scratch, size_t max_string,
	size_t* remaining, struct arm64_exec_vector* vector)
{
	size_t capacity = 0;
	if (!address)
		return 0;
	for (;;) {
		uintptr_t item;
		if (!emu_arm64_vm_read(&guest_vm, address, &item, sizeof(item), false))
			return -EFAULT;
		if (!item)
			return 0;
		if (*remaining <= sizeof(item))
			return -E2BIG;
		size_t limit = *remaining - sizeof(item);
		if (limit > max_string)
			limit = max_string;
		const int error = emu_arm64_vm_read_string(&guest_vm, item, scratch, limit);
		if (error)
			return error == -ENAMETOOLONG ? -E2BIG : error;
		if (vector->count + 1 >= capacity) {
			const size_t new_capacity = capacity ? capacity * 2 : 16;
			char** entries = realloc(vector->entries, new_capacity * sizeof(*entries));
			if (!entries)
				return -ENOMEM;
			vector->entries = entries;
			capacity = new_capacity;
		}
		const size_t bytes = strlen(scratch) + 1;
		char* entry = malloc(bytes);
		if (!entry)
			return -ENOMEM;
		memcpy(entry, scratch, bytes);
		vector->entries[vector->count++] = entry;
		vector->entries[vector->count] = NULL;
		*remaining -= sizeof(item) + bytes;
		address += sizeof(item);
	}
}

static long exec_guest(const uint64_t* x)
{
	char path[PATH_MAX];
	const int error = emu_arm64_vm_read_string(&guest_vm, x[0], path, sizeof(path));
	if (error)
		return error;
	const size_t max_string = 32 * (size_t)getpagesize();
	// Linux caps the argument and environment area at three quarters of its
	// 8 MiB stack limit. The host still applies the current stack rlimit.
	size_t remaining = 6 * 1024 * 1024;
	char* scratch = malloc(max_string);
	if (!scratch)
		return -ENOMEM;
	struct arm64_exec_vector argv = {0}, envp = {0};
	long result = copy_exec_vector(x[1], scratch, max_string, &remaining, &argv);
	if (!result)
		result = copy_exec_vector(x[2], scratch, max_string, &remaining, &envp);
	free(scratch);
	if (!result)
		result = emu_arm64_signal_exec(&current_thread->signals, path, argv.entries, envp.entries);
	free_exec_vector(&envp);
	free_exec_vector(&argv);
	return result;
}

static long file_getxattr(const uint64_t* x)
{
	char path[PATH_MAX], name[XATTR_NAME_MAX + 1];
	const bool by_fd = x[8] == 10;
	int error = emu_arm64_vm_read_string(&guest_vm, x[1], name, sizeof(name));
	if (error)
		return error == -ENAMETOOLONG ? -ERANGE : error;
	if (!by_fd) {
		error = emu_arm64_vm_read_string(&guest_vm, x[0], path, sizeof(path));
		if (error)
			return error;
	}

	const size_t size = x[3] > XATTR_SIZE_MAX ? XATTR_SIZE_MAX : x[3];
	void* value = size ? malloc(size) : NULL;
	if (size && !value)
		return -ENOMEM;
	long result;
	if (by_fd)
		result = io_result(fgetxattr((int)x[0], name, value, size));
	else if (x[8] == 9)
		result = io_result(lgetxattr(path, name, value, size));
	else
		result = io_result(getxattr(path, name, value, size));
	if (size && result > 0 && !emu_arm64_vm_write(&guest_vm, x[2], value, result))
		result = -EFAULT;
	free(value);
	return result;
}

static long linux_syscall(struct darling_emu_arm64_state* state)
{
	// AArch64 Linux UAPI uses asm-generic/unistd.h. Arguments and result
	// are x0..x5 and x0 respectively, with x8 naming the call.
	const uint64_t* x = state->x;
	if (elfcalls && x[8] >= ELFCALL_BASE && x[8] - ELFCALL_BASE < ELFCALL_COUNT)
		return dispatch_elfcall(x[8] - ELFCALL_BASE, state);
	switch (x[8]) {
	case 8: // getxattr
	case 9: // lgetxattr
	case 10: // fgetxattr
		return file_getxattr(x);
	case 23: // dup
		return io_result(dup((int)x[0]));
	case 24: // dup3
		return io_result(syscall(SYS_dup3, (int)x[0], (int)x[1], (int)x[2]));
	case 19: // eventfd2
		return io_result(syscall(SYS_eventfd2, (unsigned int)x[0], (int)x[1]));
	case 20: // epoll_create1
		return io_result(epoll_create1((int)x[0]));
	case 21: // epoll_ctl
		return epoll_ctl_guest(x);
	case 48: { // faccessat
		char path[PATH_MAX];
		int error = emu_arm64_vm_read_string(&guest_vm, x[1], path, sizeof(path));
		if (error)
			return error;
		return io_result(syscall(SYS_faccessat, (int)x[0], path, (int)x[2]));
	}
	case 56: { // openat
		char path[PATH_MAX];
		int error = emu_arm64_vm_read_string(&guest_vm, x[1], path, sizeof(path));
		if (error)
			return error;
		return emu_arm64_host_syscall(SYS_openat, (int)x[0], (long)path, emu_arm64_swap_open_flags(x[2]), x[3], 0, 0);
	}
	case 57: // close
		if (emu_arm64_vm_close_userfault(&guest_vm, (int)x[0]))
			return 0;
		return io_result(close((int)x[0]));
	case 59: { // pipe2
		int fds[2];
		if (!emu_arm64_vm_access(&guest_vm, x[0], sizeof(fds), PROT_WRITE))
			return -EFAULT;
		return fd_pair_result(pipe2(fds, (int)emu_arm64_swap_open_flags((uint32_t)x[1])), x[0], fds);
	}
	case 61: // getdents64
		return file_io(ARM64_GETDENTS64, x);
	case 62: // lseek
		return io_result(lseek((int)x[0], (off_t)x[1], (int)x[2]));
	case 63: // read
		return file_io(ARM64_READ, x);
	case 64: // write
		return file_io(ARM64_WRITE, x);
	case 67: // pread64
		return file_io(ARM64_PREAD, x);
	case 78: { // readlinkat
		char path[PATH_MAX];
		int error = emu_arm64_vm_read_string(&guest_vm, x[1], path, sizeof(path));
		if (error)
			return error;
		const int size = (int)x[3];
		if (size <= 0)
			return -EINVAL;
		if (!emu_arm64_vm_access(&guest_vm, x[2], size, PROT_WRITE))
			return -EFAULT;
		char* buffer = malloc(size);
		if (!buffer)
			return -ENOMEM;
		long result = io_result(readlinkat((int)x[0], path, buffer, size));
		if (result > 0 && !emu_arm64_vm_write(&guest_vm, x[2], buffer, result))
			result = -EFAULT;
		free(buffer);
		return result;
	}
	case 79: // newfstatat
	case 80: // fstat
		return file_stat(x, x[8] == 80);
	case 93: // exit
	case 94: // exit_group
		exit_process((int)x[0]);
	case 98: // futex
		return guest_futex(x);
	case 102: { // getitimer
		struct itimerval timer;
		long result = io_result(syscall(SYS_getitimer, (int)x[0], &timer));
		if (result == 0 && !emu_arm64_vm_write(&guest_vm, x[1], &timer, sizeof(timer)))
			return -EFAULT;
		return result;
	}
	case 103: { // setitimer
		struct itimerval timer, previous;
		_Static_assert(sizeof(struct itimerval) == 32, "Linux ARM64 interval timer layout");
		if (x[1] && !emu_arm64_vm_read(&guest_vm, x[1], &timer, sizeof(timer), false))
			return -EFAULT;
		if (x[2] && !emu_arm64_vm_access(&guest_vm, x[2], sizeof(previous), PROT_WRITE))
			return -EFAULT;
		long result = io_result(syscall(SYS_setitimer, (int)x[0], x[1] ? &timer : NULL,
			x[2] ? &previous : NULL));
		if (result == 0 && x[2] && !emu_arm64_vm_write(&guest_vm, x[2], &previous, sizeof(previous)))
			return -EFAULT;
		return result;
	}
	case 113: { // clock_gettime (64-bit time)
		struct timespec time;
		long result = io_result(syscall(SYS_clock_gettime, (int)x[0], &time));
		if (result == 0 && !emu_arm64_vm_write(&guest_vm, x[1], &time, sizeof(time)))
			return -EFAULT;
		return result;
	}
	case 129: // kill
		return io_result(kill((pid_t)x[0], (int)x[1]));
	case 131: // tgkill
		return io_result(syscall(SYS_tgkill, (pid_t)x[0], (pid_t)x[1], (int)x[2]));
	case 132: // sigaltstack
		return emu_arm64_signal_stack(&guest_vm, &current_thread->signals.stack,
			state->sp, x[0], x[1]);
	case 134: // rt_sigaction
		return emu_arm64_signal_action(&guest_vm, (int)x[0], x[1], x[2], x[3]);
	case 135: // rt_sigprocmask
		return emu_arm64_signal_procmask(&guest_vm, &current_thread->signals,
			(int)x[0], x[1], x[2], x[3]);
	case 136: // rt_sigpending
		return emu_arm64_signal_pending_mask(&guest_vm, &current_thread->signals, x[0], x[1]);
	case 154: // setpgid
		return io_result(syscall(SYS_setpgid, (pid_t)x[0], (pid_t)x[1]));
	case 155: // getpgid
		return io_result(syscall(SYS_getpgid, (pid_t)x[0]));
	case 156: // getsid
		return io_result(syscall(SYS_getsid, (pid_t)x[0]));
	case 157: // setsid
		return io_result(syscall(SYS_setsid));
	case 168: { // getcpu
		unsigned int cpu, node;
		const struct emu_arm64_vm_output outputs[] = {
			{x[0], &cpu, x[0] ? sizeof(cpu) : 0},
			{x[1], &node, x[1] ? sizeof(node) : 0},
		};
		const long result = io_result(syscall(SYS_getcpu, &cpu, &node, NULL));
		if (result == 0 && !emu_arm64_vm_write_outputs(&guest_vm, outputs, 2))
			return -EFAULT;
		return result;
	}
	case 169: { // gettimeofday
		struct timeval time;
		/* The Linux timezone wire type is two signed 32-bit integers. */
		int32_t zone[2];
		_Static_assert(sizeof(struct timeval) == 16, "Linux ARM64 timeval layout");
		const struct emu_arm64_vm_output outputs[] = {
			{x[0], &time, x[0] ? sizeof(time) : 0},
			{x[1], &zone, x[1] ? sizeof(zone) : 0},
		};
		long result = io_result(syscall(SYS_gettimeofday, x[0] ? &time : NULL, x[1] ? &zone : NULL));
		if (result == 0 && !emu_arm64_vm_write_outputs(&guest_vm, outputs, 2))
			return -EFAULT;
		return result;
	}
	case 172: // getpid
		return getpid();
	case 178: // gettid
		return io_result(syscall(SYS_gettid));
	case 198: // socket
		return io_result(socket((int)x[0], (int)x[1], (int)x[2]));
	case 199: { // socketpair
		int fds[2];
		if (!emu_arm64_vm_access(&guest_vm, x[3], sizeof(fds), PROT_WRITE))
			return -EFAULT;
		return fd_pair_result(socketpair((int)x[0], (int)x[1], (int)x[2], fds), x[3], fds);
	}
	case 203: { // connect
		struct sockaddr_storage address;
		const socklen_t size = (socklen_t)x[2];
		if (size > sizeof(address))
			return -EINVAL;
		if (!emu_arm64_vm_read(&guest_vm, x[1], &address, size, false))
			return -EFAULT;
		return emu_arm64_host_syscall(SYS_connect, (int)x[0], (long)&address, size, 0, 0, 0);
	}
	case 206: // sendto
		return socket_sendto(x);
	case 207: // recvfrom
		return socket_recvfrom(x);
	case 211: // sendmsg
	case 212: // recvmsg
		return socket_message(x, x[8] == 212);
	case 215: // munmap
		return emu_arm64_vm_syscall_unmap(&guest_vm, x[0], x[1]);
	case 216: // mremap
		return emu_arm64_vm_syscall_remap(&guest_vm, x[0], x[1], x[2], (int)x[3], x[4]);
	case 221: // execve
		return exec_guest(x);
	case 222: // mmap
		return emu_arm64_vm_syscall_map(&guest_vm, x[0], x[1], x[2], x[3], x[4], x[5]);
	case 226: // mprotect
		return emu_arm64_vm_syscall_protect(&guest_vm, x[0], x[1], x[2]);
	case 233: // madvise
		return emu_arm64_vm_advise(&guest_vm, x[0], x[1], (int)x[2]);
	case 260: { // wait4
		int status;
		struct rusage usage;
		// Both Linux LP64 ABIs use an int status and 18 longs for rusage,
		// including the two timeval fields.
		_Static_assert(sizeof(status) == 4 && sizeof(usage) == 144, "Linux LP64 wait4 output");
		if ((x[1] && !emu_arm64_vm_access(&guest_vm, x[1], sizeof(status), PROT_WRITE)) ||
			(x[3] && !emu_arm64_vm_access(&guest_vm, x[3], sizeof(usage), PROT_WRITE)))
			return -EFAULT;
		long result = emu_arm64_host_syscall(SYS_wait4, (pid_t)x[0], x[1] ? (long)&status : 0,
			(int)x[2], x[3] ? (long)&usage : 0, 0, 0);
		const struct emu_arm64_vm_output outputs[] = {
			{x[1], &status, x[1] ? sizeof(status) : 0},
			{x[3], &usage, x[3] ? sizeof(usage) : 0},
		};
		if (result > 0 && !emu_arm64_vm_write_outputs(&guest_vm, outputs, 2))
			return -EFAULT;
		return result;
	}
	case 261: { // prlimit64
		struct rlimit64 limit, old;
		if ((x[2] && !emu_arm64_vm_read(&guest_vm, x[2], &limit, sizeof(limit), false)) ||
			(x[3] && !emu_arm64_vm_access(&guest_vm, x[3], sizeof(old), PROT_WRITE)))
			return -EFAULT;
		long result = io_result(syscall(SYS_prlimit64, (pid_t)x[0], (int)x[1],
			x[2] ? &limit : NULL, x[3] ? &old : NULL));
		if (result == 0 && x[3] && !emu_arm64_vm_write(&guest_vm, x[3], &old, sizeof(old)))
			return -EFAULT;
		return result;
	}
	case 270: // process_vm_readv
		// Another process has its own guest VM; only the local side is ours.
		if ((pid_t)x[0] != getpid())
			return emu_arm64_forward_syscall(&guest_vm, x);
		return process_vm_readv_guest(x);
	case 278: { // getrandom
		const size_t max_io = max_rw_count();
		const size_t size = x[1] > max_io ? max_io : (size_t)x[1];
		if (!emu_arm64_vm_access(&guest_vm, x[0], size, PROT_WRITE))
			return -EFAULT;
		void* buffer = size ? malloc(size) : NULL;
		if (size && !buffer)
			return -ENOMEM;
		long result = emu_arm64_host_syscall(SYS_getrandom, (long)buffer, size, (unsigned)x[2], 0, 0, 0);
		if (result > 0 && !emu_arm64_vm_write(&guest_vm, x[0], buffer, result))
			result = -EFAULT;
		free(buffer);
		return result;
	}
	case 279: { // memfd_create
		// Linux allows at most 249 name bytes before the terminator.
		char name[250];
		const int error = emu_arm64_vm_read_string(&guest_vm, x[0], name, sizeof(name));
		if (error)
			return error == -ENAMETOOLONG ? -EINVAL : error;
		return io_result(syscall(SYS_memfd_create, name, (unsigned int)x[1]));
	}
#ifdef MLDR_HAS_OPENAT2
	case 437: { // openat2
		char path[PATH_MAX];
		int error = emu_arm64_vm_read_string(&guest_vm, x[1], path, sizeof(path));
		if (error)
			return error;
		struct open_how how;
		unsigned char bytes[EMU_ARM64_PAGE_SIZE];
		if (x[3] < sizeof(how))
			return -EINVAL;
		if (x[3] > (size_t)sysconf(_SC_PAGESIZE) || x[3] > sizeof(bytes))
			return -E2BIG;
		if (!emu_arm64_vm_read(&guest_vm, x[2], bytes, x[3], false))
			return -EFAULT;
		memcpy(&how, bytes, sizeof(how));
		for (size_t i = sizeof(how); i < x[3]; ++i) {
			if (bytes[i])
				return -E2BIG;
		}
		how.flags = emu_arm64_swap_open_flags(how.flags);
		return emu_arm64_host_syscall(SYS_openat2, (int)x[0], (long)path, (long)&how, sizeof(how), 0, 0);
	}

#endif
	default:
		return emu_arm64_forward_syscall(&guest_vm, x);
	}
}

// Linux system calls that only read their arguments and write their result (and output buffers), that cannot block,
// and that touch neither signal state nor mappings: the CPU does them without leaving translated code, which saves
// the round trip through run_guest (the time calls are what mach_absolute_time() and gettimeofday() come down to).
// Every other call, and the SVC that returns from a callback into guest code, stops the CPU as usual.
static bool fast_svc(void* context, uint64_t address, uint32_t immediate, uint64_t x[9])
{
	(void)context;
	if (immediate != 0 || (elfcalls && address == (uintptr_t)&elfcalls->callback_return))
		return false;
	switch (x[8]) {
	case 113: // clock_gettime
	case 168: // getcpu
	case 169: // gettimeofday
	case 172: // getpid
	case 173: // getppid
	case 174: // getuid
	case 175: // geteuid
	case 176: // getgid
	case 177: // getegid
	case 178: // gettid
		break;
	default:
		return false;
	}
	// These cases of linux_syscall read only x0-x8 of the state.
	struct darling_emu_arm64_state state;
	memcpy(state.x, x, 9 * sizeof(uint64_t));
	x[0] = (uint64_t)linux_syscall(&state);
	return true;
}

static void invalidate_code(void* context, uint64_t address, size_t size)
{
	invalidate_cpu(context, address, size);
}

static void map_code(void* context, uint64_t address, size_t size, int fd, off_t offset)
{
	struct darling_emu_arm64_image image;
	if ((code_cache_open || aot_store_open) && describe_image(address, size, fd, offset, &image))
		map_code_image(context, &image);
	else
		invalidate_cpu(context, address, size);
}

// Translations of the program's code and of the libraries it maps are kept in a file under the prefix
// (/private/var/db/darling-jit/<uid>), one per program, like Rosetta keeps its translations in /var/db/oah.
// DARLING_ARM64_PERSISTENT_CACHE=0 turns this off.
static bool translation_cache_enabled(void)
{
	const char* setting = getenv("DARLING_ARM64_PERSISTENT_CACHE");
	return !setting || strcmp(setting, "0") != 0;
}

// Ahead-of-time translations of Darling's own libraries (tools/darling-aot, run when Darling is installed), in
// /private/var/db/darling-aot under the root: like Rosetta's translations of the system libraries, they are made once,
// not by every program. DARLING_ARM64_AOT=0 turns them off.
static bool aot_enabled(void)
{
	const char* setting = getenv("DARLING_ARM64_AOT");
	return !setting || strcmp(setting, "0") != 0;
}

// The translations of dyld's code are only used where they were made: with the cache or the ahead-of-time
// translations, dyld goes to the same address in every process when that is free (as the shared region goes to the
// same address in every process on macOS). The address is in the range the ObjC runtime can address (below 2^47) and
// far from where Linux maps. tools/darling-aot translates dyld for this address.
uintptr_t emu_arm64_dylinker_address(void)
{
	return translation_cache_enabled() || aot_enabled() ? 0x200000000000ULL : 0;
}

static void open_aot_translations(const struct load_results* lr)
{
	if (!aot_enabled() || !lr->root_path || !open_aot_store)
		return;
	char directory[PATH_MAX];
	int length = snprintf(directory, sizeof(directory), "%.*s/private/var/db/darling-aot",
		(int)lr->root_path_length, lr->root_path);
	if (length <= 0 || (size_t)length >= sizeof(directory))
		return;
	aot_store_open = open_aot_store(process, directory) == 0;
}

static void open_translation_cache(const struct load_results* lr)
{
	open_aot_translations(lr);
	if (!translation_cache_enabled() || !lr->root_path) {
		for (size_t i = 0; aot_store_open && i < early_image_count; i++)
			map_code_image(process, &early_images[i]);
		return;
	}
	const struct darling_emu_arm64_image* main_image = NULL;
	for (size_t i = 0; i < early_image_count; i++) {
		if (early_images[i].address == lr->mh)
			main_image = &early_images[i];
	}
	if (!main_image)
		goto early;
	char parent[PATH_MAX], directory[PATH_MAX];
	int length = snprintf(parent, sizeof(parent), "%.*s/private/var/db/darling-jit",
		(int)lr->root_path_length, lr->root_path);
	if (length <= 0 || (size_t)length >= sizeof(parent) || (mkdir(parent, 0755) != 0 && errno != EEXIST))
		goto early;
	length = snprintf(directory, sizeof(directory), "%s/%u", parent, (unsigned)geteuid());
	if (length <= 0 || (size_t)length >= sizeof(directory))
		goto early;
	struct stat st;
	if ((mkdir(directory, 0700) != 0 && errno != EEXIST) || lstat(directory, &st) != 0 || !S_ISDIR(st.st_mode) ||
		st.st_uid != geteuid() || (st.st_mode & 077))
		goto early;
	if (open_code_cache(process, directory, main_image) >= 0)
		code_cache_open = true;
early:
	for (size_t i = 0; (code_cache_open || aot_store_open) && i < early_image_count; i++)
		map_code_image(process, &early_images[i]);
}

#ifdef DARLING_EMU_ARM64_LINKED_BACKEND
// A static loader cannot dlopen the backend: glibc gives the libraries a static
// program loads a second copy of its thread-local storage state, so the first
// thread-local access in the C++ runtime faults. Link the backend in instead.
static __typeof__(darling_emu_arm64_create_process)* resolve_backend(void)
{
	create_cpu = darling_emu_arm64_create;
	run_cpu = darling_emu_arm64_run;
	interrupt_cpu = darling_emu_arm64_interrupt;
	destroy_cpu = darling_emu_arm64_destroy;
	invalidate_cpu = darling_emu_arm64_invalidate;
	prepare_cpu_fork = darling_emu_arm64_fork_prepare;
	lock_cpu_fork = darling_emu_arm64_fork_lock;
	finish_cpu_fork = darling_emu_arm64_fork_finish;
	open_code_cache = darling_emu_arm64_cache_open;
	map_code_image = darling_emu_arm64_map_image;
	save_code_cache = darling_emu_arm64_cache_save;
	open_aot_store = darling_emu_arm64_aot_open;
	return darling_emu_arm64_create_process;
}
#else
static __typeof__(darling_emu_arm64_create_process)* resolve_backend(void)
{
	void* backend = open_backend();
	if (!backend) {
		fprintf(stderr, "mldr: cannot open %s: %s\n", BACKEND_LIB, dlerror());
		exit(1);
	}
	__typeof__(darling_emu_arm64_abi_version)* version = dlsym(backend, "darling_emu_arm64_abi_version");
	__typeof__(darling_emu_arm64_create_process)* create_process = dlsym(backend, "darling_emu_arm64_create_process");
	create_cpu = dlsym(backend, "darling_emu_arm64_create");
	run_cpu = dlsym(backend, "darling_emu_arm64_run");
	interrupt_cpu = dlsym(backend, "darling_emu_arm64_interrupt");
	destroy_cpu = dlsym(backend, "darling_emu_arm64_destroy");
	invalidate_cpu = dlsym(backend, "darling_emu_arm64_invalidate");
	prepare_cpu_fork = dlsym(backend, "darling_emu_arm64_fork_prepare");
	lock_cpu_fork = dlsym(backend, "darling_emu_arm64_fork_lock");
	finish_cpu_fork = dlsym(backend, "darling_emu_arm64_fork_finish");
	open_code_cache = dlsym(backend, "darling_emu_arm64_cache_open");
	map_code_image = dlsym(backend, "darling_emu_arm64_map_image");
	save_code_cache = dlsym(backend, "darling_emu_arm64_cache_save");
	open_aot_store = dlsym(backend, "darling_emu_arm64_aot_open");
	if (!open_code_cache || !map_code_image || !save_code_cache || !version || version() != DARLING_EMU_ARM64_ABI_VERSION ||
		!create_process || !create_cpu || !run_cpu || !interrupt_cpu || !destroy_cpu || !invalidate_cpu ||
		!prepare_cpu_fork || !lock_cpu_fork || !finish_cpu_fork) {
		fprintf(stderr, "mldr: %s needs ARM64 backend ABI %u\n", BACKEND_LIB, DARLING_EMU_ARM64_ABI_VERSION);
		exit(1);
	}
	return create_process;
}
#endif

static void load_backend(void)
{
	__typeof__(darling_emu_arm64_create_process)* const create_process = resolve_backend();

	emu_arm64_signal_install_fault_handlers();

	// Guest addresses are host addresses, and guest mappings carry their guest protections on the host
	// (emu_arm64_vm.c), so translated loads and stores can go to memory directly. DARLING_ARM64_DIRECT_MEMORY=0
	// sends every access through the VM callbacks instead.
	const char* direct = getenv("DARLING_ARM64_DIRECT_MEMORY");
	uint32_t flags = direct && strcmp(direct, "0") == 0 ? 0 : DARLING_EMU_ARM64_DIRECT_MEMORY;
	// All threads share one translation cache. DARLING_ARM64_SHARED_CODE=0 gives each thread its own instead.
	const char* shared = getenv("DARLING_ARM64_SHARED_CODE");
	if (shared && strcmp(shared, "0") == 0)
		flags |= DARLING_EMU_ARM64_PRIVATE_CODE;
	// Cold code runs in the interpreter for its first runs. DARLING_ARM64_INTERPRET=0 translates every block at once.
	const char* interpret = getenv("DARLING_ARM64_INTERPRET");
	if (!interpret || strcmp(interpret, "0") != 0)
		flags |= DARLING_EMU_ARM64_INTERPRET_COLD;

	// Dynarmic fixes the size of its shared reservation table when it
	// constructs the process. A full table makes pthread creation fail.
	process = create_process(1024, flags, 0);
	if (!process) {
		fputs("mldr: cannot create ARM64 process state\n", stderr);
		exit(1);
	}
	guest_vm.context = process;
	guest_vm.invalidate = invalidate_code;
	guest_vm.map_code = map_code;
}

static bool deliver_signal(struct emu_arm64_thread* thread, struct darling_emu_arm64_state* state,
	const struct emu_arm64_sigaction* action, const siginfo_t* info, uint64_t return_mask)
{
	const uint64_t old_mask = thread->signals.interruption.mask;
	const uint64_t bit = UINT64_C(1) << (info->si_signo - 1);
	if (old_mask & bit)
		return false;
	if (!emu_arm64_signal_frame(&guest_vm, &thread->signals.stack, state, action, info,
		return_mask, (uintptr_t)elfcalls->signal_return))
		return false;
	uint64_t new_mask = old_mask | action->mask;
	if (!(action->flags & SA_NODEFER))
		new_mask |= bit;
	return emu_arm64_signal_set_mask(&thread->signals, new_mask);
}

static int guest_fault_signal(const struct darling_emu_arm64_exit* stop, siginfo_t* info)
{
	switch (stop->reason) {
	case DARLING_EMU_ARM64_FETCH_FAULT:
	case DARLING_EMU_ARM64_READ_FAULT:
	case DARLING_EMU_ARM64_WRITE_FAULT:
		info->si_signo = SIGSEGV;
		info->si_code = emu_arm64_vm_access(&guest_vm, stop->address, 1, PROT_NONE)
			? SEGV_ACCERR : SEGV_MAPERR;
		break;
	case DARLING_EMU_ARM64_BREAKPOINT:
		info->si_signo = SIGTRAP;
		info->si_code = TRAP_BRKPT;
		break;
	case DARLING_EMU_ARM64_ILLEGAL:
		info->si_signo = SIGILL;
		info->si_code = ILL_ILLOPC;
		break;
	default:
		return 0;
	}
	info->si_addr = (void*)stop->address;
	return info->si_signo;
}

#ifdef DARLING_ARM64_HOST_LIBRARIES
static bool run_hostlib_callback(const struct darling_emu_arm64_state* caller, uintptr_t entry,
	const uint64_t args[3], uint64_t* result);
#endif

static struct darling_emu_arm64_exit run_guest(struct darling_emu_arm64_state* state, bool callback)
{
	struct emu_arm64_thread* thread = current_thread;
	state->tpidr = thread->tpidr;
	state->tpidrro = thread->tpidrro;
	for (;;) {
		struct emu_arm64_sigaction action;
		siginfo_t info = {0};
		if (emu_arm64_signal_pending(&thread->signals, &info)) {
			if (!emu_arm64_signal_get_action(info.si_signo, &action)) {
				if (!action.handler)
					emu_arm64_signal_default(info.si_signo);
				emu_arm64_signal_set_mask(&thread->signals, thread->signals.interruption.mask);
				continue;
			}
			if (!deliver_signal(thread, state, &action, &info, thread->signals.interruption.mask))
				return (struct darling_emu_arm64_exit) { DARLING_EMU_ARM64_WRITE_FAULT, 0, state->sp };
		}
		const struct darling_emu_arm64_exit stop = run_cpu(thread->cpu, state);
		thread->tpidr = state->tpidr;
		thread->tpidrro = state->tpidrro;
		if (stop.reason == DARLING_EMU_ARM64_INTERRUPTED)
			continue;
		// Dynarmic can advance its PC before reporting an instruction exception.
		// The AArch64 signal frame needs the faulting instruction's address.
		if (stop.reason == DARLING_EMU_ARM64_BREAKPOINT ||
			stop.reason == DARLING_EMU_ARM64_ILLEGAL ||
			stop.reason == DARLING_EMU_ARM64_FETCH_FAULT)
			state->pc = stop.address;
		const int signum = guest_fault_signal(&stop, &info);
		if (signum && emu_arm64_signal_get_action(signum, &action) &&
			deliver_signal(thread, state, &action, &info, thread->signals.interruption.mask))
			continue;
		if (stop.reason != DARLING_EMU_ARM64_SVC || stop.immediate != 0 ||
			(callback && stop.address == (uintptr_t)&elfcalls->callback_return))
			return stop;
#ifdef DARLING_ARM64_HOST_LIBRARIES
		if (state->x[8] - DARLING_EMU_DLSYM_SYSCALL_BASE < DARLING_EMU_DLSYM_MAX_SLOTS) {
			uintptr_t fault_address;
			const int error = emu_arm64_hostlib_dispatch(&guest_vm, state, stop.address, &fault_address,
				run_hostlib_callback);
			// The guest reads errno with get_errno, as after an elf_calls function.
			thread->elfcall_errno = errno;
			if (error == -EFAULT)
				return (struct darling_emu_arm64_exit){ DARLING_EMU_ARM64_READ_FAULT, 0, fault_address };
			if (error)
				return (struct darling_emu_arm64_exit){ DARLING_EMU_ARM64_ILLEGAL, 0, stop.address };
			continue;
		}
#endif
		if (is_masked_wait(state->x[8])) {
			const uint64_t return_mask = thread->signals.interruption.mask;
			action = (struct emu_arm64_sigaction){0};
			const long result = masked_wait_guest(state->x, &thread->signals, &action, &info);
			if (result == EMU_ARM64_RESTART_SYSCALL)
				state->pc = stop.address;
			else
				state->x[0] = result;
			if (action.handler > 1 && !deliver_signal(thread, state, &action, &info, return_mask))
				return (struct darling_emu_arm64_exit) { DARLING_EMU_ARM64_WRITE_FAULT, 0, state->sp };
		} else if (state->x[8] == 133) { // rt_sigsuspend
			const uint64_t return_mask = thread->signals.interruption.mask;
			long error = emu_arm64_signal_suspend(&guest_vm, &thread->signals,
				state->x[0], state->x[1], &action, &info);
			state->x[0] = error ? error : -EINTR;
			if (!error && !deliver_signal(thread, state, &action, &info, return_mask))
				return (struct darling_emu_arm64_exit) { DARLING_EMU_ARM64_WRITE_FAULT, 0, state->sp };
		} else if (state->x[8] == 139) { // rt_sigreturn
			uint64_t mask;
			if (!emu_arm64_signal_restore(&guest_vm, &thread->signals.stack, state, &mask) ||
				!emu_arm64_signal_set_mask(&thread->signals, mask))
				return (struct darling_emu_arm64_exit) { DARLING_EMU_ARM64_READ_FAULT, 0, state->sp };
		} else {
			const long result = linux_syscall(state);
			// Deliver the signal, and let its handler return to the svc instruction.
			if (result == EMU_ARM64_RESTART_SYSCALL || (state->x[8] == 221 && result == -EINTR))
				state->pc = stop.address;
			else
				state->x[0] = result;
		}
	}
}

#ifdef DARLING_ARM64_HOST_LIBRARIES
static bool run_hostlib_callback(const struct darling_emu_arm64_state* caller, uintptr_t entry,
	const uint64_t args[3], uint64_t* result)
{
	// A synchronous callback enters below the interrupted function's red zone.
	if (caller->sp < 128 || (caller->sp & 15) ||
		!emu_arm64_vm_access(&guest_vm, entry, sizeof(uint32_t), PROT_EXEC))
		return false;
	struct darling_emu_arm64_state state = *caller;
	memcpy(state.x, args, 3 * sizeof(*args));
	state.x[30] = (uintptr_t)&elfcalls->callback_return;
	state.sp -= 128;
	state.pc = entry;
	const struct darling_emu_arm64_exit stop = run_guest(&state, true);
	if (stop.reason != DARLING_EMU_ARM64_SVC || stop.address != (uintptr_t)&elfcalls->callback_return)
		return false;
	*result = state.x[0];
	return true;
}
#endif

void emu_arm64_adopt_thread(struct emu_arm64_thread* thread, uintptr_t sp)
{
	current_thread = thread;
	emu_arm64_signal_adopt(&thread->signals);
	thread->sp = sp;
}

static uint64_t invoke_thread_callback(uintptr_t entry, uintptr_t arg1, uintptr_t arg2)
{
	struct darling_emu_arm64_state state = {
		.x = {arg1, arg2, [30] = (uintptr_t)&elfcalls->callback_return},
		.pc = entry, .sp = current_thread->sp,
	};
	const struct darling_emu_arm64_exit stop = run_guest(&state, true);
	if (stop.reason != DARLING_EMU_ARM64_SVC || stop.address != (uintptr_t)&elfcalls->callback_return) {
		fputs("mldr: ARM64 thread bootstrap callback failed\n", stderr);
		_exit(1);
	}
	return state.x[0];
}

uint64_t emu_arm64_get_guest_signal_mask(void)
{
	return current_thread->signals.interruption.mask;
}

void emu_arm64_set_guest_signal_mask(uint64_t mask)
{
	if (!emu_arm64_signal_set_mask(&current_thread->signals, mask))
		abort();
}

void emu_arm64_thread_rpc_guard(int fd)
{
	invoke_thread_callback((uintptr_t)current_thread->callbacks.rpc_guard, (uint32_t)fd, 0);
}

void emu_arm64_thread_set_tsd(void* base, int flags)
{
	invoke_thread_callback((uintptr_t)current_thread->callbacks.thread_set_tsd_base, (uintptr_t)base, (uint32_t)flags);
}

unsigned int emu_arm64_thread_self(void)
{
	return (unsigned int)invoke_thread_callback((uintptr_t)current_thread->callbacks.thread_self_trap, 0, 0);
}

bool emu_arm64_store_thread_port(uintptr_t tsd, int port)
{
	const uint64_t value = (uint64_t)(intptr_t)port;
	const uintptr_t address = tsd + DTHREAD_TSD_SLOT_MACH_THREAD_SELF * sizeof(value);
	return emu_arm64_vm_write(&guest_vm, address, &value, sizeof(value));
}

void emu_arm64_release_guest_stack(void* base, size_t size)
{
	if (size)
		emu_arm64_vm_unmap(&guest_vm, (uintptr_t)base, size);
}

static void stop_thread(struct darling_emu_arm64_state state) __attribute__((noreturn));

static void stop_thread(struct darling_emu_arm64_state state)
{
	const struct darling_emu_arm64_exit stop = run_guest(&state, false);
	switch (stop.reason) {
	case DARLING_EMU_ARM64_SVC:
		// ARM64 Darwin BSD trap ABI: x16 is the syscall number and x0
		// holds argument one. See XNU bsd/dev/arm/systemcalls.c and
		// bsd/kern/syscalls.master for SYS_exit (1).
		if (stop.immediate == 0x80 && state.x[16] == 1)
			exit_process((int)state.x[0]);
		fprintf(stderr, "mldr: unsupported ARM64 SVC #%u, x16=%lu, x8=%lu\n",
			stop.immediate, (unsigned long)state.x[16], (unsigned long)state.x[8]);
		break;
	case DARLING_EMU_ARM64_FETCH_FAULT:
	case DARLING_EMU_ARM64_READ_FAULT:
	case DARLING_EMU_ARM64_WRITE_FAULT:
		emu_arm64_signal_fatal(SIGSEGV);
	case DARLING_EMU_ARM64_BREAKPOINT:
		emu_arm64_signal_fatal(SIGTRAP);
	case DARLING_EMU_ARM64_ILLEGAL:
		emu_arm64_signal_fatal(SIGILL);
	case DARLING_EMU_ARM64_INTERRUPTED:
		// run_guest handles interruptions before returning.
		break;
	}
	_exit(1);
}

void emu_arm64_run_thread(uintptr_t entry, uintptr_t pth, int port, uintptr_t real_entry,
	uintptr_t arg1, uintptr_t arg2, uintptr_t arg3)
{
	struct darling_emu_arm64_state state = {
		.x = {pth, (uint32_t)port, real_entry, arg1, arg2, arg3},
		.pc = entry, .sp = current_thread->sp,
	};
	stop_thread(state);
}

void emu_arm64_start_main_thread(struct load_results* lr)
{
	load_backend();
	open_translation_cache(lr);
	struct emu_arm64_thread* thread = make_thread(lr->has_dylinker);
	if (!thread) {
		perror("mldr: cannot create ARM64 thread");
		exit(1);
	}
	emu_arm64_adopt_thread(thread, lr->stack_top);
	const struct darling_emu_arm64_state state = {.pc = lr->entry_point, .sp = lr->stack_top};
	stop_thread(state);
}
