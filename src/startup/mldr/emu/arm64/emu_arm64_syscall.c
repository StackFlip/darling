/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Linux AArch64 syscalls that need no translation beyond their number: see
// include/uapi/asm-generic/unistd.h for the numbers and the manual pages for
// the argument sizes. Calls whose structures differ from the x86-64 ones, or
// that involve the guest's signal mask or mappings, are in emu_arm64.c.

#include "emu_arm64_syscall.h"
#include "emu_arm64_host_syscall.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/userfaultfd.h>
#include <poll.h>
#include <stdbool.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <unistd.h>

enum arg_kind {
	ARG_VALUE,
	ARG_STRING, // the kernel reads up to the terminator
	ARG_IN, // size bytes, or size * x[count] bytes
	ARG_OUT,
	ARG_INOUT,
	ARG_OUT_LENGTH, // x[count] points at the socklen_t size of this buffer
	ARG_IOV_IN, // x[count] iovecs whose buffers the kernel reads
	ARG_IOV_OUT,
	ARG_MAPPED, // x[count] bytes of guest mappings, whatever their protection
	ARG_FD_SET, // x[count] bits, rounded up to longs
	ARG_PAGES, // a byte for each host page of x[count] bytes
};

enum { NO_COUNT = 0xf };

struct arg {
	uint8_t kind;
	uint8_t count;
	uint16_t size;
};

struct forwarded_syscall {
	uint16_t guest;
	int16_t host;
	struct arg args[6];
};

#define V {ARG_VALUE, NO_COUNT, 0}
#define STR {ARG_STRING, NO_COUNT, 0}
#define IN(bytes) {ARG_IN, NO_COUNT, bytes}
#define OUT(bytes) {ARG_OUT, NO_COUNT, bytes}
#define INOUT(bytes) {ARG_INOUT, NO_COUNT, bytes}
#define IN_ARRAY(index, bytes) {ARG_IN, index, bytes}
#define OUT_ARRAY(index, bytes) {ARG_OUT, index, bytes}
#define INOUT_ARRAY(index, bytes) {ARG_INOUT, index, bytes}
#define OUT_LENGTH(index) {ARG_OUT_LENGTH, index, 0}
#define IOV_IN(index) {ARG_IOV_IN, index, 0}
#define IOV_OUT(index) {ARG_IOV_OUT, index, 0}
#define MAPPED(index) {ARG_MAPPED, index, 0}
#define FD_SET_OF(index) {ARG_FD_SET, index, 0}
#define PAGES(index) {ARG_PAGES, index, 0}

enum {
	SIZE_TIMESPEC = 16, SIZE_ITIMERSPEC = 32, SIZE_SIGINFO = 128, SIZE_RUSAGE = 144, SIZE_STATFS = 120,
	SIZE_STATX = 256, SIZE_SYSINFO = 112, SIZE_RLIMIT = 16, SIZE_SIGSET = 8, SIZE_POLLFD = 8,
};

// Sorted by guest number.
static const struct forwarded_syscall forwarded[] = {
	{5, SYS_setxattr, {STR, STR, IN_ARRAY(3, 1), V, V}},
	{6, SYS_lsetxattr, {STR, STR, IN_ARRAY(3, 1), V, V}},
	{7, SYS_fsetxattr, {V, STR, IN_ARRAY(3, 1), V, V}},
	{11, SYS_listxattr, {STR, OUT_ARRAY(2, 1), V}},
	{12, SYS_llistxattr, {STR, OUT_ARRAY(2, 1), V}},
	{13, SYS_flistxattr, {V, OUT_ARRAY(2, 1), V}},
	{14, SYS_removexattr, {STR, STR}},
	{15, SYS_lremovexattr, {STR, STR}},
	{16, SYS_fremovexattr, {V, STR}},
	{17, SYS_getcwd, {OUT_ARRAY(1, 1), V}},
	{26, SYS_inotify_init1, {V}},
	{27, SYS_inotify_add_watch, {V, STR, V}},
	{28, SYS_inotify_rm_watch, {V, V}},
	{30, SYS_ioprio_set, {V, V, V}},
	{31, SYS_ioprio_get, {V, V}},
	{32, SYS_flock, {V, V}},
	{33, SYS_mknodat, {V, STR, V, V}},
	{34, SYS_mkdirat, {V, STR, V}},
	{35, SYS_unlinkat, {V, STR, V}},
	{36, SYS_symlinkat, {STR, V, STR}},
	{37, SYS_linkat, {V, STR, V, STR, V}},
	{38, SYS_renameat, {V, STR, V, STR}},
	{39, SYS_umount2, {STR, V}},
	{43, SYS_statfs, {STR, OUT(SIZE_STATFS)}},
	{44, SYS_fstatfs, {V, OUT(SIZE_STATFS)}},
	{45, SYS_truncate, {STR, V}},
	{46, SYS_ftruncate, {V, V}},
	{47, SYS_fallocate, {V, V, V, V}},
	{49, SYS_chdir, {STR}},
	{50, SYS_fchdir, {V}},
	{51, SYS_chroot, {STR}},
	{52, SYS_fchmod, {V, V}},
	{53, SYS_fchmodat, {V, STR, V}},
	{54, SYS_fchownat, {V, STR, V, V, V}},
	{55, SYS_fchown, {V, V, V}},
	{65, SYS_readv, {V, IOV_OUT(2), V}},
	{66, SYS_writev, {V, IOV_IN(2), V}},
	{68, SYS_pwrite64, {V, IN_ARRAY(2, 1), V, V}},
	{69, SYS_preadv, {V, IOV_OUT(2), V, V, V}},
	{70, SYS_pwritev, {V, IOV_IN(2), V, V, V}},
	{71, SYS_sendfile, {V, V, INOUT(8), V}},
	{74, SYS_signalfd4, {V, IN(SIZE_SIGSET), V, V}},
	{81, SYS_sync, {V}},
	{82, SYS_fsync, {V}},
	{83, SYS_fdatasync, {V}},
	{84, SYS_sync_file_range, {V, V, V, V}},
	{85, SYS_timerfd_create, {V, V}},
	{86, SYS_timerfd_settime, {V, V, IN(SIZE_ITIMERSPEC), OUT(SIZE_ITIMERSPEC)}},
	{87, SYS_timerfd_gettime, {V, OUT(SIZE_ITIMERSPEC)}},
	{88, SYS_utimensat, {V, STR, IN(2 * SIZE_TIMESPEC), V}},
	{90, SYS_capget, {INOUT(8), OUT(24)}},
	{91, SYS_capset, {IN(8), IN(24)}},
	{95, SYS_waitid, {V, V, OUT(SIZE_SIGINFO), V, OUT(SIZE_RUSAGE)}},
	{101, SYS_nanosleep, {IN(SIZE_TIMESPEC), OUT(SIZE_TIMESPEC)}},
	{114, SYS_clock_getres, {V, OUT(SIZE_TIMESPEC)}},
	{115, SYS_clock_nanosleep, {V, V, IN(SIZE_TIMESPEC), OUT(SIZE_TIMESPEC)}},
	{118, SYS_sched_setparam, {V, IN(4)}},
	{119, SYS_sched_setscheduler, {V, V, IN(4)}},
	{120, SYS_sched_getscheduler, {V}},
	{121, SYS_sched_getparam, {V, OUT(4)}},
	{122, SYS_sched_setaffinity, {V, V, IN_ARRAY(1, 1)}},
	{123, SYS_sched_getaffinity, {V, V, OUT_ARRAY(1, 1)}},
	{124, SYS_sched_yield, {V}},
	{125, SYS_sched_get_priority_max, {V}},
	{126, SYS_sched_get_priority_min, {V}},
	{127, SYS_sched_rr_get_interval, {V, OUT(SIZE_TIMESPEC)}},
	{130, SYS_tkill, {V, V}},
	{137, SYS_rt_sigtimedwait, {IN(SIZE_SIGSET), OUT(SIZE_SIGINFO), IN(SIZE_TIMESPEC), V}},
	{138, SYS_rt_sigqueueinfo, {V, V, IN(SIZE_SIGINFO)}},
	{140, SYS_setpriority, {V, V, V}},
	{141, SYS_getpriority, {V, V}},
	{143, SYS_setregid, {V, V}},
	{144, SYS_setgid, {V}},
	{145, SYS_setreuid, {V, V}},
	{146, SYS_setuid, {V}},
	{147, SYS_setresuid, {V, V, V}},
	{148, SYS_getresuid, {OUT(4), OUT(4), OUT(4)}},
	{149, SYS_setresgid, {V, V, V}},
	{150, SYS_getresgid, {OUT(4), OUT(4), OUT(4)}},
	{151, SYS_setfsuid, {V}},
	{152, SYS_setfsgid, {V}},
	{153, SYS_times, {OUT(32)}},
	{158, SYS_getgroups, {V, OUT_ARRAY(0, 4)}},
	{159, SYS_setgroups, {V, IN_ARRAY(0, 4)}},
	{161, SYS_sethostname, {IN_ARRAY(1, 1), V}},
	{162, SYS_setdomainname, {IN_ARRAY(1, 1), V}},
	{163, SYS_getrlimit, {V, OUT(SIZE_RLIMIT)}},
	{164, SYS_setrlimit, {V, IN(SIZE_RLIMIT)}},
	{165, SYS_getrusage, {V, OUT(SIZE_RUSAGE)}},
	{166, SYS_umask, {V}},
	{173, SYS_getppid, {V}},
	{174, SYS_getuid, {V}},
	{175, SYS_geteuid, {V}},
	{176, SYS_getgid, {V}},
	{177, SYS_getegid, {V}},
	{179, SYS_sysinfo, {OUT(SIZE_SYSINFO)}},
	{190, SYS_semget, {V, V, V}},
	{193, SYS_semop, {V, IN_ARRAY(2, 6), V}},
	{200, SYS_bind, {V, IN_ARRAY(2, 1), V}},
	{201, SYS_listen, {V, V}},
	{202, SYS_accept, {V, OUT_LENGTH(2), INOUT(4)}},
	{204, SYS_getsockname, {V, OUT_LENGTH(2), INOUT(4)}},
	{205, SYS_getpeername, {V, OUT_LENGTH(2), INOUT(4)}},
	{208, SYS_setsockopt, {V, V, V, IN_ARRAY(4, 1), V}},
	{209, SYS_getsockopt, {V, V, V, OUT_LENGTH(4), INOUT(4)}},
	{210, SYS_shutdown, {V, V}},
	{213, SYS_readahead, {V, V, V}},
	{223, SYS_fadvise64, {V, V, V, V}},
	{227, SYS_msync, {MAPPED(1), V, V}},
	{228, SYS_mlock, {MAPPED(1), V}},
	{229, SYS_munlock, {MAPPED(1), V}},
	{232, SYS_mincore, {MAPPED(1), V, PAGES(1)}},
	{240, SYS_rt_tgsigqueueinfo, {V, V, V, IN(SIZE_SIGINFO)}},
	{242, SYS_accept4, {V, OUT_LENGTH(2), INOUT(4), V}},
	{267, SYS_syncfs, {V}},
	{276, SYS_renameat2, {V, STR, V, STR, V}},
	{282, SYS_userfaultfd, {V}},
	{284, SYS_mlock2, {MAPPED(1), V, V}},
	{285, SYS_copy_file_range, {V, INOUT(8), V, INOUT(8), V, V}},
	{291, SYS_statx, {V, STR, V, V, OUT(SIZE_STATX)}},
	{424, SYS_pidfd_send_signal, {V, V, IN(SIZE_SIGINFO), V}},
	{434, SYS_pidfd_open, {V, V}},
	{438, SYS_pidfd_getfd, {V, V, V}},
	{439, SYS_faccessat2, {V, STR, V, V}},
};

uint64_t emu_arm64_swap_open_flags(uint64_t flags)
{
	// AArch64 and x86 swap O_DIRECTORY with O_DIRECT, and O_NOFOLLOW with O_LARGEFILE.
	uint64_t translated = flags & ~UINT64_C(0740000);
	if (flags & 0040000) translated |= 0200000;
	if (flags & 0100000) translated |= 0400000;
	if (flags & 0200000) translated |= 0040000;
	if (flags & 0400000) translated |= 0100000;
	return translated;
}

static long result_of(long result)
{
	return result == -1 ? -errno : result;
}

// The array counts are ints or size_ts. A size that cannot be guest memory fails.
static bool array_size(uint64_t count, size_t element, size_t* size)
{
	return !__builtin_mul_overflow(count, element, size);
}

static bool iov_ok(struct emu_arm64_vm* vm, uint64_t address, uint64_t count, int prot)
{
	if (count > IOV_MAX)
		return true; // the kernel reports EINVAL before it reads the array
	struct iovec iov[count ? count : 1];
	if (!emu_arm64_vm_read(vm, address, iov, count * sizeof(*iov), false))
		return false;
	for (size_t i = 0; i < count; ++i) {
		if (iov[i].iov_len && !emu_arm64_vm_access(vm, (uintptr_t)iov[i].iov_base, iov[i].iov_len, prot))
			return false;
	}
	return true;
}

static bool sockaddr_ok(struct emu_arm64_vm* vm, uint64_t address, uint64_t length_address)
{
	uint32_t length;
	if (!emu_arm64_vm_read(vm, length_address, &length, sizeof(length), false))
		return false;
	// The kernel rejects a negative length itself.
	return (int32_t)length <= 0 || emu_arm64_vm_access(vm, address, length, PROT_WRITE);
}

static bool argument_ok(struct emu_arm64_vm* vm, const uint64_t* x, unsigned int index, struct arg arg)
{
	const uint64_t address = x[index];
	const uint64_t count = arg.count == NO_COUNT ? 1 : x[arg.count];
	size_t size;
	if (arg.kind == ARG_MAPPED)
		return emu_arm64_vm_access(vm, address & ~(uint64_t)(EMU_ARM64_PAGE_SIZE - 1), count, PROT_NONE);
	// A null pointer means "not given", or EFAULT from the kernel.
	if (arg.kind == ARG_VALUE || !address)
		return true;
	switch ((enum arg_kind)arg.kind) {
	case ARG_STRING:
		return emu_arm64_vm_access(vm, address, 1, PROT_READ);
	case ARG_IN:
		return array_size(count, arg.size, &size) && emu_arm64_vm_access(vm, address, size, PROT_READ);
	case ARG_OUT:
		return array_size(count, arg.size, &size) && emu_arm64_vm_access(vm, address, size, PROT_WRITE);
	case ARG_INOUT:
		return array_size(count, arg.size, &size) &&
			emu_arm64_vm_access(vm, address, size, PROT_READ | PROT_WRITE);
	case ARG_OUT_LENGTH:
		return sockaddr_ok(vm, address, count);
	case ARG_IOV_IN:
		return iov_ok(vm, address, count, PROT_READ);
	case ARG_IOV_OUT:
		return iov_ok(vm, address, count, PROT_WRITE);
	case ARG_FD_SET:
		return count > INT_MAX ||
			emu_arm64_vm_access(vm, address, (count + 63) / 64 * 8, PROT_READ | PROT_WRITE);
	case ARG_PAGES:
		return emu_arm64_vm_access(vm, address, count / (size_t)sysconf(_SC_PAGESIZE) + 1, PROT_WRITE);
	case ARG_VALUE:
	case ARG_MAPPED:
		break;
	}
	return true;
}

static long guest_uname(struct emu_arm64_vm* vm, uint64_t address)
{
	struct utsname name;
	if (uname(&name) < 0)
		return -errno;
	// The guest runs on an AArch64 kernel as far as it can tell.
	strcpy(name.machine, "aarch64");
	return emu_arm64_vm_write(vm, address, &name, sizeof(name)) ? 0 : -EFAULT;
}

static long guest_prctl(struct emu_arm64_vm* vm, const uint64_t* x)
{
	switch ((int)x[0]) {
	case PR_SET_NAME:
		if (!emu_arm64_vm_access(vm, x[1], 1, PROT_READ))
			return -EFAULT;
		break;
	case PR_GET_NAME:
		if (!emu_arm64_vm_access(vm, x[1], 16, PROT_WRITE))
			return -EFAULT;
		break;
	case PR_GET_PDEATHSIG:
	case PR_GET_CHILD_SUBREAPER:
		if (!emu_arm64_vm_access(vm, x[1], sizeof(int), PROT_WRITE))
			return -EFAULT;
		break;
	case PR_SET_PDEATHSIG:
	case PR_SET_CHILD_SUBREAPER:
	case PR_GET_DUMPABLE:
	case PR_SET_DUMPABLE:
	case PR_SET_PTRACER:
	case PR_GET_NO_NEW_PRIVS:
	case PR_SET_NO_NEW_PRIVS:
	case PR_GET_TIMERSLACK:
	case PR_SET_TIMERSLACK:
		break;
	default:
		return -EINVAL;
	}
	return result_of(syscall(SYS_prctl, x[0], x[1], x[2], x[3], x[4]));
}

static long guest_fcntl(struct emu_arm64_vm* vm, const uint64_t* x)
{
	const int fd = (int)x[0], command = (int)x[1];
	switch (command) {
	case F_GETFL: {
		const long flags = result_of(syscall(SYS_fcntl, fd, F_GETFL));
		return flags < 0 ? flags : (long)emu_arm64_swap_open_flags((unsigned long)flags);
	}
	case F_SETFL:
		return result_of(syscall(SYS_fcntl, fd, F_SETFL, emu_arm64_swap_open_flags((unsigned int)x[2])));
	case F_GETLK:
	case F_OFD_GETLK:
		if (!emu_arm64_vm_access(vm, x[2], sizeof(struct flock), PROT_READ | PROT_WRITE))
			return -EFAULT;
		break;
	case F_SETLK:
	case F_SETLKW:
	case F_OFD_SETLK:
	case F_OFD_SETLKW:
		if (!emu_arm64_vm_access(vm, x[2], sizeof(struct flock), PROT_READ))
			return -EFAULT;
		break;
	case F_GETOWN_EX:
	case F_SETOWN_EX:
		if (!emu_arm64_vm_access(vm, x[2], sizeof(struct f_owner_ex), PROT_READ | PROT_WRITE))
			return -EFAULT;
		break;
	case F_DUPFD:
	case F_DUPFD_CLOEXEC:
	case F_GETFD:
	case F_SETFD:
	case F_GETOWN:
	case F_SETOWN:
	case F_GETSIG:
	case F_SETSIG:
	case F_GETLEASE:
	case F_SETLEASE:
	case F_NOTIFY:
	case F_GETPIPE_SZ:
	case F_SETPIPE_SZ:
	case F_ADD_SEALS:
	case F_GET_SEALS:
		break;
	default:
		return -EINVAL;
	}
	return emu_arm64_host_syscall(SYS_fcntl, fd, command, x[2], 0, 0, 0);
}

// Write protection of guest memory, which the address space has to know of. The other uses of a userfaultfd make the program
// fill pages in for its threads; those requests are refused, and not announced.
static long guest_userfault_ioctl(struct emu_arm64_vm* vm, int fd, uint32_t request, uintptr_t address)
{
	const uint64_t features = UFFD_FEATURE_PAGEFAULT_FLAG_WP | UFFD_FEATURE_WP_HUGETLBFS_SHMEM | UFFD_FEATURE_WP_UNPOPULATED;
	union {
		struct uffdio_api api;
		struct uffdio_register range;
		struct uffdio_writeprotect protect;
	} data;
	if (request != UFFDIO_API && request != UFFDIO_REGISTER && request != UFFDIO_WRITEPROTECT)
		return -EINVAL;
	if (!emu_arm64_vm_read(vm, address, &data, _IOC_SIZE(request), false))
		return -EFAULT;
	long result = -EINVAL;
	if (request == UFFDIO_WRITEPROTECT) {
		if (data.protect.mode & ~UFFDIO_WRITEPROTECT_MODE_WP)
			return -EINVAL;
		return emu_arm64_vm_write_protect(vm, fd, data.protect.range.start, data.protect.range.len, data.protect.mode);
	} else if (request == UFFDIO_REGISTER) {
		if (data.range.mode == UFFDIO_REGISTER_MODE_WP)
			result = emu_arm64_vm_userfault_register(vm, fd, data.range.range.start, data.range.range.len);
		data.range.ioctls = (uint64_t)1 << _UFFDIO_WRITEPROTECT;
	} else if (!(data.api.features & ~features)) {
		result = emu_arm64_host_syscall(SYS_ioctl, fd, request, (long)&data.api, 0, 0, 0);
		data.api.features &= features;
		data.api.ioctls = (uint64_t)1 << _UFFDIO_API | (uint64_t)1 << _UFFDIO_REGISTER;
	}
	if (!result && !emu_arm64_vm_write(vm, address, &data, _IOC_SIZE(request)))
		return -EFAULT;
	return result;
}

static long guest_ioctl(struct emu_arm64_vm* vm, const uint64_t* x)
{
	// Both ABIs use the asm-generic ioctl encoding and structures. Drivers
	// define what the argument is: a small integer, or an address. Numbers with
	// an encoded size say how much the kernel copies.
	enum { SMALLEST_ADDRESS = 65536 };
	const uint32_t request = (uint32_t)x[1];
	if (_IOC_TYPE(request) == UFFDIO)
		return guest_userfault_ioctl(vm, (int)x[0], request, x[2]);
	size_t size = 1;
	int prot = PROT_READ;
	if (_IOC_DIR(request) != _IOC_NONE) {
		size = _IOC_SIZE(request) ? _IOC_SIZE(request) : 1;
		prot = (_IOC_DIR(request) & _IOC_READ ? PROT_WRITE : 0) | (_IOC_DIR(request) & _IOC_WRITE ? PROT_READ : 0);
	}
	if (x[2] >= SMALLEST_ADDRESS && !emu_arm64_vm_access(vm, x[2], size, prot))
		return -EFAULT;
	return emu_arm64_host_syscall(SYS_ioctl, (int)x[0], request, x[2], 0, 0, 0);
}

static long guest_name_to_handle(struct emu_arm64_vm* vm, const uint64_t* x)
{
	// struct file_handle: a 32-bit capacity, a type, and the bytes themselves.
	uint32_t bytes;
	if (!emu_arm64_vm_access(vm, x[1], 1, PROT_READ) ||
		!emu_arm64_vm_read(vm, x[2], &bytes, sizeof(bytes), false) ||
		!emu_arm64_vm_access(vm, x[2], 8 + (size_t)bytes, PROT_READ | PROT_WRITE) ||
		!emu_arm64_vm_access(vm, x[3], sizeof(int), PROT_WRITE))
		return -EFAULT;
	return result_of(syscall(SYS_name_to_handle_at, (int)x[0], x[1], x[2], x[3], (int)x[4]));
}

static long guest_open_by_handle(struct emu_arm64_vm* vm, const uint64_t* x)
{
	uint32_t bytes;
	if (!emu_arm64_vm_read(vm, x[1], &bytes, sizeof(bytes), false) ||
		!emu_arm64_vm_access(vm, x[1], 8 + (size_t)bytes, PROT_READ))
		return -EFAULT;
	return result_of(syscall(SYS_open_by_handle_at, (int)x[0], x[1], emu_arm64_swap_open_flags((uint32_t)x[2])));
}

static long guest_process_vm(struct emu_arm64_vm* vm, const uint64_t* x, bool write)
{
	// The remote addresses belong to the other process, which has its own guest map.
	const bool self = (pid_t)x[0] == getpid();
	if (!iov_ok(vm, x[1], x[2], write ? PROT_READ : PROT_WRITE) ||
		(self && !iov_ok(vm, x[3], x[4], write ? PROT_WRITE : PROT_READ)) ||
		(!self && x[4] <= IOV_MAX && !emu_arm64_vm_access(vm, x[3], x[4] * sizeof(struct iovec), PROT_READ)))
		return -EFAULT;
	return result_of(syscall(write ? SYS_process_vm_writev : SYS_process_vm_readv,
		(pid_t)x[0], x[1], x[2], x[3], x[4], x[5]));
}

static long guest_futex_waitv(struct emu_arm64_vm* vm, const uint64_t* x)
{
	struct { uint64_t value, address; uint32_t flags, reserved; } words[128];
	const uint32_t count = (uint32_t)x[1];
	if (count > sizeof(words) / sizeof(*words))
		return -EINVAL;
	if (!emu_arm64_vm_read(vm, x[0], words, count * sizeof(*words), false) ||
		(x[3] && !emu_arm64_vm_access(vm, x[3], SIZE_TIMESPEC, PROT_READ)))
		return -EFAULT;
	for (uint32_t i = 0; i < count; ++i) {
		if (!emu_arm64_vm_access(vm, words[i].address, sizeof(uint32_t), PROT_READ))
			return -EFAULT;
	}
	return emu_arm64_host_syscall(SYS_futex_waitv, x[0], count, (unsigned int)x[2], x[3], (int)x[4], 0);
}

static const struct forwarded_syscall* find(uint64_t number)
{
	size_t low = 0, high = sizeof(forwarded) / sizeof(*forwarded);
	while (low < high) {
		const size_t middle = low + (high - low) / 2;
		if (forwarded[middle].guest == number)
			return &forwarded[middle];
		if (forwarded[middle].guest < number)
			low = middle + 1;
		else
			high = middle;
	}
	return NULL;
}

long emu_arm64_forward_syscall(struct emu_arm64_vm* vm, const uint64_t* x)
{
	switch (x[8]) {
	case 25:
		return guest_fcntl(vm, x);
	case 29:
		return guest_ioctl(vm, x);
	case 160:
		return guest_uname(vm, x[0]);
	case 167:
		return guest_prctl(vm, x);
	case 264:
		return guest_name_to_handle(vm, x);
	case 265:
		return guest_open_by_handle(vm, x);
	case 270:
	case 271:
		return guest_process_vm(vm, x, x[8] == 271);
	case 449:
		return guest_futex_waitv(vm, x);
	default:
		break;
	}
	const struct forwarded_syscall* call = find(x[8]);
	if (!call)
		return -ENOSYS;
	for (unsigned int i = 0; i < 6; ++i) {
		if (!argument_ok(vm, x, i, call->args[i]))
			return -EFAULT;
	}
	return emu_arm64_host_syscall(call->host, x[0], x[1], x[2], x[3], x[4], x[5]);
}
