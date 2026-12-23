/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// emu_arm64_forward_syscall: AArch64 Linux numbers reach the host kernel with
// the guest's pointers, and memory that is not the guest's stays out of reach.

#include "emu_arm64_syscall.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/userfaultfd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
		exit(1); \
	} \
} while (0)

static struct emu_arm64_vm vm = EMU_ARM64_VM_INITIALIZER;
static char* guest; // one read-write guest page
static char* readonly; // one read-only guest page

#define A(value) ((uint64_t)(uintptr_t)(value))
#define CALL(number, ...) emu_arm64_forward_syscall(&vm, (const uint64_t[9]){__VA_ARGS__, [8] = (number)})

static void test_paths(void)
{
	char* const dir = strcpy(guest, "/tmp/arm64-syscall-XXXXXX");
	CHECK(mkdtemp(dir));
	char* const buffer = guest + 4096;
	CHECK(CALL(49, A(dir)) == 0); // chdir
	CHECK(CALL(17, A(buffer), 4096) == (long)strlen(dir) + 1 && strcmp(buffer, dir) == 0); // getcwd
	char* const name = strcpy(guest + 64, "sub");
	CHECK(CALL(34, (uint32_t)AT_FDCWD, A(name), 0700) == 0); // mkdirat
	CHECK(CALL(34, (uint32_t)AT_FDCWD, A(name), 0700) == -EEXIST);
	char* const other = strcpy(guest + 128, "other");
	CHECK(CALL(38, (uint32_t)AT_FDCWD, A(name), (uint32_t)AT_FDCWD, A(other)) == 0); // renameat
	CHECK(CALL(35, (uint32_t)AT_FDCWD, A(name), AT_REMOVEDIR) == -ENOENT); // unlinkat
	CHECK(CALL(35, (uint32_t)AT_FDCWD, A(other), AT_REMOVEDIR) == 0);
	CHECK(CALL(43, A(dir), A(buffer)) == 0 && ((struct statfs*)buffer)->f_bsize > 0); // statfs
	CHECK(CALL(43, A(dir), A(readonly)) == -EFAULT);
	CHECK(CALL(291, (uint32_t)AT_FDCWD, A(dir), 0, STATX_TYPE, A(buffer)) == 0); // statx
	CHECK(S_ISDIR(((struct statx*)buffer)->stx_mode));
	CHECK(chdir("/") == 0 && rmdir(dir) == 0);
}

static void test_pointers_outside_the_guest(void)
{
	// This program's own memory stands for the loader's.
	static char loader[4096] = "/";
	CHECK(CALL(49, A(loader)) == -EFAULT);
	CHECK(CALL(17, A(loader), sizeof(loader)) == -EFAULT);
	CHECK(CALL(160, A(loader)) == -EFAULT);
	CHECK(CALL(179, A(loader)) == -EFAULT);
	CHECK(CALL(29, 0, TIOCGWINSZ, A(loader)) == -EFAULT);
	// A range that starts in the guest and leaves it.
	CHECK(CALL(17, A(guest + EMU_ARM64_PAGE_SIZE - 8), 4096) == -EFAULT);
	// A null pointer is the kernel's to judge.
	CHECK(CALL(49, 0) == -EFAULT);
	CHECK(CALL(228, A(loader), 4096) == -EFAULT); // mlock
}

static void test_vectors(void)
{
	int fds[2];
	CHECK(pipe(fds) == 0);
	struct iovec* iov = (struct iovec*)guest;
	iov[0] = (struct iovec){strcpy(guest + 256, "ab"), 2};
	iov[1] = (struct iovec){strcpy(guest + 260, "cd"), 2};
	CHECK(CALL(66, fds[1], A(iov), 2) == 4); // writev
	iov[0].iov_base = guest + 512;
	iov[1].iov_base = guest + 600;
	CHECK(CALL(65, fds[0], A(iov), 2) == 4); // readv
	CHECK(memcmp(guest + 512, "ab", 2) == 0 && memcmp(guest + 600, "cd", 2) == 0);
	static char loader[4];
	iov[1].iov_base = loader;
	CHECK(CALL(66, fds[1], A(iov), 2) == -EFAULT);
	CHECK(CALL(65, fds[0], A(iov), 2) == -EFAULT);
	CHECK(CALL(66, fds[1], A(iov), IOV_MAX + 1) == -EINVAL);
	int* const available = (int*)(guest + 1024);
	CHECK(CALL(29, fds[0], FIONREAD, A(available)) == 0 && *available == 0);
	close(fds[0]);
	close(fds[1]);
}

static void test_sockets(void)
{
	struct sockaddr_un* const address = (struct sockaddr_un*)guest;
	uint32_t* const length = (uint32_t*)(guest + 256);
	*address = (struct sockaddr_un){.sun_family = AF_UNIX};
	const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	CHECK(fd >= 0 && CALL(200, fd, A(address), sizeof(sa_family_t)) == 0); // bind: autobind
	*length = sizeof(*address);
	CHECK(CALL(204, fd, A(address), A(length)) == 0 && *length > sizeof(sa_family_t)); // getsockname
	*length = EMU_ARM64_PAGE_SIZE * 2; // more than the guest maps
	CHECK(CALL(204, fd, A(address), A(length)) == -EFAULT);
	int* const value = (int*)(guest + 512);
	*length = sizeof(*value);
	CHECK(CALL(209, fd, SOL_SOCKET, SO_TYPE, A(value), A(length)) == 0 && *value == SOCK_STREAM); // getsockopt
	CHECK(CALL(209, fd, SOL_SOCKET, SO_TYPE, A(readonly), A(length)) == -EFAULT);
	CHECK(CALL(201, fd, 1) == 0); // listen
	close(fd);
}

static void test_fcntl(void)
{
	const int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	CHECK(fd >= 0);
	// O_DIRECTORY is 040000 on AArch64.
	CHECK((CALL(25, fd, F_GETFL, 0) & 040000) != 0);
	CHECK(emu_arm64_swap_open_flags(O_DIRECTORY | O_CLOEXEC) == (040000 | O_CLOEXEC));
	CHECK(emu_arm64_swap_open_flags(emu_arm64_swap_open_flags(0755555)) == 0755555);
	const int file = memfd_create("lock", 0);
	struct flock* const lock = (struct flock*)guest;
	*lock = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_len = 1};
	CHECK(CALL(25, file, F_OFD_SETLK, A(lock)) == 0);
	static struct flock loader;
	CHECK(CALL(25, file, F_OFD_SETLK, A(&loader)) == -EFAULT);
	CHECK(CALL(25, file, 12345, 0) == -EINVAL);
	close(file);
	close(fd);
}

static void test_process(void)
{
	CHECK(CALL(173, 0) == getppid() && CALL(174, 0) == getuid());
	CHECK(CALL(160, A(guest)) == 0 && strcmp(((struct utsname*)guest)->machine, "aarch64") == 0);
	CHECK(CALL(167, PR_SET_NAME, A(strcpy(guest, "guest"))) == 0);
	CHECK(CALL(167, PR_GET_NAME, A(guest + 64)) == 0 && strcmp(guest + 64, "guest") == 0);
	CHECK(CALL(167, 0x7fffffff, 0) == -EINVAL);
	CHECK(CALL(100000, 0) == -ENOSYS);

	// Another process: only the local side is this guest's memory.
	strcpy(guest + 512, "from the parent");
	const pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		pause();
		_exit(0);
	}
	struct iovec* const iov = (struct iovec*)guest;
	iov[0] = (struct iovec){guest + 1024, 16};
	iov[1] = (struct iovec){guest + 512, 16};
	const long copied = CALL(270, child, A(iov), 1, A(iov + 1), 1, 0);
	kill(child, SIGKILL);
	CHECK(waitpid(child, NULL, 0) == child);
	CHECK(copied == 16 && strcmp(guest + 1024, "from the parent") == 0);
	iov[0].iov_base = readonly;
	CHECK(CALL(270, getpid(), A(iov), 1, A(iov + 1), 1, 0) == -EFAULT);
}

// Write protection of guest memory. The other uses of userfaultfd fill pages in for the program, and are not here.
static void test_userfaultfd(void)
{
	const int fd = (int)CALL(282, O_CLOEXEC | UFFD_USER_MODE_ONLY);
	if (fd == -EPERM) {
		puts("no userfaultfd here (a container's seccomp filter can refuse it): its test is skipped");
		return;
	}
	CHECK(fd >= 0);
	struct uffdio_api* const api = (struct uffdio_api*)(guest + 8192);
	*api = (struct uffdio_api){.api = UFFD_API, .features = UFFD_FEATURE_WP_UNPOPULATED};
	CHECK(CALL(29, fd, UFFDIO_API, A(api)) == 0 && (api->features & UFFD_FEATURE_WP_UNPOPULATED));

	const long page = emu_arm64_vm_map(&vm, 0, EMU_ARM64_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct uffdio_register* const range = (struct uffdio_register*)(guest + 8192);
	*range = (struct uffdio_register){.range = {page, EMU_ARM64_PAGE_SIZE}, .mode = UFFDIO_REGISTER_MODE_MISSING};
	CHECK(CALL(29, fd, UFFDIO_REGISTER, A(range)) == -EINVAL);
	range->mode = UFFDIO_REGISTER_MODE_WP;
	CHECK(CALL(29, fd, UFFDIO_REGISTER, A(range)) == 0);
	CHECK(range->ioctls == (uint64_t)1 << _UFFDIO_WRITEPROTECT); // no more than works
	static char loader[EMU_ARM64_PAGE_SIZE] __attribute__((aligned(EMU_ARM64_PAGE_SIZE)));
	range->range.start = A(loader);
	CHECK(CALL(29, fd, UFFDIO_REGISTER, A(range)) == -EFAULT);
	CHECK(CALL(29, fd, UFFDIO_REGISTER, A(loader)) == -EFAULT);

	struct uffdio_writeprotect* const protect = (struct uffdio_writeprotect*)(guest + 8192);
	*protect = (struct uffdio_writeprotect){{page, EMU_ARM64_PAGE_SIZE}, UFFDIO_WRITEPROTECT_MODE_WP};
	CHECK(CALL(29, fd, UFFDIO_WRITEPROTECT, A(protect)) == 0);
	protect->mode = 0;
	CHECK(CALL(29, fd, UFFDIO_WRITEPROTECT, A(protect)) == 0 && emu_arm64_vm_write(&vm, page, "x", 2));
	protect->mode = 8;
	CHECK(CALL(29, fd, UFFDIO_WRITEPROTECT, A(protect)) == -EINVAL);
	struct uffdio_zeropage* const zero = (struct uffdio_zeropage*)(guest + 8192);
	*zero = (struct uffdio_zeropage){{page, EMU_ARM64_PAGE_SIZE}};
	CHECK(CALL(29, fd, UFFDIO_ZEROPAGE, A(zero)) == -EINVAL);
	close(fd);
	CHECK(emu_arm64_vm_unmap(&vm, page, EMU_ARM64_PAGE_SIZE) == 0);
}

int main(void)
{
	const int access = PROT_READ | PROT_WRITE;
	const long page = emu_arm64_vm_map(&vm, 0, EMU_ARM64_PAGE_SIZE, access, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	const long protected = emu_arm64_vm_map(&vm, 0x700000000, EMU_ARM64_PAGE_SIZE, PROT_READ,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(page > 0 && protected > 0);
	guest = (char*)page;
	readonly = (char*)protected;
	CHECK(emu_arm64_vm_unmap(&vm, page + EMU_ARM64_PAGE_SIZE, EMU_ARM64_PAGE_SIZE) == 0);

	test_paths();
	test_pointers_outside_the_guest();
	test_vectors();
	test_sockets();
	test_fcntl();
	test_process();
	test_userfaultfd();
	return 0;
}
