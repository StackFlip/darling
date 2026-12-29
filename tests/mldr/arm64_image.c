/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// emu_arm64_describe_image: which mapped files translations are saved for, and under which identity.

#include "emu_arm64_image.h"

#include <mach-o/loader.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
		exit(1); \
	} \
} while (0)

enum { PAGE = 16384 };
static const uint8_t id[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

static int file_with(const void* data, size_t size, off_t offset)
{
	const int fd = memfd_create("image", MFD_CLOEXEC);
	CHECK(fd >= 0 && ftruncate(fd, 2 * PAGE) == 0 && pwrite(fd, data, size, offset) == (ssize_t)size);
	return fd;
}

static bool describe(int fd, off_t offset, struct darling_emu_arm64_image* image)
{
	const bool found = emu_arm64_describe_image(0x180000000, PAGE, fd, offset, image);
	if (found) {
		struct stat st;
		CHECK(fstat(fd, &st) == 0);
		CHECK(image->address == 0x180000000 && image->size == PAGE && image->file_offset == (uint64_t)offset);
		CHECK(image->inode == st.st_ino && image->file_size == 2 * PAGE && image->mtime_sec == st.st_mtim.tv_sec);
		CHECK(!memcmp(image->uuid, id, sizeof(id)) && image->cputype == CPU_TYPE_ARM64);
	}
	close(fd);
	return found;
}

static void test_shared_cache(void)
{
	struct darling_emu_arm64_image image;
	char header[0x200] = "dyld_v1   arm64";
	memcpy(header + 0x58, id, sizeof(id));
	CHECK(describe(file_with(header, sizeof(header), 0), 0, &image));
	// Data of the cache, and a cache for other processors
	CHECK(!describe(file_with(header, sizeof(header), 0), PAGE, &image));
	strcpy(header, "dyld_v1  x86_64");
	CHECK(!describe(file_with(header, sizeof(header), 0), 0, &image));
	strcpy(header, "dyld_v1  arm64e");
	CHECK(!describe(file_with(header, sizeof(header), 0), 0, &image));
	strcpy(header, "dyld_v1   arm64");
	memset(header + 0x58, 0, sizeof(id));
	CHECK(!describe(file_with(header, sizeof(header), 0), 0, &image));
	// The file ends inside the header.
	const int fd = memfd_create("short", MFD_CLOEXEC);
	CHECK(fd >= 0 && write(fd, "dyld_v1   arm64", 16) == 16);
	CHECK(!describe(fd, 0, &image));
}

static void test_mach_o(void)
{
	struct darling_emu_arm64_image image;
	struct {
		struct mach_header_64 header;
		struct uuid_command uuid;
	} file = {
		.header = {.magic = MH_MAGIC_64, .cputype = CPU_TYPE_ARM64, .cpusubtype = 7, .ncmds = 1,
			.sizeofcmds = sizeof(struct uuid_command)},
		.uuid = {.cmd = LC_UUID, .cmdsize = sizeof(struct uuid_command)},
	};
	memcpy(file.uuid.uuid, id, sizeof(id));
	CHECK(describe(file_with(&file, sizeof(file), PAGE), PAGE, &image) && image.cpusubtype == 7);
	CHECK(!describe(file_with(&file, sizeof(file), PAGE), 0, &image));
	file.uuid.cmdsize = sizeof(struct uuid_command) + 8;
	CHECK(!describe(file_with(&file, sizeof(file), 0), 0, &image));
	file.uuid.cmdsize = sizeof(struct uuid_command);
	file.header.cputype = CPU_TYPE_X86_64;
	CHECK(!describe(file_with(&file, sizeof(file), 0), 0, &image));
	file.header.cputype = CPU_TYPE_ARM64;
	file.header.ncmds = 0;
	CHECK(!describe(file_with(&file, sizeof(file), 0), 0, &image));
}

int main(void)
{
	test_shared_cache();
	test_mach_o();
	return 0;
}
