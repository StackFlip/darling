/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "emu_arm64_image.h"

#include <mach-o/loader.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// The start of a file of a dyld shared cache (dyld_cache_header). Its code is one mapping from the start of the file.
static const char shared_cache_magic[16] = "dyld_v1   arm64";
struct shared_cache_header {
	char magic[16];
	uint8_t other[72];
	uint8_t uuid[16];
};
_Static_assert(offsetof(struct shared_cache_header, uuid) == 0x58, "dyld_cache_header");

static bool fill_image(uintptr_t start, size_t size, off_t offset, const struct stat* st, const uint8_t uuid[16],
	uint32_t cputype, uint32_t cpusubtype, struct darling_emu_arm64_image* image)
{
	static const uint8_t no_uuid[16];
	if (memcmp(uuid, no_uuid, sizeof(no_uuid)) == 0)
		return false;
	// The caller hashes and compares whole objects.
	memset(image, 0, sizeof(*image));
	memcpy(image->uuid, uuid, sizeof(image->uuid));
	image->address = start;
	image->size = size;
	image->cputype = cputype;
	image->cpusubtype = cpusubtype;
	image->file_offset = (uint64_t)offset;
	image->inode = st->st_ino;
	image->file_size = (uint64_t)st->st_size;
	image->mtime_sec = st->st_mtim.tv_sec;
	image->mtime_nsec = st->st_mtim.tv_nsec;
	return true;
}

bool emu_arm64_describe_image(uintptr_t start, size_t size, int fd, off_t offset, struct darling_emu_arm64_image* image)
{
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
		return false;
	uint8_t buffer[16384];
	const ssize_t length = pread(fd, buffer, sizeof(buffer), offset);
	struct mach_header_64 header;
	if (length < (ssize_t)sizeof(header))
		return false;
	if (length >= (ssize_t)sizeof(struct shared_cache_header) && !memcmp(buffer, shared_cache_magic, sizeof(shared_cache_magic))) {
		struct shared_cache_header cache;
		memcpy(&cache, buffer, sizeof(cache));
		return fill_image(start, size, offset, &st, cache.uuid, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, image);
	}
	memcpy(&header, buffer, sizeof(header));
	if (header.magic != MH_MAGIC_64 || header.cputype != CPU_TYPE_ARM64 ||
		header.sizeofcmds > (size_t)length - sizeof(header))
		return false;
	uint8_t image_uuid[16] = {0};
	for (uint32_t i = 0, p = sizeof(header); i < header.ncmds && p + sizeof(struct load_command) <= sizeof(header) + header.sizeofcmds; i++) {
		struct load_command lc;
		memcpy(&lc, buffer + p, sizeof(lc));
		if (lc.cmdsize < sizeof(lc) || lc.cmdsize > sizeof(header) + header.sizeofcmds - p)
			return false;
		if (lc.cmd == LC_UUID && lc.cmdsize >= sizeof(struct uuid_command)) {
			struct uuid_command uuid;
			memcpy(&uuid, buffer + p, sizeof(uuid));
			memcpy(image_uuid, uuid.uuid, sizeof(image_uuid));
			break;
		}
		p += lc.cmdsize;
	}
	return fill_image(start, size, offset, &st, image_uuid, header.cputype, header.cpusubtype, image);
}
