/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "emu_arm64_layout.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <unistd.h>

enum { ATTEMPTS = 3 };

// Under a temporary name first, so that no program sees half a file. When two programs do this at once, the first name
// stays, and both read that file.
static bool store_seed(const char* directory, const char* path)
{
	uint64_t seed;
	char temporary[PATH_MAX];
	const int length = snprintf(temporary, sizeof(temporary), "%s/.layout.XXXXXX", directory);
	if (length <= 0 || (size_t)length >= sizeof(temporary) || getrandom(&seed, sizeof(seed), 0) != (ssize_t)sizeof(seed))
		return false;
	const int fd = mkostemp(temporary, O_CLOEXEC);
	if (fd < 0)
		return false;
	const bool written = write(fd, &seed, sizeof(seed)) == (ssize_t)sizeof(seed);
	const bool stored = close(fd) == 0 && written && (link(temporary, path) == 0 || errno == EEXIST);
	unlink(temporary);
	return stored;
}

bool emu_arm64_layout_seed(const char* directory, uint64_t* seed)
{
	char path[PATH_MAX];
	const int length = snprintf(path, sizeof(path), "%s/layout", directory);
	if (length <= 0 || (size_t)length >= sizeof(path))
		return false;
	for (int attempt = 0; attempt < ATTEMPTS; ++attempt) {
		const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
		if (fd >= 0) {
			const ssize_t size = read(fd, seed, sizeof(*seed));
			close(fd);
			if (size == (ssize_t)sizeof(*seed))
				return true;
			// A damaged file: the computer went off before its contents were on the disk.
			if (size < 0 || unlink(path) != 0)
				return false;
		} else if (errno != ENOENT) {
			return false;
		}
		if (!store_seed(directory, path))
			return false;
	}
	return false;
}
