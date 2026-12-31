/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// emu_arm64_layout_seed: the programs of a prefix agree on one random number.

#include "emu_arm64_layout.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
		exit(1); \
	} \
} while (0)

static char directory[] = "/tmp/arm64_layout.XXXXXX";
static char path[64];

static void write_file(const char* data, size_t size)
{
	const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	CHECK(fd >= 0 && write(fd, data, size) == (ssize_t)size && close(fd) == 0);
}

// The file and nothing else: no temporary files stay.
static void check_only_the_file(void)
{
	DIR* dir = opendir(directory);
	CHECK(dir);
	int count = 0;
	for (struct dirent* entry; (entry = readdir(dir)); )
		count += strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..");
	closedir(dir);
	CHECK(count == 1);
}

// Many programs start at once in a new prefix.
static void test_many_at_once(void)
{
	enum { PROGRAMS = 24 };
	int start[2], results[2];
	CHECK(pipe(start) == 0 && pipe(results) == 0);
	for (int i = 0; i < PROGRAMS; ++i) {
		const pid_t child = fork();
		CHECK(child >= 0);
		if (child == 0) {
			char byte;
			uint64_t seed = 0;
			close(start[1]);
			CHECK(read(start[0], &byte, 1) == 0);
			CHECK(emu_arm64_layout_seed(directory, &seed));
			CHECK(write(results[1], &seed, sizeof(seed)) == sizeof(seed));
			_exit(0);
		}
	}
	close(start[1]);
	uint64_t first = 0;
	for (int i = 0; i < PROGRAMS; ++i) {
		int status;
		CHECK(wait(&status) > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	for (int i = 0; i < PROGRAMS; ++i) {
		uint64_t seed;
		CHECK(read(results[0], &seed, sizeof(seed)) == sizeof(seed));
		if (i == 0)
			first = seed;
		CHECK(seed == first);
	}
	check_only_the_file();
}

int main(void)
{
	CHECK(mkdtemp(directory));
	snprintf(path, sizeof(path), "%s/layout", directory);
	test_many_at_once();

	uint64_t seed = 0, again = 1;
	CHECK(emu_arm64_layout_seed(directory, &seed) && emu_arm64_layout_seed(directory, &again) && seed == again);
	// Another prefix has another number.
	CHECK(unlink(path) == 0 && emu_arm64_layout_seed(directory, &again) && seed != again);

	// A damaged file is replaced.
	write_file("", 0);
	CHECK(emu_arm64_layout_seed(directory, &seed) && emu_arm64_layout_seed(directory, &again) && seed == again);
	write_file("short", 5);
	CHECK(emu_arm64_layout_seed(directory, &seed) && emu_arm64_layout_seed(directory, &again) && seed == again);
	check_only_the_file();

	// Neither a link nor a directory in its place is followed or removed, and a missing directory is no fault.
	CHECK(unlink(path) == 0 && symlink("/etc/passwd", path) == 0 && !emu_arm64_layout_seed(directory, &seed));
	CHECK(unlink(path) == 0 && mkdir(path, 0700) == 0 && !emu_arm64_layout_seed(directory, &seed));
	CHECK(rmdir(path) == 0 && rmdir(directory) == 0 && !emu_arm64_layout_seed(directory, &seed));
	return 0;
}
