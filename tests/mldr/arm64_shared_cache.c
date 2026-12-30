/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Records, translates and loads a small shared cache of three functions. */

#include "emu_arm64_backend.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
		exit(1); \
	} \
} while (0)

#define CACHE_ADDRESS UINT64_C(0x180000000)
enum { PAGE = 0x4000, ADD = 0, CALL = 16, LOAD = 0x400 };

static const uint32_t code[PAGE / 4] = {
	[ADD] = 0x91001c00, // add x0, x0, #7
	0xd65f03c0, // ret
	[CALL] = 0xaa1e03f3, // mov x19, x30
	0x97ffffef, // bl ADD
	0x97ffffee, // bl ADD
	0xaa1303fe, // mov x30, x19
	0xd65f03c0, // ret
	// Constants come from a pool that is saved apart from the code.
	[LOAD] = 0x4f05c6e0, // movi v0.4s, #183, msl #8
	0xd503201f, // nop
	0xf9400040, // ldr x0, [x2]
	0xd65f03c0, // ret
};

static char folder[] = "/tmp/darling-arm64-cache.XXXXXX";
static unsigned int fetches;
static uint64_t data = 42;
static uint32_t* program; // svc #0, outside the cache

static const char* in_folder(const char* name)
{
	static char path[512];
	snprintf(path, sizeof(path), "%s/%s", folder, name);
	return path;
}

static bool read_memory(void* context, uint64_t address, void* out, size_t size, bool execute)
{
	(void)context;
	if (!execute)
		return false;
	if (address >= CACHE_ADDRESS && address < CACHE_ADDRESS + PAGE)
		++fetches;
	else if (address != (uintptr_t)program)
		return false;
	memcpy(out, (const void*)(uintptr_t)address, size);
	return true;
}

static bool write_memory(void* context, uint64_t address, const void* in, size_t size)
{
	(void)context, (void)address, (void)in, (void)size;
	return false;
}

static enum darling_emu_arm64_exchange exchange(void* context, uint64_t address, void* expected,
	const void* replacement, size_t size)
{
	(void)context, (void)address, (void)expected, (void)replacement, (void)size;
	return DARLING_EMU_ARM64_EXCHANGE_FAULT;
}

static void write_cache(const char* name, const char uuid[16])
{
	struct {
		char magic[16];
		uint32_t mapping_offset, mapping_count;
		uint8_t unused[0x40];
		uint8_t uuid[16];
		struct { uint64_t address, size, offset; uint32_t max, initial; } mapping[2];
	} header = {"dyld_v1   arm64", offsetof(__typeof__(header), mapping), 2, {0}, {0}, {
		{CACHE_ADDRESS, PAGE, PAGE, PROT_READ | PROT_EXEC, PROT_READ | PROT_EXEC},
		{CACHE_ADDRESS + PAGE, PAGE, 0, PROT_READ, PROT_READ},
	}};
	memcpy(header.uuid, uuid, sizeof(header.uuid));
	const int fd = open(in_folder(name), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644);
	CHECK(fd >= 0 && pwrite(fd, &header, sizeof(header), 0) == sizeof(header));
	CHECK(pwrite(fd, code, sizeof(code), PAGE) == sizeof(code));
	CHECK(close(fd) == 0);
}

struct guest {
	struct darling_emu_arm64_process* process;
	struct darling_emu_arm64* cpu;
};

static bool translate(void)
{
	return darling_emu_arm64_shared_cache_translate(folder, DARLING_EMU_ARM64_DIRECT_MEMORY);
}

static struct guest begin(void)
{
	static const struct darling_emu_arm64_memory memory = {NULL, read_memory, write_memory, exchange, 0, NULL};
	struct guest guest;
	fetches = 0;
	guest.process = darling_emu_arm64_create_process(1, DARLING_EMU_ARM64_DIRECT_MEMORY, 0);
	CHECK(guest.process);
	CHECK(darling_emu_arm64_shared_cache_open(guest.process, folder) == (access(in_folder("recorded"), F_OK) == 0));
	guest.cpu = darling_emu_arm64_create(guest.process, &memory);
	CHECK(guest.cpu);
	return guest;
}

static void end(struct guest guest)
{
	darling_emu_arm64_destroy(guest.cpu);
	darling_emu_arm64_destroy_process(guest.process);
	munmap((void*)CACHE_ADDRESS, PAGE);
}

static void map_file(struct guest guest, const char* name, uint64_t address)
{
	const int fd = open(in_folder(name), O_RDONLY | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(mmap((void*)address, PAGE, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, PAGE) != MAP_FAILED);
	struct stat status;
	struct darling_emu_arm64_image image = {.address = address, .size = PAGE, .cputype = 0x0100000c, .file_offset = PAGE};
	CHECK(fstat(fd, &status) == 0 && pread(fd, image.uuid, sizeof(image.uuid), 0x58) == sizeof(image.uuid));
	image.inode = status.st_ino;
	image.file_size = (uint64_t)status.st_size;
	image.mtime_sec = status.st_mtim.tv_sec;
	image.mtime_nsec = status.st_mtim.tv_nsec;
	darling_emu_arm64_map_image(guest.process, &image);
	CHECK(close(fd) == 0);
}

// Maps the code as dyld does: it reserves the addresses first.
static void map_cache(struct guest guest, const char* name)
{
	CHECK(mmap((void*)CACHE_ADDRESS, PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != MAP_FAILED);
	darling_emu_arm64_invalidate(guest.process, CACHE_ADDRESS, PAGE);
	map_file(guest, name, CACHE_ADDRESS);
}

static struct darling_emu_arm64_state run(struct guest guest, unsigned int function)
{
	struct darling_emu_arm64_state state = {
		.pc = CACHE_ADDRESS + function * 4, .x = {[0] = 1, [2] = (uintptr_t)&data, [30] = (uintptr_t)program},
	};
	const struct darling_emu_arm64_exit stop = darling_emu_arm64_run(guest.cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_SVC);
	return state;
}

static void check_results(struct guest guest)
{
	CHECK(run(guest, ADD).x[0] == 8);
	CHECK(run(guest, CALL).x[0] == 15);
	const struct darling_emu_arm64_state state = run(guest, LOAD);
	CHECK(state.x[0] == 42 && state.v[0][0] == UINT64_C(0x0000b7ff0000b7ff) && state.v[0][1] == state.v[0][0]);
}

static void check_fault(struct guest guest)
{
	// The recovery code for a failing access also comes from the files.
	struct darling_emu_arm64_state state = {.pc = CACHE_ADDRESS + LOAD * 4, .x = {[0] = 5, [2] = 8}};
	const struct darling_emu_arm64_exit stop = darling_emu_arm64_run(guest.cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_READ_FAULT && stop.address == 8);
	CHECK(state.pc == CACHE_ADDRESS + LOAD * 4 + 8 && state.x[0] == 5);
}

// The memory of the translations that this process has a copy of its own of, in KiB.
static unsigned long private_translations(void)
{
	FILE* const maps = fopen("/proc/self/smaps", "r");
	CHECK(maps);
	char line[1024];
	bool translations = false;
	unsigned long total = 0, start, end_of_range, kib;
	while (fgets(line, sizeof(line), maps)) {
		if (sscanf(line, "%lx-%lx ", &start, &end_of_range) == 2)
			translations = strstr(line, "/translations.") != NULL;
		else if (translations && sscanf(line, "Anonymous: %lu", &kib) == 1)
			total += kib;
	}
	fclose(maps);
	return total;
}

static void record(void)
{
	const struct guest guest = begin();
	map_cache(guest, "dyld_sim_shared_cache_arm64");
	check_results(guest);
	check_fault(guest);
	CHECK(fetches > 0);
	end(guest);
}

static void check_loaded(void)
{
	struct guest guest = begin();
	map_cache(guest, "dyld_sim_shared_cache_arm64");
	check_results(guest);
	check_fault(guest);
	CHECK(fetches == 0);
	CHECK(private_translations() == 0); // programs share the code they run

	// iOS's dyld looks at the file at another address before it maps the cache.
	end(guest);
	guest = begin();
	void* const elsewhere = mmap(NULL, PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(elsewhere != MAP_FAILED);
	map_file(guest, "dyld_sim_shared_cache_arm64", (uintptr_t)elsewhere);
	CHECK(munmap(elsewhere, PAGE) == 0);
	map_cache(guest, "dyld_sim_shared_cache_arm64");
	check_results(guest);
	CHECK(fetches == 0);

	// A change of the code drops the translations.
	CHECK(mprotect((void*)CACHE_ADDRESS, PAGE, PROT_READ | PROT_WRITE) == 0);
	*(uint32_t*)CACHE_ADDRESS = 0x91002000; // add x0, x0, #8
	darling_emu_arm64_invalidate(guest.process, CACHE_ADDRESS, PAGE);
	CHECK(run(guest, ADD).x[0] == 9 && run(guest, CALL).x[0] == 17);
	CHECK(fetches > 0);
	end(guest);

	// The same holds for an instruction cache flush.
	guest = begin();
	map_cache(guest, "dyld_sim_shared_cache_arm64");
	check_results(guest);
	CHECK(mprotect((void*)CACHE_ADDRESS, PAGE, PROT_READ | PROT_WRITE) == 0);
	*(uint32_t*)CACHE_ADDRESS = 0x91002000;
	darling_emu_arm64_invalidate(guest.process, CACHE_ADDRESS, 4);
	CHECK(run(guest, ADD).x[0] == 9 && run(guest, CALL).x[0] == 17);
	end(guest);

	// And for a function that only other translated code has called so far, or none.
	for (int called = 0; called < 2; ++called) {
		guest = begin();
		map_cache(guest, "dyld_sim_shared_cache_arm64");
		if (called)
			CHECK(run(guest, CALL).x[0] == 15);
		CHECK(mprotect((void*)CACHE_ADDRESS, PAGE, PROT_READ | PROT_WRITE) == 0);
		*(uint32_t*)CACHE_ADDRESS = 0x91002000;
		darling_emu_arm64_invalidate(guest.process, CACHE_ADDRESS, 4);
		CHECK(run(guest, CALL).x[0] == 17 && run(guest, ADD).x[0] == 9);
		end(guest);
	}

	// Another cache at the same addresses, even with the same code.
	write_cache("other", "another cache id");
	guest = begin();
	map_cache(guest, "other");
	check_results(guest);
	CHECK(fetches > 0);
	end(guest);
}

static int count_files(const char* prefix)
{
	int count = 0;
	DIR* directory = opendir(folder);
	CHECK(directory);
	for (const struct dirent* entry; (entry = readdir(directory));)
		count += !strncmp(entry->d_name, prefix, strlen(prefix));
	closedir(directory);
	return count;
}

static const char* find_file(const char* prefix)
{
	static char path[512];
	DIR* directory = opendir(folder);
	CHECK(directory);
	for (const struct dirent* entry; (entry = readdir(directory));) {
		if (!strncmp(entry->d_name, prefix, strlen(prefix)))
			snprintf(path, sizeof(path), "%s/%s", folder, entry->d_name);
	}
	closedir(directory);
	return path;
}

int main(void)
{
	CHECK(mkdtemp(folder));
	program = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(program != MAP_FAILED);
	*program = 0xd4000001; // svc #0

	CHECK(!translate()); // no cache
	write_cache("dyld_sim_shared_cache_arm64", "shared cache id");
	CHECK(!translate()); // no recorded blocks

	// Programs record only when asked to, by an empty file.
	record();
	CHECK(access(in_folder("recorded"), F_OK) != 0);
	CHECK(close(open(in_folder("recorded"), O_CREAT | O_WRONLY | O_CLOEXEC, 0644)) == 0);
	for (int i = 0; i < 2; ++i) {
		const pid_t child = fork();
		CHECK(child >= 0);
		if (!child) {
			// Another program with the same recording must not make this one wait.
			alarm(20);
			const struct guest other = begin();
			record();
			end(other);
			_exit(0);
		}
		int status;
		CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	}
	CHECK(translate());
	CHECK(access(in_folder("recorded"), F_OK) != 0 && access(in_folder("blocks"), F_OK) == 0);
	const int files = count_files("");
	check_loaded();
	CHECK(unlink(in_folder("other")) == 0);
	CHECK(count_files("") == files); // programs only read

	// Nothing changed, so the files stay.
	struct stat before, after;
	CHECK(count_files("translations.") == 1);
	CHECK(stat(find_file("translations."), &before) == 0);
	CHECK(translate());
	CHECK(stat(find_file("translations."), &after) == 0 && after.st_ino == before.st_ino);

	// The kept list of blocks is enough to translate again.
	CHECK(unlink(find_file("translations.")) == 0);
	CHECK(translate() && count_files("") == files);
	check_loaded();

	// Without the files, or with a damaged one, a program translates for itself.
	CHECK(truncate(find_file("translations."), 5000) == 0);
	record();
	CHECK(unlink(find_file("translations.")) == 0);
	record();

	DIR* directory = opendir(folder);
	CHECK(directory);
	for (const struct dirent* entry; (entry = readdir(directory));) {
		if (entry->d_name[0] != '.')
			CHECK(unlinkat(dirfd(directory), entry->d_name, 0) == 0);
	}
	closedir(directory);
	CHECK(rmdir(folder) == 0);
	return 0;
}
