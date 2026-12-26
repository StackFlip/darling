/*
 * This file is part of Darling.
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

// Host-side test of the apple vector mldr puts on the initial stack of a
// 64-bit arm64 process (stack.c). It checks that:
// - "ptrauth_disabled=1" is present exactly when mldr turned the PAC keys off;
// - the optional entries ("darling_rseq_cpu_offset=" and "ptrauth_disabled=1")
//   are packed, so that the absence of the first does not hide the second
//   behind the vector's terminating NULL;
// - the vector has exactly the expected entries (5 fixed ones plus each present
//   optional one), no duplicate, and a NULL right after the last; the stack is
//   pre-filled with 0xAA so that a missing string NUL or vector NULL shows.
// The native stack and Nano request are checked on all hosts.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "loader.h"

#define GEN_64BIT
#include "stack.c"

static bool g_have_rseq;
#if DARLING_EMU_GUEST_ARM64
static bool g_emulated;
#endif

void elfcalls_make(struct elf_calls* calls)
{
	memset(calls, 0, sizeof(*calls));
}

uintptr_t __darling_arm64_tsd_slot_offset(void)
{
	return 0x10;
}

bool __darling_arm64_rseq_cpu_offset(intptr_t* offset)
{
	*offset = -0x20;
	return g_have_rseq;
}

#if DARLING_EMU_GUEST_X86_64
struct elf_calls* emu_elfcalls_get_trampoline_table(const struct elf_calls* host_calls)
{
	return (struct elf_calls*) host_calls;
}
#endif

#if DARLING_EMU_GUEST_ARM64
uintptr_t emu_arm64_elfcalls(const struct elf_calls* host_calls)
{
	(void)host_calls;
	return 0x5000; // the emulated process's table
}
#endif

static int failures;

static void check(bool ok, const char* what)
{
	printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		failures++;
}

static bool vector_has(char** vector, size_t count, const char* entry)
{
	for (size_t i = 0; i < count; ++i)
	{
		if (strcmp(vector[i], entry) == 0)
			return true;
	}
	return false;
}

static bool vector_has_prefix(char** vector, size_t count, const char* prefix)
{
	for (size_t i = 0; i < count; ++i)
	{
		if (strncmp(vector[i], prefix, strlen(prefix)) == 0)
			return true;
	}
	return false;
}

// Builds the initial stack and reads the apple vector back the way dyld does:
// the entries up to the first NULL after envp.
static size_t build_signed_apple_vector(bool have_rseq, bool ptrauth_disabled, bool nano, const char* cdhash, const char* boothash, char** apple, size_t apple_max, bool* terminated)
{
	char* argv[] = { "prog", NULL };
	char* envp[] = { "A=B", NULL };
	const size_t stack_size = 1 << 20;
	void* base = mmap(NULL, stack_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct load_results lr = {0};

	if (base == MAP_FAILED)
	{
		perror("mmap");
		exit(1);
	}

	memset(base, 0xAA, stack_size);
	g_have_rseq = have_rseq;
	lr.mh = 0x100000000;
	lr.stack_top = (unsigned long) base + stack_size;
	lr.stack_map_size = stack_size;
#if DARLING_EMU_GUEST_ARM64
	lr.emulated_arm64 = g_emulated;
	lr.has_dylinker = g_emulated;
	if (g_emulated) {
		// emu_arm64_copy_arguments places both strings above the stack top before setup_stack64.
		lr.stack_top -= 16;
		lr.stack_map_size -= 16;
		argv[0] = memcpy((char*)lr.stack_top, "prog", sizeof("prog"));
		envp[0] = memcpy((char*)lr.stack_top + 8, "A=B", sizeof("A=B"));
	}
#endif
	lr.exec_spawn_flags = nano ? MLDR_EXEC_SPAWN_NANO : 0;
	lr.argc = 1;
	lr.argv = argv;
	lr.envc = 1;
	lr.envp = envp;
	lr.kernfd = 3;
	lr.ptrauth_disabled = ptrauth_disabled;
	snprintf(lr.executable_cdhash, sizeof(lr.executable_cdhash), "%s", cdhash);
	snprintf(lr.executable_boothash, sizeof(lr.executable_boothash), "%s", boothash);

	setup_stack64("/bin/prog", &lr);

	unsigned long* sp = (unsigned long*) lr.stack_top;
	check((lr.stack_top & 15) == 0, "stack pointer aligned to 16 bytes");
	check(sp[2] > lr.stack_top && sp[2] < (uintptr_t)base + stack_size && !strcmp((char*)sp[2], "prog"),
		"argument copied onto the Mach-O stack");
	check(sp[4] > lr.stack_top && sp[4] < (uintptr_t)base + stack_size && !strcmp((char*)sp[4], "A=B"),
		"environment copied onto the Mach-O stack");
	sp += 2;               // mach header, argc
	sp += lr.argc + 1;     // argv and its NULL
	sp += lr.envc + 1;     // envp and its NULL

	size_t count = 0;
	while (*sp != 0 && count < apple_max)
		apple[count++] = (char*) *sp++;
	*terminated = *sp == 0;
	return count;
}

static size_t build_apple_vector(bool have_rseq, bool ptrauth_disabled, bool nano, char** apple, size_t apple_max, bool* terminated)
{
	return build_signed_apple_vector(have_rseq, ptrauth_disabled, nano, "", "", apple, apple_max, terminated);
}

// XNU's exec_add_apple_strings() passes "executable_boothash=" and 40 hexadecimal digits for a signed executable, and
// nothing for an unsigned one.
static void test_boothash(void)
{
#define BOOTHASH "00112233445566778899aabbccddeeff01234567"
	char* apple[16];
	bool terminated;

	const size_t without = build_signed_apple_vector(true, true, true, "", "", apple, 16, &terminated);
	check(terminated && !vector_has_prefix(apple, without, "executable_boothash"), "unsigned: no boot hash");
	size_t count = build_signed_apple_vector(true, true, true, "", BOOTHASH, apple, 16, &terminated);
	check(terminated && count == without + 1, "signed: one more entry next to all optional ones, NULL after the last");
	check(vector_has(apple, count, "executable_boothash=" BOOTHASH), "signed: the boot hash");
	check(vector_has(apple, count, "MallocNanoZone=1") && vector_has_prefix(apple, count, "elf_calls="), "signed: other entries intact");
	count = build_signed_apple_vector(false, false, false, "", BOOTHASH, apple, 16, &terminated);
	check(terminated && vector_has(apple, count, "executable_boothash=" BOOTHASH), "signed: the boot hash without the optional entries");
#define CDHASH "76543210ffeeddccbbaa99887766554433221100"
	count = build_signed_apple_vector(true, true, true, CDHASH, BOOTHASH, apple, 16, &terminated);
	check(terminated && count == without + 2, "both hashes: two more entries, NULL after the last");
	check(vector_has(apple, count, "executable_cdhash=" CDHASH) && vector_has(apple, count, "executable_boothash=" BOOTHASH),
		"both hashes: their values");
}

int main(void)
{
	char* apple[16];
	size_t count;
	bool terminated;

	count = build_apple_vector(true, true, true, apple, 16, &terminated);
	check(terminated && vector_has(apple, count, "MallocNanoZone=1"), "Nano request included");
	check(vector_has_prefix(apple, count, "elf_calls="), "ELF table present alongside Nano request");
#if defined(__aarch64__)
	check(count == 8 && vector_has(apple, count, "ptrauth_disabled=1"), "all optional entries fit together");
	count = build_apple_vector(true, true, false, apple, 16, &terminated);
	check(count == 7 && terminated, "keys off, rseq present: 7 entries, NULL after the last");
	check(vector_has(apple, count, "ptrauth_disabled=1"), "keys off, rseq present: ptrauth_disabled=1 present");
	check(vector_has_prefix(apple, count, "darling_rseq_cpu_offset="), "keys off, rseq present: rseq offset present");
	check(vector_has_prefix(apple, count, "executable_path="), "keys off, rseq present: executable_path present");

	count = build_apple_vector(false, true, false, apple, 16, &terminated);
	check(count == 6 && terminated, "keys off, no rseq: 6 entries, NULL after the last");
	check(vector_has(apple, count, "ptrauth_disabled=1"), "keys off, no rseq: ptrauth_disabled=1 still present");
	check(!vector_has_prefix(apple, count, "darling_rseq_cpu_offset="), "keys off, no rseq: no rseq offset");
	check(vector_has_prefix(apple, count, "elf_calls_size="), "keys off, no rseq: fixed entries intact");

	count = build_apple_vector(true, false, false, apple, 16, &terminated);
	check(count == 6 && terminated, "keys on, rseq present: 6 entries, NULL after the last");
	check(!vector_has_prefix(apple, count, "ptrauth_disabled"), "keys on, rseq present: no ptrauth_disabled");
	check(vector_has_prefix(apple, count, "darling_rseq_cpu_offset="), "keys on, rseq present: rseq offset present");

	count = build_apple_vector(false, false, false, apple, 16, &terminated);
	check(count == 5 && terminated, "keys on, no rseq: 5 entries, NULL after the last");
	check(!vector_has_prefix(apple, count, "ptrauth_disabled"), "keys on, no rseq: no ptrauth_disabled");

#else
	check(count == 4, "three fixed entries plus Nano");
	count = build_apple_vector(false, false, false, apple, 16, &terminated);
	check(count == 3 && terminated && !vector_has(apple, count, "MallocNanoZone=1"), "no Nano without request");
#endif
	test_boothash();
#if DARLING_EMU_GUEST_ARM64
	// Emulated threads have a TSD slot. The CPU number varies and is read via getcpu.
	g_emulated = true;
	count = build_apple_vector(false, false, true, apple, 16, &terminated);
	char expected[64];
	check(count == 6 && terminated, "emulated arm64: 6 entries, NULL after the last");
	snprintf(expected, sizeof(expected), "darling_tsd_slot_offset=%lx", EMU_ARM64_TSD_SLOT_OFFSET);
	check(vector_has(apple, count, expected), "emulated arm64: TSD slot offset present");
	check(!vector_has_prefix(apple, count, "darling_rseq_cpu_offset="), "emulated arm64: no fixed CPU number");
	check(vector_has_prefix(apple, count, "elf_calls_size="), "emulated arm64: elf_calls_size present");
	check(vector_has(apple, count, "elf_calls=5000"), "emulated arm64: the emulated elf_calls table");
	check(vector_has(apple, count, "MallocNanoZone=1"), "emulated arm64: Nano request");
#endif
	return failures ? 1 : 0;
}
