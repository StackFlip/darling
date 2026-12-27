/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef DARLING_EMU_ARM64_BACKEND_H
#define DARLING_EMU_ARM64_BACKEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DARLING_EMU_ARM64_ABI_VERSION 9

struct darling_emu_arm64;
struct darling_emu_arm64_process;

struct darling_emu_arm64_state {
	uint64_t x[31];
	uint64_t sp;
	uint64_t pc;
	uint64_t v[32][2];
	uint64_t tpidr;
	uint64_t tpidrro;
	uint32_t pstate;
	uint32_t fpcr;
	uint32_t fpsr;
};

enum darling_emu_arm64_stop {
	DARLING_EMU_ARM64_SVC,
	DARLING_EMU_ARM64_FETCH_FAULT,
	DARLING_EMU_ARM64_READ_FAULT,
	DARLING_EMU_ARM64_WRITE_FAULT,
	DARLING_EMU_ARM64_ILLEGAL,
	DARLING_EMU_ARM64_BREAKPOINT,
	DARLING_EMU_ARM64_INTERRUPTED,
};

struct darling_emu_arm64_exit {
	enum darling_emu_arm64_stop reason;
	uint32_t immediate; // SVC immediate
	uint64_t address;   // fault address or address of the trapping instruction
};

enum darling_emu_arm64_exchange {
	DARLING_EMU_ARM64_EXCHANGED,
	DARLING_EMU_ARM64_MISMATCH,
	DARLING_EMU_ARM64_EXCHANGE_FAULT,
};

// The loader supplies guest memory and enforces the requested access. In
// particular, read with execute=true must check instruction fetch permission.
struct darling_emu_arm64_memory {
	void* context;
	bool (*read)(void* context, uint64_t address, void* data, size_t size, bool execute);
	bool (*write)(void* context, uint64_t address, const void* data, size_t size);
	// On mismatch, write the value observed by the compare-exchange to expected.
	enum darling_emu_arm64_exchange (*compare_exchange)(void* context, uint64_t address,
		void* expected, const void* replacement, size_t size);
	// Optional kernel-owned word that TPIDRRO_EL0 reads. It must stay mapped
	// for the lifetime of the CPU. Without it the register comes from the state.
	const uint64_t* tpidrro;
	// Optional. Answers `svc #0` at address without leaving the translated code:
	// number is x8, and result becomes x0. It runs inside the CPU, so it must not
	// block, change mappings or run guest code. Returning false leaves the call to
	// the caller of darling_emu_arm64_run, as without this callback.
	bool (*supervisor_call)(void* context, uint64_t address, uint64_t number,
		const uint64_t arguments[2], uint64_t* result);
};

enum darling_emu_arm64_memory_mode {
	// Every data access goes through the callbacks.
	DARLING_EMU_ARM64_MEMORY_CALLBACKS,
	// Guest addresses are host addresses. Data accesses go straight to host
	// memory, whose protection must match the guest's, and an access that
	// faults is retried through the callbacks. All CPUs share translations.
	// The backend owns SIGSEGV and SIGBUS: a later handler for them must pass
	// kernel-generated signals on, and threads running a CPU must not block them.
	DARLING_EMU_ARM64_MEMORY_DIRECT,
};

uint32_t darling_emu_arm64_abi_version(void);

// Processes created from now on in the direct memory mode take translations of the
// dyld shared cache from this folder, if it has any that suit this backend and this
// computer. They also add the blocks that they translate themselves to its recording,
// if it has one. The guest must then report its mappings, see darling_emu_arm64_mapped.
void darling_emu_arm64_use_shared_cache(const char* folder);
// Translates the recorded blocks of the cache in this folder. Call it in a process
// that has no guest. Returns false after printing the reason.
bool darling_emu_arm64_translate_shared_cache(const char* folder);

// A process owns the reservation monitor and the list of CPU translation
// caches. Destroy its CPUs before destroying the process.
struct darling_emu_arm64_process* darling_emu_arm64_create_process(size_t cpu_limit,
	enum darling_emu_arm64_memory_mode mode);
void darling_emu_arm64_destroy_process(struct darling_emu_arm64_process* process);
struct darling_emu_arm64* darling_emu_arm64_create(struct darling_emu_arm64_process* process,
	const struct darling_emu_arm64_memory* memory);
void darling_emu_arm64_destroy(struct darling_emu_arm64* cpu);

// Ask the CPU to stop at a guest instruction boundary. This may be called
// from a host signal handler or another thread while the CPU remains alive.
void darling_emu_arm64_interrupt(struct darling_emu_arm64* cpu);

// The caller serializes fork and calls these from outside guest execution.
// Prepare drains running CPUs. Lock freezes CPU membership and caches once
// the caller has frozen guest memory. Finish resumes execution in each process.
void darling_emu_arm64_fork_prepare(struct darling_emu_arm64_process* process);
void darling_emu_arm64_fork_lock(struct darling_emu_arm64_process* process);
void darling_emu_arm64_fork_finish(struct darling_emu_arm64* survivor, bool child);

// Runs this virtual CPU to a supervisor call, exception, or interruption. On a supervisor
// call state.pc is the resume address. Calls on the same CPU are serialized by
// the caller. Invalidate translations after changing executable mappings.
struct darling_emu_arm64_exit darling_emu_arm64_run(struct darling_emu_arm64* cpu,
	struct darling_emu_arm64_state* state);
void darling_emu_arm64_invalidate(struct darling_emu_arm64_process* process, uint64_t address, size_t size);
// Says what an address range holds now, instead of darling_emu_arm64_invalidate: the
// file fd at offset, or something else if fd is -1. Translations of the shared cache
// stay valid while the guest maps the cache where they expect it.
void darling_emu_arm64_mapped(struct darling_emu_arm64_process* process, uint64_t address, size_t size,
	int prot, int fd, int64_t offset);

#ifdef __cplusplus
}
#endif

#endif
