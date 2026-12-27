/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "emu_arm64_backend.h"

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
		exit(1); \
	} \
} while (0)

enum { CODE = 0x1000, DATA = 0x2000, RENDEZVOUS = 0x3000, DATA_PAIR = 0x4000 };

struct memory {
	uint32_t code[23];
	_Atomic uint64_t data;
	uint64_t pair[2];
	pthread_barrier_t* barrier;
};

static bool read_memory(void* context, uint64_t address, void* data, size_t size, bool execute)
{
	struct memory* memory = context;
	if (address >= CODE && size <= sizeof(memory->code) &&
		address - CODE <= sizeof(memory->code) - size) {
		memcpy(data, (const char*)memory->code + (address - CODE), size);
		return true;
	}
	if (!execute && address == DATA && size == sizeof(memory->data)) {
		const uint64_t value = atomic_load(&memory->data);
		memcpy(data, &value, size);
		return true;
	}
	return false;
}

static bool write_memory(void* context, uint64_t address, const void* data, size_t size)
{
	struct memory* memory = context;
	if (address == RENDEZVOUS && memory->barrier && size == sizeof(uint64_t)) {
		pthread_barrier_wait(memory->barrier);
		return true;
	}
	if (address != DATA || size != sizeof(uint64_t))
		return false;
	uint64_t value;
	memcpy(&value, data, sizeof(value));
	atomic_store(&memory->data, value);
	return true;
}

static enum darling_emu_arm64_exchange compare_exchange(void* context, uint64_t address,
	void* expected, const void* replacement, size_t size)
{
	struct memory* memory = context;
	if (address == DATA_PAIR && size == sizeof(memory->pair)) {
		/* The pair fixture uses a single CPU. */
		if (memcmp(expected, memory->pair, size) != 0) {
			memcpy(expected, memory->pair, size);
			return DARLING_EMU_ARM64_MISMATCH;
		}
		memcpy(memory->pair, replacement, size);
		return DARLING_EMU_ARM64_EXCHANGED;
	}
	if (address != DATA || size != sizeof(memory->data))
		return DARLING_EMU_ARM64_EXCHANGE_FAULT;
	uint64_t old_value, new_value;
	memcpy(&old_value, expected, size);
	memcpy(&new_value, replacement, size);
	if (atomic_compare_exchange_strong(&memory->data, &old_value, new_value))
		return DARLING_EMU_ARM64_EXCHANGED;
	memcpy(expected, &old_value, size);
	return DARLING_EMU_ARM64_MISMATCH;
}

enum { ATOMIC_ADD = CODE + 68, ATOMIC_CAS = CODE + 76, ATOMIC_CASP = CODE + 84, ADD_ITERATIONS = 4096 };

static void* concurrent_add(void* context)
{
	struct darling_emu_arm64* cpu = context;
	for (unsigned i = 0; i < ADD_ITERATIONS; ++i) {
		struct darling_emu_arm64_state state = {.pc = ATOMIC_ADD, .x = {1, 0, DATA}};
		CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC);
	}
	return NULL;
}

static void test_lse(struct darling_emu_arm64* cpu, struct darling_emu_arm64* second, struct memory* memory)
{
	memory->data = 0;
	pthread_t worker;
	CHECK(pthread_create(&worker, NULL, concurrent_add, second) == 0);
	concurrent_add(cpu);
	CHECK(pthread_join(worker, NULL) == 0);
	CHECK(memory->data == 2 * ADD_ITERATIONS);

	struct darling_emu_arm64_state state = {.pc = ATOMIC_CAS, .x = {0, 9, DATA}};
	CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC);
	CHECK(state.x[0] == 2 * ADD_ITERATIONS && memory->data == state.x[0]);
	state.pc = ATOMIC_CAS;
	CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC);
	CHECK(state.x[0] == 2 * ADD_ITERATIONS && memory->data == 9);

	state = (struct darling_emu_arm64_state){.pc = ATOMIC_CASP, .x = {1, 2, 3, 4, DATA_PAIR}};
	CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC);
	CHECK(state.x[0] == 0 && state.x[1] == 0);
	CHECK(memory->pair[0] == 0 && memory->pair[1] == 0);
	state.pc = ATOMIC_CASP;
	CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC);
	CHECK(state.x[0] == 0 && state.x[1] == 0);
	CHECK(memory->pair[0] == 3 && memory->pair[1] == 4);

	state.pc = ATOMIC_CASP;
	state.x[4] = CODE;
	const struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_WRITE_FAULT && stop.address == CODE && state.pc == ATOMIC_CASP);
}

struct run_args {
	struct darling_emu_arm64* cpu;
	uint64_t exclusive_status;
};

static void* concurrent_exclusive(void* context)
{
	struct run_args* args = context;
	struct darling_emu_arm64_state state = {
		.pc = CODE + 44, .x = {0, 0, DATA, RENDEZVOUS},
	};
	CHECK(darling_emu_arm64_run(args->cpu, &state).reason == DARLING_EMU_ARM64_SVC);
	args->exclusive_status = state.x[4];
	return NULL;
}

static _Thread_local struct darling_emu_arm64* signal_cpu;

static void interrupt_from_signal(int signum)
{
	(void)signum;
	darling_emu_arm64_interrupt(signal_cpu);
}

static void* run_until_interrupted(void* context)
{
	struct darling_emu_arm64* cpu = context;
	signal_cpu = cpu;
	struct darling_emu_arm64_state state = {
		.pc = CODE + 60, .x = {42, 0, DATA, RENDEZVOUS, 0, CODE + 64},
	};
	const struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_INTERRUPTED);
	CHECK(stop.address == CODE + 64 && state.pc == stop.address);
	CHECK(state.x[0] == 42);
	return NULL;
}

/*
 * Direct memory: guest addresses are host addresses, and the callbacks only see
 * accesses that fault. The fixture has a code page, a data page and a page the
 * guest cannot access; the callbacks count the calls they get.
 */
struct direct {
	uint32_t* code;
	uint64_t* data;
	uint64_t* closed;
	uint64_t tpidrro;
	_Atomic unsigned int data_callbacks;
};

enum direct_entry {
	D_LOAD = 0, D_STORE = 2, D_TPIDRRO = 4, D_EXCLUSIVE_ADD = 6, D_ATOMIC_ADD = 13, D_SPIN = 18, D_LOAD_PAIR = 20,
	D_CALLS = 23, D_REPLACED = 27, D_REPLACED_SIZE = 10, D_REPLACED_COUNT = 9,
	D_END = D_REPLACED + D_REPLACED_COUNT * D_REPLACED_SIZE,
};

// Registers written before a memory access and again after it
#define REPLACED(access) \
	0xd2800020 /* mov x0, #1 */, 0x6f07e7e0 /* movi v0.2d, #-1 */, 0xd10043ff /* sub sp, sp, #16 */, \
	0xf100007f /* cmp x3, #0 */, access, 0xd2800040 /* mov x0, #2 */, 0x6f00e400 /* movi v0.2d, #0 */, \
	0x910043ff /* add sp, sp, #16 */, 0xf100047f /* cmp x3, #1 */, 0xd4000001 /* svc #0 */

static const uint32_t direct_code[D_END] = {
	[D_LOAD] = 0xf9400040, // ldr x0, [x2]
	0xd4000001, // svc #0
	[D_STORE] = 0xf9000040, // str x0, [x2]
	0xd4000001, // svc #0
	[D_TPIDRRO] = 0xd53bd061, // mrs x1, tpidrro_el0
	0xd4000001, // svc #0
	[D_EXCLUSIVE_ADD] = 0xc85ffc40, // ldaxr x0, [x2]
	0x91000400, // add x0, x0, #1
	0xc804fc40, // stlxr w4, x0, [x2]
	0x35ffffa4, // cbnz w4, D_EXCLUSIVE_ADD
	0xf1000463, // subs x3, x3, #1
	0x54ffff61, // b.ne D_EXCLUSIVE_ADD
	0xd4000001, // svc #0
	[D_ATOMIC_ADD] = 0xd2800020, // mov x0, #1
	0xf8e00041, // ldaddal x0, x1, [x2]
	0xf1000463, // subs x3, x3, #1
	0x54ffffa1, // b.ne D_ATOMIC_ADD
	0xd4000001, // svc #0
	[D_SPIN] = 0xf9000040, // str x0, [x2]: tells the host that the loop runs
	0xd61f00a0, // br x5 (x5 = this address: a loop of indirect branches only)
	[D_LOAD_PAIR] = 0xa9400c40, // ldp x0, x3, [x2]
	0x91000400, // add x0, x0, #1
	0xd4000001, // svc #0
	[D_CALLS] = 0xd4000001, // svc #0
	0xd4000001, // svc #0
	0x91000400, // add x0, x0, #1
	0xd4000021, // svc #1
	[D_REPLACED] = REPLACED(0xf9400041), // ldr x1, [x2]
	REPLACED(0xf9000041), // str x1, [x2]
	REPLACED(0xf8240041), // ldadd x4, x1, [x2]
	REPLACED(0xc85f7c41), // ldxr x1, [x2]
	REPLACED(0x00000000), // ldset x4, x1, [x2]
	REPLACED(0x00000000), // cas x4, x1, [x2]
	REPLACED(0x00000000), // casp x4, x5, x6, x7, [x2]
	REPLACED(0x00000000), // swp x4, x1, [x2]
	REPLACED(0x00000000), // ldsmaxb w4, w1, [x2]
};

static bool direct_data(const struct direct* direct, uint64_t address, size_t size)
{
	const uint64_t start = (uintptr_t)direct->data;
	return address >= start && address - start <= 64 - size;
}

static bool direct_read(void* context, uint64_t address, void* data, size_t size, bool execute)
{
	struct direct* direct = context;
	if (execute) {
		const uint64_t start = (uintptr_t)direct->code;
		if (address < start || address - start >= sizeof(direct_code))
			return false;
		memcpy(data, (const void*)(uintptr_t)address, size);
		return true;
	}
	atomic_fetch_add(&direct->data_callbacks, 1);
	if (!direct_data(direct, address, size))
		return false;
	memcpy(data, (const void*)(uintptr_t)address, size);
	return true;
}

static bool direct_write(void* context, uint64_t address, const void* data, size_t size)
{
	struct direct* direct = context;
	atomic_fetch_add(&direct->data_callbacks, 1);
	if (!direct_data(direct, address, size))
		return false;
	memcpy((void*)(uintptr_t)address, data, size);
	return true;
}

static enum darling_emu_arm64_exchange direct_exchange(void* context, uint64_t address,
	void* expected, const void* replacement, size_t size)
{
	struct direct* direct = context;
	atomic_fetch_add(&direct->data_callbacks, 1);
	if (size != sizeof(uint64_t) || !direct_data(direct, address, size))
		return DARLING_EMU_ARM64_EXCHANGE_FAULT;
	uint64_t desired;
	memcpy(&desired, replacement, sizeof(desired));
	return __atomic_compare_exchange_n((uint64_t*)(uintptr_t)address, (uint64_t*)expected, desired, false,
		__ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ? DARLING_EMU_ARM64_EXCHANGED : DARLING_EMU_ARM64_MISMATCH;
}

struct direct_run {
	struct darling_emu_arm64* cpu;
	struct darling_emu_arm64_state state;
	struct darling_emu_arm64_exit stop;
};

static void* run_direct(void* context)
{
	struct direct_run* run = context;
	run->stop = darling_emu_arm64_run(run->cpu, &run->state);
	return NULL;
}

static uint64_t direct_pc(const struct direct* direct, unsigned int entry)
{
	return (uintptr_t)(direct->code + entry);
}

static void check_direct_counter(struct direct* direct, struct darling_emu_arm64* cpus[2], enum direct_entry entry)
{
	enum { ROUNDS = 100000 };
	*direct->data = 0;
	struct direct_run runs[2];
	pthread_t threads[2];
	for (int i = 0; i < 2; ++i) {
		runs[i] = (struct direct_run){.cpu = cpus[i],
			.state = {.pc = direct_pc(direct, entry), .x = {[2] = (uintptr_t)direct->data, [3] = ROUNDS}}};
		CHECK(pthread_create(&threads[i], NULL, run_direct, &runs[i]) == 0);
	}
	for (int i = 0; i < 2; ++i) {
		CHECK(pthread_join(threads[i], NULL) == 0);
		CHECK(runs[i].stop.reason == DARLING_EMU_ARM64_SVC);
	}
	CHECK(*direct->data == 2 * ROUNDS);
}

/*
 * AArch64 kernels let user space keep a tag in the top byte of a data address: XNU sets
 * TCR_TBI0_TOPBYTE_IGNORED (osfmk/arm64/proc_reg.h), and Linux documents the same in
 * Documentation/arch/arm64/tagged-pointers.rst. Every access must reach the untagged address, also
 * after the emulator changed the translation of code that often uses such addresses.
 */
#define TAG_MASK UINT64_C(0xff00000000000000)

static void check_direct_tags(struct direct* direct, struct darling_emu_arm64* cpu)
{
	const uint64_t data = (uintptr_t)direct->data;
	for (uint64_t i = 1; i <= 200; ++i) {
		const uint64_t tagged = data | (i % 2 ? UINT64_C(0xc0) : UINT64_C(0x01)) << 56;
		struct darling_emu_arm64_state state = {.pc = direct_pc(direct, D_STORE), .x = {i, 0, tagged}};
		CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC);
		CHECK(direct->data[0] == i && state.x[2] == tagged);
		direct->data[1] = ~i;
		state = (struct darling_emu_arm64_state){.pc = direct_pc(direct, D_LOAD), .x = {[2] = tagged}};
		CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC && state.x[0] == i);
		state = (struct darling_emu_arm64_state){.pc = direct_pc(direct, D_LOAD_PAIR), .x = {[2] = tagged}};
		CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC);
		CHECK(state.x[0] == i + 1 && state.x[3] == ~i);
		state = (struct darling_emu_arm64_state){.pc = direct_pc(direct, D_EXCLUSIVE_ADD), .x = {[2] = tagged, [3] = 3}};
		CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC && direct->data[0] == i + 3);
		state = (struct darling_emu_arm64_state){.pc = direct_pc(direct, D_ATOMIC_ADD), .x = {[2] = tagged, [3] = 3}};
		CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_SVC && direct->data[0] == i + 6);
	}
}

static void check_direct_faults(struct direct* direct, struct darling_emu_arm64* cpu)
{
	const uint64_t closed = (uintptr_t)direct->closed;
	// Unmapped, protected and non-canonical addresses stop at the instruction,
	// again after the block was retranslated, and leave the registers alone.
	const uint64_t addresses[] = {closed, 8, UINT64_C(0x1234800000000000), closed + 64};
	for (size_t i = 0; i < sizeof(addresses) / sizeof(*addresses); ++i) {
		struct darling_emu_arm64_state state = {.pc = direct_pc(direct, D_LOAD), .x = {5, 6, addresses[i]}};
		struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
		// The kernel reports the address without the ignored top byte.
		const uint64_t reported = addresses[i] & ~TAG_MASK;
		CHECK(stop.reason == DARLING_EMU_ARM64_READ_FAULT && stop.address == reported);
		CHECK(state.pc == direct_pc(direct, D_LOAD) && state.x[2] == addresses[i]);
		state = (struct darling_emu_arm64_state){.pc = direct_pc(direct, D_STORE), .x = {5, 6, addresses[i]}};
		stop = darling_emu_arm64_run(cpu, &state);
		CHECK(stop.reason == DARLING_EMU_ARM64_WRITE_FAULT && stop.address == reported);
		CHECK(state.pc == direct_pc(direct, D_STORE) && state.x[0] == 5);
	}
	// A pair load whose first half faults does not run the next instruction.
	struct darling_emu_arm64_state state = {.pc = direct_pc(direct, D_LOAD_PAIR), .x = {5, 6, closed}};
	CHECK(darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_READ_FAULT);
	CHECK(state.pc == direct_pc(direct, D_LOAD_PAIR));
	CHECK(atomic_load(&direct->data_callbacks) != 0);
}

// A signal handler reads the registers of the instruction that faulted. A write that a later one in the same block
// replaces must still be there, and the later one must not.
static void check_direct_fault_registers(struct direct* direct, struct darling_emu_arm64* cpu)
{
	enum { ZERO_CARRY = 0x60000000, NEGATIVE = 0x80000000, FLAGS = 0xf0000000 };
	for (unsigned int i = 0; i < D_REPLACED_COUNT; ++i) {
		const unsigned int entry = D_REPLACED + i * D_REPLACED_SIZE;
		const struct darling_emu_arm64_state start = {.pc = direct_pc(direct, entry), .sp = 0x1000,
			.x = {9, 6, (uintptr_t)direct->closed}, .v = {{9, 9}}};
		struct darling_emu_arm64_state state = start;
		struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
		CHECK(stop.reason == DARLING_EMU_ARM64_READ_FAULT || stop.reason == DARLING_EMU_ARM64_WRITE_FAULT);
		CHECK(state.pc == direct_pc(direct, entry + 4) && state.x[0] == 1 && state.x[1] == 6);
		CHECK(state.v[0][0] == UINT64_MAX && state.v[0][1] == UINT64_MAX);
		CHECK(state.sp == 0x1000 - 16 && (state.pstate & FLAGS) == ZERO_CARRY);

		state = start;
		state.x[2] = (uintptr_t)direct->data;
		stop = darling_emu_arm64_run(cpu, &state);
		CHECK(stop.reason == DARLING_EMU_ARM64_SVC && state.x[0] == 2);
		CHECK(state.v[0][0] == 0 && state.sp == 0x1000 && (state.pstate & FLAGS) == NEGATIVE);
	}
}

static void check_direct_interrupt(struct direct* direct, struct darling_emu_arm64* cpu)
{
	*direct->data = 0;
	struct direct_run run = {.cpu = cpu, .state = {.pc = direct_pc(direct, D_SPIN),
		.x = {1, 0, (uintptr_t)direct->data, 0, 0, direct_pc(direct, D_SPIN)}}};
	pthread_t thread;
	CHECK(pthread_create(&thread, NULL, run_direct, &run) == 0);
	while (__atomic_load_n(direct->data, __ATOMIC_ACQUIRE) != 1)
		usleep(100);
	darling_emu_arm64_interrupt(cpu);
	CHECK(pthread_join(thread, NULL) == 0);
	CHECK(run.stop.reason == DARLING_EMU_ARM64_INTERRUPTED);
}

static bool answer_call(void* context, uint64_t address, uint64_t number, const uint64_t arguments[2], uint64_t* result)
{
	struct direct* direct = context;
	if (number != 113 || address == direct_pc(direct, D_CALLS))
		return false;
	*result = arguments[0] + arguments[1];
	return true;
}

// A call the callback answers does not stop the CPU, and changes x0 only.
static void check_direct_calls(struct direct* direct, struct darling_emu_arm64_process* process)
{
	const struct darling_emu_arm64_memory memory = {direct, direct_read, direct_write, direct_exchange, NULL, answer_call};
	struct darling_emu_arm64* cpu = darling_emu_arm64_create(process, &memory);
	CHECK(cpu);
	// Refused for the first address, then answered at the second; svc #1 is never offered.
	struct darling_emu_arm64_state state = {.pc = direct_pc(direct, D_CALLS), .x = {40, 2, 7, [8] = 113}, .v = {[31] = {3, 4}}};
	struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_SVC && stop.address == direct_pc(direct, D_CALLS));
	CHECK(state.x[0] == 40 && state.pc == direct_pc(direct, D_CALLS + 1));
	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_SVC && stop.immediate == 1 && stop.address == direct_pc(direct, D_CALLS + 3));
	CHECK(state.x[0] == 43 && state.x[1] == 2 && state.x[2] == 7 && state.x[8] == 113);
	CHECK(state.v[31][0] == 3 && state.v[31][1] == 4);
	// Another number stops as before.
	state = (struct darling_emu_arm64_state){.pc = direct_pc(direct, D_CALLS + 1), .x = {40, 2, [8] = 114}};
	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.immediate == 0 && stop.address == direct_pc(direct, D_CALLS + 1) && state.x[0] == 40);
	darling_emu_arm64_destroy(cpu);
}

struct direct_churn {
	struct direct* direct;
	struct darling_emu_arm64_process* process;
	const struct darling_emu_arm64_memory* memory;
	atomic_bool done;
	atomic_ulong runs;
};

static void* churn(void* context)
{
	struct direct_churn* churn = context;
	while (!atomic_load(&churn->done)) {
		struct darling_emu_arm64* cpu = darling_emu_arm64_create(churn->process, churn->memory);
		if (!cpu)
			continue; // the test uses more threads than the process has CPUs
		for (int i = 0; i < 100; ++i) {
			struct darling_emu_arm64_state state = {.pc = direct_pc(churn->direct, D_ATOMIC_ADD),
				.x = {[2] = (uintptr_t)churn->direct->data, [3] = 1}};
			while (darling_emu_arm64_run(cpu, &state).reason == DARLING_EMU_ARM64_INTERRUPTED)
				;
			atomic_fetch_add(&churn->runs, 1);
		}
		darling_emu_arm64_destroy(cpu);
	}
	return NULL;
}

// No CPU runs while a fork holds the process, however often they enter, leave, come and go.
static void check_direct_pause(struct direct* direct)
{
	enum { THREADS = 6, FORKS = 400 };
	const struct darling_emu_arm64_memory memory = {direct, direct_read, direct_write, direct_exchange, NULL};
	struct darling_emu_arm64_process* process = darling_emu_arm64_create_process(THREADS, DARLING_EMU_ARM64_MEMORY_DIRECT);
	CHECK(process);
	struct darling_emu_arm64* own = darling_emu_arm64_create(process, &memory);
	CHECK(own);
	check_direct_calls(direct, process);
	*direct->data = 0;
	struct direct_churn state = {.direct = direct, .process = process, .memory = &memory};
	pthread_t threads[THREADS];
	for (int i = 0; i < THREADS; ++i)
		CHECK(pthread_create(&threads[i], NULL, churn, &state) == 0);
	for (int i = 0; i < FORKS; ++i) {
		darling_emu_arm64_fork_prepare(process);
		darling_emu_arm64_fork_lock(process);
		const uint64_t before = __atomic_load_n(direct->data, __ATOMIC_SEQ_CST);
		usleep(20);
		CHECK(__atomic_load_n(direct->data, __ATOMIC_SEQ_CST) == before);
		darling_emu_arm64_fork_finish(own, false);
		usleep(100);
	}
	atomic_store(&state.done, true);
	for (int i = 0; i < THREADS; ++i)
		CHECK(pthread_join(threads[i], NULL) == 0);
	// Interrupted runs continued where they stopped, so nothing is lost or repeated.
	CHECK(atomic_load(&state.runs) != 0 && *direct->data == atomic_load(&state.runs));
	darling_emu_arm64_destroy(own);
	darling_emu_arm64_destroy_process(process);
}

static void check_direct_fork(struct direct* direct, struct darling_emu_arm64_process* process,
	struct darling_emu_arm64* cpus[2])
{
	*direct->data = 0;
	struct direct_run run = {.cpu = cpus[1], .state = {.pc = direct_pc(direct, D_SPIN),
		.x = {1, 0, (uintptr_t)direct->data, 0, 0, direct_pc(direct, D_SPIN)}}};
	pthread_t thread;
	CHECK(pthread_create(&thread, NULL, run_direct, &run) == 0);
	while (__atomic_load_n(direct->data, __ATOMIC_ACQUIRE) != 1)
		usleep(100);
	darling_emu_arm64_fork_prepare(process);
	darling_emu_arm64_fork_lock(process);
	const pid_t child = fork();
	darling_emu_arm64_fork_finish(cpus[0], child == 0);
	CHECK(child >= 0);
	if (child == 0) {
		// Old translations run, new code is translated, and invalidation works.
		struct darling_emu_arm64_state state = {.pc = direct_pc(direct, D_LOAD_PAIR), .x = {[2] = (uintptr_t)direct->data}};
		CHECK(darling_emu_arm64_run(cpus[0], &state).reason == DARLING_EMU_ARM64_SVC && state.x[0] == 2);
		darling_emu_arm64_invalidate(process, direct_pc(direct, 0), sizeof(direct_code));
		state.pc = direct_pc(direct, D_LOAD_PAIR);
		CHECK(darling_emu_arm64_run(cpus[0], &state).reason == DARLING_EMU_ARM64_SVC && state.x[0] == 2);
		_exit(0);
	}
	CHECK(pthread_join(thread, NULL) == 0);
	CHECK(run.stop.reason == DARLING_EMU_ARM64_INTERRUPTED);
	int status;
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_direct(void)
{
	const size_t page = sysconf(_SC_PAGESIZE);
	char* pages = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(pages != MAP_FAILED && mprotect(pages + 2 * page, page, PROT_NONE) == 0);
	struct direct direct = {
		.code = (uint32_t*)pages, .data = (uint64_t*)(pages + page), .closed = (uint64_t*)(pages + 2 * page),
		.tpidrro = 0xfeed,
	};
	memcpy(direct.code, direct_code, sizeof(direct_code));
	const struct darling_emu_arm64_memory memory = {&direct, direct_read, direct_write, direct_exchange, &direct.tpidrro};
	struct darling_emu_arm64_process* process = darling_emu_arm64_create_process(2, DARLING_EMU_ARM64_MEMORY_DIRECT);
	CHECK(process);
	struct darling_emu_arm64* cpus[2] = {
		darling_emu_arm64_create(process, &memory), darling_emu_arm64_create(process, &memory),
	};
	CHECK(cpus[0] && cpus[1]);

	*direct.data = 42;
	struct darling_emu_arm64_state state = {.pc = direct_pc(&direct, D_LOAD), .x = {[2] = (uintptr_t)direct.data}};
	CHECK(darling_emu_arm64_run(cpus[0], &state).reason == DARLING_EMU_ARM64_SVC && state.x[0] == 42);
	state.pc = direct_pc(&direct, D_STORE);
	state.x[0] = 43;
	CHECK(darling_emu_arm64_run(cpus[0], &state).reason == DARLING_EMU_ARM64_SVC && *direct.data == 43);
	CHECK(atomic_load(&direct.data_callbacks) == 0);

	// The kernel-owned register follows its word without a new CPU state.
	state.pc = direct_pc(&direct, D_TPIDRRO);
	CHECK(darling_emu_arm64_run(cpus[0], &state).reason == DARLING_EMU_ARM64_SVC && state.x[1] == 0xfeed);
	direct.tpidrro = 0xf00d;
	state.pc = direct_pc(&direct, D_TPIDRRO);
	CHECK(darling_emu_arm64_run(cpus[1], &state).reason == DARLING_EMU_ARM64_SVC && state.x[1] == 0xf00d);

	check_direct_counter(&direct, cpus, D_EXCLUSIVE_ADD);
	check_direct_counter(&direct, cpus, D_ATOMIC_ADD);
	CHECK(atomic_load(&direct.data_callbacks) == 0);
	check_direct_faults(&direct, cpus[0]);
	check_direct_fault_registers(&direct, cpus[0]);
	check_direct_tags(&direct, cpus[0]);
	check_direct_interrupt(&direct, cpus[1]);

	// Both CPUs share the translation, so one invalidation covers both.
	*direct.data = 7;
	direct.code[D_LOAD] = 0xd2800120; // mov x0, #9
	darling_emu_arm64_invalidate(process, direct_pc(&direct, D_LOAD), sizeof(uint32_t));
	for (int i = 0; i < 2; ++i) {
		state = (struct darling_emu_arm64_state){.pc = direct_pc(&direct, D_LOAD), .x = {[2] = (uintptr_t)direct.data}};
		CHECK(darling_emu_arm64_run(cpus[i], &state).reason == DARLING_EMU_ARM64_SVC && state.x[0] == 9);
	}
	check_direct_fork(&direct, process, cpus);
	check_direct_pause(&direct);

	darling_emu_arm64_destroy(cpus[0]);
	darling_emu_arm64_destroy(cpus[1]);
	darling_emu_arm64_destroy_process(process);
	CHECK(munmap(pages, 3 * page) == 0);
}

int main(void)
{
	struct memory memory = {
		.code = {
			0x91001c00, // add x0, x0, #7
			0xd53bd061, // mrs x1, tpidrro_el0
			0xf9000040, // str x0, [x2]
			0xd4001001, // svc #0x80
			0xf9400043, // ldr x3, [x2]
			0xd4000001, // svc #0
			0xc85f7c40, // ldxr x0, [x2]
			0x91000400, // add x0, x0, #1
			0xc8047c40, // stxr w4, x0, [x2]
			0xd4000001, // svc #0
			0xd4200000, // brk #0
			0xc85f7c40, // ldxr x0, [x2]
			0xf9000060, // str x0, [x3] (rendezvous after both CPUs load)
			0xc8047c40, // stxr w4, x0, [x2] (store the same value)
			0xd4000001, // svc #0
			0xf9000060, // str x0, [x3] (notify host before entering the loop)
			0xd61f00a0, // br x5 (indirect loop requiring a dispatcher halt check)
			0xf8e00041, // ldaddal x0, x1, [x2]
			0xd4000001, // svc #0
			0xc8e0fc41, // casal x0, x1, [x2]
			0xd4000001, // svc #0
			0x4860fc82, // caspal x0, x1, x2, x3, [x4]
			0xd4000001, // svc #0
		},
	};
	const struct darling_emu_arm64_memory callbacks = {&memory, read_memory, write_memory, compare_exchange, NULL};
	CHECK(darling_emu_arm64_abi_version() == DARLING_EMU_ARM64_ABI_VERSION);
	CHECK(!darling_emu_arm64_create_process(0, DARLING_EMU_ARM64_MEMORY_CALLBACKS));
	struct darling_emu_arm64_process* process = darling_emu_arm64_create_process(2, DARLING_EMU_ARM64_MEMORY_CALLBACKS);
	CHECK(process && !darling_emu_arm64_create(process, NULL));
	struct darling_emu_arm64* cpu = darling_emu_arm64_create(process, &callbacks);
	struct darling_emu_arm64* second = darling_emu_arm64_create(process, &callbacks);
	CHECK(cpu && second && !darling_emu_arm64_create(process, &callbacks));

	struct darling_emu_arm64_state state = {.x = {35, 0, DATA}, .pc = CODE, .tpidrro = 0xcafe};
	struct darling_emu_arm64_exit stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_SVC && stop.immediate == 0x80);
	CHECK(stop.address == CODE + 12 && state.pc == CODE + 16);
	CHECK(state.x[0] == 42 && state.x[1] == state.tpidrro && memory.data == 42);

	state.x[2] = 0;
	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_READ_FAULT && stop.address == 0);
	CHECK(state.pc == CODE + 16);

	state.x[2] = DATA;
	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_SVC && stop.immediate == 0);
	CHECK(state.x[3] == 42 && state.pc == CODE + 24);

	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_SVC);
	CHECK(state.x[4] == 0 && memory.data == 43);

	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_BREAKPOINT && stop.address == CODE + 40);
	state.pc = DATA;
	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_FETCH_FAULT && stop.address == DATA);

	struct darling_emu_arm64_state second_state = {.x = {35, 0, DATA}, .pc = CODE};
	CHECK(darling_emu_arm64_run(second, &second_state).reason == DARLING_EMU_ARM64_SVC);
	CHECK(second_state.x[0] == 42);

	memory.code[0] = 0x91002000; // add x0, x0, #8
	darling_emu_arm64_invalidate(process, CODE, sizeof(memory.code[0]));
	state.pc = CODE;
	state.x[0] = 35;
	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_SVC && memory.data == 43);

	second_state.pc = CODE;
	second_state.x[0] = 35;
	CHECK(darling_emu_arm64_run(second, &second_state).reason == DARLING_EMU_ARM64_SVC);
	CHECK(second_state.x[0] == 43);

	state.pc = CODE + 8;
	state.x[2] = CODE;
	stop = darling_emu_arm64_run(cpu, &state);
	CHECK(stop.reason == DARLING_EMU_ARM64_WRITE_FAULT && stop.address == CODE);
	CHECK(state.pc == CODE + 8);

	pthread_barrier_t barrier;
	CHECK(pthread_barrier_init(&barrier, NULL, 2) == 0);
	memory.barrier = &barrier;
	struct run_args first_run = {cpu, 0}, second_run = {second, 0};
	pthread_t worker;
	CHECK(pthread_create(&worker, NULL, concurrent_exclusive, &second_run) == 0);
	concurrent_exclusive(&first_run);
	CHECK(pthread_join(worker, NULL) == 0);
	CHECK(first_run.exclusive_status + second_run.exclusive_status == 1);
	CHECK(first_run.exclusive_status <= 1 && second_run.exclusive_status <= 1);
	CHECK(pthread_barrier_destroy(&barrier) == 0);
	second_state.pc = CODE;
	second_state.x[0] = 35;
	darling_emu_arm64_interrupt(second);
	stop = darling_emu_arm64_run(second, &second_state);
	CHECK(stop.reason == DARLING_EMU_ARM64_INTERRUPTED && stop.address == CODE);
	CHECK(second_state.x[0] == 35);
	stop = darling_emu_arm64_run(second, &second_state);
	CHECK(stop.reason == DARLING_EMU_ARM64_SVC && second_state.x[0] == 43);


	struct sigaction action = { .sa_handler = interrupt_from_signal }, previous;
	CHECK(sigemptyset(&action.sa_mask) == 0);
	CHECK(sigaction(SIGUSR1, &action, &previous) == 0);
	CHECK(pthread_barrier_init(&barrier, NULL, 2) == 0);
	CHECK(pthread_create(&worker, NULL, run_until_interrupted, second) == 0);
	pthread_barrier_wait(&barrier);
	CHECK(pthread_kill(worker, SIGUSR1) == 0);
	CHECK(pthread_join(worker, NULL) == 0);
	CHECK(sigaction(SIGUSR1, &previous, NULL) == 0);
	CHECK(pthread_barrier_destroy(&barrier) == 0);
	CHECK(pthread_barrier_init(&barrier, NULL, 2) == 0);
	CHECK(pthread_create(&worker, NULL, run_until_interrupted, second) == 0);
	pthread_barrier_wait(&barrier);
	darling_emu_arm64_fork_prepare(process);
	darling_emu_arm64_fork_lock(process);
	const pid_t child = fork();
	darling_emu_arm64_fork_finish(cpu, child == 0);
	CHECK(child >= 0);
	if (child == 0) {
		struct darling_emu_arm64_state child_state = {.pc = CODE, .x = {35, 0, DATA}};
		CHECK(darling_emu_arm64_run(cpu, &child_state).reason == DARLING_EMU_ARM64_SVC);
		CHECK(child_state.x[0] == 43 && child_state.pc == CODE + 16);
		struct darling_emu_arm64* replacement = darling_emu_arm64_create(process, &callbacks);
		CHECK(replacement);
		darling_emu_arm64_destroy(replacement);
		_exit(0);
	}
	CHECK(pthread_join(worker, NULL) == 0);
	CHECK(pthread_barrier_destroy(&barrier) == 0);
	int status;
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	memory.barrier = NULL;
	test_lse(cpu, second, &memory);

	darling_emu_arm64_destroy(cpu);
	cpu = darling_emu_arm64_create(process, &callbacks);
	CHECK(cpu);
	darling_emu_arm64_destroy(cpu);
	darling_emu_arm64_destroy(second);
	darling_emu_arm64_destroy_process(process);
	test_direct();
	return 0;
}
