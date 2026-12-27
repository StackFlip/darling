/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "emu_arm64_backend.h"

#include <array>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <atomic>
#include <ctime>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <pthread.h>
#include <vector>

#include <dynarmic/interface/A64/a64.h>
#include <dynarmic/interface/exclusive_monitor.h>

namespace A64 = Dynarmic::A64;

namespace {

constexpr uint32_t counter_frequency = 1000000000;
constexpr size_t instruction_cache_line = 64;
constexpr size_t user_address_bits = 47;
constexpr size_t shared_code_size = size_t{1} << 30;
constexpr auto interrupt_halt = Dynarmic::HaltReason::UserDefined2;

// AArch64 kernels ignore the top byte of the data addresses of user space (TCR_EL1.TBI0), so programs
// keep tags there. Direct accesses to a tagged address fault on the host and end up in the callbacks.
constexpr uint64_t untagged(uint64_t address)
{
	return address & ~(uint64_t{0xff} << 56);
}

// The part of a CPU its callbacks use.
struct CpuState {
	explicit CpuState(const darling_emu_arm64_memory& callbacks) : memory(callbacks) {}

	const darling_emu_arm64_memory memory;
	std::optional<A64::Jit> jit;
	std::optional<darling_emu_arm64_exit> event;
	uint64_t tpidr = 0;
	uint64_t tpidrro = 0;
};

// Translated code can be shared by all CPUs of a process, so the callbacks
// cannot belong to one of them. They serve the CPU this thread is running.
thread_local CpuState* current;

class Callbacks final : public A64::UserCallbacks {
public:

	std::optional<uint32_t> MemoryReadCode(uint64_t address) override
	{
		uint32_t instruction;
		if (current->memory.read(current->memory.context, address, &instruction, sizeof(instruction), true))
			return instruction;
		return std::nullopt;
	}

	uint8_t MemoryRead8(uint64_t addr) override { return read<uint8_t>(addr); }
	uint16_t MemoryRead16(uint64_t addr) override { return read<uint16_t>(addr); }
	uint32_t MemoryRead32(uint64_t addr) override { return read<uint32_t>(addr); }
	uint64_t MemoryRead64(uint64_t addr) override { return read<uint64_t>(addr); }
	A64::Vector MemoryRead128(uint64_t addr) override { return read<A64::Vector>(addr); }

	void MemoryWrite8(uint64_t addr, uint8_t value) override { write(addr, value); }
	void MemoryWrite16(uint64_t addr, uint16_t value) override { write(addr, value); }
	void MemoryWrite32(uint64_t addr, uint32_t value) override { write(addr, value); }
	void MemoryWrite64(uint64_t addr, uint64_t value) override { write(addr, value); }
	void MemoryWrite128(uint64_t addr, A64::Vector value) override { write(addr, value); }

	bool MemoryWriteExclusive8(uint64_t addr, uint8_t value, uint8_t expected) override
	{
		return exchange(addr, value, expected);
	}
	bool MemoryWriteExclusive16(uint64_t addr, uint16_t value, uint16_t expected) override
	{
		return exchange(addr, value, expected);
	}
	bool MemoryWriteExclusive32(uint64_t addr, uint32_t value, uint32_t expected) override
	{
		return exchange(addr, value, expected);
	}
	bool MemoryWriteExclusive64(uint64_t addr, uint64_t value, uint64_t expected) override
	{
		return exchange(addr, value, expected);
	}
	bool MemoryWriteExclusive128(uint64_t addr, A64::Vector value, A64::Vector expected) override
	{
		return exchange(addr, value, expected);
	}

	A64::AtomicCompareExchangeResult MemoryAtomicCompareExchange(
		uint64_t address, size_t size, void* expected, const void* desired) override
	{
		using Result = A64::AtomicCompareExchangeResult;
		address = untagged(address);
		if (current->event)
			return Result::Abort;
		switch (current->memory.compare_exchange(current->memory.context, address, expected, desired, size)) {
		case DARLING_EMU_ARM64_EXCHANGED:
			return Result::Exchanged;
		case DARLING_EMU_ARM64_MISMATCH:
			return Result::Mismatch;
		case DARLING_EMU_ARM64_EXCHANGE_FAULT:
			stop(DARLING_EMU_ARM64_WRITE_FAULT, address, 0, Dynarmic::HaltReason::MemoryAbort);
			return Result::Abort;
		}
		std::abort();
	}

	void CallSVC(uint32_t immediate) override
	{
		auto& jit = *current->jit;
		const uint64_t address = jit.GetPC() - 4;
		if (immediate == 0 && current->memory.supervisor_call) {
			// The registers are in the CPU state here, because a supervisor call ends its block.
			const uint64_t arguments[2] = {jit.GetRegister(0), jit.GetRegister(1)};
			uint64_t result;
			if (current->memory.supervisor_call(current->memory.context, address, jit.GetRegister(8), arguments, &result)) {
				jit.SetRegister(0, result);
				return;
			}
		}
		stop(DARLING_EMU_ARM64_SVC, address, immediate);
	}

	void ExceptionRaised(uint64_t pc, A64::Exception exception) override
	{
		switch (exception) {
		case A64::Exception::NoExecuteFault:
			stop(DARLING_EMU_ARM64_FETCH_FAULT, pc);
			break;
		case A64::Exception::Breakpoint:
			stop(DARLING_EMU_ARM64_BREAKPOINT, pc);
			break;
		default:
			stop(DARLING_EMU_ARM64_ILLEGAL, pc);
			break;
		}
	}

	void InterpreterFallback(uint64_t pc, size_t) override
	{
		stop(DARLING_EMU_ARM64_ILLEGAL, pc);
	}

	void InstructionCacheOperationRaised(A64::InstructionCacheOperation op, uint64_t address) override
	{
		if (op == A64::InstructionCacheOperation::InvalidateByVAToPoU)
			current->jit->InvalidateCacheRange(untagged(address) & ~(instruction_cache_line - 1), instruction_cache_line);
		else
			current->jit->ClearCache();
	}

	void AddTicks(uint64_t) override {}
	uint64_t GetTicksRemaining() override { return 0; }

	uint64_t GetCNTPCT() override
	{
		timespec ts{};
		clock_gettime(CLOCK_MONOTONIC, &ts);
		return static_cast<uint64_t>(ts.tv_sec) * counter_frequency + ts.tv_nsec;
	}

private:
	void stop(darling_emu_arm64_stop reason, uint64_t address, uint32_t immediate = 0,
		Dynarmic::HaltReason halt = Dynarmic::HaltReason::UserDefined1)
	{
		if (!current->event)
			current->event = darling_emu_arm64_exit{reason, immediate, address};
		current->jit->HaltExecution(halt);
	}

	template<typename T>
	T read(uint64_t address)
	{
		T data{};
		address = untagged(address);
		if (!current->event && !current->memory.read(current->memory.context, address, &data, sizeof(T), false))
			stop(DARLING_EMU_ARM64_READ_FAULT, address, 0, Dynarmic::HaltReason::MemoryAbort);
		return data;
	}

	template<typename T>
	void write(uint64_t address, const T& data)
	{
		address = untagged(address);
		if (!current->event && !current->memory.write(current->memory.context, address, &data, sizeof(T)))
			stop(DARLING_EMU_ARM64_WRITE_FAULT, address, 0, Dynarmic::HaltReason::MemoryAbort);
	}

	template<typename T>
	bool exchange(uint64_t address, const T& data, T expected)
	{
		return MemoryAtomicCompareExchange(address, sizeof(T), &expected, &data) ==
			A64::AtomicCompareExchangeResult::Exchanged;
	}
};

A64::UserConfig config_for(Callbacks& callbacks, Dynarmic::ExclusiveMonitor& monitor, darling_emu_arm64_memory_mode mode)
{
	A64::UserConfig config{};
	config.callbacks = &callbacks;
	config.global_monitor = &monitor;
	config.cntfrq_el0 = counter_frequency;
	config.check_halt_on_memory_access = true;
	config.enable_cycle_counting = false;
	config.wall_clock_cntpct = true;
	if (mode == DARLING_EMU_ARM64_MEMORY_DIRECT) {
		config.fastmem_pointer = 0;
		config.fastmem_address_space_bits = user_address_bits;
		config.silently_mirror_fastmem = false;
		config.fastmem_unchecked = true;
		config.fastmem_exclusive_access = true;
		// A fault here is a guest fault, not a sign of memory that only the
		// callbacks can reach. Keep the direct access for the next address.
		config.recompile_on_fastmem_failure = false;
		config.recompile_on_exclusive_fastmem_failure = false;
		config.shared_translations = true;
		// Reservations are per CPU and a store-exclusive is a compare-exchange
		// with the value it loaded. It cannot see a value that another CPU
		// changed and changed back, as with native compare-exchange code. The
		// global monitor would take one lock around every exclusive pair.
		config.unsafe_optimizations = true;
		config.optimizations |= Dynarmic::OptimizationFlag::Unsafe_IgnoreGlobalMonitor;
		// Shared code is never freed, and only touched pages use memory.
		config.code_cache_size = shared_code_size;
		config.halt_check_indirect = true;
	} else {
		// These dispatch paths can form a loop without consulting HaltExecution.
		// Keep direct block linking, which checks the halt word on backward links.
		config.optimizations &= ~(Dynarmic::OptimizationFlag::FastDispatch |
			Dynarmic::OptimizationFlag::ReturnStackBuffer);
	}
	return config;
}

} // namespace

struct darling_emu_arm64_process {
	Dynarmic::ExclusiveMonitor monitor;
	Callbacks callbacks;
	const A64::UserConfig config;
	const std::shared_ptr<A64::Jit::SharedCode> shared;
	std::vector<darling_emu_arm64*> cpus;
	std::mutex mutex;
	pthread_mutex_t run_mutex = PTHREAD_MUTEX_INITIALIZER;
	pthread_cond_t run_changed = PTHREAD_COND_INITIALIZER;
	std::atomic<bool> paused = false;

	darling_emu_arm64_process(size_t limit, darling_emu_arm64_memory_mode mode)
		: monitor(limit), config(config_for(callbacks, monitor, mode)),
		shared(config.shared_translations ? A64::Jit::MakeSharedCode(config) : nullptr), cpus(limit) {}

	~darling_emu_arm64_process()
	{
		pthread_cond_destroy(&run_changed);
		pthread_mutex_destroy(&run_mutex);
	}
};

struct darling_emu_arm64 {
	darling_emu_arm64_process& process;
	const size_t id;
	CpuState state;

	// Every supervisor call leaves and enters the CPU again, so this takes no shared
	// lock. Sequential consistency makes either the CPU see `paused` or a fork see
	// `running`; see enter and leave.
	std::atomic<bool> running = false;

	darling_emu_arm64(darling_emu_arm64_process& process, size_t id,
		const darling_emu_arm64_memory& memory)
		: process(process), id(id), state(memory)
	{
		A64::UserConfig config = process.config;
		config.processor_id = id;
		config.tpidr_el0 = &state.tpidr;
		config.tpidrro_el0 = memory.tpidrro ? memory.tpidrro : &state.tpidrro;
		if (process.shared)
			state.jit.emplace(config, process.shared);
		else
			state.jit.emplace(config);
	}

	void enter()
	{
		for (;;) {
			running = true;
			if (!process.paused)
				return;
			leave();
			pthread_mutex_lock(&process.run_mutex);
			while (process.paused)
				pthread_cond_wait(&process.run_changed, &process.run_mutex);
			pthread_mutex_unlock(&process.run_mutex);
		}
	}

	void leave()
	{
		running = false;
		if (process.paused) {
			pthread_mutex_lock(&process.run_mutex);
			pthread_cond_broadcast(&process.run_changed);
			pthread_mutex_unlock(&process.run_mutex);
		}
	}
};

uint32_t darling_emu_arm64_abi_version(void)
{
	return DARLING_EMU_ARM64_ABI_VERSION;
}

darling_emu_arm64_process* darling_emu_arm64_create_process(size_t cpu_limit, darling_emu_arm64_memory_mode mode)
{
	if (!cpu_limit || cpu_limit > std::vector<darling_emu_arm64*>{}.max_size())
		return nullptr;
	try {
		return new darling_emu_arm64_process(cpu_limit, mode);
	} catch (const std::exception&) {
		return nullptr;
	}
}

void darling_emu_arm64_destroy_process(darling_emu_arm64_process* process)
{
	delete process;
}

darling_emu_arm64* darling_emu_arm64_create(darling_emu_arm64_process* process,
	const darling_emu_arm64_memory* memory)
{
	if (!process || !memory || !memory->read || !memory->write || !memory->compare_exchange)
		return nullptr;
	std::lock_guard lock(process->mutex);
	auto slot = std::find(process->cpus.begin(), process->cpus.end(), nullptr);
	if (slot == process->cpus.end())
		return nullptr;
	try {
		auto* const cpu = new darling_emu_arm64(*process, slot - process->cpus.begin(), *memory);
		pthread_mutex_lock(&process->run_mutex);
		*slot = cpu;
		pthread_mutex_unlock(&process->run_mutex);
		return cpu;
	} catch (const std::bad_alloc&) {
		return nullptr;
	}
}

void darling_emu_arm64_destroy(darling_emu_arm64* cpu)
{
	if (!cpu)
		return;
	auto& process = cpu->process;
	std::lock_guard lock(process.mutex);
	process.monitor.ClearProcessor(cpu->id);
	// A fork looks at the CPUs under run_mutex only while it waits for them.
	pthread_mutex_lock(&process.run_mutex);
	process.cpus[cpu->id] = nullptr;
	pthread_mutex_unlock(&process.run_mutex);
	delete cpu;
}

void darling_emu_arm64_interrupt(darling_emu_arm64* cpu)
{
	// On the pinned x86-64 backend HaltExecution only uses an atomic OR
	// on the CPU's halt word. The caller keeps the CPU alive.
	cpu->state.jit->HaltExecution(interrupt_halt);
}

void darling_emu_arm64_fork_prepare(darling_emu_arm64_process* process)
{
	std::unique_lock lock(process->mutex);
	pthread_mutex_lock(&process->run_mutex);
	process->paused = true;
	for (auto* cpu : process->cpus) {
		if (cpu && cpu->running)
			darling_emu_arm64_interrupt(cpu);
	}
	// A running CPU can enter VM callbacks. The VM's invalidation callback
	// can take the CPU-list lock, so release it before waiting for the CPUs.
	lock.unlock();
	const auto running = [](const darling_emu_arm64* cpu) { return cpu && cpu->running; };
	while (std::any_of(process->cpus.begin(), process->cpus.end(), running))
		pthread_cond_wait(&process->run_changed, &process->run_mutex);
	pthread_mutex_unlock(&process->run_mutex);
}

void darling_emu_arm64_fork_lock(darling_emu_arm64_process* process)
{
	process->mutex.lock();
	pthread_mutex_lock(&process->run_mutex);
	// This also keeps the shared translations consistent: only running CPUs
	// translate, and invalidation needs the process lock.
}

void darling_emu_arm64_fork_finish(darling_emu_arm64* survivor, bool child)
{
	auto& process = survivor->process;
	process.paused = false;
	if (child) {
		// All JITs have left execution. Only the calling guest thread and
		// its CPU survive; discard the others and release their CPU IDs.
		for (auto*& cpu : process.cpus) {
			if (cpu != survivor) {
				delete cpu;
				cpu = nullptr;
			}
		}
		process.monitor.Clear();
		survivor->state.jit->ClearExclusiveState();
		survivor->state.jit->ClearHalt(interrupt_halt);
		// Host threads waiting on these locks/condition no longer exist.
		new (&process.mutex) std::mutex;
		process.run_mutex = (pthread_mutex_t)PTHREAD_MUTEX_INITIALIZER;
		process.run_changed = (pthread_cond_t)PTHREAD_COND_INITIALIZER;
		return;
	}
	pthread_cond_broadcast(&process.run_changed);
	pthread_mutex_unlock(&process.run_mutex);
	process.mutex.unlock();
}

darling_emu_arm64_exit darling_emu_arm64_run(darling_emu_arm64* cpu, darling_emu_arm64_state* state)
{
	cpu->enter();

	auto& own = cpu->state;
	auto& jit = *own.jit;
	current = &own;
	own.event.reset();
	own.tpidr = state->tpidr;
	own.tpidrro = state->tpidrro;
	jit.SetPC(state->pc);
	jit.SetSP(state->sp);
	jit.SetPstate(state->pstate);
	jit.SetFpcr(state->fpcr);
	jit.SetFpsr(state->fpsr);
	std::array<uint64_t, 31> registers;
	std::array<A64::Vector, 32> vectors;
	static_assert(sizeof(registers) == sizeof(state->x) && sizeof(vectors) == sizeof(state->v));
	std::memcpy(&registers, state->x, sizeof(registers));
	std::memcpy(&vectors, state->v, sizeof(vectors));
	jit.SetRegisters(registers);
	jit.SetVectors(vectors);

	Dynarmic::HaltReason halt;
	do {
		halt = jit.Run();
	} while (!own.event && !Dynarmic::Has(halt, interrupt_halt));

	jit.ClearExclusiveState();
	state->pc = jit.GetPC();
	state->sp = jit.GetSP();
	state->pstate = jit.GetPstate();
	state->fpcr = jit.GetFpcr();
	state->fpsr = jit.GetFpsr();
	state->tpidr = own.tpidr;
	state->tpidrro = own.memory.tpidrro ? *own.memory.tpidrro : own.tpidrro;
	registers = jit.GetRegisters();
	vectors = jit.GetVectors();
	std::memcpy(state->x, &registers, sizeof(registers));
	std::memcpy(state->v, &vectors, sizeof(vectors));
	cpu->leave();
	return own.event.value_or(darling_emu_arm64_exit{DARLING_EMU_ARM64_INTERRUPTED, 0, state->pc});
}

void darling_emu_arm64_invalidate(darling_emu_arm64_process* process, uint64_t address, size_t size)
{
	if (!size)
		return;
	std::lock_guard lock(process->mutex);
	for (auto* cpu : process->cpus) {
		if (!cpu)
			continue;
		cpu->state.jit->InvalidateCacheRange(address, size);
		if (process->shared)
			break; // one shared cache
	}
}
