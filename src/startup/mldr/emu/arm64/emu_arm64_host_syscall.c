/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "emu_arm64_host_syscall.h"

#include <errno.h>
#include <stddef.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef __x86_64__
#error "The ARM64 emulator needs an interruptible syscall for this host"
#endif

static _Thread_local const struct emu_arm64_interruption* current;

void emu_arm64_host_syscall_adopt(const struct emu_arm64_interruption* interruption)
{
	current = interruption;
}

// Instructions in emu_arm64_host_syscall. From `start` to `enter`, inclusive, the kernel has not
// started the call. It also returns to `enter` when it wants to restart the call.
extern const char emu_arm64_host_syscall_start[] __attribute__((visibility("hidden")));
extern const char emu_arm64_host_syscall_enter[] __attribute__((visibility("hidden")));
extern const char emu_arm64_host_syscall_interrupted[] __attribute__((visibility("hidden")));

// The labels exist once, so the function must not be copied into its callers.
__attribute__((noinline))
long emu_arm64_host_syscall(long number, long a0, long a1, long a2, long a3, long a4, long a5)
{
	const struct emu_arm64_interruption* const interruption = current;
	if (!interruption) {
		const long result = syscall(number, a0, a1, a2, a3, a4, a5);
		return result == -1 ? -errno : result;
	}

	long result = number;
	register long r10 __asm__("r10") = a3;
	register long r8 __asm__("r8") = a4;
	register long r9 __asm__("r9") = a5;
	__asm__ volatile(
		".globl emu_arm64_host_syscall_start, emu_arm64_host_syscall_enter, emu_arm64_host_syscall_interrupted\n"
		"emu_arm64_host_syscall_start:\n\t"
		"movq %c[mask](%[state]), %%rcx\n\t"
		"notq %%rcx\n\t"
		"testq %%rcx, %c[captured](%[state])\n\t"
		"jnz emu_arm64_host_syscall_interrupted\n"
		"emu_arm64_host_syscall_enter:\n\t"
		"syscall\n\t"
		"jmp 1f\n"
		"emu_arm64_host_syscall_interrupted:\n\t"
		"movq %[restart], %%rax\n"
		"1:"
		: "+a"(result)
		: "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9), [state] "b"(interruption),
		  [mask] "i"(offsetof(struct emu_arm64_interruption, mask)),
		  [captured] "i"(offsetof(struct emu_arm64_interruption, captured)),
		  [restart] "i"(EMU_ARM64_RESTART_SYSCALL)
		: "rcx", "r11", "cc", "memory");
	return result;
}

void emu_arm64_host_syscall_interrupt(void* context)
{
	greg_t* const pc = &((ucontext_t*)context)->uc_mcontext.gregs[REG_RIP];
	if (*pc >= (greg_t)emu_arm64_host_syscall_start && *pc <= (greg_t)emu_arm64_host_syscall_enter)
		*pc = (greg_t)emu_arm64_host_syscall_interrupted;
}
