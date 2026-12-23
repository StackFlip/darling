/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef DARLING_MLDR_ARM64_HOST_SYSCALL_H
#define DARLING_MLDR_ARM64_HOST_SYSCALL_H

#include <stdatomic.h>
#include <stdint.h>

// What decides whether a signal waits for the guest's handler: the guest's signal mask, and the
// signals the host handler has captured for this thread.
struct emu_arm64_interruption {
	uint64_t mask;
	_Atomic uint64_t captured;
};

// Linux's internal ERESTARTSYS, which it never returns to programs: the call had no effect, and the
// guest has to make it again after its signal handler has run.
#define EMU_ARM64_RESTART_SYSCALL (-512L)

// Names the signal state of the current thread. A thread without one makes plain host calls.
void emu_arm64_host_syscall_adopt(const struct emu_arm64_interruption* interruption);

// Makes a host syscall for the guest, and returns its result or -errno. When a signal for the guest
// is captured before the kernel starts the call, or when the kernel would restart the call after the
// host's handler (SA_RESTART), it returns EMU_ARM64_RESTART_SYSCALL instead: the guest's handler
// runs outside of the host's handler, so it must not wait for the end of the call.
long emu_arm64_host_syscall(long number, long a0, long a1, long a2, long a3, long a4, long a5);

// For the host's signal handler, after it has recorded the signal: context is its third argument.
void emu_arm64_host_syscall_interrupt(void* context);

#endif
