/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef DARLING_MLDR_ARM64_SYSCALL_H
#define DARLING_MLDR_ARM64_SYSCALL_H

#include <stdint.h>
#include "emu_arm64_vm.h"

// Runs a Linux AArch64 syscall whose arguments have the same layout in the
// host ABI. x holds x0..x8. Returns the raw Linux result, and -ENOSYS for a
// call that is not in the table.
//
// Guest addresses are host addresses, so the kernel gets the guest's pointers.
// Every range it may touch must be guest memory with the needed protection,
// which keeps the loader's own memory out of reach. A mapping the guest changes
// during the call is the guest's race, as on Linux.
long emu_arm64_forward_syscall(struct emu_arm64_vm* vm, const uint64_t* x);

// The open(2) flags that AArch64 and x86 encode differently. Its own inverse.
uint64_t emu_arm64_swap_open_flags(uint64_t flags);

#endif
