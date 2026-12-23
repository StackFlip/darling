/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

.text
.globl _start
.p2align 2
_start:
	// Pin this thread to the highest CPU it may use, so that the right answer is
	// known and is not zero on a host with more than one CPU.
	sub sp, sp, #144
	mov x0, #0
	mov x1, #128
	mov x2, sp
	mov x8, #123                 // Linux sched_getaffinity
	svc #0
	cmp x0, #8
	b.lt fail
	mov x3, x0
1:	sub x3, x3, #8
	ldr x4, [sp, x3]
	cbnz x4, 2f
	cbnz x3, 1b
	b fail
2:	clz x5, x4
	mov x6, #63
	sub x5, x6, x5               // Bit number in the word
	add x19, x5, x3, lsl #3      // CPU number
	mov x6, #1
	lsl x6, x6, x5
	str x6, [sp]
	mov x0, #0
	mov x1, #8
	lsr x7, x19, #6
	cbnz x7, 3f                  // Above CPU 63: check the call without pinning
	mov x2, sp
	mov x8, #122                 // Linux sched_setaffinity
	svc #0
	cbnz x0, fail
3:	mov x9, #-1
	str x9, [sp]
	mov x0, sp
	add x1, sp, #4
	mov x2, #0
	mov x8, #168                 // Linux getcpu
	svc #0
	cbnz x0, fail
	ldp w9, w10, [sp]            // CPU and NUMA node
	tbnz w9, #31, fail
	tbnz w10, #31, fail
	cbnz x7, 4f
	cmp w9, w19
	b.ne fail
4:	mov x0, #51
	b finish
fail:
	mov x0, #95
finish:
	mov x16, #1
	svc #0x80                    // Darwin exit
