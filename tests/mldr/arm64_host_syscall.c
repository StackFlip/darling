/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Contract: signal(7), "Interruption of system calls and library functions by signal handlers".
// A handler runs when its signal arrives, also when it interrupts a blocking call that is restarted
// afterwards (SA_RESTART). The emulator can only run a guest's handler once the host call has returned,
// so no host call may stay blocked, or start to block, after a signal for the guest was captured.

#include "emu_arm64_host_syscall.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static struct emu_arm64_interruption state;
static _Atomic bool waiting;
static int failures;

static void check(bool ok, const char* what)
{
	printf("%s: %s\n", ok ? "ok" : "FAILED", what);
	failures += !ok;
}

static void capture(int signum, siginfo_t* info, void* context)
{
	(void)info;
	atomic_fetch_or(&state.captured, UINT64_C(1) << (signum - 1));
	emu_arm64_host_syscall_interrupt(context);
}

static void install(int flags)
{
	struct sigaction action = {.sa_sigaction = capture, .sa_flags = SA_SIGINFO | flags};
	sigaction(SIGUSR1, &action, NULL);
}

static void* send_when_blocked(void* thread)
{
	while (!atomic_load(&waiting))
		;
	usleep(50 * 1000);
	pthread_kill(*(pthread_t*)thread, SIGUSR1);
	return NULL;
}

static long blocking_receive(int fd)
{
	char byte;
	return emu_arm64_host_syscall(SYS_recvfrom, fd, (long)&byte, 1, 0, 0, 0);
}

static long receive_with_signal(int fd, int flags)
{
	pthread_t self = pthread_self(), sender;
	install(flags);
	atomic_store(&state.captured, 0);
	atomic_store(&waiting, false);
	pthread_create(&sender, NULL, send_when_blocked, &self);
	atomic_store(&waiting, true);
	const long result = blocking_receive(fd);
	pthread_join(sender, NULL);
	return result;
}

enum { ROUNDS = 200000 };
static _Atomic int current_round;

// Sends one signal in each round, at a random time.
static void* send_at_random_times(void* thread)
{
	unsigned int seed = 1;
	for (int i = 1; i <= ROUNDS; ++i) {
		while (atomic_load(&current_round) != i)
			;
		for (volatile int spin = rand_r(&seed) % 2000; spin > 0; --spin)
			;
		pthread_kill(*(pthread_t*)thread, SIGUSR1);
	}
	return NULL;
}

int main(void)
{
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds) < 0)
		return 1;
	alarm(20); // a call that stays blocked fails the test
	setvbuf(stdout, NULL, _IONBF, 0);

	check(emu_arm64_host_syscall(SYS_getpid, 0, 0, 0, 0, 0, 0) == getpid(), "a call without a guest thread");
	emu_arm64_host_syscall_adopt(&state);
	check(emu_arm64_host_syscall(SYS_getpid, 0, 0, 0, 0, 0, 0) == getpid(), "a result is returned");
	check(emu_arm64_host_syscall(SYS_close, -1, 0, 0, 0, 0, 0) == -EBADF, "an error is returned as -errno");
	check(send(fds[1], "x", 1, 0) == 1 && blocking_receive(fds[0]) == 1, "all arguments reach the kernel");

	check(receive_with_signal(fds[0], 0) == -EINTR, "without SA_RESTART the call ends with EINTR");
	check(receive_with_signal(fds[0], SA_RESTART) == EMU_ARM64_RESTART_SYSCALL,
		"with SA_RESTART the call returns so that the handler can run");

	atomic_store(&state.captured, UINT64_C(1) << (SIGUSR1 - 1));
	check(blocking_receive(fds[0]) == EMU_ARM64_RESTART_SYSCALL, "a signal captured before the call prevents it");
	check(send(fds[1], "x", 1, 0) == 1 && blocking_receive(fds[0]) == EMU_ARM64_RESTART_SYSCALL &&
		recv(fds[0], (char[1]){0}, 1, MSG_DONTWAIT) == 1, "the prevented call had no effect");
	state.mask = UINT64_C(1) << (SIGUSR1 - 1);
	check(send(fds[1], "x", 1, 0) == 1 && blocking_receive(fds[0]) == 1, "a signal the guest blocks does not prevent it");
	state.mask = 0;

	// Signals at any instruction around the call, also between the check and the host's syscall.
	pthread_t self = pthread_self(), sender;
	install(SA_RESTART);
	pthread_create(&sender, NULL, send_at_random_times, &self);
	int restarts = 0;
	for (int i = 1; i <= ROUNDS; ++i) {
		atomic_store(&state.captured, 0);
		atomic_store(&current_round, i);
		restarts += blocking_receive(fds[0]) == EMU_ARM64_RESTART_SYSCALL;
	}
	pthread_join(sender, NULL);
	check(restarts == ROUNDS, "no signal is lost at any point of the call");
	return failures != 0;
}
