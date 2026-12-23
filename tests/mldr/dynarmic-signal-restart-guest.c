/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Contract: sigaction(2). "If a signal is caught during the system calls listed below, the call may be
// forced to terminate with the error EINTR, ... or the call may be restarted. Restart of pending calls is
// requested by setting the SA_RESTART bit". The handler runs before the call is restarted, so it can
// provide what the call waits for.

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int fds[2];
static volatile sig_atomic_t answer;

static void handler(int signum)
{
	(void)signum;
	if (answer)
		write(fds[1], "x", 1);
}

static void* send_signal(void* thread)
{
	usleep(100 * 1000);
	pthread_kill(*(pthread_t*)thread, SIGUSR1);
	return NULL;
}

static ssize_t read_with_signal(int flags)
{
	struct sigaction action = {.sa_handler = handler, .sa_flags = flags};
	pthread_t self = pthread_self(), sender;
	char byte;
	sigemptyset(&action.sa_mask);
	sigaction(SIGUSR1, &action, NULL);
	pthread_create(&sender, NULL, send_signal, &self);
	const ssize_t result = read(fds[0], &byte, 1);
	const int error = errno;
	pthread_join(sender, NULL);
	errno = error;
	return result;
}

int main(void)
{
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
		return 1;
	alarm(20);
	if (read_with_signal(0) != -1 || errno != EINTR) {
		fprintf(stderr, "a call without SA_RESTART did not end with EINTR\n");
		return 2;
	}
	answer = 1;
	if (read_with_signal(SA_RESTART) != 1) {
		fprintf(stderr, "the restarted call did not read the handler's byte: %s\n", strerror(errno));
		return 3;
	}
	puts("PASS");
	return 0;
}
