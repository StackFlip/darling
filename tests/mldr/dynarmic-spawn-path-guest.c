// Copyright (C) 2026 Lubos Dolezel

// The path of a process is the path of its new program as soon as posix_spawn() has returned, and as soon as
// a successful execve() has closed the descriptors marked close-on-exec. A supervisor that looks at its child
// then must not see the program the child was before.

#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

enum { rounds = 20 };

static int copy_program(const char *from, const char *to)
{
	static char bytes[65536];
	int in = open(from, O_RDONLY), out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	ssize_t count = -1;
	while (in >= 0 && out >= 0 && (count = read(in, bytes, sizeof(bytes))) > 0) {
		if (write(out, bytes, (size_t)count) != count)
			return -1;
	}
	close(in);
	return count == 0 && fchmod(out, 0755) == 0 ? close(out) : -1;
}

// Whether the path of `child` ends in the name of `expected`. The copy is in a directory behind a symbolic link.
static int check_path(const char *what, pid_t child, const char *expected)
{
	char path[PROC_PIDPATHINFO_MAXSIZE] = "";
	int length = proc_pidpath(child, path, sizeof(path));
	const char *name = strrchr(expected, '/'), *got = strrchr(path, '/');
	if (length > 0 && got != NULL && strcmp(got, name) == 0)
		return 0;
	fprintf(stderr, "%s: path of the child is \"%s\" (%d), want %s\n", what, path, length, expected);
	return 1;
}

static int finish(pid_t child)
{
	int status;
	if (kill(child, SIGKILL) != 0) {
		perror("kill");
		return 1;
	}
	return waitpid(child, &status, 0) != child;
}

static int check_spawn(const char *copy)
{
	char *const argv[] = {(char *)copy, "wait", NULL};
	pid_t child;
	int error = posix_spawn(&child, copy, NULL, NULL, argv, environ);
	if (error != 0) {
		fprintf(stderr, "posix_spawn: %s\n", strerror(error));
		return 1;
	}
	int failed = check_path("posix_spawn", child, copy);
	return finish(child) || failed;
}

static int check_exec(const char *self, const char *copy)
{
	int ends[2];
	if (pipe(ends) != 0 || fcntl(ends[0], F_SETFD, FD_CLOEXEC) != 0)
		return 1;
	char descriptor[16];
	snprintf(descriptor, sizeof(descriptor), "%d", ends[1]);
	char *const argv[] = {(char *)self, "exec", (char *)copy, descriptor, NULL};
	pid_t child;
	int error = posix_spawn(&child, self, NULL, NULL, argv, environ);
	close(ends[1]);
	if (error != 0) {
		fprintf(stderr, "posix_spawn: %s\n", strerror(error));
		return 1;
	}
	char byte;
	ssize_t count = read(ends[0], &byte, 1); // the end of the file comes from the execve() of the child
	close(ends[0]);
	int failed = count != 0 || check_path("execve", child, copy);
	return finish(child) || failed;
}

int main(int argc, char **argv)
{
	if (argc == 2) {
		sleep(30);
		return 0;
	}
	if (argc == 4) {
		char *const next[] = {argv[2], "wait", NULL};
		if (fcntl(atoi(argv[3]), F_SETFD, FD_CLOEXEC) == 0)
			execve(argv[2], next, environ);
		return 1;
	}

	char copy[64];
	snprintf(copy, sizeof(copy), "/tmp/spawn-path-copy.%d", (int)getpid());
	if (copy_program(argv[0], copy) != 0) {
		perror(copy);
		return 2;
	}
	int spawn_failures = 0, exec_failures = 0;
	for (int i = 0; i < rounds; ++i) {
		spawn_failures += check_spawn(copy);
		exec_failures += check_exec(argv[0], copy);
	}
	unlink(copy);
	fprintf(stderr, "wrong path after posix_spawn: %d of %d, after execve: %d of %d\n", spawn_failures, rounds, exec_failures, rounds);
	return spawn_failures != 0 || exec_failures != 0;
}
