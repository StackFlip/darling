// Copyright (C) 2026 Lubos Dolezel
//
// Host test of how spawnShell() picks the shell for the user (shellspawn-shell.h):
// the account's shell when it is an absolute path to an executable regular
// file, the default shell otherwise (no entry, empty or relative field, missing
// file, directory, file without the execute permission), /bin/sh when there is no
// default shell either; and the login argv[0].
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shellspawn-shell.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { printf("FAIL %d: %s\n", __LINE__, #cond); failures++; } } while (0)

// Any program that every host has; the real default shell, zsh, may be missing here.
#define DEFAULT_SHELL "/bin/ls"
#define choose(pw_shell) shellspawn_choose_shell_or(pw_shell, DEFAULT_SHELL)

int main(void)
{
	CHECK(strcmp(choose("/bin/sh"), "/bin/sh") == 0);
	CHECK(strcmp(choose(NULL), DEFAULT_SHELL) == 0);
	CHECK(strcmp(choose(""), DEFAULT_SHELL) == 0);
	CHECK(strcmp(choose("sh"), DEFAULT_SHELL) == 0);
	CHECK(strcmp(choose("/nonexistent/shell"), DEFAULT_SHELL) == 0);
	CHECK(strcmp(choose("/tmp"), DEFAULT_SHELL) == 0);

	CHECK(strcmp(shellspawn_choose_shell_or(NULL, "/nonexistent/zsh"), "/bin/sh") == 0);
	CHECK(strcmp(shellspawn_choose_shell_or("/nonexistent/shell", "/nonexistent/zsh"), "/bin/sh") == 0);
	CHECK(strcmp(shellspawn_choose_shell_or("/bin/cat", "/nonexistent/zsh"), "/bin/cat") == 0);

	char file[] = "/tmp/shellspawn-shell-test.XXXXXX";
	int fd = mkstemp(file);
	CHECK(fd != -1);
	if (fd != -1)
	{
		close(fd);
		chmod(file, 0644);
		CHECK(strcmp(choose(file), DEFAULT_SHELL) == 0 || geteuid() == 0);
		chmod(file, 0755);
		CHECK(strcmp(choose(file), file) == 0);
		unlink(file);
	}

	char argv0[16];
	CHECK(shellspawn_login_argv0("/bin/bash", argv0, sizeof(argv0)) == 0 && strcmp(argv0, "-bash") == 0);
	CHECK(shellspawn_login_argv0("zsh", argv0, sizeof(argv0)) == 0 && strcmp(argv0, "-zsh") == 0);
	CHECK(shellspawn_login_argv0("/usr/local/bin/a-very-long-shell-name", argv0, sizeof(argv0)) == -1);
	CHECK(shellspawn_login_argv0("/bin/12345678901234", argv0, sizeof(argv0)) == 0);
	CHECK(shellspawn_login_argv0("/bin/123456789012345", argv0, sizeof(argv0)) == -1);

	if (failures == 0)
		printf("PASS\n");
	return failures != 0;
}
