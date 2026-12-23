/*
This file is part of Darling.

Copyright (C) 2026 Lubos Dolezel

Darling is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Darling is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Darling.  If not, see <http://www.gnu.org/licenses/>.
*/

#ifndef _SHELLSPAWN_SHELL_H
#define _SHELLSPAWN_SHELL_H

#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Choice of the shell spawnShell() starts when the client did not name a
// program. Kept in a header so that it can be tested on the host.

#define SHELLSPAWN_DEFAULT_SHELL "/bin/zsh"
#define SHELLSPAWN_FALLBACK_SHELL "/bin/sh"

// Whether path is an absolute path to an executable regular file. path may be NULL.
static inline int shellspawn_is_program(const char* path)
{
	struct stat st;

	return path != NULL && path[0] == '/'
		&& stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

// The shell to start for an account whose shell field is pw_shell: that shell
// when it can be started, otherwise default_shell, otherwise /bin/sh: a
// reduced installation may come without zsh. pw_shell may be NULL.
static inline const char* shellspawn_choose_shell_or(const char* pw_shell, const char* default_shell)
{
	if (shellspawn_is_program(pw_shell))
		return pw_shell;
	return shellspawn_is_program(default_shell) ? default_shell : SHELLSPAWN_FALLBACK_SHELL;
}

static inline const char* shellspawn_choose_shell(const char* pw_shell)
{
	return shellspawn_choose_shell_or(pw_shell, SHELLSPAWN_DEFAULT_SHELL);
}

// Writes the argv[0] that makes the shell a login shell (a leading dash
// before the program's base name) into buffer. Returns 0, or -1 when the
// buffer is too small.
static inline int shellspawn_login_argv0(const char* shell, char* buffer, size_t size)
{
	const char* base = strrchr(shell, '/');
	base = base != NULL ? base + 1 : shell;

	if (size < strlen(base) + 2)
		return -1;
	buffer[0] = '-';
	strcpy(buffer + 1, base);
	return 0;
}

#endif
