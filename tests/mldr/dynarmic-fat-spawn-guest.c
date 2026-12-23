// The slice of a universal program that a translated ARM64 process starts. Build this file for x86_64 and arm64 into one
// universal binary and run it on an x86-64 host. Exit status 0 means that every start chose the expected slice.
//
// Contract: posix_spawnattr_setbinpref_np(3) for the explicit preferences. A translated process starts its own
// architecture's half of a universal program, as programs started from a translated shell do on macOS.
#include <errno.h>
#include <mach/machine.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__arm64__)
enum { SELF = 64, OTHER = 86, SELF_TYPE = CPU_TYPE_ARM64, OTHER_TYPE = CPU_TYPE_X86_64 };
#else
enum { SELF = 86, OTHER = 64, SELF_TYPE = CPU_TYPE_X86_64, OTHER_TYPE = CPU_TYPE_ARM64 };
#endif

extern char** environ;

static int wait_for(pid_t pid)
{
	int status;
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

// starts this program with one argument, and with a preference unless `type` is 0
static int spawned(const char* path, const char* argument, cpu_type_t type)
{
	char* arguments[] = { (char*)path, (char*)argument, NULL };
	posix_spawnattr_t attributes;
	size_t count;
	pid_t pid;
	posix_spawnattr_init(&attributes);
	if (type != 0)
		posix_spawnattr_setbinpref_np(&attributes, 1, &type, &count);
	int error = posix_spawn(&pid, path, NULL, &attributes, arguments, environ);
	posix_spawnattr_destroy(&attributes);
	return error ? -1 : wait_for(pid);
}

static int executed(const char* path)
{
	pid_t pid = fork();
	if (pid == 0) {
		execl(path, path, "report", (char*)NULL);
		_exit(1);
	}
	return pid < 0 ? -1 : wait_for(pid);
}

static int check(const char* what, int got, int want)
{
	if (got == want)
		return 0;
	fprintf(stderr, "in slice %d: %s started %d, expected %d\n", SELF, what, got, want);
	return 1;
}

int main(int argc, char** argv)
{
	if (argc > 1 && strcmp(argv[1], "report") == 0)
		return SELF;
	int failures = 0;
	failures += check("posix_spawn without a preference", spawned(argv[0], "report", 0), SELF);
	failures += check("execl", executed(argv[0]), SELF);
	failures += check("posix_spawn with its own type", spawned(argv[0], "report", SELF_TYPE), SELF);
	failures += check("posix_spawn with the other type", spawned(argv[0], "report", OTHER_TYPE), OTHER);
	if (argc == 1)
		failures += check("the same checks in the other slice", spawned(argv[0], "nested", OTHER_TYPE), 0);
	return failures != 0;
}
