// Host-side check of the mask shared by thread transitions and RPC.
#include "async_signals.h"
#include <stdio.h>

int main(void)
{
	sigset_t set, full;
	mldr_fill_async_signals(&set);
	sigfillset(&full);
	for (int sig = 1; sig < NSIG; ++sig) {
		int fault = sig == SIGSEGV || sig == SIGBUS || sig == SIGILL ||
			sig == SIGFPE || sig == SIGTRAP || sig == SIGSYS;
		if (sigismember(&set, sig) != (fault ? 0 : sigismember(&full, sig))) {
			fprintf(stderr, "unexpected mask for signal %d\n", sig);
			return 1;
		}
	}
	puts("mldr: asynchronous signal mask passed");
	return 0;
}
