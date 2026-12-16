#ifndef MLDR_ASYNC_SIGNALS_H
#define MLDR_ASYNC_SIGNALS_H

#include <signal.h>

// Blocking a hardware fault makes Linux bypass the installed handler.
static inline void mldr_fill_async_signals(sigset_t* set)
{
	sigfillset(set);
	sigdelset(set, SIGSEGV);
	sigdelset(set, SIGBUS);
	sigdelset(set, SIGILL);
	sigdelset(set, SIGFPE);
	sigdelset(set, SIGTRAP);
	sigdelset(set, SIGSYS);
}

#endif
