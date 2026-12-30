#ifndef MLDR_HOST_MEMORY_H
#define MLDR_HOST_MEMORY_H

// Gives large buffers of the host's malloc back to Linux when they are freed. Call it before any thread starts.
void mldr_return_freed_memory(void);

#endif
