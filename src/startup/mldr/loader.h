#ifndef _MLDR_LOADER_H_
#define _MLDR_LOADER_H_

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define MLDR_EXEC_SPAWN_NANO 1u

struct load_results {
	unsigned long mh;
	unsigned long entry_point;
	unsigned long stack_size;
	unsigned long dyld_all_image_location;
	unsigned long dyld_all_image_size;
	uint8_t uuid[16];

	unsigned long vm_addr_max;
	bool _32on64;
	unsigned long base;
	uint32_t bprefs[4];
	char* root_path;
	size_t root_path_length;
	unsigned long stack_top;
	char* socket_path;
	int kernfd;
	int lifetime_pipe;
	uint32_t exec_spawn_flags;

	size_t argc;
	size_t envc;
	char** argv;
	char** envp;

	/* The real main load owns this FD until the sole pre-guest observation. */
	int main_image_fd;
	uint64_t main_slice_offset, main_slice_size;
};

#endif // _MLDR_LOADER_H_
