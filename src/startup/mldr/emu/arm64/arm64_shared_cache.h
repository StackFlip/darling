/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// A dyld shared cache whose code is translated ahead of time, and the lists of its
// blocks that programs use. Both lie in one folder:
//   dyld*_shared_cache_arm64[.01...]  the cache files
//   recorded  blocks that programs translated themselves. An empty file starts a
//             recording. All programs append to it.
//   blocks    the blocks that `translations` was made from
//   translations.*  the translated code, one file for each cache file with code

#ifndef DARLING_EMU_ARM64_SHARED_CACHE_H
#define DARLING_EMU_ARM64_SHARED_CACHE_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <vector>

namespace darling_arm64 {

// Code of the cache: one executable mapping of a cache file.
struct CacheCode {
	uint64_t start, end;
	off_t offset;
	std::string path;
	// Of the file. Each file of a cache has its own UUID.
	std::array<uint8_t, 16> uuid;
	struct stat status;
};

struct SharedCache {
	std::array<uint8_t, 16> uuid{};
	std::vector<CacheCode> code; // by address

	// Reads the headers of the cache in folder. Without one, `code` stays empty.
	explicit SharedCache(const std::string& folder);

	uint64_t start() const { return code.front().start; }
	uint64_t end() const { return code.back().end; }
};

// Appends to `recorded`. Threads and processes may append at the same time.
class BlockRecorder {
public:
	BlockRecorder() = default;
	BlockRecorder(const BlockRecorder&) = delete;
	BlockRecorder& operator=(const BlockRecorder&) = delete;
	~BlockRecorder();

	// Returns false without a recording of this cache that this process may write.
	bool open(const std::string& folder, const SharedCache& cache);
	void add(uint64_t block);

private:
	struct Header* header = nullptr;
};

// The blocks of `blocks` and `recorded`, each once and in the order of their addresses.
std::vector<uint64_t> read_blocks(const std::string& folder, const SharedCache& cache);
bool write_blocks(const std::string& folder, const SharedCache& cache, const std::vector<uint64_t>& blocks);

} // namespace darling_arm64

#endif
