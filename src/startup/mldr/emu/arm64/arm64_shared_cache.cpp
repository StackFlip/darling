/*
 * Copyright (C) 2026 Lubos Dolezel
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "arm64_shared_cache.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace darling_arm64 {

// Followed by the blocks.
struct Header {
	char magic[8];
	uint8_t uuid[16];
	uint64_t capacity;
	std::atomic<uint64_t> count; // may exceed the capacity: a full recording drops blocks
	uint64_t reserved[3];
};
static_assert(sizeof(Header) == 64 && std::atomic<uint64_t>::is_always_lock_free);

namespace {

constexpr char block_magic[8] = {'A', '6', '4', 'B', 'L', 'K', '0', '1'};
// Many programs record the same blocks. The file is sparse.
constexpr uint64_t recorded_capacity = (uint64_t{256} << 20) / sizeof(uint64_t);

class File {
public:
	File(const std::string& path, int flags) : fd(::open(path.c_str(), flags | O_CLOEXEC, 0644)) {}
	File(const File&) = delete;
	File& operator=(const File&) = delete;
	~File() { if (fd >= 0) close(fd); }

	bool read(void* data, size_t size, off_t offset) const
	{
		return pread(fd, data, size, offset) == static_cast<ssize_t>(size);
	}

	const int fd;
};

// The start of dyld_cache_header, and dyld_cache_mapping_info.
struct CacheHeader {
	char magic[16];
	uint32_t mapping_offset, mapping_count;
	uint8_t unused[0x58 - 24];
	uint8_t uuid[16];
};
static_assert(offsetof(CacheHeader, uuid) == 0x58);

struct CacheMapping {
	uint64_t address, size, offset;
	uint32_t max_protection, protection;
};

bool read_cache_file(const std::string& path, SharedCache& cache, bool main)
{
	const File file(path, O_RDONLY);
	struct stat status;
	CacheHeader header;
	if (file.fd < 0 || fstat(file.fd, &status) != 0 || !file.read(&header, sizeof(header), 0) ||
		std::memcmp(header.magic, "dyld_v1   arm64", 16) != 0)
		return false;
	if (main)
		std::memcpy(cache.uuid.data(), header.uuid, sizeof(header.uuid));
	for (uint32_t i = 0; i < header.mapping_count; ++i) {
		CacheMapping mapping;
		if (!file.read(&mapping, sizeof(mapping), header.mapping_offset + off_t{i} * sizeof(mapping)))
			return false;
		if (!mapping.size || !(mapping.protection & PROT_EXEC))
			continue;
		CacheCode code{mapping.address, mapping.address + mapping.size, static_cast<off_t>(mapping.offset), path, {}, status};
		std::memcpy(code.uuid.data(), header.uuid, sizeof(header.uuid));
		cache.code.push_back(std::move(code));
	}
	return true;
}

void append_blocks(const std::string& path, const SharedCache& cache, std::vector<uint64_t>& blocks)
{
	const File file(path, O_RDONLY);
	struct stat status;
	alignas(Header) char bytes[sizeof(Header)];
	if (file.fd < 0 || fstat(file.fd, &status) != 0 || !file.read(bytes, sizeof(bytes), 0))
		return;
	const auto* header = reinterpret_cast<const Header*>(bytes);
	if (std::memcmp(header->magic, block_magic, sizeof(block_magic)) != 0 ||
		std::memcmp(header->uuid, cache.uuid.data(), cache.uuid.size()) != 0)
		return;
	const uint64_t stored = (static_cast<uint64_t>(status.st_size) - sizeof(Header)) / sizeof(uint64_t);
	const uint64_t count = std::min({header->count.load(), header->capacity, stored});
	const size_t old = blocks.size();
	blocks.resize(old + count);
	size_t done = 0;
	while (done < count * sizeof(uint64_t)) {
		const ssize_t n = pread(file.fd, reinterpret_cast<char*>(blocks.data() + old) + done,
			count * sizeof(uint64_t) - done, sizeof(Header) + done);
		if (n <= 0) {
			blocks.resize(old);
			return;
		}
		done += n;
	}
}

} // namespace

SharedCache::SharedCache(const std::string& folder)
{
	for (const char* name : {"/dyld_sim_shared_cache_arm64", "/dyld_shared_cache_arm64"}) {
		if (!read_cache_file(folder + name, *this, true))
			continue;
		for (int i = 1; i < 100; ++i) {
			char suffix[8];
			std::snprintf(suffix, sizeof(suffix), ".%02d", i);
			if (!read_cache_file(folder + name + suffix, *this, false))
				break;
		}
		break;
	}
	std::sort(code.begin(), code.end(), [](const CacheCode& a, const CacheCode& b) { return a.start < b.start; });
}

BlockRecorder::~BlockRecorder()
{
	if (header)
		munmap(header, sizeof(Header) + recorded_capacity * sizeof(uint64_t));
}

bool BlockRecorder::open(const std::string& folder, const SharedCache& cache)
{
	const size_t size = sizeof(Header) + recorded_capacity * sizeof(uint64_t);
	const File file(folder + "/recorded", O_RDWR);
	if (file.fd < 0 || cache.code.empty() || flock(file.fd, LOCK_EX) != 0)
		return false;
	struct stat status;
	if (fstat(file.fd, &status) != 0)
		return false;
	const bool begin = status.st_size == 0;
	if (begin ? ftruncate(file.fd, size) != 0 : static_cast<size_t>(status.st_size) != size)
		return false;
	void* const mapped = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, file.fd, 0);
	if (mapped == MAP_FAILED)
		return false;
	auto* const found = static_cast<Header*>(mapped);
	if (begin) {
		std::memcpy(found->uuid, cache.uuid.data(), cache.uuid.size());
		found->capacity = recorded_capacity;
		std::memcpy(found->magic, block_magic, sizeof(block_magic));
	} else if (std::memcmp(found->magic, block_magic, sizeof(block_magic)) != 0 ||
		found->capacity != recorded_capacity || std::memcmp(found->uuid, cache.uuid.data(), cache.uuid.size()) != 0) {
		munmap(mapped, size);
		return false;
	}
	header = found;
	// The mapping keeps the file open, and with it the lock.
	return flock(file.fd, LOCK_UN) == 0;
}

void BlockRecorder::add(uint64_t block)
{
	const uint64_t index = header->count.fetch_add(1, std::memory_order_relaxed);
	if (index < recorded_capacity)
		reinterpret_cast<uint64_t*>(header + 1)[index] = block;
}

std::vector<uint64_t> read_blocks(const std::string& folder, const SharedCache& cache)
{
	std::vector<uint64_t> blocks;
	append_blocks(folder + "/blocks", cache, blocks);
	append_blocks(folder + "/recorded", cache, blocks);
	std::sort(blocks.begin(), blocks.end());
	blocks.erase(std::unique(blocks.begin(), blocks.end()), blocks.end());
	// A program that was killed between reserving an entry and writing it leaves a zero.
	if (!blocks.empty() && !blocks.front())
		blocks.erase(blocks.begin());
	return blocks;
}

bool write_blocks(const std::string& folder, const SharedCache& cache, const std::vector<uint64_t>& blocks)
{
	const std::string path = folder + "/blocks", temporary = path + ".tmp";
	Header header{};
	std::memcpy(header.magic, block_magic, sizeof(block_magic));
	std::memcpy(header.uuid, cache.uuid.data(), cache.uuid.size());
	header.capacity = blocks.size();
	header.count = blocks.size();
	std::unique_ptr<std::FILE, int (*)(std::FILE*)> file(std::fopen(temporary.c_str(), "wbe"), std::fclose);
	if (!file)
		return false;
	const bool written = std::fwrite(&header, sizeof(header), 1, file.get()) == 1 &&
		std::fwrite(blocks.data(), sizeof(uint64_t), blocks.size(), file.get()) == blocks.size();
	if (std::fclose(file.release()) == 0 && written && std::rename(temporary.c_str(), path.c_str()) == 0)
		return true;
	unlink(temporary.c_str());
	return false;
}

} // namespace darling_arm64
