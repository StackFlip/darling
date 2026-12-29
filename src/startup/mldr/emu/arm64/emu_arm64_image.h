/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef EMU_ARM64_IMAGE_H
#define EMU_ARM64_IMAGE_H

#include "emu_arm64_backend.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// Describes an executable mapping of a file for the saved translations: the file's identity, and the UUID and CPU type
// of the Mach-O header or of the dyld shared cache header at the start of the mapping (the mapping of an image's
// __TEXT, or of the code of a shared cache file, starts with it). False when the mapping has no such header with a
// UUID: its translations are never kept.
bool emu_arm64_describe_image(uintptr_t start, size_t size, int fd, off_t offset, struct darling_emu_arm64_image* image);

#endif
