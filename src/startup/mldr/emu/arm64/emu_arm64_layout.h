/*
 * Copyright (C) 2026 Darling contributors
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef DARLING_MLDR_ARM64_LAYOUT_H
#define DARLING_MLDR_ARM64_LAYOUT_H

#include <stdbool.h>
#include <stdint.h>

// The random number that decides where the programs of one user in one prefix have their libraries. The first program
// chooses it and stores it in the directory of the saved translations, which are for these addresses. Returns false when
// it cannot be read or stored.
bool emu_arm64_layout_seed(const char* directory, uint64_t* seed);

#endif
