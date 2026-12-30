// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV

// MSVC build wrapper for the vendored lz4.c (kept unmodified).
// lz4.h maps LZ4_memcpy etc. to __builtin_*, which cl does not provide.
#include "lz4_msvc.h"
#include "../lz4.c"
