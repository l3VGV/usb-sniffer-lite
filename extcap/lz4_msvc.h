// MSVC compatibility shim for the vendored lz4.c (which is configured for GCC
// in lz4.h: __builtin_* memory functions and LZ4_FREESTANDING).
// Force-included before lz4.c via /FI so the macros map to the CRT.
// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV

#ifndef USB_SNIFFER_LZ4_MSVC_H
#define USB_SNIFFER_LZ4_MSVC_H

#include <string.h>

// lz4.h defines LZ4_memcpy etc. as __builtin_* unconditionally, so wrap the
// builtins into the CRT functions instead of redefining LZ4_memcpy.
#define __builtin_memcpy memcpy
#define __builtin_memmove memmove
#define __builtin_memset memset

#endif
