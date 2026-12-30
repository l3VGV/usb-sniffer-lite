// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV

#ifndef USB_SNIFFER_FIFO_H
#define USB_SNIFFER_FIFO_H

#include <stdint.h>

// Generic byte ring FIFO (single producer, single consumer).
// Mirrors the firmware fifo_t in usb_snif_l2.c; each instance uses its own
// caller-provided storage buffer.
typedef struct
{
    uint8_t *storage;
    uint32_t capacity;
    uint32_t head;
    uint32_t tail;
    uint32_t count;
} fifo_t;

void fifo_init(fifo_t *fifo, uint8_t *storage, uint32_t capacity);
void fifo_reset(fifo_t *fifo);
uint32_t fifo_push_bulk(fifo_t *fifo, const uint8_t *src, uint32_t count);
uint32_t fifo_pop_bulk(fifo_t *fifo, uint8_t *dst, uint32_t count);

// Copy bytes from the tail without advancing it (host-only helper).
uint32_t fifo_peek_bulk(fifo_t *fifo, uint8_t *dst, uint32_t count);

#endif
