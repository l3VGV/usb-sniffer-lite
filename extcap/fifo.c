// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV

#include <string.h>
#include "fifo.h"

void fifo_init(fifo_t *fifo, uint8_t *storage, uint32_t capacity)
{
    fifo->storage = storage;
    fifo->capacity = capacity;
    fifo->head = 0;
    fifo->tail = 0;
    fifo->count = 0;
}

void fifo_reset(fifo_t *fifo)
{
    fifo->head = 0;
    fifo->tail = 0;
    fifo->count = 0;
}

uint32_t fifo_push_bulk(fifo_t *fifo, const uint8_t *src, uint32_t count)
{
    if (!fifo || !src || !count || !fifo->capacity)
        return 0;
    if (count > (fifo->capacity - fifo->count))
        return 0;

    uint32_t h = fifo->head;
    uint32_t canCopy = count;

    if (h + count > fifo->capacity)
        canCopy = fifo->capacity - h;

    memcpy(fifo->storage + h, src, canCopy);

    if (canCopy < count)
        memcpy(fifo->storage, src + canCopy, (count - canCopy));

    h += count;
    if (h >= fifo->capacity)
        h -= fifo->capacity;

    fifo->head = h;
    fifo->count += count;
    return count;
}

uint32_t fifo_pop_bulk(fifo_t *fifo, uint8_t *dst, uint32_t count)
{
    if (!fifo || !dst || !count)
        return 0;
    if (count > fifo->count)
        return 0;

    uint32_t t = fifo->tail;
    uint32_t canCopy = count;

    if (t + count > fifo->capacity)
        canCopy = fifo->capacity - t;

    memcpy(dst, fifo->storage + t, canCopy);

    if (canCopy < count)
        memcpy(dst + canCopy, fifo->storage, (count - canCopy));

    t += count;
    if (t >= fifo->capacity)
        t -= fifo->capacity;

    fifo->tail = t;
    fifo->count -= count;
    return count;
}

uint32_t fifo_peek_bulk(fifo_t *fifo, uint8_t *dst, uint32_t count)
{
    if (!fifo || !dst || !count)
        return 0;
    if (count > fifo->count)
        return 0;

    uint32_t t = fifo->tail;
    uint32_t canCopy = count;

    if (t + count > fifo->capacity)
        canCopy = fifo->capacity - t;

    memcpy(dst, fifo->storage + t, canCopy);

    if (canCopy < count)
        memcpy(dst + canCopy, fifo->storage, (count - canCopy));

    return count;
}
