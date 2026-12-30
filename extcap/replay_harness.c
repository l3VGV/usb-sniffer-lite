// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV

// Replay harness: run the extcap's OWN decode pipeline (the statics in
// rp2040_usb_sniffer_extcap.c, accessed via #define main + #include) against a raw
// serial dump captured by py/raw_dump_ext.py. Decides whether the C pipeline
// reproduces the bad-CRC packets that Python's getdata.py does not report
// on the same bytes.
//
// Usage: replay_harness.exe <raw_dump.bin> [out.pcapng]
#define main extcap_main
#include "rp2040_usb_sniffer_extcap.c"
#undef main

int main(int argc, char** argv)
{
    FILE* in;
    uint32_t total = 0;
    size_t n;

    if (argc < 2)
    {
        fprintf(stderr, "usage: replay_harness <raw.bin> [out.pcapng]\n");
        return 1;
    }

    in = fopen(argv[1], "rb");
    if (!in)
    {
        fprintf(stderr, "cannot open %s\n", argv[1]);
        return 1;
    }

    fifo_init(&rx_fifo, rx_storage, RX_FIFO_SIZE);
    fifo_init(&bit_fifo, bit_storage, BIT_FIFO_SIZE);

    fifo_file = fopen(argc > 2 ? argv[2] : "nul", "wb");
    if (!fifo_file)
    {
        fprintf(stderr, "cannot open output file\n");
        return 1;
    }

    if (argc > 3)
    {
        dbg_dump = fopen(argv[3], "wb");
        if (!dbg_dump)
        {
            fprintf(stderr, "cannot open dump file\n");
            return 1;
        }
    }

    packets_written = 0;
    packet_time_valid = false;
    packet_abs_us = 0;
    carryover_count = 0;
    sync_error_count = 0;
    lz4_frames_bad = 0;
    capture_limit = 0;
    stop_requested = 0;
    pcapng_reset_time_anchor();

    while (!stop_requested && (n = fread(serial_chunk, 1, SERIAL_READ_CHUNK, in)) > 0)
    {
        total += (uint32_t)n;

        // Make room in rx_fifo by draining it into the decode pipeline.
        while (rx_fifo.capacity - rx_fifo.count < n)
        {
            while (lz4_frame_consume())
                ;
            while (capture_consume())
                ;
            if (rx_fifo.capacity - rx_fifo.count < n)
                break; // no progress: incomplete frame stuck at the head
        }

        if (fifo_push_bulk(&rx_fifo, serial_chunk, n) != n)
        {
            fprintf(stderr, "rx_fifo push failed\n");
            return 1;
        }

        while (lz4_frame_consume())
            ;
        while (capture_consume())
            ;
    }
    fclose(in);

    // Final drain: frames still buffered in rx_fifo.
    while (lz4_frame_consume())
        ;
    while (capture_consume())
        ;

    fprintf(stderr,
        "REPLAY bytes=%u packets=%lu sync_errors=%lu lz4_bad=%lu "
        "carryover=%lu rx_left=%u bit_left=%u\n",
        total, (unsigned long)packets_written, (unsigned long)sync_error_count,
        (unsigned long)lz4_frames_bad, (unsigned long)carryover_count,
        rx_fifo.count, bit_fifo.count);

    fclose(fifo_file);
    return 0;
}