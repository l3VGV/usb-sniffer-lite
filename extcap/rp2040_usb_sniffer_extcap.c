// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV
//
// Modeled on Alex Taradov's capture.c (BSD-3-Clause).

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <initguid.h>
#include <ntddser.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <usbioctl.h>
#include <devpkey.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>
#include "ws_getopt.h"
#include "fifo.h"
#include "../lz4.h"


#define INTERFACE_NAME   "rp2040_lf_usbsniff"

// GUID string returned by your USB device on String Descriptor 0x81
#define TARGET_SNIFFER_GUID L"b7fbb9a2-b7bd-4810-8245-8cd1456"
#define STRING_FA_INDEX   0xFA

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")

// Control bytes understood by the firmware (tud_cdc_rx_cb / core1_main)
#define CMD_START         'b'
#define CMD_STOP          'p'
#define CMD_SPEED_FS      'f'
#define CMD_SPEED_LS      'l'
#define CMD_RECONNECT_ON  'c'
#define CMD_RECONNECT_OFF 'v'
#define CMD_TRIGGER_ON    't'
#define CMD_TRIGGER_OFF   'T'

// Host-side buffer sizes
#define RX_FIFO_SIZE        65536
#define BIT_FIFO_SIZE       65536
#define LZ4_FRAME_MAX       2048
#define LZ4_OUT_MAX         8192
#define SERIAL_READ_CHUNK   4096
#define SERIAL_RX_BUFFER    (512 * 1024)
#define OUT_PKT_MAX         1400

#define MAGIC_LZ4           0xFAFAu
#define MAGIC_PACKET        0xCAcau
#define MAGIC_TIME_WORD     0xC0c0C0c0u
#define LZ4_HEADER_SIZE     6
#define CAPTURE_PACKET_MAX_WORDS 63u

#define PCAPNG_SHB          0x0A0D0D0Au
#define PCAPNG_IDB          0x00000001u
#define PCAPNG_EPB          0x00000006u
#define PCAPNG_IF_TSRESOL   9

#define LINKTYPE_USB_2_0    288

// Numeric IDs for long-only options (must be > 255 to not collide with ASCII chars)
enum {
    OPT_EXTCAP_INTERFACES = 256,
    OPT_EXTCAP_DLTS,
    OPT_EXTCAP_CONFIG,
    OPT_EXTCAP_INTERFACE,
    OPT_EXTCAP_VERSION,
    OPT_CAPTURE,
    OPT_FIFO,
    OPT_PORT,
    OPT_SPEED,
    OPT_LIMIT,
    OPT_RESET,
    OPT_TRIGGER,
    OPT_HELP
};

static const struct ws_option longopts[] = {
    // Standard Wireshark Extcap flags
    { "extcap-interfaces", ws_no_argument,       NULL, OPT_EXTCAP_INTERFACES },
    { "extcap-dlts",       ws_no_argument,       NULL, OPT_EXTCAP_DLTS },
    { "extcap-config",     ws_no_argument,       NULL, OPT_EXTCAP_CONFIG },
    { "extcap-interface",  ws_required_argument, NULL, OPT_EXTCAP_INTERFACE },
    { "extcap-version",    ws_optional_argument, NULL, OPT_EXTCAP_VERSION },
    { "capture",           ws_no_argument,       NULL, OPT_CAPTURE },
    { "fifo",              ws_required_argument, NULL, OPT_FIFO },

    // Your custom sniffer options (matching --extcap-config)
    { "port",              ws_required_argument, NULL, OPT_PORT },
    { "speed",             ws_required_argument, NULL, OPT_SPEED },
    { "limit",             ws_required_argument, NULL, OPT_LIMIT },
    { "reset",             ws_optional_argument, NULL, OPT_RESET },
    { "trigger",           ws_optional_argument, NULL, OPT_TRIGGER },
    { "help",              ws_no_argument,       NULL, OPT_HELP },
    { NULL, 0, NULL, 0 }
};

static void print_help(const char* prog_name) {
    printf("Usage: %s [options]\n\n", prog_name);
    printf("Wireshark Extcap Options:\n");
    printf("  --extcap-interfaces          List available capture interfaces\n");
    printf("  --extcap-dlts                List Data Link Types (DLTs)\n");
    printf("  --extcap-config              List configuration options for UI\n");
    printf("  --extcap-interface=<name>    Specify interface name\n");
    printf("  --capture                    Start capture to FIFO\n");
    printf("  --fifo=<path>                Named pipe path from Wireshark\n\n");
    printf("Sniffer Options:\n");
    printf("  --port=<COMx>                Virtual COM port (default: COM3)\n");
    printf("  --speed=<fs|ls>              USB speed: fs or ls (default: fs)\n");
    printf("  --reset[=<true|false>]       Reset USB bus at beginig of every capture (default: true)\n");
    printf("  --trigger[=<true|false>]     Wait for trigger at capture begining (default: false)\n");
    printf("  --limit=<N>                  Stop after N packets (0 = unlimited)\n");
    printf("  --help                       Show this help message\n");
}


static bool check_usb_string_FA(const wchar_t* hub_path, uint32_t usb_port_num, const wchar_t* expected_guid) {
    HANDLE hHub = CreateFileW(hub_path, GENERIC_WRITE, FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hHub == INVALID_HANDLE_VALUE) return false;

    uint8_t buf[sizeof(USB_DESCRIPTOR_REQUEST) + 256] = { 0 };
    PUSB_DESCRIPTOR_REQUEST req = (PUSB_DESCRIPTOR_REQUEST)buf;

    req->ConnectionIndex = (ULONG)usb_port_num;
    req->SetupPacket.bmRequest = 0x80;
    req->SetupPacket.bRequest = 0x06; // GET_DESCRIPTOR
    req->SetupPacket.wValue = (USB_STRING_DESCRIPTOR_TYPE << 8) | STRING_FA_INDEX;
    req->SetupPacket.wIndex = 0x0409; // en-US
    req->SetupPacket.wLength = 255;

    DWORD bytes_returned = 0;
    bool match = false;

    if (DeviceIoControl(hHub, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
        buf, sizeof(buf), buf, sizeof(buf), &bytes_returned, NULL)) {
        PUSB_STRING_DESCRIPTOR str_desc = (PUSB_STRING_DESCRIPTOR)(req + 1);
        if (str_desc->bLength > 2 && str_desc->bDescriptorType == USB_STRING_DESCRIPTOR_TYPE) {
            size_t wchar_len = (str_desc->bLength - 2) / sizeof(wchar_t);
            wchar_t guid_buf[128] = { 0 };

            if (wchar_len < 128) {
                memcpy(guid_buf, str_desc->bString, wchar_len * sizeof(wchar_t));
                if (_wcsicmp(guid_buf, expected_guid) == 0) {
                    match = true;
                }
            }
        }
    }

    CloseHandle(hHub);
    return match;
}

static void print_matching_com_ports(int32_t arg_num) {
    HDEVINFO hDevInfo = SetupDiGetClassDevsW(&GUID_DEVINTERFACE_COMPORT, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (hDevInfo == INVALID_HANDLE_VALUE) return;

    SP_DEVINFO_DATA devInfo = { 0 };
    devInfo.cbSize = sizeof(SP_DEVINFO_DATA);
    bool first = true;

    for (uint32_t i = 0; SetupDiEnumDeviceInfo(hDevInfo, (DWORD)i, &devInfo); i++) {
        HKEY hKey = SetupDiOpenDevRegKey(hDevInfo, &devInfo, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
        if (hKey == INVALID_HANDLE_VALUE) continue;

        char port_name[32] = { 0 };
        DWORD port_len = sizeof(port_name), reg_type = 0;
        if (RegQueryValueExA(hKey, "PortName", NULL, &reg_type, (uint8_t*)port_name, &port_len) != ERROR_SUCCESS) {
            RegCloseKey(hKey);
            continue;
        }
        RegCloseKey(hKey);

        DEVINST dev_usb = 0, dev_hub = 0;
        if (CM_Get_Parent(&dev_usb, devInfo.DevInst, 0) != CR_SUCCESS) continue;

        DEVPROPTYPE prop_type = 0;
        wchar_t compat_ids[512] = { 0 };
        ULONG compat_len = sizeof(compat_ids);
        if (CM_Get_DevNode_PropertyW(dev_usb, &DEVPKEY_Device_CompatibleIds, &prop_type, (uint8_t*)compat_ids, &compat_len, 0) == CR_SUCCESS) {
            if (wcsstr(compat_ids, L"USB\\COMPOSITE") != NULL) {
                DEVINST dev_comp_parent = 0;
                if (CM_Get_Parent(&dev_comp_parent, dev_usb, 0) == CR_SUCCESS) {
                    dev_usb = dev_comp_parent;
                }
            }
        }

        uint32_t usb_port_num = 0;
        ULONG prop_size = sizeof(usb_port_num);
        if (CM_Get_DevNode_PropertyW(dev_usb, &DEVPKEY_Device_Address, &prop_type, (uint8_t*)&usb_port_num, &prop_size, 0) != CR_SUCCESS) {
            continue;
        }

        if (CM_Get_Parent(&dev_hub, dev_usb, 0) != CR_SUCCESS) continue;

        wchar_t hub_id[MAX_DEVICE_ID_LEN] = { 0 };
        if (CM_Get_Device_IDW(dev_hub, hub_id, MAX_DEVICE_ID_LEN, 0) != CR_SUCCESS) continue;

        for (wchar_t* p = hub_id; *p; p++) {
            if (*p == L'\\') *p = L'#';
        }
        wchar_t hub_path[512];
        _snwprintf(hub_path, 512, L"\\\\?\\%s#{f18a0e88-c30c-11d0-8815-00a0c906bed8}", hub_id);

        if (check_usb_string_FA(hub_path, usb_port_num, TARGET_SNIFFER_GUID)) {
            printf("value {arg=%d}{value=%s}{display=USB Sniffer (%s)}{default=%s}\n",
                arg_num, port_name, port_name, first ? "true" : "false");
            first = false;
        }
    }

    SetupDiDestroyDeviceInfoList(hDevInfo);
}


// Capture state shared by the ingest loop and the exit paths
static uint8_t rx_storage[RX_FIFO_SIZE];
static uint8_t bit_storage[BIT_FIFO_SIZE];
static fifo_t rx_fifo;
static fifo_t bit_fifo;
static uint8_t lz4_frame_buf[LZ4_FRAME_MAX];
static uint8_t lz4_out_buf[LZ4_OUT_MAX];
static uint8_t serial_chunk[SERIAL_READ_CHUNK];
static uint8_t unstuffed_buf[OUT_PKT_MAX];
static uint8_t pcapng_block[OUT_PKT_MAX + 64];
static HANDLE serial_port = INVALID_HANDLE_VALUE;
static FILE* fifo_file = NULL;
static uint8_t fifo_file_buffer[1 << 20];
static volatile LONG stop_requested;
static bool atexit_registered = false;

static uint32_t packet_abs_us;
static bool packet_time_valid;
static uint64_t time_anchor_ns;
static uint32_t capture_limit;
static uint32_t packets_written;
// Words carried over from a split bit packet (see py/getdata.py carryover_words).
static uint32_t carryover_words[CAPTURE_PACKET_MAX_WORDS];
static uint32_t carryover_count;

static uint32_t sync_error_count;
static uint32_t lz4_frames_bad;
static FILE* dbg_dump; // replay harness: dump unstuffed packets (uint32 len + bytes)

static void cleanup_on_exit(void);
static BOOL WINAPI console_ctrl_handler(DWORD type);

static void report_error(const char* msg)
{
    fprintf(stderr, "rp2040_usb_sniffer_extcap: %s\n", msg);
}

static void words_to_packet(const uint8_t* words, uint32_t word_bytes, uint32_t bit_count);

// Control bytes sent to the firmware before each capture start.
static bool serial_write_ctrl(HANDLE h, char cmd)
{
    DWORD written = 0;

    if (h == INVALID_HANDLE_VALUE)
        return false;

    if (!WriteFile(h, &cmd, 1, &written, NULL) || written != 1)
    {
        report_error("failed to send control byte to the sniffer");
        return false;
    }

    return true;
}

static void serial_drain(HANDLE h)
{
    uint8_t buf[1024];
    DWORD read = 0;

    while (h != INVALID_HANDLE_VALUE && !stop_requested)
    {
        if (!ReadFile(h, buf, sizeof(buf), &read, NULL))
            break;

        if (read == 0)
            break;
    }

    if (h != INVALID_HANDLE_VALUE)
        PurgeComm(h, PURGE_RXABORT | PURGE_RXCLEAR);
}

static void cleanup_on_exit(void)
{
    if (serial_port != INVALID_HANDLE_VALUE)
    {
        serial_write_ctrl(serial_port, CMD_STOP);
        CloseHandle(serial_port);
        serial_port = INVALID_HANDLE_VALUE;
    }

    if (fifo_file != NULL)
    {
        fclose(fifo_file);
        fifo_file = NULL;
    }
}

static BOOL WINAPI console_ctrl_handler(DWORD type)
{
    (void)type;
    stop_requested = 1;
    return TRUE;
}

static uint64_t host_epoch_ns(void)
{
    FILETIME ft;
    ULARGE_INTEGER u;

    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;

    // 100 ns units since 1601-01-01 -> ns since the Unix epoch
    return (u.QuadPart - 116444736000000000ULL) * 100ULL;
}

static void pcapng_reset_time_anchor(void)
{
    time_anchor_ns = host_epoch_ns();
    packet_time_valid = false;
}


// Drop bytes from rx_fifo until the next 0xFAFA magic.
static bool rx_resync_lz4(void)
{
    uint8_t two[2];

    while (rx_fifo.count >= 2)
    {
        if (fifo_peek_bulk(&rx_fifo, two, 2) != 2)
            return false;

        if (two[0] == 0xFA && two[1] == 0xFA)
            return true;

        fifo_pop_bulk(&rx_fifo, two, 1);
    }

    return false;
}

// Drop bytes from bit_fifo until the next 0xCAca magic.
static bool bit_resync_packet(void)
{
    uint8_t two[2];

    while (bit_fifo.count >= 2)
    {
        if (fifo_peek_bulk(&bit_fifo, two, 2) != 2)
            return false;

        if (two[0] == 0xCA && two[1] == 0xCA)
            return true;

        fifo_pop_bulk(&bit_fifo, two, 1);
    }

    return false;
}

// Pull one complete 0xFAFA frame from rx_fifo, decompress it and push the
// result into bit_fifo. Returns false when no complete frame is buffered;
// true when the caller should try again.
static bool lz4_frame_consume(void)
{
    uint8_t hdr[LZ4_HEADER_SIZE];
    uint32_t compressed_size, uncompressed_size, got;

    if (rx_fifo.count < LZ4_HEADER_SIZE)
        return false;

    if (fifo_peek_bulk(&rx_fifo, hdr, LZ4_HEADER_SIZE) != LZ4_HEADER_SIZE)
        return false;

    if (hdr[0] != 0xFA || hdr[1] != 0xFA)
    {
        sync_error_count++;
        report_error("LZ4 magic missing, resyncing");
        rx_resync_lz4();
        return true;
    }

    compressed_size = (uint32_t)hdr[2] | ((uint32_t)hdr[3] << 8);
    uncompressed_size = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8);

    if (compressed_size < LZ4_HEADER_SIZE || compressed_size > LZ4_FRAME_MAX)
    {
        sync_error_count++;
        report_error("LZ4 compressed_size out of range, resyncing");
        fifo_pop_bulk(&rx_fifo, hdr, 2);
        rx_resync_lz4();
        return true;
    }

    if (rx_fifo.count < compressed_size)
        return false; // wait for the rest of the frame

    fifo_pop_bulk(&rx_fifo, lz4_frame_buf, compressed_size);

    if (uncompressed_size == 0 || uncompressed_size > LZ4_OUT_MAX)
    {
        sync_error_count++;
        report_error("LZ4 uncompressed_size out of range");
        return true;
    }

    got = (uint32_t)LZ4_decompress_safe((const char*)lz4_frame_buf + LZ4_HEADER_SIZE,
        (char*)lz4_out_buf, (int)(compressed_size - LZ4_HEADER_SIZE),
        (int)uncompressed_size);

    if (got != uncompressed_size)
    {
        sync_error_count++;
        lz4_frames_bad++;
        report_error("LZ4 decompress failed");
        return true;
    }

    if (bit_fifo.capacity - bit_fifo.count < uncompressed_size)
    {
        sync_error_count++;
        report_error("bit_fifo overflow, resetting (stale data dropped)");
        fifo_reset(&bit_fifo);
    }

    if (fifo_push_bulk(&bit_fifo, lz4_out_buf, uncompressed_size) != uncompressed_size)
    {
        sync_error_count++;
        report_error("bit_fifo push failed, resetting");
        fifo_reset(&bit_fifo);
    }

    return true;
}

// Number of 31-bit PIO words implied by a wire bit_count.
static uint32_t expected_words(uint32_t bit_count)
{
    return bit_count ? (bit_count + 30) / 31 : 0;
}

// Complete one bit packet: apply the timestamp, unstuff bits-1 and write an
// EPB. An absolute-time marker (MAGIC_TIME_WORD + uint32) may directly
// follow the data words; it holds the end time of this packet and replaces
// the accumulated value only on a mismatch (see py/getdata.py
// finish_bit_packet). Returns the updated word position (after the marker).
static uint32_t finish_bit_packet(uint32_t bits, uint32_t delta_us,
    const uint32_t* data, uint32_t n_data, const uint32_t* words, uint32_t pos, uint32_t n_words)
{
    bool has_abs = false;
    uint32_t abs_us = 0;

    if (pos < n_words && words[pos] == MAGIC_TIME_WORD)
    {
        pos++;
        if (pos < n_words)
        {
            abs_us = words[pos];
            pos++;
            has_abs = true;
        }
    }

    if (has_abs)
    {
        // The marker holds the low 32 bits of the firmware's time_us_32,
        // which wraps every ~71.6 minutes. The header's delta_us saturated
        // at 0xffff, which is what triggered this marker, so it does not
        // carry the true gap. Prefer the accumulated value when it agrees
        // with the marker; only adopt the marker on a mismatch, so a single
        // bad marker cannot corrupt every following timestamp.
        if (packet_time_valid)
        {
            packet_abs_us = (packet_abs_us + delta_us) & 0xFFFFFFFFu;
            if ((abs_us & 0xFFFFFFFFu) != packet_abs_us)
                packet_abs_us = abs_us & 0xFFFFFFFFu;
        }
        else
        {
            packet_abs_us = abs_us & 0xFFFFFFFFu;
            packet_time_valid = true;
        }

        // Re-anchor host wall clock to the firmware timer at this packet.
        time_anchor_ns = host_epoch_ns() - (uint64_t)packet_abs_us * 1000ULL;
    }
    else if (packet_time_valid)
    {
        packet_abs_us = (packet_abs_us + delta_us) & 0xFFFFFFFFu;
    }
    else
    {
        packet_abs_us = delta_us; // first packet: delta since capture start
        packet_time_valid = true;
    }

    if (bits <= 1)
        return pos; // sentinel (bits == 0) or 1-bit packet: discarded, as in capture.c

    // capture.c process_buffer() unstuffs size-1 bits: bit_count includes
    // the extra SE0-trigger bit, which is not part of the packet.
    words_to_packet((const uint8_t*)data, n_data * 4, bits - 1);
    return pos;
}

enum { CONT_OK, CONT_CHAINED, CONT_ERROR };

// Parse the first word(s) of a continuation packet of a split bit packet.
// The first word is the finishing header (delta != 0) or another split
// marker (delta == 0, chained split). *pos is valid only for CONT_OK.
static uint32_t parse_continuation(const uint32_t* words, uint32_t n_words, uint32_t* pos)
{
    uint32_t header = words[0];
    uint32_t bits = header >> 16;
    uint32_t delta = header & 0xFFFFu;

    if (delta == 0)
    {
        // Chained split: the bit packet is still unfinished.
        uint32_t cont = n_words - 1;
        if (bits != cont)
        {
            sync_error_count++;
            report_error("split marker != continuation word count");
            carryover_count = 0;
            return CONT_ERROR;
        }
        memcpy(carryover_words + carryover_count, words + 1, cont * 4);
        carryover_count += cont;
        return CONT_CHAINED;
    }

    uint32_t need = expected_words(bits);
    // The PIO pushes one extra, bit-less word (an empty ISR) at the EOP of a
    // packet whose bit count is a multiple of 31. If the split landed on such
    // a packet, the carried words already hold every bit of it: the finishing
    // capture packet then contributes no tail word and the word after the
    // header is the next bit packet's header. words_to_packet decodes exactly
    // bits-1 bits, so the trailing empty word is never read (see py/getdata.py).
    uint32_t tail = (need > carryover_count) ? need - carryover_count : 0;
    if (bits < 1 || n_words - 1 < tail)
    {
        sync_error_count++;
        report_error("finishing header mismatch, discarding split bit packet");
        carryover_count = 0;
        return CONT_ERROR;
    }

    // Concatenate the carried words with this packet's tail words so the
    // bit packet is complete (the tail is NOT part of carryover_words).
    uint32_t combined[2 * CAPTURE_PACKET_MAX_WORDS];
    memcpy(combined, carryover_words, carryover_count * 4);
    memcpy(combined + carryover_count, words + 1, tail * 4);

    // tail == 0 is legitimate: the carried words already complete the bit
    // packet; this packet contributes only the header.
    *pos = 1 + finish_bit_packet(bits, delta, combined, need,
        words + 1, tail, n_words - 1);
    carryover_count = 0;
    return CONT_OK;
}

// State machine over one capture packet's data words (port of
// py/getdata.py process_capture_words). A bit packet is
// [header word][data words]; the header is (bits << 16) | delta_us.
// delta_us == 0 marks a split bit packet whose rest continues in the next
// capture packet. After a completed bit packet the firmware reserves the
// next header slot, so the packet may end with a single stale word: ignore
// it; more than one leftover is a sync error.
static void process_capture_words(const uint32_t* words, uint32_t n_words)
{
    uint32_t pos = 0;

    if (carryover_count != 0)
    {
        if (parse_continuation(words, n_words, &pos) != CONT_OK)
            return;
    }

    while (pos < n_words)
    {
        uint32_t header = words[pos];
        uint32_t bits = header >> 16;
        uint32_t delta = header & 0xFFFFu;
        pos++;

        if (delta == 0)
        {
            if (bits == 0)
                continue; // zero word: stale slot in an unwritten buffer area

            uint32_t cont = n_words - pos;
            if (bits != cont)
            {
                sync_error_count++;
                report_error("split marker != remaining word count");
                return;
            }

            if (carryover_count + bits > CAPTURE_PACKET_MAX_WORDS)
            {
                sync_error_count++;
                report_error("carryover overflow");
                carryover_count = 0;
                return;
            }

            memcpy(carryover_words + carryover_count, words + pos, bits * 4);
            carryover_count += bits;
            pos += bits;
            break; // the rest of the bit packet is in the next capture packet
        }

        uint32_t need = expected_words(bits);
        if (pos + need > n_words)
        {
            if (pos == n_words)
                break; // trailing reserved header slot (stale word): ignore
            sync_error_count++;
            report_error("bit packet header needs more words than available");
            return;
        }

        pos = finish_bit_packet(bits, delta, words + pos, need, words, pos + need, n_words);
    }

    uint32_t leftover = n_words - pos;
    if (leftover > 1)
    {
        sync_error_count++;
        report_error("leftover words in capture packet");
    }
}

// Pull one complete capture packet (CAca + uint16 size + size x uint32 words)
// from bit_fifo and feed its words to the bit-packet state machine. Returns
// false when no complete packet is buffered; true when the caller should try
// again. Port of py/getdata.py extract_capture_packet + process_capture_packets.
static bool capture_consume(void)
{
    uint8_t hdr[4];
    uint32_t size;
    uint32_t words[CAPTURE_PACKET_MAX_WORDS];

    if (bit_fifo.count < 2)
        return false;

    if (fifo_peek_bulk(&bit_fifo, hdr, 2) != 2 || hdr[0] != 0xCA || hdr[1] != 0xCA)
    {
        sync_error_count++;
        report_error("capture packet magic CAca missing, resyncing");
        bit_resync_packet();
        return true;
    }

    if (bit_fifo.count < 4)
        return false; // wait for the size field

    if (fifo_peek_bulk(&bit_fifo, hdr, 4) != 4)
        return false;

    size = (uint32_t)hdr[2] | ((uint32_t)hdr[3] << 8);

    if (size < 1 || size > CAPTURE_PACKET_MAX_WORDS)
    {
        sync_error_count++;
        report_error("capture packet size out of range, resyncing");
        fifo_pop_bulk(&bit_fifo, hdr, 2);
        bit_resync_packet();
        return true;
    }

    if (bit_fifo.count < 4 + size * 4)
        return false; // wait for the rest of the packet

    uint8_t tmp[4 + CAPTURE_PACKET_MAX_WORDS * 4];

    if (fifo_peek_bulk(&bit_fifo, tmp, 4 + size * 4) != 4 + size * 4)
        return false;

    fifo_pop_bulk(&bit_fifo, hdr, 4 + size * 4);

    memcpy(words, tmp + 4, size * 4); // skip the magic + size header
    process_capture_words(words, size);
    return true;
}

static const uint16_t CRC16_USB_TAB[256] = {
    0x0000, 0xc0c1, 0xc181, 0x0140, 0xc301, 0x03c0, 0x0280, 0xc241,
    0xc601, 0x06c0, 0x0780, 0xc741, 0x0500, 0xc5c1, 0xc481, 0x0440,
    0xcc01, 0x0cc0, 0x0d80, 0xcd41, 0x0f00, 0xcfc1, 0xce81, 0x0e40,
    0x0a00, 0xcac1, 0xcb81, 0x0b40, 0xc901, 0x09c0, 0x0880, 0xc841,
    0xd801, 0x18c0, 0x1980, 0xd941, 0x1b00, 0xdbc1, 0xda81, 0x1a40,
    0x1e00, 0xdec1, 0xdf81, 0x1f40, 0xdd01, 0x1dc0, 0x1c80, 0xdc41,
    0x1400, 0xd4c1, 0xd581, 0x1540, 0xd701, 0x17c0, 0x1680, 0xd641,
    0xd201, 0x12c0, 0x1380, 0xd341, 0x1100, 0xd1c1, 0xd081, 0x1040,
    0xf001, 0x30c0, 0x3180, 0xf141, 0x3300, 0xf3c1, 0xf281, 0x3240,
    0x3600, 0xf6c1, 0xf781, 0x3740, 0xf501, 0x35c0, 0x3480, 0xf441,
    0x3c00, 0xfcc1, 0xfd81, 0x3d40, 0xff01, 0x3fc0, 0x3e80, 0xfe41,
    0xfa01, 0x3ac0, 0x3b80, 0xfb41, 0x3900, 0xf9c1, 0xf881, 0x3840,
    0x2800, 0xe8c1, 0xe981, 0x2940, 0xeb01, 0x2bc0, 0x2a80, 0xea41,
    0xee01, 0x2ec0, 0x2f80, 0xef41, 0x2d00, 0xedc1, 0xec81, 0x2c40,
    0xe401, 0x24c0, 0x2580, 0xe541, 0x2700, 0xe7c1, 0xe681, 0x2640,
    0x2200, 0xe2c1, 0xe381, 0x2340, 0xe101, 0x21c0, 0x2080, 0xe041,
    0xa001, 0x60c0, 0x6180, 0xa141, 0x6300, 0xa3c1, 0xa281, 0x6240,
    0x6600, 0xa6c1, 0xa781, 0x6740, 0xa501, 0x65c0, 0x6480, 0xa441,
    0x6c00, 0xacc1, 0xad81, 0x6d40, 0xaf01, 0x6fc0, 0x6e80, 0xae41,
    0xaa01, 0x6ac0, 0x6b80, 0xab41, 0x6900, 0xa9c1, 0xa881, 0x6840,
    0x7800, 0xb8c1, 0xb981, 0x7940, 0xbb01, 0x7bc0, 0x7a80, 0xba41,
    0xbe01, 0x7ec0, 0x7f80, 0xbf41, 0x7d00, 0xbdc1, 0xbc81, 0x7c40,
    0xb401, 0x74c0, 0x7580, 0xb541, 0x7700, 0xb7c1, 0xb681, 0x7640,
    0x7200, 0xb2c1, 0xb381, 0x7340, 0xb101, 0x71c0, 0x7080, 0xb041,
    0x5000, 0x90c1, 0x9181, 0x5140, 0x9301, 0x53c0, 0x5280, 0x9241,
    0x9601, 0x56c0, 0x5780, 0x9741, 0x5500, 0x95c1, 0x9481, 0x5440,
    0x9c01, 0x5cc0, 0x5d80, 0x9d41, 0x5f00, 0x9fc1, 0x9e81, 0x5e40,
    0x5a00, 0x9ac1, 0x9b81, 0x5b40, 0x9901, 0x59c0, 0x5880, 0x9841,
    0x8801, 0x48c0, 0x4980, 0x8941, 0x4b00, 0x8bc1, 0x8a81, 0x4a40,
    0x4e00, 0x8ec1, 0x8f81, 0x4f40, 0x8d01, 0x4dc0, 0x4c80, 0x8c41,
    0x4400, 0x84c1, 0x8581, 0x4540, 0x8701, 0x47c0, 0x4680, 0x8641,
    0x8201, 0x42c0, 0x4380, 0x8341, 0x4100, 0x81c1, 0x8081, 0x4040,
};

static const uint8_t CRC5_USB_TAB[256] = {
    0x00, 0x0e, 0x1c, 0x12, 0x11, 0x1f, 0x0d, 0x03, 0x0b, 0x05, 0x17, 0x19, 0x1a, 0x14, 0x06, 0x08,
    0x16, 0x18, 0x0a, 0x04, 0x07, 0x09, 0x1b, 0x15, 0x1d, 0x13, 0x01, 0x0f, 0x0c, 0x02, 0x10, 0x1e,
    0x05, 0x0b, 0x19, 0x17, 0x14, 0x1a, 0x08, 0x06, 0x0e, 0x00, 0x12, 0x1c, 0x1f, 0x11, 0x03, 0x0d,
    0x13, 0x1d, 0x0f, 0x01, 0x02, 0x0c, 0x1e, 0x10, 0x18, 0x16, 0x04, 0x0a, 0x09, 0x07, 0x15, 0x1b,
    0x0a, 0x04, 0x16, 0x18, 0x1b, 0x15, 0x07, 0x09, 0x01, 0x0f, 0x1d, 0x13, 0x10, 0x1e, 0x0c, 0x02,
    0x1c, 0x12, 0x00, 0x0e, 0x0d, 0x03, 0x11, 0x1f, 0x17, 0x19, 0x0b, 0x05, 0x06, 0x08, 0x1a, 0x14,
    0x0f, 0x01, 0x13, 0x1d, 0x1e, 0x10, 0x02, 0x0c, 0x04, 0x0a, 0x18, 0x16, 0x15, 0x1b, 0x09, 0x07,
    0x19, 0x17, 0x05, 0x0b, 0x08, 0x06, 0x14, 0x1a, 0x12, 0x1c, 0x0e, 0x00, 0x03, 0x0d, 0x1f, 0x11,
    0x14, 0x1a, 0x08, 0x06, 0x05, 0x0b, 0x19, 0x17, 0x1f, 0x11, 0x03, 0x0d, 0x0e, 0x00, 0x12, 0x1c,
    0x02, 0x0c, 0x1e, 0x10, 0x13, 0x1d, 0x0f, 0x01, 0x09, 0x07, 0x15, 0x1b, 0x18, 0x16, 0x04, 0x0a,
    0x11, 0x1f, 0x0d, 0x03, 0x00, 0x0e, 0x1c, 0x12, 0x1a, 0x14, 0x06, 0x08, 0x0b, 0x05, 0x17, 0x19,
    0x07, 0x09, 0x1b, 0x15, 0x16, 0x18, 0x0a, 0x04, 0x0c, 0x02, 0x10, 0x1e, 0x1d, 0x13, 0x01, 0x0f,
    0x1e, 0x10, 0x02, 0x0c, 0x0f, 0x01, 0x13, 0x1d, 0x15, 0x1b, 0x09, 0x07, 0x04, 0x0a, 0x18, 0x16,
    0x08, 0x06, 0x14, 0x1a, 0x19, 0x17, 0x05, 0x0b, 0x03, 0x0d, 0x1f, 0x11, 0x12, 0x1c, 0x0e, 0x00,
    0x1b, 0x15, 0x07, 0x09, 0x0a, 0x04, 0x16, 0x18, 0x10, 0x1e, 0x0c, 0x02, 0x01, 0x0f, 0x1d, 0x13,
    0x0d, 0x03, 0x11, 0x1f, 0x1c, 0x12, 0x00, 0x0e, 0x06, 0x08, 0x1a, 0x14, 0x17, 0x19, 0x0b, 0x05,
};

static uint16_t crc16_usb(const uint8_t* data, uint32_t len)
{
    uint32_t crc = 0xFFFF;

    for (uint32_t i = 0; i < len; i++)
        crc = CRC16_USB_TAB[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);

    return (uint16_t)crc;
}

static uint8_t crc5_usb(const uint8_t* data, uint32_t len)
{
    uint32_t crc = 0xFF;

    for (uint32_t i = 0; i < len; i++)
        crc = CRC5_USB_TAB[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);

    return (uint8_t)crc;
}

// Differential decode + remove the 0 inserted after six consecutive 1s.
// Returns the number of bytes produced. *stuff_error is set when a 1 follows
// six 1s (bit-stuffing violation).
static uint32_t unstuffbits(const uint8_t* words, uint32_t word_bytes, uint32_t bit_count,
    uint8_t* out, uint32_t out_max, bool* stuff_error)
{
    uint32_t v = 0x80000000u;
    uint32_t stuff_count = 0, out_size = 0, out_bit = 0, out_byte = 0;
    uint32_t remaining = bit_count;

    *stuff_error = false;

    while (remaining != 0 && word_bytes >= 4)
    {
        uint32_t w = (uint32_t)words[0] | ((uint32_t)words[1] << 8)
            | ((uint32_t)words[2] << 16) | ((uint32_t)words[3] << 24);
        uint32_t bits_here = (remaining < 31) ? remaining : 31;

        words += 4;
        word_bytes -= 4;

        if (bits_here < 31)
            w = (w << (30 - bits_here)) & 0xFFFFFFFFu;

        v = (v ^ (w ^ (w << 1))) & 0xFFFFFFFFu;

        for (uint32_t bit_num = 0; bit_num < bits_here; bit_num++)
        {
            uint32_t bit = (v & 0x80000000u) ? 0 : 1;

            v = (v << 1) & 0xFFFFFFFFu;

            if (stuff_count == 6)
            {
                if (bit)
                    *stuff_error = true;

                stuff_count = 0;
                continue;
            }

            stuff_count = bit ? stuff_count + 1 : 0;

            if (out_size >= out_max)
                return 0;

            out_byte |= bit << out_bit;
            out_bit++;

            if (out_bit == 8)
            {
                out[out_size++] = (uint8_t)out_byte;
                out_byte = 0;
                out_bit = 0;
            }
        }

        remaining -= bits_here;
    }

    return out_size;
}

// pcapng block writer helpers (little endian, as Alex Taradov's capture.c)
static uint8_t blk[OUT_PKT_MAX + 64];
static uint32_t blk_len;

static void blk_begin(void)
{
    blk_len = 0;
}

static void blk_put16(uint16_t v)
{
    blk[blk_len++] = (uint8_t)v;
    blk[blk_len++] = (uint8_t)(v >> 8);
}

static void blk_put32(uint32_t v)
{
    blk[blk_len++] = (uint8_t)v;
    blk[blk_len++] = (uint8_t)(v >> 8);
    blk[blk_len++] = (uint8_t)(v >> 16);
    blk[blk_len++] = (uint8_t)(v >> 24);
}

static void blk_put_data(const uint8_t* d, uint32_t n)
{
    memcpy(blk + blk_len, d, n);
    blk_len += n;
}

static void blk_pad(void)
{
    while (blk_len & 3)
        blk[blk_len++] = 0;
}

static void blk_option(uint16_t code, const char* str)
{
    uint16_t len = (uint16_t)strlen(str);

    blk_put16(code);
    blk_put16(len);
    blk_put_data((const uint8_t*)str, len);
    blk_pad();
}

static bool blk_end(uint32_t type)
{
    uint32_t total = blk_len + 12;

    if (total > sizeof(blk))
        return false;

    // Single write per block, like Alex Taradov's send_buffer(): prepend
    // the 8-byte header, append the trailing length, one fwrite.
    memmove(blk + 8, blk, blk_len);
    blk[0] = (uint8_t)type;
    blk[1] = (uint8_t)(type >> 8);
    blk[2] = (uint8_t)(type >> 16);
    blk[3] = (uint8_t)(type >> 24);
    blk[4] = (uint8_t)total; blk[5] = (uint8_t)(total >> 8);
    blk[6] = (uint8_t)(total >> 16); blk[7] = (uint8_t)(total >> 24);
    blk[blk_len + 8] = (uint8_t)total;
    blk[blk_len + 9] = (uint8_t)(total >> 8);
    blk[blk_len + 10] = (uint8_t)(total >> 16);
    blk[blk_len + 11] = (uint8_t)(total >> 24);

    return fwrite(blk, 1, blk_len + 12, fifo_file) == blk_len + 12;
}

// SHB + IDB (DLT 288, if_tsresol = 9 => ns). Called once per capture.
static bool pcapng_write_headers(void)
{
    blk_begin();
    blk_put32(0x1A2B3C4Du); // byte-order magic
    blk_put16(1); blk_put16(0);
    blk_put32(0xFFFFFFFFu); blk_put32(0xFFFFFFFFu); // section length unknown
    blk_option(2, "RP2040 USB 2.0 sniffer"); // shb_hardware
    blk_option(0, "");
    if (!blk_end(PCAPNG_SHB))
        return false;

    blk_begin();
    blk_put16(LINKTYPE_USB_2_0); blk_put16(0);
    blk_put32(0xFFFFu); // snaplen
    blk_option(2, "usb"); // if_name
    // if_tsresol = 9 (10^-9), value length 1
    blk_put16(9); blk_put16(1); blk_put_data((const uint8_t*)"\x09", 1); blk_pad();
    blk_put16(0); blk_put16(0); // opt_endofopt
    if (!blk_end(PCAPNG_IDB))
        return false;

    return true;
}

// One EPB. ts is ns since the epoch; data starts with the PID byte.
static bool pcapng_write_packet(uint64_t ts_ns, const uint8_t* data, uint32_t size)
{
    blk_begin();
    blk_put32(0); // interface id
    blk_put32((uint32_t)(ts_ns >> 32));
    blk_put32((uint32_t)ts_ns);
    blk_put32(size); blk_put32(size);
    blk_put_data(data, size);
    blk_pad();
    return blk_end(PCAPNG_EPB);
}

// Unstuff the words and write one EPB (SYNC stripped, PID first).
static void words_to_packet(const uint8_t* words, uint32_t word_bytes, uint32_t bit_count)
{
    bool stuff_err = false;
    bool crc_bad = false;
    uint8_t* pkt = unstuffed_buf;
    uint32_t len;

    // Optional debug dump of the unstuff inputs (set by the replay harness).
    if (dbg_dump)
    {
        fwrite(&bit_count, 4, 1, dbg_dump);
        fwrite(&word_bytes, 4, 1, dbg_dump);
        fwrite(words, 1, word_bytes, dbg_dump);
    }

    uint32_t n = unstuffbits(words, word_bytes, bit_count, unstuffed_buf, sizeof(unstuffed_buf), &stuff_err);

    if (n == 0)
        return;

    if (n >= 2)
    {
        // CRC5/CRC16 check (same residues as getdata.py) ? informational
        // only; the packet is written anyway and Wireshark flags bad CRCs.
        uint8_t pid = pkt[1] & 0x0F;

        if (pid == 5 || pid == 9 || pid == 1 || pid == 13 || pid == 4 || pid == 8)
            crc_bad = (crc5_usb(pkt + 2, n - 2) != 0x09);
        else if (pid == 3 || pid == 11 || pid == 7 || pid == 15)
            crc_bad = (crc16_usb(pkt + 2, n - 2) != 0xB001);

        if (crc_bad)
            fprintf(stderr, "rp2040_usb_sniffer_extcap: bad CRC (pid %u)\n", pid);
    }

    // DLT 288 expects the PID first; unstuffbits output starts with SYNC.
    if (pkt[0] == 0x80 || pkt[0] == 0x81)
    {
        pkt++;
        n--;
    }

    if (n < 1)
        return;

    if (n >= sizeof(unstuffed_buf))
        return;

    len = n;

    if (!pcapng_write_packet(time_anchor_ns + (uint64_t)packet_abs_us * 1000ULL, pkt, len))
    {
        report_error("fifo write failed (reader closed), stopping");
        stop_requested = 1;
        return;
    }

    packets_written++;
}

// 1. Called by Wireshark on startup to list your sniffer on the welcome screen
static void extcap_print_interfaces(void) {
    printf("extcap {version=1.0.0}\n");
    printf("interface {value=%s}{display=Full and Low speed USB 2.0 Sniffer rp2040}\n", INTERFACE_NAME);
}

// 2. Called by Wireshark to identify the packet encapsulation format
static void extcap_print_dlts(void) {
    printf("dlt {number=%d}{name=USB_2_0}{display=USB 2.0}\n", LINKTYPE_USB_2_0);
}

// 3. Called by Wireshark when you click the gear icon next to your interface
static void extcap_print_config(void) {
    // --port (Dropdown populated dynamically with active COM ports)
    printf("arg {number=0}{call=--port}{display=COM Port}{type=selector}{tooltip=Select sniffer virtual COM port}\n");
    print_matching_com_ports(0);

    // --speed (Dropdown for FS / LS)
    printf("arg {number=1}{call=--speed}{display=USB Speed}{type=selector}{default=fs}{tooltip=Select sniffed USB bus speed}\n");
    printf("value {arg=1}{value=fs}{display=Full Speed (12 Mbps)}{default=true}\n");
    printf("value {arg=1}{value=ls}{display=Low Speed (1.5 Mbps)}{default=false}\n");

    // --reset (Checkbox)
    printf("arg {number=2}{call=--reset}{display=Reset USB Bus}{type=boolflag}{default=true}"
        "{tooltip=Reset USB bus at beginning of every capture}\n");

    // --trigger (Checkbox)
    printf("arg {number=3}{call=--trigger}{display=Wait for Trigger}{type=boolflag}{default=false}"
        "{tooltip=Wait for trigger condition before capturing}\n");

    // --limit (Integer input)
    printf("arg {number=4}{call=--limit}{display=Packet Limit}{type=integer}{default=0}"
        "{tooltip=Stop capture after N packets (0 = unlimited)}\n");
}



// Open the sniffer CDC port. Returns INVALID_HANDLE_VALUE on failure.
static HANDLE serial_open(const char* port)
{
    char path[80];
    DCB dcb;
    COMMTIMEOUTS to;

    if (port == NULL || port[0] == '\0' || strlen(port) > 60)
        return INVALID_HANDLE_VALUE;

    _snprintf(path, sizeof(path), "\\\\.\\%s", port);

    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);

    if (h == INVALID_HANDLE_VALUE)
    {
        fprintf(stderr, "rp2040_usb_sniffer_extcap: CreateFile(%s) failed, err=%lu\n", path, (unsigned long)GetLastError());
        return INVALID_HANDLE_VALUE;
    }

    SetupComm(h, SERIAL_RX_BUFFER, 1024);

    if (!GetCommState(h, &dcb))
    {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }

    // Baud rate is ignored by TinyUSB CDC; 9600 8N1 matches pyserial's default.
    dcb.BaudRate = CBR_9600;
    dcb.ByteSize = 8;
    dcb.Parity = NOPARITY;
    dcb.StopBits = ONESTOPBIT;
    dcb.fBinary = TRUE;
    dcb.fParity = FALSE;
    dcb.fOutxCtsFlow = FALSE;
    dcb.fOutxDsrFlow = FALSE;
    dcb.fDtrControl = DTR_CONTROL_ENABLE; // DTR must be up or the firmware stops streaming
    dcb.fRtsControl = RTS_CONTROL_ENABLE;
    dcb.fOutX = FALSE;
    dcb.fInX = FALSE;

    if (!SetCommState(h, &dcb))
    {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }

    // A non-zero total timeout is required: the firmware can stream
    // continuously, and with total=0 a ReadIntervalTimeout-only setting
    // would block forever waiting for an idle gap that never comes.
    to.ReadIntervalTimeout = 50;
    to.ReadTotalTimeoutConstant = 100;
    to.ReadTotalTimeoutMultiplier = 0;
    to.WriteTotalTimeoutConstant = 1000;
    to.WriteTotalTimeoutMultiplier = 0;

    if (!SetCommTimeouts(h, &to))
    {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }

    return h;
}

// Configure the sniffer and run the capture loop until stopped.
// Mirrors py/getdata.py main(): p, speed, reconnect, trigger, drain, b.
static bool sniff_usb(const char* com_port, bool low_speed, bool reset_at_capture,
    bool wait_for_trigger, uint32_t limit)
{
    HANDLE h;

    fifo_init(&rx_fifo, rx_storage, RX_FIFO_SIZE);
    fifo_init(&bit_fifo, bit_storage, BIT_FIFO_SIZE);

    packets_written = 0;
    packet_time_valid = false;
    packet_abs_us = 0;
    carryover_count = 0;
    sync_error_count = 0;
    lz4_frames_bad = 0;
    capture_limit = limit;
    stop_requested = 0;

    h = serial_open(com_port);

    if (h == INVALID_HANDLE_VALUE)
    {
        report_error("could not open the sniffer COM port");
        return false;
    }

    serial_port = h;

    // Normal exits only; Wireshark's Stop is TerminateProcess and runs no
    // user code (the firmware then stops itself when the port closes).
    if (!atexit_registered)
    {
        atexit(cleanup_on_exit);
        SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
        atexit_registered = true;
    }

    serial_write_ctrl(h, CMD_STOP);
    Sleep(100);

    serial_write_ctrl(h, low_speed ? CMD_SPEED_LS : CMD_SPEED_FS);
    Sleep(50);

    serial_write_ctrl(h, reset_at_capture ? CMD_RECONNECT_ON : CMD_RECONNECT_OFF);
    Sleep(20);

    serial_write_ctrl(h, wait_for_trigger ? CMD_TRIGGER_ON : CMD_TRIGGER_OFF);
    Sleep(20);

    serial_drain(h);

    // Time anchor before the first C0c0: host time when capture starts.
    pcapng_reset_time_anchor();
    serial_write_ctrl(h, CMD_START);

    while (!stop_requested)
    {
        DWORD read = 0;

        if (rx_fifo.capacity - rx_fifo.count < SERIAL_READ_CHUNK)
        {
            report_error("rx_fifo full, stopping");
            break;
        }

        if (!ReadFile(h, serial_chunk, SERIAL_READ_CHUNK, &read, NULL))
        {
            DWORD e = GetLastError();
            fprintf(stderr, "rp2040_usb_sniffer_extcap: serial read failed (err=%lu), stopping\n", (unsigned long)e);
            break;
        }

        if (read == 0)
            continue; // timeout: loop and re-check stop_requested

        if (fifo_push_bulk(&rx_fifo, serial_chunk, read) != read)
        {
            report_error("rx_fifo push failed, stopping");
            break;
        }

        while (!stop_requested && lz4_frame_consume())
            ;

        while (!stop_requested && capture_consume())
            ;

        // Flush once per iteration, after all packets parsed from this
        // serial chunk are queued. The 1 MiB stdio buffer absorbs bursts
        // and flushes itself when full, so bursts cost few syscalls while
        // the pipe still sees data promptly.
        if (fifo_file != NULL)
            fflush(fifo_file);

        if (capture_limit && packets_written >= capture_limit)
        {
            fprintf(stderr, "rp2040_usb_sniffer_extcap: capture limit %lu reached\n", (unsigned long)capture_limit);
            break;
        }
    }

    fprintf(stderr, "rp2040_usb_sniffer_extcap: capture loop ended (stop_requested=%ld packets=%lu)\n",
        (long)stop_requested, (unsigned long)packets_written);
    return true;
}


int main(int argc, char* argv[]) {
    bool do_interfaces = false;
    bool do_dlts = false;
    bool do_config = false;
    bool do_capture = false;

    const char* fifo_path = NULL;
    const char* com_port = "COM3";
    uint8_t     speed = 0;     // 0 = FS, 1 = LS
    bool        reset_at_capture = true;
    bool        wait_for_trigger = false;
    uint32_t    limit = 0;

    // Suppress default stderr error messages from ws_getopt_long for unknown Wireshark flags
    ws_opterr = 0;

    int opt;
    while ((opt = ws_getopt_long(argc, argv, "h", longopts, NULL)) != -1) {
        switch (opt) {
        case OPT_EXTCAP_INTERFACES:
            do_interfaces = true;
            break;

        case OPT_EXTCAP_DLTS:
            do_dlts = true;
            break;

        case OPT_EXTCAP_CONFIG:
            do_config = true;
            break;

        case OPT_EXTCAP_INTERFACE:
        case OPT_EXTCAP_VERSION:
            // Accepted from Wireshark; ws_optarg holds the string if needed
            break;

        case OPT_CAPTURE:
            do_capture = true;
            break;

        case OPT_FIFO:
            fifo_path = ws_optarg;
            break;

        case OPT_PORT:
            com_port = ws_optarg;
            break;

        case OPT_SPEED:
            speed = (strcmp(ws_optarg, "ls") == 0) ? 1 : 0;
            break;

        case OPT_RESET:
            // Wireshark passes boolflags either as "--fold" (ws_optarg == NULL)
            // or "--fold=true" / "--fold=1"
            if (ws_optarg == NULL) {
                reset_at_capture = true;
            }
            else {
                reset_at_capture = (strcmp(ws_optarg, "true") == 0 || strcmp(ws_optarg, "1") == 0);
            }
            break;
        case OPT_TRIGGER:
            // Wireshark passes boolflags either as "--fold" (ws_optarg == NULL)
            // or "--fold=true" / "--fold=1"
            if (ws_optarg == NULL) {
                wait_for_trigger = true;
            }
            else {
                wait_for_trigger = (strcmp(ws_optarg, "true") == 0 || strcmp(ws_optarg, "1") == 0);
            }
            break;

        case OPT_LIMIT:
            limit = (uint32_t)strtoul(ws_optarg, NULL, 10);
            break;

        case 'h':
        case OPT_HELP:
            print_help(argv[0]);
            return 0;

        case '?':
        default:
            // Ignore any extra metadata flags Wireshark adds in newer releases
            break;
        }
    }

    if (do_interfaces) { extcap_print_interfaces(); return 0; }
    if (do_dlts) { extcap_print_dlts(); return 0; }
    if (do_config) { extcap_print_config(); return 0; }

    if (do_capture && fifo_path != NULL) {
        // Open the pipe and emit SHB + IDB first, so Wireshark holds a valid
        // file even if the port cannot be opened.
        fifo_file = fopen(fifo_path, "wb");

        if (fifo_file == NULL) {
            report_error("could not open the --fifo pipe");
            return 1;
        }

        // Larger stdio buffer for the pipe to Wireshark.
        if (setvbuf(fifo_file, fifo_file_buffer, _IOFBF, sizeof(fifo_file_buffer)) != 0) {
            report_error("could not set the --fifo buffer");
            return 1;
        }

        if (!pcapng_write_headers()) {
            report_error("could not write the pcapng headers");
            cleanup_on_exit();
            return 1;
        }

        fflush(fifo_file);

        sniff_usb(com_port, speed != 0, reset_at_capture, wait_for_trigger, limit);
        cleanup_on_exit();
        return 0;
    }

    print_help(argv[0]);
    return 0;
}
