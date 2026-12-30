// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV
//
// Based on the TinyUSB/Pico SDK CDC example (BSD-3-Clause).

#include "tusb.h"
#include "pico/unique_id.h"
#include <stdio.h>

/* ==================================================================== 
 * 1. CONFIGURATION & CONSTANTS
 * ==================================================================== */

// Raspberry Pi Vid/Pid or custom ones
#define USBD_VID     0x2E8A // Raspberry Pi VID
#define USBD_PID     0x000A // Raspberry Pi Pico SDK CDC

#define USBD_BCD     0x0200 // USB 2.0 Specification

// Interface Numbers
enum {
    ITF_NUM_CDC = 0,
    ITF_NUM_CDC_DATA,
    ITF_NUM_TOTAL
};

// Endpoint Addresses (0x80 bitmask indicates an IN endpoint)
#define EPNUM_CDC_NOTIF   0x81
#define EPNUM_CDC_OUT     0x02
#define EPNUM_CDC_IN      0x82

// Total configuration descriptor length 
#define CONFIG_TOTAL_LEN  (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN)

/* ==================================================================== 
 * 2. DEVICE DESCRIPTOR
 * ==================================================================== */
tusb_desc_device_t const desc_device = {
    .bLength            = sizeof(tusb_desc_device_t),
    .bDescriptorType    = TUSB_DESC_DEVICE,
    .bcdUSB             = USBD_BCD,
    
    // CDC requires Miscellaneous / IAD class if multi-interface, 
    // but Single CDC can use communication class directly.
    .bDeviceClass       = TUSB_CLASS_MISC,
    .bDeviceSubClass    = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol    = MISC_PROTOCOL_IAD,
    
    .bMaxPacketSize0    = CFG_TUD_ENDPOINT0_SIZE,

    .idVendor           = USBD_VID,
    .idProduct          = USBD_PID,
    .bcdDevice          = 0x0100,

    .iManufacturer      = 0x01,
    .iProduct           = 0x02,
    .iSerialNumber      = 0x03,
    .bNumConfigurations = 0x01
};

// Invoked when receiving GET DEVICE DESCRIPTOR request
uint8_t const * tud_descriptor_device_cb(void) {
    return (uint8_t const *) &desc_device;
}

/* ==================================================================== 
 * 3. CONFIGURATION DESCRIPTOR
 * ==================================================================== */
uint8_t const desc_configuration[] = {
    // Config number, interface count, string index, total length, attribute, power in mA
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),

    // CDC Interface Descriptor
    // Parameters: Interface number, string index, EP notification address and size, EP data address (out, in) and size
    TUD_CDC_DESCRIPTOR(ITF_NUM_CDC, 4, EPNUM_CDC_NOTIF, 8, EPNUM_CDC_OUT, EPNUM_CDC_IN, 64)
};

// Invoked when receiving GET CONFIGURATION DESCRIPTOR request
uint8_t const * tud_descriptor_configuration_cb(uint8_t index) {
    (void) index; // Multi-configuration not used here
    return desc_configuration;
}

/* ==================================================================== 
 * 4. STRING DESCRIPTORS
 * ==================================================================== */

// Array of pointer to string descriptors
char const* string_desc_arr [] = {
    (const char[]) { 0x09, 0x04 }, // 0: Supported language is English (0x0409)
    "Raspberry Pi",                // 1: Manufacturer
    "Pico CDC Device",             // 2: Product
    "",                            // 3: Serial Number (Will be dynamically read from flash unique ID)
    "CDC Interface"                // 4: Interface Descriptor string
};

// Global buffer to store the hex-string translation of the 64-bit ID
// 8 bytes = 16 hex characters + 1 null terminator character
static char dynamic_serial_str[17]; 
static uint16_t _desc_str[32];

/// Invoked when receiving GET STRING DESCRIPTOR request
uint16_t const* tud_descriptor_string_cb(uint8_t index, uint16_t langid) {
    (void) langid;
    uint8_t chr_count;

    if (index == 0) {
        memcpy(&_desc_str[0], string_desc_arr[0], 2);
        chr_count = 1;
    } else {
        const char* str;

        // Check if the host is requesting index 3 (The Serial Number)
        if (index == 3) {
            // Instantiate Pico SDK's unique ID structure
            pico_unique_board_id_t board_id;
            
            // Retrieve the 8-byte unique hardware flash ID
            pico_get_unique_board_id(&board_id);
            
            // Convert the raw byte array into a human-readable 16-character hex string
            snprintf(dynamic_serial_str, sizeof(dynamic_serial_str), 
                     "%02X%02X%02X%02X%02X%02X%02X%02X",
                     board_id.id[0], board_id.id[1], board_id.id[2], board_id.id[3],
                     board_id.id[4], board_id.id[5], board_id.id[6], board_id.id[7]);
            
            str = dynamic_serial_str;
        } else if (index == 0xfa) {
            str = "b7fbb9a2-b7bd-4810-8245-8cd1456";
        }
        else {
            // Fall back to standard static text arrays for names
            if (!(index < sizeof(string_desc_arr)/sizeof(string_desc_arr[0]))) return NULL;

            str = string_desc_arr[index];
        }

        // Cap at maximum buffer limits
        chr_count = strlen(str);
        if (chr_count > 31) chr_count = 31;

        // Convert standard single-byte ASCII characters into standard USB dual-byte UTF-16
        for(uint8_t i=0; i<chr_count; i++) {
            _desc_str[1+i] = str[i];
        }
    }

    // Set first byte as character width length and second byte as USB string descriptor type
    _desc_str[0] = (TUSB_DESC_STRING << 8) | (2 * chr_count + 2);

    return _desc_str;
}