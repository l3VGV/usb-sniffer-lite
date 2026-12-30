// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV
//
// Based on the TinyUSB/Pico SDK example configuration.

#ifndef _TUSB_CONFIG_H_
#define _TUSB_CONFIG_H_

#define CFG_TUSB_MCU             OPT_MCU_RP2040
#define CFG_TUSB_RHPORT0_MODE    (OPT_MODE_DEVICE | OPT_MODE_FULL_SPEED)


#define TUD_OPT_RP2040_USB_DEVICE_UFRAME_FIX 0
#define CFG_TUD_MAX_SPEED 1

// Define which classes you want to use (e.g., CDC/Serial)
#define CFG_TUD_CDC              1
#define CFG_TUD_MSC              0
#define CFG_TUD_HID              0

// Hardware Endpoint Buffer Size (Max packet size for FS Bulk is 64 bytes)
#define CFG_TUD_CDC_EP_BUFSIZE   2048

// High-level Application FIFOs (Double-buffering at the application layer)
// Setting these to multiples of 64 allows continuous streaming without stalling
#define CFG_TUD_CDC_RX_BUFSIZE   2048
#define CFG_TUD_CDC_TX_BUFSIZE   4096

#define CFG_TUD_INTERRUPT 1


#endif