// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026, l3VGV
// https://github.com/l3VGV
//
// Portions derived from Alex Taradov's usb-sniffer-lite (BSD-3-Clause):
// https://github.com/ataradov/usb-sniffer-lite

#include <stdio.h>
#include "pico/stdlib.h"
#include "pico/multicore.h"
#include "hardware/dma.h"
#include "hardware/pio.h"
#include "hardware/timer.h"
#include "hardware/watchdog.h"
#include "hardware/clocks.h"

#include "hardware/irq.h"
#include "hardware/resets.h"

#include "tusb.h"

#include "lz4.h"


#include "pio_asm.h"

//for debuging on release flag, remove after
#ifndef NDEBUG
  #pragma GCC push_options
  #pragma GCC optimize ("O0")
#endif


#define LED_RED 26
#define LED_CAPTURE 27

#define PIN_USB_RECONNECT 9    // High disconnects VBUS and D+/D-; low reconnects them
#define PIN_DP 10
#define PIN_DM 11
#define PIN_INTERNAL_START 12

#define PIN_TRIGGER 18

uint8_t send_buffer[CFG_TUD_CDC_TX_BUFSIZE];
uint32_t dataSend = 0;
uint32_t dataSend_append = 0;

// Generic byte ring FIFO (single producer, single consumer).
// Each instance uses its own caller-provided storage buffer.
// head is written only by the producer, tail only by the consumer. Both are
// monotonic counters (never wrapped in the variable), so head - tail is the
// byte count even across the 32-bit wrap, and no shared counter is needed.
typedef struct
{
  uint8_t *storage;
  uint32_t capacity;
  volatile uint32_t head;
  volatile uint32_t tail;
} fifo_t;

static inline uint32_t fifo_count(const fifo_t *fifo)
{
  return fifo->head - fifo->tail;
}

static inline uint32_t fifo_free(const fifo_t *fifo)
{
  return fifo->capacity - (fifo->head - fifo->tail);
}

// compressed USB TX FIFO
#define COMPRESSED_BUFFER_SIZE (192 * 1024)
#define CAPTURED_BUFFER_SIZE 2048

#define lz4buffer_size (LZ4_COMPRESSBOUND(CAPTURED_BUFFER_SIZE) + 128)
uint8_t lz4buffer[lz4buffer_size] __aligned(2);//was 4, but since we will start with + 6, it will be aligned to 4


static uint8_t compressed_buffer[COMPRESSED_BUFFER_SIZE]  __aligned(4);
static fifo_t compressed_fifo;

static uint8_t captured_buffer[CAPTURED_BUFFER_SIZE]  __aligned(4);
static uint8_t captured_to_compress[CAPTURED_BUFFER_SIZE]  __aligned(4);
static fifo_t captured_fifo;


// PIO word ring: single-producer (pio_rx_isr) / single-consumer (capture()).
// head is written only by the ISR, tail only by the packer. Both are
// monotonic counters, so head - tail is the word count and x % elem is the
// index. Size is a power of two so the modulo compiles to a mask.
#define pio_buf_l_elem 1024
  typedef struct 
  {
    uint32_t v;
    uint32_t ts;
  } pio_data_t;  
static pio_data_t pio_words_fifo[pio_buf_l_elem];
static volatile uint32_t pio_words_head = 0;
static volatile uint32_t pio_words_tail = 0;
static volatile bool pio_ring_overflow = false;


#define capture_buffer_size 256
#define capture_packet_data_size ((capture_buffer_size - 2 * sizeof(uint16_t))/4)

// capture packet block: 2 bytes magic + 2 bytes size + payload
typedef struct
{
  uint16_t magic;
  uint16_t size;
  uint32_t  data[capture_packet_data_size];
} capture_packet_t;

capture_packet_t capture_packet_buffer __aligned(4);

void fifo_init(fifo_t *fifo, uint8_t *storage, uint32_t capacity);
void fifo_reset(fifo_t *fifo);
uint32_t fifo_push_bulk(fifo_t *fifo, const uint8_t *src, uint32_t count);
uint32_t fifo_pop_bulk(fifo_t *fifo, uint8_t *dst, uint32_t count);

volatile bool capture_active = false;
volatile bool start_with_trigger = false;
volatile bool start_with_reconnect = false; // Disconnect and reconnect the sniffed USB bus before capture to force enumeration
volatile uint32_t capture_limit = 0; // how much packets to capture, not implemented
volatile bool capture_speed_is_fs = true;

volatile bool need_to_blink = false;

const uint16_t magicStart_packet = 0xCAca;
const uint16_t magicStart_long_packet = 0x0000;
const uint32_t magicStart_time_packet = 0xC0c0C0c0;
const uint16_t magicStart_lz4 = 0xFAfa;


void stop_transmittion(void);
void start_bin_transmittion(void);
void usbbus_reconnect(void);
void transmittion_data_init(void);

void core1_main(void);
PIO m_pio_1 = pio1, m_pio_0 = pio0;
uint m_pio_1_sm0 = 0, m_pio_0_sm0 = 0;

///

void set_error_led(bool);
void set_capture_led(bool);
void info_blink_red(void);

int poll_cmd(void);
void send_to_core0(int cmd);
void send_to_core1(int cmd);

void compress_data(void);

//--------------------------------------------------------------------+
// Device callbacks
//--------------------------------------------------------------------+

// Invoked when device is mounted
void tud_mount_cb(void)
{
}

// Invoked when device is unmounted
void tud_umount_cb(void)
{
}

// Invoked when usb bus is suspended
// remote_wakeup_en : if host allow us  to perform remote wakeup
// Within 7ms, device must draw an average of current less than 2.5 mA from bus
void tud_suspend_cb(bool remote_wakeup_en)
{
  (void)remote_wakeup_en;
}

// Invoked when usb bus is resumed
void tud_resume_cb(void)
{
}

//--------------------------------------------------------------------+
// USB CDC
//--------------------------------------------------------------------+

// Invoked when cdc when line state changed e.g connected/disconnected
void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
  (void)itf;
  (void)rts;

  // TODO set some indicator
  if (dtr)
  {
    // Terminal connected
    stop_transmittion();
    transmittion_data_init();    
  }
  else
  {
    // Terminal disconnected
    stop_transmittion();
    transmittion_data_init();
  }
}

void __not_in_flash_func(tud_cdc_tx_complete_cb)(uint8_t itf)
{
  uint32_t can_send = MIN(fifo_count(&compressed_fifo), tud_cdc_n_write_available(itf));

  if (can_send)
  {
    fifo_pop_bulk(&compressed_fifo, send_buffer, can_send);

    tud_cdc_write(send_buffer, can_send);

    dataSend_append += can_send;
    dataSend += can_send;
  }
}

// Invoked when CDC interface received data from host
void tud_cdc_rx_cb(uint8_t itf)
{
  char buf[64];
  uint32_t count = tud_cdc_read(buf, sizeof(buf));

  for (uint32_t i = 0; i < count; i++)
  {

    if (buf[i] == 'b')
    {
      start_bin_transmittion();
    }

    if (buf[i] == 'r')
      send_to_core1(buf[i]);

    if (buf[i] == 'c')
      start_with_reconnect = true;
    if (buf[i] == 'v')
      start_with_reconnect = false;

    if (buf[i] == 't')
      start_with_trigger = true;
    if (buf[i] == 'T')
      start_with_trigger = false;
      
    if (buf[i] == 'l' || buf[i] == 'f')
      send_to_core1(buf[i]);  

    // if(buf[i] == 's') start_display();//start capture, local usb to string decode, and text representation sent back to host
    // is it posible to do real time decoding, control and texting in pico? or atleast capture N packets and show

    if (buf[i] == 'p')
      stop_transmittion();

    // if(buf[i] == 't') send_tick_us(); // reply with current clock tick
  }
}
//////////////////////////////////////////////////////////////////////////////////////

bool __not_in_flash_func(usb_task_callback)(__unused struct repeating_timer *t)
{
  tud_task();
  return true;
}



void transmittion_data_init(void)
{
  fifo_reset(&compressed_fifo);

  tud_cdc_write_clear();

  dataSend = 0;
  dataSend_append = 0;
}

void fifo_init(fifo_t *fifo, uint8_t *storage, uint32_t capacity)
{
  fifo->storage = storage;
  fifo->capacity = capacity;
  fifo->head = 0;
  fifo->tail = 0;
}

void fifo_reset(fifo_t *fifo)
{
  fifo->head = 0;
  fifo->tail = 0;
}

uint32_t __not_in_flash_func(fifo_push_bulk)(fifo_t *fifo, const uint8_t *src, uint32_t count)
{
  if (!fifo || !src || !count || !fifo->capacity)
    return 0;
  if (count > fifo_free(fifo))
    return 0;

  // capacity need not be a power of two, so wrap by modulo rather than mask.
  uint32_t h = fifo->head % fifo->capacity;
  uint32_t canCopy = fifo->capacity - h;
  if (canCopy > count)
    canCopy = count;

  memcpy(fifo->storage + h, src, canCopy);

  if (canCopy < count)
    memcpy(fifo->storage, src + canCopy, (count - canCopy));

  __dmb();  // data must be visible before head publishes it
  fifo->head += count;
  return count;
}

uint32_t __not_in_flash_func(fifo_pop_bulk)(fifo_t *fifo, uint8_t *dst, uint32_t count)
{
  if (!fifo || !dst || !count)
    return 0;
  if (count > fifo_count(fifo))
    return 0;

  uint32_t t = fifo->tail % fifo->capacity;
  uint32_t canCopy = fifo->capacity - t;
  if (canCopy > count)
    canCopy = count;

  memcpy(dst, fifo->storage + t, canCopy);

  if (canCopy < count)
    memcpy(dst + canCopy, fifo->storage, (count - canCopy));

  __dmb();  // finish reading before tail releases the space
  fifo->tail += count;
  return count;
}

void stop_transmittion(void)
{
  send_to_core1('p');
}

void start_bin_transmittion(void)
{
  send_to_core1('b');
}

void usbbus_reconnect(void)
{
  // Disconnect VBUS and D+/D-, then reconnect them.
  gpio_put(PIN_USB_RECONNECT, true);
  sleep_ms(250);
  gpio_put(PIN_USB_RECONNECT, false);
}


//////////////////////////////////////////////////////////////////////////////////////

void info_blink_task(void)
{
  if (!need_to_blink)
    return;

  static bool pinstate = false;
  pinstate = !pinstate;
  gpio_put(PICO_DEFAULT_LED_PIN, pinstate);
  need_to_blink = false;
}

void set_error_led(bool set)
{
#ifndef NDEBUG
  if(set) __breakpoint();
#endif  
  gpio_put(LED_RED, set);
}

void set_capture_led(bool set)
{
  gpio_put(LED_CAPTURE, set);
}

void info_blink_red(void)
{
  static bool pinstate = false;
  pinstate = !pinstate;
  set_error_led(pinstate);
}

bool alarm_callback(__unused struct repeating_timer *t)
{
  need_to_blink = true;
  return true;
}

void user_gpio_init(void)
{
  gpio_init(PICO_DEFAULT_LED_PIN);
  gpio_set_dir(PICO_DEFAULT_LED_PIN, GPIO_OUT);

  // LED of capture acticivy
  gpio_init(LED_CAPTURE);
  gpio_set_dir(LED_CAPTURE, GPIO_OUT);

  // ERROR LED, when somsn BAD hapend
  gpio_init(LED_RED);
  gpio_set_dir(LED_RED, GPIO_OUT);

  // USB RECONNECT: disconnect and reconnect the sniffed USB bus
  gpio_init(PIN_USB_RECONNECT);
  gpio_set_dir(PIN_USB_RECONNECT, GPIO_OUT);  
  gpio_put(PIN_USB_RECONNECT, false);

  // start capture trigger
  gpio_init(PIN_TRIGGER);
  gpio_set_dir(PIN_TRIGGER, GPIO_IN);
  gpio_pull_up(PIN_TRIGGER);

  // PIO input pins
  gpio_init(PIN_DP);
  gpio_set_function(PIN_DP, GPIO_FUNC_PIO0);

  gpio_init(PIN_DM);
  gpio_set_function(PIN_DM, GPIO_FUNC_PIO0);

  gpio_init(PIN_INTERNAL_START);
  gpio_set_function(PIN_INTERNAL_START, GPIO_FUNC_PIO1);
}

////////////////

static void __isr __no_inline_not_in_flash_func(irq_core1_to_core0)(void)
{
  uint32_t core1_to_core0_data[8] = {0};
  uint32_t items_received = 0;

  while (multicore_fifo_rvalid() && items_received < (sizeof(core1_to_core0_data) / sizeof(core1_to_core0_data[0])))
    core1_to_core0_data[items_received++] = multicore_fifo_pop_blocking();

  for (uint32_t ir = 0; ir < items_received; ir++)
  {
    if (!core1_to_core0_data[ir])
      break;

    if (core1_to_core0_data[ir] == 'p')
    {
      continue;
    }

    if (core1_to_core0_data[ir] == 's')
    {
      // Core 1 is about to push into captured_fifo; it never resets it
      // itself, so every FIFO reset happens on this core.
      fifo_reset(&captured_fifo);
      transmittion_data_init();
      multicore_fifo_push_blocking('S');  // ack: Core 1 may start pushing now
      continue;
    }
  }

  multicore_fifo_clear_irq();
}

////////////

void sniff_pio_sm_init(void)
{
  // SPDX-License-Identifier: BSD-3-Clause
  // Copyright (c) 2022, Alex Taradov <alex@taradov.com>. All rights reserved.
  // original code of  Alex Taradov <alex@taradov.com> https://github.com/ataradov/usb-sniffer-lite

  /* --- Take PIO0 and PIO1 through a reset cycle --- */
  reset_block(RESETS_RESET_PIO0_BITS | RESETS_RESET_PIO1_BITS);
  // 2do do we need nops here?
  unreset_block_wait(RESETS_RESET_PIO0_BITS | RESETS_RESET_PIO1_BITS);

  static const uint16_t pio0_ops[] =
      {
          // idle:
          /* 0 */ OP_MOV | MOV_DST_X | MOV_SRC_NULL | MOV_OP_INVERT,   // Reset the bit counter
          /* 1 */ OP_WAIT | WAIT_POL_1 | WAIT_SRC_PIN | WAIT_INDEX(0), // Wait until the bus goes idle
          /* 2 */ OP_WAIT | WAIT_POL_0 | WAIT_SRC_PIN | WAIT_INDEX(0), // Wait for the SOP

          // start0:
          /* 3 */ OP_NOP | OP_DELAY(1), // Skip to the middle of the bit

          // read0:
          /* 4 */ OP_JMP | JMP_COND_X_NZ_PD | JMP_ADDR(5 /*next*/),     // Decrement the bit counter
          /* 5 */ OP_IN | IN_SRC_PINS | IN_CNT(1),                      // Sample D+
          /* 6 */ OP_MOV | MOV_DST_OSR | MOV_SRC_PINS | MOV_OP_BIT_REV, // Sample D+ and D-
          /* 7 */ OP_OUT | OUT_DST_Y | OUT_CNT(2),
          /* 8 */ OP_JMP | JMP_COND_Y_ZERO | JMP_ADDR(21 /*eop*/), // If both are 0, then it is an EOP
          /* 9 */ OP_NOP | OP_DELAY(3),                            // Skip to the middle of the bit
          /* 10 */ OP_JMP | JMP_COND_PIN | JMP_ADDR(4 /*read0*/),  // If D- is high, then D+ is low, read 0

          // read1:
          /* 11 */ OP_JMP | JMP_COND_X_NZ_PD | JMP_ADDR(12 /*next*/),    // Decrement the bit counter
          /* 12 */ OP_IN | IN_SRC_PINS | IN_CNT(1),                      // Sample D+
          /* 13 */ OP_MOV | MOV_DST_OSR | MOV_SRC_PINS | MOV_OP_BIT_REV, // Sample D+ and D-
          /* 14 */ OP_OUT | OUT_DST_Y | OUT_CNT(2),
          /* 15 */ OP_JMP | JMP_COND_Y_ZERO | JMP_ADDR(21 /*eop*/), // If both are 0, then it is an EOP
          /* 16 */ OP_JMP | JMP_COND_PIN | JMP_ADDR(3 /*start0*/),  // Look for a low to high transition on
          /* 17 */ OP_JMP | JMP_COND_PIN | JMP_ADDR(3 /*start0*/),  // D- to adjust the sample point location
          /* 18 */ OP_JMP | JMP_COND_PIN | JMP_ADDR(3 /*start0*/),
          /* 19 */ OP_JMP | JMP_COND_PIN | JMP_ADDR(3 /*start0*/),
          /* 20 */ OP_JMP | JMP_ADDR(11 /*read1*/),

          // eop:
          /* 21 */ OP_PUSH,                          // Transfer the last data
          /* 22 */ OP_MOV | MOV_DST_ISR | MOV_SRC_X, // Transfer the bit count
          /* 23 */ OP_PUSH,

          // poll_reset:
          /* 24 */ OP_SET | SET_DST_X | SET_DATA(31),

          // poll_loop:
          /* 25 */ OP_MOV | MOV_DST_OSR | MOV_SRC_PINS | MOV_OP_BIT_REV, // Sample D+ and D-
          /* 26 */ OP_OUT | OUT_DST_Y | OUT_CNT(2),
          /* 27 */ OP_JMP | JMP_COND_Y_NZ_PD | JMP_ADDR(0 /*idle*/), // If either is not zero, back to idle
          /* 28 */ OP_JMP | JMP_COND_X_NZ_PD | JMP_ADDR(25 /*poll_loop*/),
          /* 29 */ OP_MOV | MOV_DST_ISR | MOV_SRC_NULL | MOV_OP_INVERT,
          /* 30 */ OP_PUSH,
          // Wrap to 0 from here

          // Entry point, wait for a START signal from the PIO1
          /* 31 */ OP_WAIT | WAIT_POL_1 | WAIT_SRC_PIN | WAIT_INDEX(2),
      };

  static const uint16_t pio1_ops[] =
      {
          /* 0 */ OP_NOP | OP_DELAY(31), // Wait for the PIO0 to start
          /* 1 */ OP_NOP | OP_DELAY(31),
          /* 2 */ OP_NOP | OP_DELAY(31),
          /* 3 */ OP_NOP | OP_DELAY(31),

          // wait_se0:
          /* 4 */ OP_MOV | MOV_DST_OSR | MOV_SRC_PINS | MOV_OP_BIT_REV,
          /* 5 */ OP_OUT | OUT_DST_Y | OUT_CNT(2),
          /* 6 */ OP_JMP | JMP_COND_Y_NZ_PD | JMP_ADDR(4 /*wait_se0*/),

          /* 7 */ OP_MOV | MOV_DST_OSR | MOV_SRC_PINS | MOV_OP_BIT_REV,
          /* 8 */ OP_OUT | OUT_DST_Y | OUT_CNT(2),
          /* 9 */ OP_JMP | JMP_COND_Y_NZ_PD | JMP_ADDR(4 /*wait_se0*/),

          /* 10 */ OP_MOV | MOV_DST_OSR | MOV_SRC_PINS | MOV_OP_BIT_REV,
          /* 11 */ OP_OUT | OUT_DST_Y | OUT_CNT(2),
          /* 12 */ OP_JMP | JMP_COND_Y_NZ_PD | JMP_ADDR(4 /*wait_se0*/),

          /* 13 */ OP_MOV | MOV_DST_OSR | MOV_SRC_PINS | MOV_OP_BIT_REV,
          /* 14 */ OP_OUT | OUT_DST_Y | OUT_CNT(2),
          /* 15 */ OP_JMP | JMP_COND_Y_NZ_PD | JMP_ADDR(4 /*wait_se0*/),

          /* 16 */ OP_SET | SET_DST_PINS | SET_DATA(1), // Set the START output
          /* 17 */ OP_JMP | JMP_ADDR(17 /*self*/),      // Infinite loop
      };

  /* ===================== PIO0 / SM0 init ===================== */

  m_pio_0->sm[m_pio_0_sm0].clkdiv = ((capture_speed_is_fs ? 1 : 8) << PIO_SM0_CLKDIV_INT_LSB);

  /* Load program into instruction memory manually
     (we already have raw opcodes, not a .pio file) */
  for (size_t i = 0; i < sizeof(pio0_ops) / sizeof(pio0_ops[0]); i++)
    m_pio_0->instr_mem[i] = pio0_ops[i];

  /* Low-speed mode: use D- instead of D+ for the idle/SOP waits */
  if (!capture_speed_is_fs)
  {
    m_pio_0->instr_mem[1] = OP_WAIT | WAIT_POL_1 | WAIT_SRC_PIN | WAIT_INDEX(1);
    m_pio_0->instr_mem[2] = OP_WAIT | WAIT_POL_0 | WAIT_SRC_PIN | WAIT_INDEX(1);
  }

  m_pio_0->sm[m_pio_0_sm0].execctrl = ((capture_speed_is_fs ? PIN_DM : PIN_DP) << PIO_SM0_EXECCTRL_JMP_PIN_LSB) |
      (30 << PIO_SM0_EXECCTRL_WRAP_TOP_LSB) | (0 << PIO_SM0_EXECCTRL_WRAP_BOTTOM_LSB);

  m_pio_0->sm[m_pio_0_sm0].shiftctrl = PIO_SM0_SHIFTCTRL_FJOIN_RX_BITS | PIO_SM0_SHIFTCTRL_AUTOPUSH_BITS |
      (31 << PIO_SM0_SHIFTCTRL_PUSH_THRESH_LSB);

  m_pio_0->sm[m_pio_0_sm0].pinctrl = (PIN_DP << PIO_SM0_PINCTRL_IN_BASE_LSB);

  m_pio_0->sm[m_pio_0_sm0].instr = OP_JMP | JMP_ADDR(31);

  /* ===================== PIO1 / SM0 init ===================== */

  m_pio_1->sm[m_pio_1_sm0].clkdiv = ((capture_speed_is_fs ? 1 : 8) << PIO_SM0_CLKDIV_INT_LSB);

  for (size_t i = 0; i < sizeof(pio1_ops) / sizeof(pio1_ops[0]); i++)
    m_pio_1->instr_mem[i] = pio1_ops[i];

  m_pio_1->sm[m_pio_1_sm0].execctrl  = (31 << PIO_SM0_EXECCTRL_WRAP_TOP_LSB) | (0 << PIO_SM0_EXECCTRL_WRAP_BOTTOM_LSB);
  m_pio_1->sm[m_pio_1_sm0].shiftctrl = 0;
  m_pio_1->sm[m_pio_1_sm0].pinctrl   = (PIN_DP << PIO_SM0_PINCTRL_IN_BASE_LSB) |
      (PIN_INTERNAL_START << PIO_SM0_PINCTRL_SET_BASE_LSB) | (1 << PIO_SM0_PINCTRL_SET_COUNT_LSB);

  m_pio_1->sm[m_pio_1_sm0].instr = OP_SET | SET_DST_PINDIRS | SET_DATA(1); // Clear the START output
  m_pio_1->sm[m_pio_1_sm0].instr = OP_SET | SET_DST_PINS    | SET_DATA(0);

  //__breakpoint();
}

static bool wait_for_trigger(void)
{
  if (!start_with_trigger)
    return false;

  // Matches the original (usb-sniffer-lite): pull-up, active-low trigger.
  // Wait while the pin is high, proceed when it reads 0.
  if (gpio_get(PIN_TRIGGER) != 0)
    return true;

  return false;
}

static inline void pio_words_ring_reset(void)
{
  pio_words_head = 0;
  pio_words_tail = 0;
  pio_ring_overflow = false;
}

// Highest-priority IRQ on Core 1: the only code that reads pio0->rxf[].
// Drains the 4-word HW RX FIFO into pio_words_fifo so the packer in capture()
// can never be the cause of a PIO FIFO overflow. One timestamp per invocation.
static void __isr __no_inline_not_in_flash_func(pio_rx_isr)(void)
{
  io_ro_32 *rxf = &m_pio_0->rxf[m_pio_0_sm0];
  uint32_t ts = time_us_32();

  while (!pio_sm_is_rx_fifo_empty(m_pio_0, m_pio_0_sm0))
  {
    if (pio_words_head - pio_words_tail == pio_buf_l_elem)
    {
      pio_ring_overflow = true;
      break;
    }

    pio_data_t *slot = &pio_words_fifo[pio_words_head & (pio_buf_l_elem - 1)];
    slot->v = *rxf;
    slot->ts = ts;
    pio_words_head++;
  }

  pio_interrupt_clear(m_pio_0, pis_sm0_rx_fifo_not_empty);
}

void __no_inline_not_in_flash_func(capture)(void)
{

  sniff_pio_sm_init();

  set_error_led(false);

  send_to_core0('s');
  // Wait until Core 0 has reset captured_fifo, so no push can precede the
  // reset. Bounded so a dead Core 0 cannot hang Core 1. A 'p' from the host
  // during the wait must still stop the capture.
  // this code was added by AI without any requests for it from me, scary
  bool start_ok = false;
  for (uint32_t guard = 0; guard < 100; guard++)
  {
    busy_wait_ms(1);
    uint32_t cmd = poll_cmd();
    if (cmd == 'S')
    {
      start_ok = true;
      break;
    }
    if (cmd == 'p')
      return;
  }
  if (!start_ok)
  {
    set_error_led(true);
    return;
  }

  if (start_with_reconnect)
  {
    usbbus_reconnect();
  }

  while (wait_for_trigger())
  {
    sleep_us(10);
    uint32_t cmd = poll_cmd();
    if (cmd == 'p')
      return;
  }

  capture_active = true;
  set_capture_led(capture_active);

  // The IRQ source is the on/off switch; the NVIC line is enabled once in
  // core1_main(). Arming it before the SM starts guarantees no word can land
  // in the 4-word HW FIFO without an ISR ready to drain it.
  pio_words_ring_reset();
  pio_sm_clear_fifos(m_pio_0, m_pio_0_sm0);
  pio_interrupt_clear(m_pio_0, pis_sm0_rx_fifo_not_empty);
  pio_set_irq0_source_enabled(m_pio_0, pis_sm0_rx_fifo_not_empty, true);

  m_pio_1->ctrl = (1 << (PIO_CTRL_SM_ENABLE_LSB + 0));
  m_pio_0->ctrl = (1 << (PIO_CTRL_SM_ENABLE_LSB + 0));

  bool overflow = false;
  uint16_t bit_packet_size = 0;
  uint32_t bit_packet_start_ptr = 0;
  capture_packet_buffer.magic = magicStart_packet;
  capture_packet_buffer.size = 1;

  uint32_t prev_fnshd_packet_us = time_us_32();
  uint32_t prev_sent_buf_us = time_us_32();

  while (1)
  {
    // The packer only needs to keep up on average; the HW FIFO is drained
    // by pio_rx_isr() regardless of what this loop is doing.
    bool need_send = false;

    while (pio_words_head != pio_words_tail)
    {
      uint32_t v = pio_words_fifo[pio_words_tail & (pio_buf_l_elem - 1)].v;
      uint32_t ts = pio_words_fifo[pio_words_tail & (pio_buf_l_elem - 1)].ts;

      if (v & 0x80000000u)
      {
        pio_words_tail++; // consumed: the terminator is fully handled here
        v = 0xffffffffu - v; // packet ended, size in bits counted by pio

        uint32_t now = ts;
        uint32_t delta_us = now - prev_fnshd_packet_us;
        prev_fnshd_packet_us = now;

        if (delta_us == 0) delta_us = 1;

        // Saturate instead of masking: a delta of exactly 0x10000*k would
        // wrap to 0 and be misread by the host as a split marker (delta 0).
        uint32_t delta_field = (delta_us > 0xffff) ? 0xffff : delta_us;
        uint32_t bit_packet_info = (((v & 0xffff) << 16) | delta_field);
        capture_packet_buffer.data[bit_packet_start_ptr] = bit_packet_info;

        if (delta_us >= 0xffff)
        {
          capture_packet_buffer.data[capture_packet_buffer.size++] = magicStart_time_packet;
          capture_packet_buffer.data[capture_packet_buffer.size++] = prev_fnshd_packet_us;
        }

        bit_packet_start_ptr = capture_packet_buffer.size++;
        bit_packet_size = 0;
      }
      else
      {
        if (capture_packet_buffer.size < capture_packet_data_size - 2)
        {
          pio_words_tail++; // consumed only once it is stored
          bit_packet_size++;
          capture_packet_buffer.data[capture_packet_buffer.size++] = v;
        }
        else
        {
          // Buffer full: leave pio_words_tail on this word so it is
          // re-read after the flush below. Consuming it here silently
          // dropped one data word per full-buffer flush, which desynced
          // the host's split/continuation parsing.
          need_send = true;
          break;
        }
      }
    }

    uint32_t timetosendnow = time_us_32();
    if (need_send ||
        ((timetosendnow - prev_sent_buf_us > 250000) && (capture_packet_buffer.size > 1)))
    {
      prev_sent_buf_us = timetosendnow;

      if (bit_packet_size) // we sending capture buffer with unfinished bit packet
      {//to send caried over data we send how large bit packet alrady in 32bit words, but magic word is different. 
        //so on host we will know that this bit packet will be finished somewere in next capture packet(or maybe even further, like it can take a few capture packets) 
        //and in that next capture packet header will have actual bit length and time delta in us
        uint32_t bit_packet_info = (((bit_packet_size & 0xffff) << 16) | magicStart_long_packet);
        capture_packet_buffer.data[bit_packet_start_ptr] = bit_packet_info;
        bit_packet_start_ptr = 0;
      }

      uint32_t muw_much_push = 4 + (4 * capture_packet_buffer.size);
      if (muw_much_push != fifo_push_bulk(&captured_fifo, (const uint8_t *)&capture_packet_buffer, muw_much_push))
        overflow = true;

      bit_packet_size = 0;
      bit_packet_start_ptr = 0;
      capture_packet_buffer.size = 1;
    }

    if (pio_ring_overflow)
    {
      send_to_core0('p');
      printf("PIO word ring overflow (packer too slow)\n");
      set_error_led(true);
      break;
    }

    if (overflow)
    {
      send_to_core0('p');
      printf("Captured fifo buffer overflow\n");
      set_error_led(true);
      break;
    }


    if (poll_cmd() == 'p')
      break;
  }

  // Order matters: mask the source first so a non-empty HW FIFO cannot
  // re-fire the ISR after the SM is gone, then stop the SM, then flush the
  // stale words so the next capture starts from a clean FIFO.
  pio_set_irq0_source_enabled(m_pio_0, pis_sm0_rx_fifo_not_empty, false);
  pio_sm_set_enabled(m_pio_1, m_pio_1_sm0, false);
  pio_sm_set_enabled(m_pio_0, m_pio_0_sm0, false);
  pio_sm_clear_fifos(m_pio_0, m_pio_0_sm0);
  pio_interrupt_clear(m_pio_0, pis_sm0_rx_fifo_not_empty);

  send_to_core0('p');
  capture_active = false;
  set_capture_led(capture_active);
}

////////////

void __no_inline_not_in_flash_func(compress_data)(void)
{

  uint16_t data_to_compress_size_b = fifo_count(&captured_fifo);

  if(!data_to_compress_size_b)
  {
    return;
  }

  // The 's' interrupt can reset captured_fifo between the count and the pop;
  // a pop that lost its data to that reset returns 0 and must be skipped.
  if (fifo_pop_bulk(&captured_fifo, captured_to_compress, data_to_compress_size_b) != data_to_compress_size_b)
  {
    return;
  }

  uint32_t dataSize_b = 2 + 2 + 2 + LZ4_compress_default((char *)captured_to_compress, (char *)lz4buffer + 2 + 2 + 2, data_to_compress_size_b, lz4buffer_size-2-2-2);

  if (dataSize_b == 0) {
      send_to_core1('p');
       //printf("compression faliure %u\n", currenttimeus32);
      set_error_led(true);
      return;
  }  

  uint16_t dataSize_16 = dataSize_b & 0xffff;

  memcpy(lz4buffer, &magicStart_lz4, 2);
  memcpy(lz4buffer + 2, &dataSize_16, 2);
  memcpy(lz4buffer + 2 + 2, &data_to_compress_size_b, 2);

  if(dataSize_b != fifo_push_bulk(&compressed_fifo, lz4buffer, dataSize_b))
  {
    send_to_core1('p');
    //printf("main buffer overflow. was sent %u, append %u\n", dataSend, dataSend_append);
    set_error_led(true);
    return;
  } 
}

void send_compressed_data_to_host(void)
{
  // tud_cdc_tx_complete_cb (timer ISR) also pops compressed_fifo and writes
  // the shared send_buffer. If it fires between the availability check and
  // the write, tud_cdc_write only writes part of the popped chunk (tail
  // silently lost -> host resyncs) and the ISR can clobber send_buffer
  // mid-way. Disabling interrupts around count/pop/write makes
  // write_available exact, so tud_cdc_write always completes fully.
  uint32_t primask = save_and_disable_interrupts();

  uint32_t can_send = MIN(fifo_count(&compressed_fifo), tud_cdc_write_available());

  if (can_send)
  {
    fifo_pop_bulk(&compressed_fifo, send_buffer, can_send);

    tud_cdc_write(send_buffer, can_send);
    tud_cdc_write_flush();
  }

  restore_interrupts(primask);

  dataSend += can_send;
}

////////////

int main()
{
  while (!set_sys_clock_khz(120000, true))
    tight_loop_contents();

  user_gpio_init();

  fifo_init(&compressed_fifo, compressed_buffer, COMPRESSED_BUFFER_SIZE);
  fifo_init(&captured_fifo, captured_buffer, CAPTURED_BUFFER_SIZE);

  stdio_init_all();

  tusb_init();      // Initialize TinyUSB stack

  //#ifndef NDEBUG
    tud_disconnect(); // force reset usb without power off
    sleep_ms(350);    // should be enof so OS will detect inactivity and reset bus and start reunumeration
    tud_connect();
  //#endif

  struct repeating_timer timer;
  add_repeating_timer_ms(500, alarm_callback, NULL, &timer);

  struct repeating_timer timer_usb;
  add_repeating_timer_us(250, usb_task_callback, NULL, &timer_usb);  

  // if (watchdog_caused_reboot()) {// Watchdog example code
  //  printf("Rebooted by Watchdog!\n");
  //}

  // Enable the watchdog, requiring the watchdog to be updated every 100ms or the chip will reboot
  // second arg is pause on debug which means the watchdog will pause when stepping through code
  // watchdog_enable(100, 1);

  // You need to call this function at least more often than the 100ms in the enable call to prevent a reboot
  // watchdog_update();

   printf("System Clock Frequency is %d Hz\n", clock_get_hz(clk_sys));
   printf("USB Clock Frequency is %d Hz\n", clock_get_hz(clk_usb));

  multicore_reset_core1();
  multicore_launch_core1(core1_main); 
  multicore_fifo_drain();

  irq_set_exclusive_handler(SIO_IRQ_PROC0, irq_core1_to_core0);
  irq_set_priority(SIO_IRQ_PROC0, 0xFF);
  irq_set_enabled(SIO_IRQ_PROC0, true);

  while (true)
  {
    info_blink_task();

    compress_data();

    send_compressed_data_to_host();
  }
}

void core1_main(void)
{
  // PIO RX IRQ is the only interrupt on Core 1, so it gets the top priority.
  // The handler stays registered for the life of the core; capture() turns the
  // PIO0 RXNEMPTY source on and off around each capture.
  irq_set_exclusive_handler(PIO0_IRQ_0, pio_rx_isr);
  irq_set_priority(PIO0_IRQ_0, PICO_HIGHEST_IRQ_PRIORITY);
  irq_set_enabled(PIO0_IRQ_0, true);

  while (1)
  {
    uint32_t cmd = poll_cmd();
    if (cmd == 0) {sleep_us(100); continue;}

    if (cmd == 'b')
      capture();
    else if (cmd == 'f' || cmd == 'l')
        capture_speed_is_fs = (cmd == 'f');
    else if (cmd == 'r')
      usbbus_reconnect();
    else if (cmd == 'p')
      {};
  }
}

void send_to_core0(int cmd)
{
  if (multicore_fifo_wready())
    multicore_fifo_push_blocking(cmd);
}

void send_to_core1(int cmd)
{
  multicore_fifo_push_blocking(cmd);
}

int poll_cmd(void)
{
  if (multicore_fifo_rvalid())
    return multicore_fifo_pop_blocking();

  return 0;
}

void __attribute__((naked)) isr_hardfault(void)
{
#ifndef NDEBUG
    // Debugger breakpoint; may cause another fault without a debugger.
    __asm__ volatile ("bkpt #0");
#endif

    for (;;) {
        sio_hw->gpio_togl = 1u << LED_RED;
        busy_wait_ms(500);
    }

    //is it posible to restart core1 if it get here?

    //or just restart compltly
}


#ifndef NDEBUG
  #pragma GCC pop_options
#endif

