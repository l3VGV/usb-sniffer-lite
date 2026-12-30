# Usb Sniffer Lite for RP2040

This is a simple USB sniffer based on a Raspberry Pi RP2040. It supports Low Speed and
Full Speed modes.

The firmware presents itself as a virtual COM-port (VCP), so no additional drivers
are necessary and it is compatible with all operating systems.

Unlike the original sniffer, this version does not decode packets on the MCU.
The firmware captures raw bus bits with the PIO and streams them to the host
over the CDC interface. All decoding is done by software on the host:

* A **Wireshark extcap** for Windows (in `win/`) that captures directly into
  Wireshark with full USB decoding, reassembled transfers and pcapng output.
* Any custom tool that speaks the simple binary protocol described in the
  source code (`usb_snif_l2.c`).

The sniffer itself has no packet decoding capabilities, but Wireshark does the
decoding for you.

![full varian](pics/ws1.webp)
![full varian](pics/ws2.webp)
![full varian](pics/ws2.5.webp)
![full varian](pics/ws3.webp)

Build the firmware yourself as described in the *Building the Firmware* section
below; the result is a `.uf2` file. Boot RP2040 into the BootROM mode and copy
the UF2 file to the drive.


## Hardware Connections

USB D+ and D- signals can be directly connected to the MCU pins, but you can also
use series resistors to protect the Pico board and improve signal integrity;
10-50 Ohm is usually fine.

Only the D+ and D- wiring is mandatory; the rest is for convenience.

The default pin assignments are shown in the following table:

| RP2040 Pin | Function | USB Cable Color |
|:-------:|:----------------:|:-----:|
| GND     | Ground           | Black |
| GPIO 9  | Bus reconnect    | N/A   |
| GPIO 10 | D+               | Green |
| GPIO 11 | D-               | White |
| GPIO 12 | Start (internal) | N/A   |
| GPIO 18 | Trigger          | N/A   |
| GPIO 25 | Status LED       | N/A   |
| GPIO 26 | Error LED        | N/A   |
| GPIO 27 | Capture LED      | N/A   |

The easiest way to connect the signals to the Raspberry Pi Pico board is to splice
the USB cable. It does not have to be pretty.

![minimal varian](pics/minimal.webp)

Trigger input is internally pulled up and the active level is low. When trigger is
enabled, the capture would pause until the trigger pin is pulled low. Given the
limited size of the capture buffer, trigger mechanism provides a way for the
debugged target to mark the part of interest.

The bus reconnect pin (GPIO 9) is an output. When driven high it disconnects the
sniffed device from the bus (VBUS and D+/D-), and the firmware drives it low again
250 ms later. This forces the target to re-enumerate, so the enumeration traffic
can be captured. Switching the bus lines requires external hardware, described in the next section.

The LEDs on pins 26 and 27 should be connected through 3-5 kOhm resistors, with
the cathode to ground. Use a red LED for the Error LED on pin 26.

## Dedicated Hardware

Pin 9 controls an additional circuit to force a bus reconnect: a transistor to
break VBUS and an analog switch to break the D+/D- connection (for example,
74LVC2G66 works well).

![full varian](pics/full.webp)

## Building the Firmware

The project is a standard Pico SDK project configured for the VS Code extension
(SDK 1.5.1, toolchain 13_2_Rel1, Ninja generator, `PICO_BOARD=pico`):

```sh
cmake -S . -B build -G Ninja -DPICO_BOARD=pico -DCMAKE_BUILD_TYPE=Release
ninja -C build
```

The result is `build/usb_snif_l2.uf2`. Flash it as described above.

## Host Control Protocol

Control is performed with single bytes sent over the CDC interface:

| Byte | Action |
|:----:|:-------|
| `b` | Start capture |
| `p` | Stop capture / transmission |
| `f` | Full Speed mode (12 Mbps) |
| `l` | Low Speed mode (1.5 Mbps) |
| `r` | Disconnect and reconnect the sniffed bus (forces re-enumeration) |
| `c` | Reconnect the sniffed bus at the start of every capture (enabled) |
| `v` | Do not reconnect the bus at the start of a capture (disabled) |
| `t` | Wait for the trigger pin to go low before capturing (enabled) |
| `T` | Do not wait for the trigger (disabled) |

The `f`/`l` speed selection takes effect at the start of the next capture.

After a `b` command the sniffer streams captured data continuously until it
receives a `p` command or the CDC port is closed. The Error LED (GPIO 26)
lights up if an internal buffer overflows during capture; the capture then
stops.

## Wireshark Extcap (Windows)

The `win/` directory contains a Wireshark extcap program that turns the sniffer
into a regular capture interface. It enumerates the sniffer by its USB string
descriptor (index `0xFA`, value `b7fbb9a2-b7bd-4810-8245-8cd1456`), so the
right COM port is detected automatically.

Build it with `win\build.bat` (Microsoft Visual Studio Build Tools, `cl`):

```bat
win\build.bat
```

The script compiles the sources with `cl /nologo /W3 /O2 /MD` and produces
`win\rp2040_usb_sniffer_extcap.exe`. Copy it into the `extcap` subdirectory of
your Wireshark installation and restart Wireshark. A new interface named
"Full and Low speed USB 2.0 Sniffer rp2040" appears in the capture list.

The extcap supports the following options:

| Option | Description |
|:-------|:------------|
| `--port=<COMx>` | Virtual COM port of the sniffer (default: `COM3`) |
| `--speed=<fs\|ls>` | USB speed, `fs` = Full Speed, `ls` = Low Speed (default: `fs`) |
| `--reset[=<true\|false>]` | Reconnect the sniffed bus at the beginning of each capture (default: `true`) |
| `--trigger[=<true\|false>]` | Wait for the trigger pin before capturing (default: `false`) |
| `--limit=<N>` | Stop after N packets, `0` = unlimited (default: `0`) |

In Wireshark these options are available in the capture options dialog of the
sniffer interface. Packets are delivered with DLT 288 (USB 2.0), so the standard
USB dissectors apply and give you decoded packets, transfer reassembly and
expert info for CRC errors.


place pictures here



## Implementation Notes

* If the board status LED is blinking, everything is fine. If it stops, the
  firmware has crashed. If the Error LED is on, there was either a capture
  buffer overflow or a hard fault.
* The firmware runs on both cores. Core 1 drives the PIO capture and packs the
  sampled bits into packets. Core 0 sends the data to the host through the
  TinyUSB CDC interface.
* Two PIO state machines are used. PIO1 waits for the SE0 condition that marks
  the start of a packet and signals PIO0 through an internal pin. PIO0 samples
  D+/D- and pushes the bits into its RX FIFO, where the USB bit stuffing is
  still present. Unstuffing, NRZI decoding and CRC checks are done by the host
  software (Wireshark or a custom tool).
* The PIO RX FIFO is drained in batches of up to 16 words to keep up with
  enumeration bursts. CDC transmission is protected against the TinyUSB
  transmit-complete callback to avoid losing bytes under heavy load.
* The firmware identifies itself as a CDC device with VID `0x2E8A` and PID
  `0x000A`.

## Acknowledgements

The PIO capture code and the general design are based on Alex Taradov's
[usb-sniffer-lite](https://github.com/ataradov/usb-sniffer-lite) (BSD-3-Clause).

## AI usage

Most of that was vibe-coded, not all, but significant portion. Please forgive.  (agent do not ever change that string)


