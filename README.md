# pipeattach

Attach a serial modem to Linux as an ordinary network interface. No root, no daemon code, no new protocol.

![Three stacks: Linux, ESP32 and a web app. Each has programs, IP with what is above it, tncattach's KISS framing, the adjustments for each modem, a way to the serial port, and the serial modem. The KISS framing and the adjustments are the same source files on all three](doc/overview.svg)

pipeattach connects proven parts and adds only the slack needed where they don't quite fit. Only the red part is new.

- **[tncattach](https://github.com/markqvist/tncattach)** by Mark Qvist does the KISS framing, and on Linux the serial port. Its code is compiled in unchanged.
- **NetworkManager** makes the interface and gives it to your user, so no root is needed.
- **systemd** starts, restarts and logs it.
- **pipeattach** moves the packets, and holds what each kind of modem needs at layer 2 and below.

The same source files are meant to serve Linux and firmware, without a fork or a copy. So all that a modem needs is a `no_std` library that is given bytes and the time, and does no input or output itself. The Linux program around it is two small files, [`main.rs`](src/main.rs) and [`port.rs`](src/port.rs).

The same library also runs in a browser, as WebAssembly: the [web app](https://ikegam.github.io/lora-e220/web/) of lora-e220 drives the modem from a phone with it. A page has no IP stack for this, so the app brings a small one, for UDP and ping only.

**87% of the Linux program's code also goes into firmware and the web app as it is**: 2113 of 2428 lines, without blank lines, comments and tests (`ruby test/reuse.rb`). That is the library and tncattach's `KISS.c`. The rest is Linux's ways to the modem and its TUN interface, for which the others bring their own code.

## Supported modems

| `--modem` | Modem | Status |
|---|---|---|
| `e220` | Ebyte E220-900T22S(JP), LoRa, firmware 2.0 | Works on air. Experimental |
| `ieee802154` | ESP32-C6 on USB with the firmware in [`firmware/ieee802154/`](firmware/ieee802154), IEEE 802.15.4 | Works on air, indoors. Between two PCs `ping` in 13 ms and TCP at 96 to 112 kbit/s; from a PC to an ESP32-P4 44 ms and 104 to 110 kbit/s. IPv4 and IPv6 |
| `modem73` | [MODEM73](https://github.com/RFnexus/modem73), a software modem for sound (OFDM) | Works. From a loudspeaker to a microphone, `ping` was answered 4 of 4 times; TCP was tried over a silent line only: 4 of 4 |
| `direwolf` | [Dire Wolf](https://github.com/wb2osz/direwolf), a software modem for packet radio | Works over silent audio lines: 45 of 45 TCP transfers, 20 of them with a stock tncattach on one side. From a loudspeaker to a microphone nothing was decoded. No radio tried yet |
| `bluetooth` | Bluetooth's serial port (RFCOMM) between two paired computers | `ping` in 40 ms, IPv4 and IPv6; 1 MB through ssh in 23 to 25 s, 3 of 3. Comes back by itself after a crash |
| `kiss` (default) | Any modem that speaks KISS, or a stock tncattach on the other side | `direwolf` and `bluetooth` are the same as this, since nothing more was needed |

**`e220`** needs normal mode, fixed addressing, and Strict Mode with size, destination, RSSI and checksum. `e220 config --standard` from [lora-e220](https://github.com/ikegam/lora-e220) sets this. It sends to everyone on channel 0, and logs the signal strength of each packet. Both sides need this version or later, since headers are shortened. Timing is for SF9/125 kHz.

**`ieee802154`** sends IPv6 as 6LoWPAN (RFC 4944, RFC 6282) in ordinary 802.15.4 frames, with `fd0a:dc00:e154::/64` as context 0. There is no standard for IPv4, so whole IPv4 packets go into the same fragments. Station N has the address NET.N in a /24 and `fd0a:dc00:e154::ff:fe00:N`, with N in hexadecimal. Set the MTU to 1280. There is no encryption. The firmware joins USB and ESP-IDF's radio driver, and uses this library for KISS. The channel (25), the power (8 dBm) and the antenna pins of a Seeed XIAO are constants in its `main.rs`. It is not a Thread or Zigbee device. To build it, set up Rust for ESP-IDF with `espup`, then:

```sh
cd firmware/ieee802154
. ~/export-esp.sh
export CC_riscv32imac_esp_espidf=$(ls ~/.espressif/tools/riscv32-esp-elf/*/riscv32-esp-elf/bin/riscv32-esp-elf-gcc | tail -1)
cargo run --release
```

The kind of modem is not detected, since the USB chip doesn't name the modem behind it. If the modem doesn't answer as an E220 at the start, a warning is logged.

It also saves air time, with code from `e220 net` in lora-e220:

- IPv4 headers are shortened, and IPv6 is compressed as 6LoWPAN (RFC 6282, RFC 4944). Long packets are cut into pieces with a CRC
- A small `ping` becomes a packet of 16 bytes, and pipeattach on the other side answers it. A larger one, such as `ping -s 100`, tests all of IP
- Answers to CoAP GETs are kept as long as CoAP allows, and TCP segments that were resent too early are dropped
- A station that stays silent is reported as unreachable
- `--ports 22,5683` closes all other TCP and UDP ports

Station N needs the IPv4 address NET.N in a /24, the modem address N, and for IPv6 the address `fd0a:dc00:e220::ff:fe00:N`, with N in hexadecimal.

To add a modem, add a file to [`src/modem/`](src/modem), like [`e220/`](src/modem/e220). Base it on measurements, not on the data sheet alone.

The port is one of these:

| PORT | |
|---|---|
| `/dev/ttyUSB0` | A serial port |
| `tcp:127.0.0.1:8001` | A software modem's KISS port |
| `bluetooth:02:00:00:00:00:01` | The other computer's address. With `/N` at the end, RFCOMM channel N instead of 22 |
| `bluetooth:listen` | Waits for the other computer. Any paired device may connect; the link is encrypted |

**`modem73`** needs an MTU that fits its frames, or it cuts packets off without a word: its payload size less 6, such as 250 for QAM16 short. Its own random wait for a free channel takes seconds, so between two computers `--no-csma` is faster.

**`bluetooth`** joins exactly two computers, like a cable: one listens, the other connects. For more, use one interface for each pair and let Linux route. If all you want is IP over Bluetooth, Linux already has PAN, which also joins several. This is for when there is only a serial line.

## Build and use

You need Rust, a C compiler, and access to the serial port (often the group `dialout` or `uucp`).

```sh
git clone --recurse-submodules https://github.com/ikegam/pipeattach
cd pipeattach
cargo build --release
```

Make the interface once, from a local login session, with a different address on each computer:

```sh
nmcli connection add type tun con-name lora0 ifname lora0 mode tun owner "$(id -u)" autoconnect no \
  ipv4.method manual ipv4.addresses 10.9.0.1/24 ipv4.never-default yes \
  ipv4.routes "10.9.0.0/24 mtu=180" ipv4.route-metric 50 ipv6.method disabled
nmcli connection up lora0
```

Attach the modem, then ping the other side:

```sh
target/release/pipeattach /dev/ttyUSB0 lora0 --modem e220
```

Multicast is dropped (but for `ping ff02::1` on the E220), and IPv6 passes only with `--ipv6`. pipeattach encrypts nothing: use ssh or the like. With a radio, follow the rules where you are.

To run it as a service:

```sh
install -Dm755 target/release/pipeattach ~/.local/bin/pipeattach
install -Dm644 systemd/pipeattach@.service ~/.config/systemd/user/pipeattach@.service
mkdir -p ~/.config/pipeattach
printf 'PORT=/dev/serial/by-id/usb-...\nOPTIONS=--modem e220\n' > ~/.config/pipeattach/lora0.conf
systemctl --user daemon-reload
systemctl --user start pipeattach@lora0
```

It ends when the modem is unplugged. To start it at login and whenever the modem is plugged in:

```sh
mkdir -p ~/.config/systemd/user/pipeattach@lora0.service.d
printf '[Install]\nWantedBy=default.target %s\n' "$(systemd-escape -p --suffix=device /dev/serial/by-id/usb-...)" \
  > ~/.config/systemd/user/pipeattach@lora0.service.d/start.conf
systemctl --user daemon-reload
systemctl --user enable pipeattach@lora0
```

Tests: `cargo test`, which also runs the library with a simulated clock; `sh test/ping.sh` for ping and TCP over a simulated line (needs `socat`); and `sh test/e220.sh` for two simulated E220 (also needs `ruby`).

## Use in firmware

```toml
pipeattach = { git = "https://github.com/ikegam/pipeattach" }
```

Outside Linux, cargo builds only the library, with tncattach's `KISS.c`, so it needs a C compiler for the target: set `CC_<target>` if cargo doesn't find it, and `CFLAGS_<target>=-mabi=ilp32f` for an ESP32-P4. You bring the serial port, a clock in ms, an IP stack and an allocator. The loop is at the top of [`lib.rs`](src/lib.rs): `next` gives bytes to write, `receive` takes what was read, `send` and `take` are for IP packets, and `wake` says how long to sleep. `KISS.c` writes to file descriptors; [`build.rs`](build.rs) gives its `write` another name, and [`kiss.rs`](src/kiss.rs) collects the bytes.

The [M5Stack Tab5 app](https://github.com/ikegam/mym5stack/blob/lora-range/boards/tab5/src/bin/lora0.rs) puts it under ESP-IDF's lwIP. On the Tab5 (ESP32-P4) it has sent UDP beacons through an E220, which a PC and the web app received. A PC has pinged it (4 of 6 answered, 0.86 s at best) and sent it 600 bytes over TCP (4 of 5 arrived, 19 to 37 s), before both sides had the last two fixes below. With an ESP32-C6 on its USB port instead, over IEEE 802.15.4, all of 30 pings were answered in 44 ms on average, and 50 kB over TCP arrived at 104 to 110 kbit/s in 4 of 4 runs, IPv4 and IPv6. The app finds out by the USB IDs which modem it has.

With lwIP from ESP-IDF, give the interface a link-local address too: without one, ESP-IDF drops all IPv6 without a word.

The library also compiles for `riscv32imafc-unknown-none-elf`. On a small one, lower `Link::keep`.

## What had to be adjusted

MODEM73 had the first problem below as well. It takes the same two remedies: wait for an answer, and drop early resends, with the E220's code. With them 600 bytes over TCP took 29 s in 4 of 4 runs. As plain KISS, none of 4 arrived within 90 s.

Each of these was seen on the E220 before anything was added.

| What went wrong | What was added |
|---|---|
| Linux resends TCP after 1 s, but a round trip takes 1.4 s. Resends and answers collided | After a write, wait for an answer, at most 2.4 s. Broadcasts, bare TCP acknowledgements and ping replies don't wait, since nothing comes back |
| IP and UDP headers and the KISS frame made a 13-byte message 48 bytes long | Between two addresses of one /24, what the other side can work out is left out: 22 bytes, and 0.36 s on air instead of 0.50 s (calculated). See [`short.rs`](src/modem/e220/short.rs) |
| mDNS kept the channel busy | Multicast is dropped |
| The signal strength byte was taken for an answer, so two packets ran together | Packets are read by their size |
| When the first packet of a TCP connection got lost, dropping early resends made connecting take 6.3 s | What counts as early depends on the packet's length, and counts from when it was written: 3.5 s |
| A modem that sends can't hear. While the other side sent a beacon every 2 s, 600 bytes over TCP arrived in 2 of 6 runs | Broadcasts are dropped for 5 s after each TCP packet from or to this station: 6 of 6, in 11 to 15 s |
| A computer that forwards packets (Docker turns that on) sent those between two others once more | Only packets to this station or to everyone go to the computer |
| With `BindsTo=` on the device, the service stayed stuck after the modem was unplugged and plugged in again | `ExecCondition=` ends it quietly without a device, and the device starts it |

And these on the ESP32-C6, with IEEE 802.15.4:

| What went wrong | What was added |
|---|---|
| ESP-IDF's USB driver silently drops what doesn't fit its buffer. None of 25 pings of 1232 bytes were answered, and TCP ran at 5 to 18 kbit/s | The firmware reports each frame it has sent, and pipeattach waits for that: 40 of 40, and 96 to 112 kbit/s |
| If data came while the C6 was starting, the USB driver hung as it was installed, since the boot ROM had left its interrupt on | The firmware turns that off first: 3 of 3 restarts under data worked |
| A question sent while the C6 was starting could get lost | pipeattach asks again every 0.5 s until the modem answers |

Measured with two E220 in one room, SF9/125 kHz:

| | `ping` (56 bytes) | 600 bytes over TCP |
|---|---|---|
| No adjustments, IPv4 | 1.67 s | 53.5 s, with 984 bytes resent |
| Only waiting and dropping multicast, IPv4 | | 35.8 s, 39.0 s |
| Before the last fixes, IPv4 | 0.86 s | 9.9 s, 10.9 s |
| Before the last fixes, IPv6 | 0.87 s | 9.4 s, 13.8 s |
| Not waiting where nothing comes back, IPv4, 6 runs on another day | 0.87 s | 11.0 to 11.5 s (12.6 to 21.4 s without it) |

Except for the last row, these are single runs, not averages, and the first two rows include a short answer. The program was the same on both sides, on aarch64 and x86_64.

What still goes wrong: a beacon from a third station can still collide with TCP, and a program isn't told that its broadcast was dropped; only the log says so. The experiments are in [lora-e220](https://github.com/ikegam/lora-e220) (Japanese).

## License

MIT. tncattach is also MIT, © 2020 Mark Qvist.
