# pipeattach

Attach a serial modem to Linux as an ordinary network interface. No root, no daemon code, no new protocol.

![A stack, from top to bottom: applications, TCP, UDP, ICMP and raw IP over IP in Linux, pipeattach with lora0, tncattach's KISS framing and the adjustments for each modem, and the serial modem](doc/overview.svg)

pipeattach connects proven parts and adds only the slack needed where they don't quite fit. Only the red part is new.

- **[tncattach](https://github.com/markqvist/tncattach)** by Mark Qvist does the KISS framing and the serial port. Its code is compiled in unchanged.
- **NetworkManager** makes the interface and gives it to your user, so no root is needed.
- **systemd** starts, restarts and logs it.
- **pipeattach** moves the packets, and holds what each kind of modem needs at layer 2 and below.

The same source files are meant to serve Linux and firmware, without a fork or a copy. So all that a modem needs is a `no_std` library that is given bytes and the time, and does no input or output itself. The Linux program around it is one file, [`main.rs`](src/main.rs).

## Supported modems

| `--modem` | Modem | Status |
|---|---|---|
| `e220` | Ebyte E220-900T22S(JP), LoRa, firmware 2.0 | Works on air. Experimental |
| `kiss` (default) | Any modem that speaks KISS, or a stock tncattach on the other side | Only tested on a simulated line |

**`e220`** needs normal mode, fixed addressing, and Strict Mode with size, destination, RSSI and checksum. `e220 config --standard` from [lora-e220](https://github.com/ikegam/lora-e220) sets this. It sends to everyone on channel 0, and logs the signal strength of each packet. Both sides need this version or later, since headers are shortened. Timing is for SF9/125 kHz.

The kind of modem is not detected, since the USB chip doesn't name the modem behind it. If the modem doesn't answer as an E220 at the start, a warning is logged.

It also saves air time, with code from `e220 net` in lora-e220:

- IPv4 headers are shortened, and IPv6 is compressed as 6LoWPAN (RFC 6282, RFC 4944). Long packets are cut into pieces with a CRC
- A small `ping` becomes a packet of 16 bytes, and pipeattach on the other side answers it. A larger one, such as `ping -s 100`, tests all of IP
- Answers to CoAP GETs are kept as long as CoAP allows, and TCP segments that were resent too early are dropped
- A station that stays silent is reported as unreachable
- `--ports 22,5683` closes all other TCP and UDP ports

Station N needs the IPv4 address NET.N in a /24, the modem address N, and for IPv6 the address `fd0a:dc00:e220::ff:fe00:N`, with N in hexadecimal.

To add a modem, add a file to [`src/modem/`](src/modem), like [`e220/`](src/modem/e220). Base it on measurements, not on the data sheet alone.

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

Multicast is dropped (but for `ping ff02::1` on the E220), and IPv6 passes only with `--ipv6`. Nothing is encrypted: use ssh or the like. With a radio, follow the rules where you are.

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

Outside Linux, cargo builds only the library, without tncattach's C code. You bring the serial port, a clock in ms, an IP stack and an allocator. The loop is at the top of [`lib.rs`](src/lib.rs): `next` gives bytes to write, `receive` takes what was read, `send` and `take` are for IP packets, and `wake` says how long to sleep. tncattach's KISS.c writes to file descriptors, so firmware uses [`kiss.rs`](src/kiss.rs), which is tested against it.

The [M5Stack Tab5 app](https://github.com/ikegam/mym5stack/blob/lora-range/boards/tab5/src/bin/lora0.rs) puts it under ESP-IDF's lwIP. So far that and a build for `riscv32imafc-unknown-none-elf` (about 50 KB of code) compile, but nothing has run on a microcontroller yet. On a small one, lower `Link::keep`.

## What had to be adjusted

Each of these was seen on the E220 before anything was added.

| What went wrong | What was added |
|---|---|
| Linux resends TCP after 1 s, but a round trip takes 1.4 s. Resends and answers collided | After a write, wait for an answer, at most 2.4 s. Broadcasts don't wait |
| IP and UDP headers and the KISS frame made a 13-byte message 48 bytes long | Between two addresses of one /24, what the other side can work out is left out: 22 bytes, and 0.36 s on air instead of 0.50 s (calculated). See [`short.rs`](src/modem/e220/short.rs) |
| mDNS kept the channel busy | Multicast is dropped |
| The signal strength byte was taken for an answer, so two packets ran together | Packets are read by their size |

600 bytes over TCP and a short answer, two E220 in one room:

| | Finished after | Resent |
|---|---|---|
| No adjustments | 53.5 s | 984 bytes |
| An earlier version, 4 of 5 runs | 21–34 s | 246–482 bytes |

The fifth run was stopped at 28 s. The present version has not been measured on air yet. Linux still resends too early, and a longer interface queue did not make it faster. The experiments are in [lora-e220](https://github.com/ikegam/lora-e220) (Japanese).

## License

MIT. tncattach is also MIT, © 2020 Mark Qvist.
