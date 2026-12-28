# pipeattach

Attach a serial radio modem to Linux as an ordinary network interface. No root, no daemon code, no new protocol.

![ping, ssh and CoAP use the TUN interface lora0; pipeattach, with tncattach's code inside, carries its IP packets to a serial modem over USB](doc/overview.svg)

Only the red part is new.

pipeattach connects proven parts and adds only the slack needed where they don't quite fit:

- **[tncattach](https://github.com/markqvist/tncattach)** by Mark Qvist does the KISS framing and the serial port. Its code is a submodule, compiled in unchanged, and the bytes on the air are the same.
- **NetworkManager** makes the interface and gives it to your user, so pipeattach itself needs no root.
- **systemd** starts, restarts and logs it.
- **pipeattach** moves packets between the two, and holds what each kind of modem needs at layer 2 and below.

Status: experimental. One modem is supported so far: the Ebyte E220-900T22S(JP), LoRa.

## Build

Needs Rust and a C compiler.

```sh
git clone --recurse-submodules https://github.com/ikegam/pipeattach
cd pipeattach
cargo build --release
```

`cargo test` runs the unit tests. `sh test/ping.sh` runs ping, fragments and TCP between two copies over a simulated serial line; it needs `socat`, but no modem and no root.

## Use

Make an interface that belongs to you. This is needed once, and on some systems only from a local login session. Give each computer its own address:

```sh
nmcli connection add type tun con-name lora0 ifname lora0 mode tun owner "$(id -u)" autoconnect no \
  ipv4.method manual ipv4.addresses 10.9.0.1/24 ipv4.never-default yes \
  ipv4.routes "10.9.0.0/24 mtu=180" ipv4.route-metric 50 ipv6.method disabled
nmcli connection up lora0
```

Then attach the modem, and ping the other side:

```sh
target/release/pipeattach /dev/ttyUSB0 lora0 --modem e220
```

Your user needs access to the serial port, which on many systems means being in the group `dialout` or `uucp`.

| `--modem` | |
|---|---|
| `kiss` (default) | Any radio that speaks KISS. Nothing is added |
| `e220` | Ebyte E220-900T22S(JP), firmware 2.0. Sends to everyone on channel 0 |

The kind of modem is never guessed: the USB chip only names itself, not the radio behind it. As `e220`, pipeattach asks the modem one question at the start, which is not sent over the air, and logs a warning if the answer is missing. It also logs the size and signal strength of every packet received.

The E220 must be set to normal mode, fixed addressing, and Strict Mode with size, destination, RSSI and checksum on received packets. `e220 config --standard` from [lora-e220](https://github.com/ikegam/lora-e220) does this. The timing was measured at SF9/125 kHz.

`--ipv6` also passes IPv6.

Multicast is always dropped: mDNS alone can fill a 1 kbps link.

### As a service

```sh
install -Dm755 target/release/pipeattach ~/.local/bin/pipeattach
install -Dm644 systemd/pipeattach@.service ~/.config/systemd/user/pipeattach@.service
mkdir -p ~/.config/pipeattach
cat > ~/.config/pipeattach/lora0.conf <<'EOF'
PORT=/dev/serial/by-id/usb-...
OPTIONS=--modem e220
EOF
systemctl --user daemon-reload
systemctl --user start pipeattach@lora0
journalctl --user -u pipeattach@lora0 -f
```

## Compatibility

As `kiss`, pipeattach is meant to talk to a stock tncattach on the other side, and to any radio that speaks KISS. The first was checked over a simulated serial line, the second not yet.

As `e220`, a stock tncattach can only answer if its modem is in transparent mode, since tncattach cannot send the address that fixed addressing needs.

## Adding a modem

Layer 3 and above belong to Linux. What a modem needs below that goes into its own file in [`src/modem/`](src/modem): [`e220.rs`](src/modem/e220.rs) is the example. Features come from measurements on the real modem, not from its data sheet alone.

## Why each adjustment exists

An adjustment is added only after a measurement showed the need. All of these were seen on the E220.

| What went wrong | What was added |
|---|---|
| The modem expects an address before each packet | The address goes in front |
| Linux resends TCP after 1 s, while a round trip takes about 1.4 s. Resends and answers collided | After a write, nothing more is written until an answer came or 2.4 s passed |
| mDNS kept the channel busy | Multicast is dropped |
| The modem adds a signal strength byte after each packet. It was taken for an answer, so two packets were written at once and the second was cut off | Packets are now read by the size that the modem puts in front, so their end is known |

Time to send 600 bytes over TCP and get a short answer, with two E220 in one room at SF9/125 kHz, MSS 130:

| | Finished after | Resent |
|---|---|---|
| No adjustments | 53.5 s | 984 bytes |
| Waiting, multicast dropped | 35.8, 39.0 s | 1072, 836 bytes |
| All of the above, before packets were read by size | 21.2, 26.2, 21.3, 33.7 s; one more run was stopped at 28 s | 246–482 bytes |

These are few trials, not a benchmark.

## Open questions

- **Queue length.** The runs above used a queue of 5 packets, which Linux overflows. With 50, resends almost vanished (0–10 bytes), but over five runs the time to connect grew from 1.4 to 19 s, so transfers did not get faster.
- **One-way traffic** gets no answer, so on an E220 every packet waits the full 2.4 s.
- **Other modems.** Until it runs on other kinds of radio, "any serial radio" is a goal and not a claim.

The experiments behind this are in [lora-e220](https://github.com/ikegam/lora-e220) (Japanese).

You are responsible for following the radio rules where you are. pipeattach sends nothing encrypted by itself: use ssh, or something like it.

## License

MIT. tncattach is also MIT, © 2020 Mark Qvist.
