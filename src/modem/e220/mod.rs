//! Ebyte E220-900T22S(JP) with firmware 2.0, a LoRa modem on a UART: normal
//! mode, fixed addressing, and Strict Mode with size, destination, RSSI and
//! checksum. Measured at SF9/125 kHz; a slower setting needs longer waits.
//!
//! It hands over a packet as: size, destination (2 bytes), data, RSSI,
//! checksum. The size counts what follows it; all bytes XOR to 0.
//!
//! Station N has the IPv4 address NET.N, the IPv6 address
//! `fd0a:dc00:e220::ff:fe00:N`, and its modem the address N. What goes out:
//!
//! - IPv4 as in [`short`], to everyone, or in pieces as in [`ip`] if too long
//! - IPv6 as 6LoWPAN, in [`sixlowpan`]
//! - small pings as those in [`ping`]; [`shape`] decides on that, and answers
//!   here what need not go out
//! - all else as KISS

pub(super) mod ip;
mod ping;
mod shape;
mod short;
pub mod sixlowpan;

use super::{Event, KEEP, Interface, Modem, Quiet, Write};
use crate::kiss;
use alloc::{collections::VecDeque, vec, vec::Vec};
use ip::{Assembler, Piece};
use ping::{Kind, Packet, EVERYONE, EVERYONE_MS, SHORT_KNOWN, SIX_KNOWN};
use shape::{Action, Shaper};

/// Reads the status registers A0 to A4: three of Strict Mode, the noise on the
/// channel, and the RSSI of the last packet. Not sent over the air.
const QUESTION: &[u8] = &[0xff, 0xff, 0xc1, 0xa0, 5];
/// Longer than any pause within one packet.
const GAP_MS: u64 = 100;
/// The modem's packets of 200 bytes, less address and channel.
const MAX: usize = 197;
const TO_ALL: u16 = 0xffff;
/// It seems to lose what it is receiving when it is written to. A round trip
/// of IP takes 1.4 to 1.7 s.
const ANSWER_MS: u64 = 2400;
/// Between the end of a received packet and the next write.
const PAUSE_MS: u64 = 50;
/// Besides its own time in the air, how long TCP has to wait with a packet
/// before it may send it again.
const REPEAT_MS: u64 = 1300;
/// For how long after a TCP packet more of them are expected.
const BUSY_MS: u64 = 5000;
const IPV4: [u8; 4] = [0, 0, 8, 0];
const IPV6: [u8; 4] = [0, 0, 0x86, 0xdd];

struct Out {
    write: Write,
    /// The next one belongs to the same IP packet.
    more: bool,
}

pub struct E220 {
    /// What has come of a packet, and when the last byte came.
    packet: Vec<u8>,
    last: u64,
    answered: bool,
    interface: Option<Interface>,
    shaper: Shaper,
    repeats: ip::Repeats,
    /// Until when a TCP connection is taken to be busy.
    tcp_until: u64,
    /// Pieces of IPv4 and IPv6.
    four: Assembler,
    six: sixlowpan::Assembler,
    id: u16,
    out: VecDeque<Out>,
    begun: bool,
    /// Answers to pings, and when they are due.
    pongs: Vec<(u64, Packet)>,
    /// For the interface.
    frames: VecDeque<Vec<u8>>,
    log: VecDeque<Event>,
    /// Most frames, and most log lines, if nobody takes them.
    keep: usize,
}

/// At SF9/125 kHz, by a formula that was checked against the modem:
/// (47.25 + ceil((8 * bytes + 32) / 28) * 5) * 4.096.
fn airtime_ms(bytes: usize) -> u64 {
    (189 + (8 * bytes as u64 + 32).div_ceil(28) * 20) * 1024 / 1000
}

/// To station `to`, or [`TO_ALL`], on channel 0. A longer one is cut by the modem.
fn write(to: u16, data: &[u8], wait_ms: u64) -> Write {
    let bytes = [&to.to_be_bytes()[..], &[0], data].concat();
    // Up to 0.1 s of waiting for a free channel, and some room.
    Write { bytes, busy_ms: airtime_ms(data.len()) + 200, wait_ms }
}

impl E220 {
    pub fn new(seed: u16) -> Self {
        Self {
            packet: vec![],
            last: 0,
            answered: false,
            interface: None,
            shaper: Shaper::new(seed),
            repeats: Default::default(),
            tcp_until: 0,
            four: Assembler::default(),
            six: Default::default(),
            id: seed,
            out: VecDeque::new(),
            begun: false,
            pongs: vec![],
            frames: VecDeque::new(),
            log: VecDeque::new(),
            keep: KEEP,
        }
    }

    fn me(&self) -> Option<u8> {
        self.interface.as_ref().map(|i| i.address[3])
    }

    fn net(&self) -> Option<[u8; 3]> {
        self.interface.as_ref().map(|i| [i.address[0], i.address[1], i.address[2]])
    }

    /// The other station that an IP packet is to or from, `at` telling where
    /// its IPv4 address is.
    fn station(&self, packet: &[u8], at: usize) -> Option<u8> {
        if ip::is_ipv6(packet) {
            let at = if at == 12 { 8 } else { 24 };
            return sixlowpan::station(packet.get(at..at + 16)?.try_into().ok()?);
        }
        let a = packet.get(at..at + 4)?;
        (a[..3] == self.net()? && !matches!(a[3], 0 | 255)).then_some(a[3])
    }

    /// Everyone hears everything. A computer that forwards packets, as Docker
    /// makes it do, would send those between two others once more.
    fn for_another(&self, packet: &[u8]) -> bool {
        self.me().is_some() && self.station(packet, 16).is_some_and(|to| Some(to) != self.me())
    }

    fn allowed(&self, packet: &[u8], incoming: bool) -> bool {
        let ports = self.interface.as_ref().and_then(|i| i.ports.as_ref());
        ports.is_none_or(|open| ip::allowed(packet, open, incoming))
    }

    fn answer(&mut self, packet: Option<Vec<u8>>) {
        let Some(packet) = packet else { return };
        let front = if ip::is_ipv6(&packet) { IPV6 } else { IPV4 };
        if self.frames.len() < self.keep {
            self.frames.push_back([&front[..], &packet].concat());
        }
    }

    fn note(&mut self, event: Event) {
        if self.log.len() < self.keep {
            self.log.push_back(event);
        }
    }

    fn put(&mut self, write: Write) {
        self.out.push_back(Out { write, more: false });
    }

    fn pieces(&mut self, to: u8, wait_ms: u64, pieces: Option<Vec<Vec<u8>>>) {
        let Some(pieces) = pieces else { return self.note(Event::TooLong) };
        let last = pieces.len() - 1;
        for (i, piece) in pieces.iter().enumerate() {
            let wait = if i == last { wait_ms } else { 0 };
            self.out.push_back(Out { write: write(to as u16, piece, wait), more: i != last });
        }
    }

    fn act(&mut self, action: Action) {
        let (to, packet) = match action {
            Action::Answer(packet) => return self.answer(Some(packet)),
            Action::Send(to, packet) => (to, packet),
        };
        let (Some(me), Some(net)) = (self.me(), self.net()) else { return };
        self.id = self.id.wrapping_add(1);
        let wait = if ip::wants_answer(&packet) { ANSWER_MS } else { 0 };
        if ip::is_ipv6(&packet) {
            if self.shaper.knows_six(to) {
                self.pieces(to, wait, sixlowpan::split(&packet, me, to, self.id, MAX));
            } else {
                self.answer(ip::unreachable(&packet, false));
            }
            return;
        }
        let frame = [&IPV4[..], &packet].concat();
        let short = short::shorten(&frame, net).filter(|s| s.len() <= MAX);
        if let Some(short) = short {
            self.put(write(TO_ALL, &short, wait));
        } else if self.shaper.knows_short(to) {
            self.pieces(to, wait, ip::split(&packet, me, self.id as u8, MAX));
        } else {
            self.put(write(TO_ALL, &kiss::encode(&frame), wait));
        }
    }

    /// The answer to a ping, if one is due.
    fn pong(&mut self, now: u64) -> Option<Write> {
        let i = self.pongs.iter().position(|p| p.0 <= now)?;
        let (_, pong) = self.pongs.remove(i);
        Some(write(pong.to as u16, &pong.encode(), 0))
    }

    /// What we know, for our pings and their answers.
    fn mark(&self) -> u16 {
        if self.interface.as_ref().is_some_and(|i| i.ipv6) { SIX_KNOWN } else { SHORT_KNOWN }
    }

    /// An IP packet that came whole.
    fn arrived(&mut self, now: u64, packet: Vec<u8>) -> Quiet {
        if self.for_another(&packet) {
            return Quiet { ms: PAUSE_MS, answer: false };
        }
        let mine = self.station(&packet, 16) == self.me();
        let from = self.station(&packet, 12).filter(|from| Some(*from) != self.me());
        if !self.allowed(&packet, true) {
            self.note(Event::PortClosed);
            return Quiet { ms: PAUSE_MS, answer: mine };
        }
        if let (true, Some(from)) = (mine, from) {
            if ip::is_tcp(&packet) {
                self.tcp_until = now + BUSY_MS;
            }
            self.shaper.incoming(now, from, &packet);
        }
        self.answer(Some(packet));
        Quiet { ms: PAUSE_MS, answer: mine }
    }

    fn pinged(&mut self, now: u64, p: Packet, rssi: Option<i16>) -> Quiet {
        let me = self.me();
        if Some(p.from) == me {
            self.note(Event::SameNumber(p.from));
        } else if p.kind == Kind::Pong && Some(p.to) == me {
            self.shaper.pong(&p);
            return Quiet { ms: PAUSE_MS, answer: true };
        } else if let (Kind::Ping, Some(me), true) = (p.kind, me, p.to == EVERYONE || Some(p.to) == me) {
            self.shaper.pinged(&p);
            let turn = if p.to == EVERYONE { ping::turn_ms(me) } else { 0 };
            let pong = Packet { kind: Kind::Pong, from: me, to: p.from, seq: p.seq, unix: 0, home_rssi: rssi, home_count: self.mark() };
            // Only the newest: the other side waits for no older one.
            self.pongs.retain(|(_, q)| q.to != p.from);
            self.pongs.push((now + turn, pong));
            return Quiet { ms: PAUSE_MS, answer: true };
        }
        // Someone else's: room for the answer.
        Quiet { ms: if p.kind == Kind::Ping { airtime_ms(ping::LEN) + 250 } else { PAUSE_MS }, answer: false }
    }

    /// The data of one radio packet.
    fn data(&mut self, now: u64, to: u16, data: &[u8], rssi: Option<i16>, kiss: &mut dyn FnMut(&[u8])) -> Quiet {
        if let Some(frame) = self.net().and_then(|net| short::lengthen(data, net)) {
            return self.arrived(now, frame[IPV4.len()..].to_vec());
        }
        if data.len() == ping::LEN {
            if let Some(p) = Packet::decode(data) {
                return self.pinged(now, p, rssi);
            }
        }
        let me = self.me().filter(|me| *me as u16 == to);
        let piece = match me {
            // The addresses that were left out are only right for us.
            Some(me) if sixlowpan::sender(data).is_some() => self.six.feed(data, me),
            _ => self.four.feed(data),
        };
        match piece {
            Piece::Done { packet, .. } => self.arrived(now, packet),
            // Talking now would cost the rest.
            Piece::More => Quiet { ms: airtime_ms(MAX) + 200, answer: false },
            Piece::Useless => Quiet { ms: PAUSE_MS, answer: false },
            // Another station's packet, as a whole KISS frame.
            Piece::Other if self.for_another(&beginning(data)) => Quiet { ms: PAUSE_MS, answer: false },
            Piece::Other => {
                kiss(data);
                Quiet { ms: PAUSE_MS, answer: true }
            }
        }
    }
}

impl Modem for E220 {
    fn question(&self) -> Option<&'static [u8]> {
        Some(QUESTION)
    }
    fn answered(&self) -> bool {
        self.answered
    }
    fn no_answer(&mut self) {
        self.note(Event::NoAnswer);
    }
    fn interface(&mut self, interface: Interface) -> bool {
        self.interface = Some(interface);
        true
    }

    fn keep(&mut self, n: usize) {
        self.keep = n;
        self.shaper.keep(n);
    }

    fn send(&mut self, now: u64, frame: &[u8], kiss: Vec<u8>) {
        let mut packet = frame.get(IPV4.len()..).unwrap_or_default().to_vec();
        sixlowpan::clear_flow_label(&mut packet);
        if sixlowpan::is_ping_to_all(&packet) {
            return self.shaper.ping_all(packet);
        }
        // Better than to let the program wait for nothing.
        if !self.allowed(&packet, false) {
            return self.answer(ip::unreachable(&packet, true));
        }
        if let Some(answer) = sixlowpan::too_big(&packet) {
            // Only TCP can do something about it.
            let tcp = packet[6] == sixlowpan::TCP;
            return self.answer(if tcp { Some(answer) } else { ip::unreachable(&packet, true) });
        }
        let me = self.me();
        let own = me.is_some() && self.station(&packet, 12) == me;
        let Some(to) = self.station(&packet, 16).filter(|to| own && Some(*to) != me) else {
            // To everyone, or to or from something behind a station.
            let to_all = packet.first().is_some_and(|b| b >> 4 == 4) && packet.get(19) == Some(&255);
            // A modem that sends hears nothing, and a long packet is lost if
            // one of its pieces is. A beacon can wait for the next one.
            if to_all && now < self.tcp_until {
                return self.note(Event::NotNow);
            }
            let short = self.net().and_then(|net| short::shorten(frame, net)).filter(|s| s.len() <= MAX);
            return self.put(write(TO_ALL, short.as_deref().unwrap_or(&kiss), if to_all { 0 } else { ANSWER_MS }));
        };
        if ip::is_tcp(&packet) {
            self.tcp_until = now + BUSY_MS;
        }
        // Longer than a normal answer takes, but a short packet that got lost,
        // such as the first of a connection, must be able to go out again soon.
        if self.repeats.check(now, airtime_ms(packet.len()) + REPEAT_MS, &packet) {
            return;
        }
        if let Some(action) = self.shaper.outgoing(now, to, packet) {
            self.act(action);
        }
    }

    fn idle(&self) -> bool {
        self.out.is_empty()
    }

    fn next(&mut self, now: u64) -> Option<Write> {
        if !self.begun {
            if let Some(pong) = self.pong(now) {
                return Some(pong);
            }
            self.shaper.tick(now);
            while let Some(action) = self.shaper.next() {
                self.act(action);
            }
        }
        if let Some(out) = self.out.pop_front() {
            self.begun = out.more;
            self.repeats.written(now);
            return Some(out.write);
        }
        let (to, seq) = self.shaper.ping()?;
        let ping = Packet { home_count: self.mark(), ..Packet::ping(self.me()?, to, seq, 0) }.encode();
        self.shaper.ping_sent(to, now);
        Some(if to == EVERYONE { write(TO_ALL, &ping, EVERYONE_MS) } else { write(to as u16, &ping, ANSWER_MS) })
    }

    fn wake(&self) -> Option<u64> {
        let out = (!self.out.is_empty()).then_some(0);
        self.pongs.iter().map(|p| p.0).chain(out).chain(self.shaper.wake()).min()
    }

    fn receive(&mut self, now: u64, bytes: &[u8], to_kiss: &mut dyn FnMut(&[u8])) -> Option<Quiet> {
        if now > self.last + GAP_MS && !self.packet.is_empty() {
            self.note(Event::Incomplete(self.packet.len()));
            self.packet.clear();
        }
        self.last = now;
        self.packet.extend_from_slice(bytes);
        let mut quiet = None;
        while let Some(size) = self.packet.first().map(|b| *b as usize) {
            if self.packet.len() <= size {
                break;
            }
            let packet: Vec<u8> = self.packet.drain(..=size).collect();
            if size < 4 || packet.iter().fold(0, |x, b| x ^ b) != 0 {
                self.note(Event::Damaged);
                self.packet.clear();
                break;
            }
            let body = &packet[1..size];
            if let (false, Some(&[_, _, _, noise, _])) = (self.answered, body.strip_prefix(QUESTION)) {
                self.answered = true;
                self.note(Event::Ready(dbm(noise)));
                continue;
            }
            let (to, data) = (u16::from_be_bytes([body[0], body[1]]), &body[2..body.len() - 1]);
            // 0 comes when the sender is too close to measure.
            let rssi = body.last().filter(|b| **b != 0).map(|b| dbm(*b));
            let long = self.net().and_then(|net| short::lengthen(data, net)).map(|frame| kiss::encode(&frame));
            let start = long.as_deref().unwrap_or(data).iter().take(48).copied().collect();
            self.note(Event::Received { len: data.len(), rssi, start });
            quiet = Some(self.data(now, to, data, rssi, to_kiss));
        }
        quiet
    }

    fn take(&mut self) -> Option<Vec<u8>> {
        self.frames.pop_front()
    }
    fn log(&mut self) -> Option<Event> {
        self.log.pop_front()
    }
}

/// The first bytes of the IP packet in a KISS frame, up to its addresses.
fn beginning(data: &[u8]) -> Vec<u8> {
    let Some(frame) = data.strip_prefix(&[0xc0, 0]) else { return vec![] };
    let mut escape = false;
    let bytes = frame.iter().filter_map(|&b| {
        let was = core::mem::replace(&mut escape, b == 0xdb);
        match (was, b) {
            (_, 0xdb) => None,
            (true, 0xdc) => Some(0xc0),
            (true, 0xdd) => Some(0xdb),
            _ => Some(b),
        }
    });
    bytes.skip(IPV4.len()).take(40).collect()
}

fn dbm(byte: u8) -> i16 {
    byte as i16 - 256
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(modem: &mut E220, now: u64, bytes: &[u8]) -> (bool, Vec<u8>) {
        let mut got = Vec::new();
        let ended = modem.receive(now, bytes, &mut |b| got.extend_from_slice(b)).is_some();
        (ended, got)
    }

    #[test]
    fn time_on_air() {
        assert_eq!((airtime_ms(6), airtime_ms(38)), (254, 439));
        let exact = |n: usize| (47.25 + ((8 * n + 32) as f64 / 28.0).ceil() * 5.0) * 4.096;
        assert!((0..=MAX).all(|n| airtime_ms(n) == exact(n) as u64));
    }

    /// As it came from a real modem, very close.
    const HELLO: [u8; 10] = [9, 0, 4, b'H', b'E', b'L', b'L', b'O', 0, 0x4f];

    #[test]
    fn packets_come_whole_in_pieces_or_together() {
        let mut m = E220::new(0);
        assert_eq!(feed(&mut m, 0, &HELLO), (true, b"HELLO".to_vec()));
        assert_eq!(feed(&mut m, 0, &HELLO[..9]), (false, vec![]));
        assert_eq!(feed(&mut m, 9, &HELLO[9..]), (true, b"HELLO".to_vec()));
        assert_eq!(feed(&mut m, 9, &[HELLO, HELLO].concat()), (true, b"HELLOHELLO".to_vec()));
    }

    #[test]
    fn damaged_packets_are_dropped() {
        let mut m = E220::new(0);
        let mut bad = HELLO;
        bad[4] ^= 1;
        assert_eq!(feed(&mut m, 0, &bad), (false, vec![]));
        assert_eq!(feed(&mut m, 0, &HELLO), (true, b"HELLO".to_vec()));
    }

    #[test]
    fn half_a_packet_is_forgotten() {
        let mut m = E220::new(0);
        assert_eq!(feed(&mut m, 0, &HELLO[..5]), (false, vec![]));
        assert_eq!(feed(&mut m, GAP_MS + 1, &HELLO), (true, b"HELLO".to_vec()));
    }

    #[test]
    fn the_answer_is_no_packet() {
        let mut m = E220::new(0);
        let mut answer = vec![11, 0xff, 0xff, 0xc1, 0xa0, 5, 0, 0, 9, 0x88, 0xc7];
        answer.push(answer.iter().fold(0, |x, b| x ^ b));
        assert_eq!(feed(&mut m, 0, &answer), (false, vec![]));
        assert!(m.answered());
    }

    fn station(n: u8, ports: Option<Vec<u16>>) -> E220 {
        let mut m = E220::new(0);
        m.interface(Interface { address: [10, 220, 0, n], ipv6: true, ports });
        m
    }

    /// Gives `b` what `a` writes at `now`; and whether there was anything.
    fn pass(now: u64, a: &mut E220, b: &mut E220) -> Option<usize> {
        let bytes = a.next(now)?.bytes;
        let mut p = vec![bytes.len() as u8 + 1, bytes[0], bytes[1]];
        p.extend(&bytes[3..]);
        p.push(0xd0);
        p.push(p.iter().fold(0, |x, b| x ^ b));
        assert!(b.receive(now, &p, &mut |_| panic!("not as KISS")).is_some());
        Some(bytes.len() - 3)
    }

    /// UDP from station 1 to 2, over IPv6.
    fn udp6(port: u16, size: usize) -> Vec<u8> {
        let mut data = vec![0; 8 + size];
        data[..4].copy_from_slice(&[0x9c, 0x40, (port >> 8) as u8, port as u8]);
        data[4..6].copy_from_slice(&(8 + size as u16).to_be_bytes());
        data[6] = 1;
        let ip = sixlowpan::build(sixlowpan::UDP, sixlowpan::address(1), sixlowpan::address(2), &data).unwrap();
        [&IPV6[..], &ip].concat()
    }

    #[test]
    fn beacons_give_way_to_tcp() {
        let udp = ip::build(17, [10, 220, 0, 2], [10, 220, 0, 255], &[0, 9, 0, 9, 0, 8, 0, 0]).unwrap();
        let beacon = [&IPV4[..], &udp].concat();
        let mut m = station(2, None);
        let goes = |m: &mut E220, now| {
            m.send(now, &beacon, vec![1]);
            m.next(now).is_some()
        };
        assert!(goes(&mut m, 0));
        m.arrived(1000, ip::build(6, [10, 220, 0, 1], [10, 220, 0, 2], &[0; 20]).unwrap());
        assert!(!goes(&mut m, 1000) && !goes(&mut m, 5999));
        assert!(goes(&mut m, 6000));
        // A connection between two others is no reason.
        m.arrived(7000, ip::build(6, [10, 220, 0, 1], [10, 220, 0, 3], &[0; 20]).unwrap());
        assert!(goes(&mut m, 7000));
    }

    #[test]
    fn packets_between_two_others_are_left_alone() {
        for to in [2, 3, 255] {
            // .192 and .219 are escaped in KISS.
            for from in [1, 192, 219] {
                let packet = ip::build(6, [10, 220, 0, from], [10, 220, 0, to], &[0; 20]).unwrap();
                let frame = kiss::encode(&[&IPV4[..], &packet].concat());
                let mut p = [&[frame.len() as u8 + 4, 0, 0][..], &frame, &[0xd0]].concat();
                p.push(p.iter().fold(0, |x, b| x ^ b));
                let (_, got) = feed(&mut station(2, None), 0, &p);
                assert_eq!(got == frame, to != 3, "{from} to {to}");
                assert_eq!(got.is_empty(), to == 3);
            }
        }
        // And without its headers, or in pieces.
        let packet = ip::build(17, [10, 220, 0, 1], [10, 220, 0, 3], &[0, 9, 0, 9, 0, 8, 0, 0]).unwrap();
        for (n, frames) in [(2, 0), (3, 1)] {
            let mut m = station(n, None);
            m.arrived(0, packet.clone());
            assert_eq!(m.frames.len(), frames);
        }
    }

    /// It may have to wait for the answer to an earlier packet first.
    #[test]
    fn a_tcp_packet_is_early_from_when_it_was_written() {
        let (mut m, mut other) = (station(1, None), station(2, None));
        let mut tcp = [0; 20];
        (tcp[3], tcp[12], tcp[13]) = (22, 0x50, 2);
        let frame = [&IPV4[..], &ip::build(6, [10, 220, 0, 1], [10, 220, 0, 2], &tcp).unwrap()].concat();
        // Asks what the other one understands, and sends it then.
        m.send(0, &frame, vec![1]);
        assert_eq!(pass(0, &mut m, &mut other), Some(ping::LEN));
        assert_eq!(pass(0, &mut other, &mut m), Some(ping::LEN));
        assert!(m.next(2400).is_some());
        let mut goes = |queued, written| {
            m.send(queued, &frame, vec![1]);
            m.next(written).is_some()
        };
        assert!(!goes(2400, 2400) && !goes(4000, 4000));
        assert!(goes(4400, 6800));
        assert!(!goes(6800, 6800) && !goes(8400, 8400));
        assert!(goes(8800, 8800));
    }

    #[test]
    fn ipv6_goes_as_6lowpan_once_the_other_side_is_known() {
        let (mut a, mut b) = (station(1, None), station(2, None));
        for (size, pieces) in [(10, &[26][..]), (400, &[196, 197, 72][..])] {
            let frame = udp6(5000, size);
            a.send(0, &frame, vec![]);
            if size == 10 {
                assert_eq!(pass(0, &mut a, &mut b), Some(ping::LEN));
                assert_eq!(pass(0, &mut b, &mut a), Some(ping::LEN));
            }
            let sent: Vec<_> = std::iter::from_fn(|| pass(0, &mut a, &mut b)).collect();
            assert!(sent.len() == pieces.len() && sent[0] < size.min(MAX) + 20, "{sent:?}");
            assert_eq!(b.take(), Some(frame));
        }
    }

    #[test]
    fn closed_ports_are_refused_on_both_sides() {
        let (mut a, mut b) = (station(1, None), station(2, Some(vec![22])));
        b.send(0, &udp6(5000, 1), vec![]);
        assert!(b.next(0).is_none() && b.take().is_some(), "told so");
        for port in [5000, 22] {
            a.send(0, &udp6(port, 1), vec![]);
            while pass(0, &mut a, &mut b).is_some() || pass(0, &mut b, &mut a).is_some() {}
            assert_eq!(b.take().is_some(), port == 22);
        }
    }
}
