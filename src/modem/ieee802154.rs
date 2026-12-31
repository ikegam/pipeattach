//! IEEE 802.15.4, the radio that 6LoWPAN was made for, with the firmware in
//! firmware/ieee802154 on an ESP32-C6. One KISS frame is one 802.15.4 frame.
//!
//! IPv6 is 6LoWPAN as in RFC 4944 and RFC 6282, with [`PREFIX`] as context 0.
//! IPv4, for which there is no standard, goes the same way uncompressed.
//! Station N has the short address N, the last byte of its IPv4 address.
//!
//! The modem waits for a free channel and repeats what isn't acknowledged. It
//! reports each frame that it is done with, and the next packet waits for that:
//! its USB driver drops what doesn't fit in the buffer.

use alloc::{collections::VecDeque, vec::Vec};

use super::e220::ip::Piece;
use super::e220::sixlowpan::{self, bodies};
use super::{Event, Interface, Modem, Quiet, Write, KEEP};
use crate::{kiss, PI};

/// `fd0a:dc00:e154::/64`.
const PREFIX: [u8; 8] = [0xFD, 0x0A, 0xDC, 0, 0xE1, 0x54, 0, 0];
const PAN: u16 = 0xE154;
const EVERYONE: u16 = 0xFFFF;
/// A frame has at most 127 bytes: 9 before the data and 2 of checksum.
const ROOM: usize = 127 - 9 - 2;
/// A data frame within one PAN with short addresses.
const CONTROL: u16 = 0x8841;
const ACKNOWLEDGE: u16 = 0x20;
/// Longer than the modem tries to send one frame.
const FRAME_MS: u64 = 200;
/// The modem is asked this often until it answers. It may still be starting.
const START_MS: u64 = 500;
/// Then there is a warning.
const ASKED: u8 = 4;
/// One line in the log for all packets of this time.
const LOG_MS: u64 = 1000;

struct Neighbour {
    station: u8,
    /// Of its last frame: a repeated one has the same.
    number: u8,
    packet: sixlowpan::Assembler,
}

pub struct Ieee802154 {
    me: Option<u8>,
    ready: bool,
    asked: u8,
    number: u8,
    tag: u16,
    out: Option<Write>,
    /// The number of the last frame written, until the modem is done with it.
    writing: Option<u8>,
    /// The modem gave up a frame of this packet.
    failed: bool,
    decoder: kiss::Decoder,
    neighbours: Vec<Neighbour>,
    frames: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    logged: Option<u64>,
    keep: usize,
}

impl Ieee802154 {
    pub fn new(seed: u16) -> Self {
        Self {
            me: None,
            ready: false,
            asked: 0,
            number: seed as u8,
            tag: seed,
            out: None,
            writing: None,
            failed: false,
            decoder: Default::default(),
            neighbours: Vec::new(),
            frames: VecDeque::new(),
            events: VecDeque::new(),
            logged: None,
            keep: KEEP,
        }
    }

    fn frame(&mut self, from: u8, to: u16, data: &[u8]) -> Vec<u8> {
        self.number = self.number.wrapping_add(1);
        let wish = if to == EVERYONE { 0 } else { ACKNOWLEDGE };
        let mut f = Vec::with_capacity(9 + data.len());
        f.extend((CONTROL | wish).to_le_bytes());
        f.push(self.number);
        [PAN, to, from as u16].iter().for_each(|n| f.extend(n.to_le_bytes()));
        f.extend(data);
        f
    }

    fn note(&mut self, event: Event) {
        if self.events.len() < self.keep {
            self.events.push_back(event);
        }
    }

    /// The checksum's place has the signal strength and quality, or 0 or more in
    /// a report about one of our own.
    fn came(&mut self, now: u64, frame: &[u8]) {
        let (Some(me), Some((f, [rssi, _]))) = (self.me, frame.split_last_chunk::<2>()) else { return };
        let Some((head, data)) = f.split_first_chunk::<9>() else { return };
        let field = |at| u16::from_le_bytes([head[at], head[at + 1]]);
        let (to, from) = (field(5), field(7));
        if field(0) & !ACKNOWLEDGE != CONTROL || field(3) != PAN {
            return;
        }
        if from == me as u16 {
            if (*rssi as i8) < 0 {
                self.note(Event::SameNumber(me));
            } else if to == from {
                // It may have been asked more than once.
                if !core::mem::replace(&mut self.ready, true) {
                    self.note(Event::Attached);
                }
            } else {
                self.failed |= *rssi != 0;
                if self.writing == Some(head[2]) {
                    self.writing = None;
                    if core::mem::take(&mut self.failed) {
                        self.note(Event::NotTaken(to as u8));
                    }
                }
            }
            return;
        }
        let Ok(from) = u8::try_from(from) else { return };
        let i = self.neighbours.iter().position(|n| n.station == from).unwrap_or_else(|| {
            if self.neighbours.len() >= self.keep {
                self.neighbours.remove(0);
            }
            self.neighbours.push(Neighbour { station: from, number: head[2].wrapping_sub(1), packet: Default::default() });
            self.neighbours.len() - 1
        });
        let neighbour = &mut self.neighbours[i];
        if core::mem::replace(&mut neighbour.number, head[2]) == head[2] {
            return;
        }
        if let Piece::Done { packet, .. } = neighbour.packet.body(data, from, me, PREFIX) {
            if self.logged.is_none_or(|t| now >= t + LOG_MS) {
                self.logged = Some(now);
                let start = packet[..packet.len().min(28)].to_vec();
                self.note(Event::Received { len: packet.len(), rssi: Some(*rssi as i8 as i16), start });
            }
            if self.frames.len() < self.keep {
                let kind = if packet[0] >> 4 == 6 { [0, 0, 0x86, 0xDD] } else { [0, 0, 8, 0] };
                self.frames.push_back([&kind[..], &packet].concat());
            }
        }
    }
}

/// The short address that a packet goes to.
fn destination(packet: &[u8]) -> Option<u16> {
    let last = match packet.first()? >> 4 {
        4 => *packet.get(19)?,
        _ => match packet.get(24..40)? {
            [0xFF, ..] => 255,
            [.., 0, 0, 0, 0xFF, 0xFE, 0, 0, n] => *n,
            _ => return None,
        },
    };
    Some(if last == 255 { EVERYONE } else { last as u16 })
}

impl Modem for Ieee802154 {
    fn interface(&mut self, interface: Interface) -> bool {
        self.me = Some(interface.address[3]);
        interface.ports.is_none()
    }
    fn keep(&mut self, n: usize) {
        self.keep = n;
    }
    fn send(&mut self, _: u64, frame: &[u8], _: Vec<u8>) {
        let packet = frame.get(PI..).unwrap_or_default();
        let (Some(me), Some(to)) = (self.me, destination(packet)) else { return };
        self.tag = self.tag.wrapping_add(1);
        // To everyone, the receiver doesn't know which address was left out.
        // There is none: multicast is never left out, and IPv4 stays whole.
        let Some(pieces) = bodies(packet, me, to as u8, self.tag, ROOM, PREFIX) else {
            return self.note(Event::TooLong);
        };
        let wait_ms = pieces.len() as u64 * FRAME_MS;
        let bytes = pieces.iter().flat_map(|p| kiss::encode(&self.frame(me, to, p))).collect();
        self.out = Some(Write { bytes, busy_ms: 0, wait_ms });
    }
    fn idle(&self) -> bool {
        (self.ready || self.me.is_none()) && self.out.is_none()
    }
    fn next(&mut self, _: u64) -> Option<Write> {
        if let (false, Some(me)) = (self.ready, self.me) {
            self.asked = self.asked.saturating_add(1);
            if self.asked == ASKED + 1 {
                self.note(Event::NoAnswer);
            }
            // Sets the modem's address, and comes back.
            let bytes = kiss::encode(&self.frame(me, me as u16, &[]));
            return Some(Write { bytes, busy_ms: 0, wait_ms: START_MS });
        }
        let write = self.out.take()?;
        (self.writing, self.failed) = (Some(self.number), false);
        Some(write)
    }
    fn wake(&self) -> Option<u64> {
        (!self.ready && self.me.is_some() || self.out.is_some()).then_some(0)
    }
    fn receive(&mut self, now: u64, bytes: &[u8], _: &mut dyn FnMut(&[u8])) -> Option<Quiet> {
        let (mut frames, starting, writing) = (Vec::new(), !self.ready, self.writing.is_some());
        self.decoder.feed(bytes, &mut |f| frames.push(f.to_vec()));
        frames.iter().for_each(|f| self.came(now, f));
        (starting && self.ready || writing && self.writing.is_none()).then_some(Quiet { ms: 0, answer: true })
    }
    fn take(&mut self) -> Option<Vec<u8>> {
        self.frames.pop_front()
    }
    fn log(&mut self) -> Option<Event> {
        self.events.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Link;

    fn station(n: u8) -> Link {
        let mut link = Link::new("ieee802154", n as u16 * 1000).unwrap();
        assert!(link.interface(Interface { address: [10, 222, 0, n], ipv6: true, ports: None }));
        let ask = link.next(0).unwrap();
        link.sent(0);
        assert!(!link.idle() || link.next(0).is_none());
        link.receive(1, &reports(&ask, 0).concat(), &mut |_| {});
        assert_eq!(link.log(), Some(Event::Attached));
        assert!(link.next(1).is_none() && link.idle());
        link
    }

    /// What our own modem says to these bytes.
    fn reports(bytes: &[u8], result: u8) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        kiss::Decoder::default().feed(bytes, &mut |f| frames.push(kiss::encode(&[&f[..9], &[result, 0]].concat())));
        frames
    }

    /// What the other modem makes of these bytes: a KISS frame for each frame.
    fn heard(bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        kiss::Decoder::default().feed(bytes, &mut |f| {
            assert!(f.len() <= 125);
            frames.push(kiss::encode(&[f, &[-40i8 as u8, 255]].concat()));
        });
        frames
    }

    fn packet(version: u8, to: u8, len: usize) -> Vec<u8> {
        let mut p: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let address = |n| [&PREFIX[..], &[0, 0, 0, 0xFF, 0xFE, 0, 0, n]].concat();
        if version == 4 {
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            p[16..20].copy_from_slice(&[10, 222, 0, to]);
            [&[0, 0, 8, 0][..], &p].concat()
        } else {
            p[..8].copy_from_slice(&[0x60, 0, 0, 0, (len - 40 >> 8) as u8, (len - 40) as u8, 58, 64]);
            p[8..24].copy_from_slice(&address(1));
            p[24..40].copy_from_slice(&address(to));
            [&[0, 0, 0x86, 0xDD][..], &p].concat()
        }
    }

    #[test]
    fn packets_of_every_length_arrive_once() {
        let (mut a, mut b) = (station(1), station(2));
        let mut now = 10;
        for (version, first) in [(4, 20), (6, 40)] {
            for len in (first..200).chain([1000, 1279, 1280]) {
                let p = packet(version, 2, len);
                a.send(now, &p, Vec::new());
                let bytes = a.next(now).unwrap();
                a.sent(now);
                assert!(!heard(&bytes).is_empty());
                // Each frame twice, as after a lost acknowledgement.
                for f in heard(&bytes) {
                    b.receive(now, &f, &mut |_| panic!());
                    b.receive(now, &f, &mut |_| panic!());
                }
                assert_eq!(b.take(), Some(p), "IPv{version}, {len}");
                assert_eq!(b.take(), None);
                // The next one waits until the modem is done with this one.
                a.send(now, &packet(4, 2, 28), Vec::new());
                let reports = reports(&bytes, 0);
                for report in &reports {
                    assert_eq!(a.next(now), None);
                    a.receive(now, report, &mut |_| panic!());
                }
                let last = a.next(now).unwrap();
                a.sent(now);
                a.receive(now, &self::reports(&last, 1).concat(), &mut |_| panic!());
                assert_eq!(a.log(), Some(Event::NotTaken(2)));
                heard(&last).iter().for_each(|f| b.receive(now, f, &mut |_| panic!()));
                assert!(b.take().is_some());
                now += 1;
            }
        }
        a.send(now, &packet(6, 2, 1281), Vec::new());
        assert_eq!(a.log(), Some(Event::TooLong));
    }

    #[test]
    fn the_frame_is_the_standards() {
        let mut a = station(1);
        a.send(10, &packet(6, 2, 48), Vec::new());
        let bytes = a.next(10).unwrap();
        // Data, short addresses, acknowledge; PAN, 2, 1; both IP addresses left out.
        assert_eq!(bytes[2..4], [0x61, 0x88]);
        assert_eq!(bytes[5..14], [0x54, 0xE1, 2, 0, 1, 0, 0x7A, 0x77, 58]);
        a.sent(10);
        a.receive(11, &reports(&bytes, 0).concat(), &mut |_| {});
        a.send(100, &packet(4, 255, 28), Vec::new());
        assert_eq!(a.next(100).unwrap()[2..11], [0x41, 0x88, bytes[4] + 1, 0x54, 0xE1, 0xFF, 0xFF, 1, 0]);
    }

    #[test]
    fn without_an_answer_there_is_a_warning() {
        let mut link = Link::new("ieee802154", 0).unwrap();
        link.interface(Interface { address: [10, 222, 0, 1], ipv6: false, ports: None });
        let mut ask = Vec::new();
        for i in 0..=ASKED as u64 {
            assert!(link.log().is_none() && !link.idle());
            assert!(i == 0 || link.next(i * START_MS - 1).is_none());
            ask = link.next(i * START_MS).unwrap();
            link.sent(i * START_MS);
        }
        assert_eq!(link.log(), Some(Event::NoAnswer));
        // It is asked on, and may still come.
        link.receive(9000, &reports(&ask, 0).concat(), &mut |_| {});
        assert_eq!(link.log(), Some(Event::Attached));
        assert!(link.idle() && link.next(9000).is_none());
    }
}
