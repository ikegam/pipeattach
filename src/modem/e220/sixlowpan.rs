//! IPv6 over the modem, compressed as 6LoWPAN: RFC 6282 for the headers, RFC
//! 4944 for cutting long packets.
//!
//! Station N has the interface identifier `::ff:fe00:N`, as 6LoWPAN makes it
//! from a 16-bit address, so its address is [`PREFIX`] or `fe80::/64` with that
//! behind. Nobody has to ask for addresses, and between two stations they take
//! no bytes at all. The prefix is context 0, known to all. One radio packet is
//!
//! ```text
//! 'L' '6'  from  6LoWPAN ...  CRC-16 of all before
//! ```
//!
//! The first two and the last field take the place of the IEEE 802.15.4 frame,
//! so this doesn't talk to other 6LoWPAN radios. Real 802.15.4 frames are in
//! ieee802154.rs, which uses the rest of this too, with its own prefix.

use alloc::vec::Vec;

use super::ip::{checksum, Piece};
use super::ping::crc16;

const HEAD: [u8; 2] = *b"L6";
/// Bytes around the 6LoWPAN part.
pub const OVERHEAD: usize = 5;
/// IPv6 asks that packets of this size get through.
pub const MTU: usize = 1280;
/// `fd0a:dc00:e220::/64`.
pub const PREFIX: [u8; 8] = [0xFD, 0x0A, 0xDC, 0, 0xE2, 0x20, 0, 0];
const LINK_LOCAL: [u8; 8] = [0xFE, 0x80, 0, 0, 0, 0, 0, 0];
const HEADER: usize = 40;
/// Says that a whole IPv4 packet follows. The RFCs have none for it; this one is
/// not taken.
const IPV4: u8 = 0x44;

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 58;

pub type Address = [u8; 16];

/// The address of `station` with [`PREFIX`].
pub fn address(station: u8) -> Address {
    with(PREFIX, [0, 0, 0, 0xFF, 0xFE, 0, 0, station])
}

/// The address of `station` that is only good on the link.
pub fn link_local(station: u8) -> Address {
    with(LINK_LOCAL, [0, 0, 0, 0xFF, 0xFE, 0, 0, station])
}

fn with(prefix: [u8; 8], id: [u8; 8]) -> Address {
    let mut a = [0; 16];
    a[..8].copy_from_slice(&prefix);
    a[8..].copy_from_slice(&id);
    a
}

/// The station an address belongs to, if it was made from its number.
pub fn station(a: &Address) -> Option<u8> {
    let known = a[..8] == PREFIX || a[..8] == LINK_LOCAL;
    (known && a[8..15] == [0, 0, 0, 0xFF, 0xFE, 0, 0] && !matches!(a[15], 0 | 255)).then_some(a[15])
}

/// A whole IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6<'a> {
    pub source: Address,
    pub destination: Address,
    /// TCP, UDP, ICMP, or an extension header, which isn't looked into.
    pub protocol: u8,
    pub data: &'a [u8],
}

impl<'a> Ipv6<'a> {
    pub fn parse(p: &'a [u8]) -> Option<Self> {
        let (h, data) = p.split_first_chunk::<HEADER>()?;
        let len = u16::from_be_bytes([h[4], h[5]]) as usize;
        (h[0] >> 4 == 6 && len == data.len()).then_some(())?;
        let at = |i: usize| h[i..i + 16].try_into().ok();
        Some(Self { source: at(8)?, destination: at(24)?, protocol: h[6], data })
    }

    fn sum(&self) -> u16 {
        let len = (self.data.len() as u32).to_be_bytes();
        checksum(&[&self.source, &self.destination, &len, &[0, self.protocol], self.data])
    }
}

/// None if `data` is too long.
pub fn build(protocol: u8, source: Address, destination: Address, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > MTU - HEADER {
        return None;
    }
    let [hi, lo] = (data.len() as u16).to_be_bytes();
    let mut p = Vec::with_capacity(HEADER + data.len());
    p.extend([0x60, 0, 0, 0, hi, lo, protocol, 64]);
    p.extend(source);
    p.extend(destination);
    p.extend(data);
    Some(p)
}

/// `build`, with the checksum put in at `at`, where `data` has zeros.
fn build_summed(protocol: u8, source: Address, destination: Address, mut data: Vec<u8>, at: usize) -> Option<Vec<u8>> {
    let sum = match (Ipv6 { source, destination, protocol, data: &data }.sum(), protocol) {
        (0, UDP) => 0xFFFF,
        (n, _) => n,
    };
    data.get_mut(at..at + 2)?.copy_from_slice(&sum.to_be_bytes());
    build(protocol, source, destination, &data)
}

#[cfg(test)]
pub fn udp_packet(source: (Address, u16), destination: (Address, u16), data: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(8 + data.len()).ok()?;
    let mut d = Vec::with_capacity(len as usize);
    for n in [source.1, destination.1, len, 0] {
        d.extend(n.to_be_bytes());
    }
    d.extend(data);
    build_summed(UDP, source.0, destination.0, d, 6)
}

/// Source port, destination port and contents, if `packet` is UDP and undamaged.
pub fn datagram(packet: &[u8]) -> Option<(u16, u16, &[u8])> {
    let p = Ipv6::parse(packet).filter(|p| p.protocol == UDP && p.sum() == 0)?;
    let &[a, b, c, d, _, _, _, _, ref data @ ..] = p.data else { return None };
    Some((u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]), data))
}

/// The answer to a ping, if `packet` is one and undamaged.
pub fn echo_reply(packet: &[u8]) -> Option<Vec<u8>> {
    let to = Ipv6::parse(packet)?.destination;
    (to[0] != 0xFF).then(|| echo_reply_from(packet, to))?
}

/// Whether `packet` is a ping to all stations, `ff02::1`.
pub fn is_ping_to_all(packet: &[u8]) -> bool {
    let all = |a: Address| a[..2] == [0xFF, 2] && a[2..15] == [0; 13] && a[15] == 1;
    Ipv6::parse(packet).is_some_and(|p| all(p.destination) && p.protocol == ICMP && p.data.first() == Some(&128))
}

/// The answer of `station` to a ping to all.
pub fn answer_to_all(packet: &[u8], station: u8) -> Option<Vec<u8>> {
    let local = packet.get(8..16)? == LINK_LOCAL;
    echo_reply_from(packet, if local { link_local(station) } else { address(station) })
}

fn echo_reply_from(packet: &[u8], source: Address) -> Option<Vec<u8>> {
    let p = Ipv6::parse(packet)?;
    if p.protocol != ICMP || p.data.len() < 8 || p.data[..2] != [128, 0] || p.sum() != 0 {
        return None;
    }
    let mut data = p.data.to_vec();
    data[0] = 129;
    data[2..4].fill(0);
    build_summed(ICMP, source, p.source, data, 2)
}

/// As [`super::ip::unreachable`].
pub fn unreachable(packet: &[u8], closed: bool) -> Option<Vec<u8>> {
    let p = Ipv6::parse(packet)?;
    let error = p.protocol == ICMP && p.data.first() != Some(&128);
    if error || p.destination[0] == 0xFF || p.source[0] == 0xFF || p.source == [0; 16] {
        return None;
    }
    // Prohibited, or address unreachable.
    let mut data = alloc::vec![1, if closed { 1 } else { 3 }, 0, 0, 0, 0, 0, 0];
    data.extend(packet.iter().take(MTU - HEADER - 8));
    build_summed(ICMP, p.destination, p.source, data, 2)
}

/// Tells the sender of `packet` that only [`MTU`] bytes get through, if it is
/// longer than that: TCP then sends less at a time.
pub fn too_big(packet: &[u8]) -> Option<Vec<u8>> {
    let p = Ipv6::parse(packet).filter(|p| packet.len() > MTU && p.source[0] != 0xFF)?;
    let mut data = alloc::vec![2, 0, 0, 0];
    data.extend((MTU as u32).to_be_bytes());
    data.extend(packet.iter().take(MTU - HEADER - 8));
    build_summed(ICMP, p.destination, p.source, data, 2)
}

/// Linux numbers its flows, for routers that share traffic between links. Here
/// that would only cost 3 bytes, and the sender may leave it out.
pub fn clear_flow_label(packet: &mut [u8]) {
    if let Some([v, a, b, c, ..]) = packet.first_chunk_mut::<4>().filter(|p| p[0] >> 4 == 6) {
        (*v, *a, *b, *c) = (*v, *a & 0xF0, 0, 0);
    }
}

/// The two mode bits of an address and the bytes it needs: elided if it is that
/// of `station`, else its last 2 or 8 bytes, else all.
fn squeeze(a: &Address, station: u8, prefix: [u8; 8], out: &mut Vec<u8>) -> u8 {
    let context = if a[..8] == prefix {
        4
    } else if a[..8] == LINK_LOCAL {
        0
    } else {
        out.extend(a);
        return 0;
    };
    let short = a[8..14] == [0, 0, 0, 0xFF, 0xFE, 0];
    if short && a[14..] == [0, station] {
        context | 3
    } else if short {
        out.extend(&a[14..]);
        context | 2
    } else {
        out.extend(&a[8..]);
        context | 1
    }
}

fn squeeze_multicast(a: &Address, out: &mut Vec<u8>) -> u8 {
    if a[1] == 2 && a[2..15] == [0; 13] {
        out.push(a[15]);
        3
    } else if a[2..13] == [0; 11] {
        out.push(a[1]);
        out.extend(&a[13..]);
        2
    } else if a[2..11] == [0; 9] {
        out.push(a[1]);
        out.extend(&a[11..]);
        1
    } else {
        out.extend(a);
        0
    }
}

/// The compressed headers of `packet` on its way between two stations, and how
/// many bytes of it they stand for.
fn compress(packet: &[u8], from: u8, to: u8, prefix: [u8; 8]) -> Option<(Vec<u8>, usize)> {
    let p = Ipv6::parse(packet)?;
    // Version, traffic class (DSCP, ECN), flow label.
    let class = packet[0] << 4 | packet[1] >> 4;
    let label = [packet[1] & 0xF, packet[2], packet[3]];
    let (dscp, ecn) = (class >> 2, class << 6);
    let mut out = alloc::vec![0, 0];
    let traffic = match (label != [0; 3], dscp != 0, ecn != 0) {
        (false, false, false) => 3,
        (false, ..) => {
            out.push(ecn | dscp);
            2
        }
        (true, false, _) => {
            out.extend([ecn | label[0], label[1], label[2]]);
            1
        }
        (true, true, _) => {
            out.extend([ecn | dscp, label[0], label[1], label[2]]);
            0
        }
    };
    let udp = p.data.first_chunk::<8>().filter(|u| {
        p.protocol == UDP && u16::from_be_bytes([u[4], u[5]]) as usize == p.data.len()
    });
    if udp.is_none() {
        out.push(p.protocol);
    }
    let hops = match packet[7] {
        1 => 1,
        64 => 2,
        255 => 3,
        n => {
            out.push(n);
            0
        }
    };
    let source = if p.source == [0; 16] { 4 } else { squeeze(&p.source, from, prefix, &mut out) };
    let destination = if p.destination[0] == 0xFF {
        8 | squeeze_multicast(&p.destination, &mut out)
    } else {
        squeeze(&p.destination, to, prefix, &mut out)
    };
    out[0] = 0b011 << 5 | traffic << 3 | (udp.is_some() as u8) << 2 | hops;
    out[1] = source << 4 | destination;
    let Some(u) = udp else { return Some((out, HEADER)) };
    // The checksum stays: leaving it out needs the consent of the program.
    match (u[0], u[1], u[2], u[3]) {
        (0xF0, s, 0xF0, d) if s >> 4 == 0xB && d >> 4 == 0xB => out.extend([0xF3, s << 4 | d & 0xF]),
        (s, t, 0xF0, d) => out.extend([0xF1, s, t, d]),
        (0xF0, s, d, e) => out.extend([0xF2, s, d, e]),
        (s, t, d, e) => out.extend([0xF0, s, t, d, e]),
    }
    out.extend(&u[6..]);
    Some((out, HEADER + 8))
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (a, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*a)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take::<1>().map(|[b]| b)
    }

    fn address(&mut self, mode: u8, station: u8, prefix: [u8; 8]) -> Option<Address> {
        let prefix = if mode & 4 != 0 { prefix } else { LINK_LOCAL };
        Some(match mode & 3 {
            0 => self.take()?,
            1 => with(prefix, self.take()?),
            2 => {
                let [a, b] = self.take()?;
                with(prefix, [0, 0, 0, 0xFF, 0xFE, 0, a, b])
            }
            _ => with(prefix, [0, 0, 0, 0xFF, 0xFE, 0, 0, station]),
        })
    }

    fn multicast(&mut self, mode: u8) -> Option<Address> {
        let mut a = [0; 16];
        a[0] = 0xFF;
        match mode {
            0 => a = self.take()?,
            1 => {
                a[1] = self.byte()?;
                a[11..].copy_from_slice(&self.take::<5>()?);
            }
            2 => {
                a[1] = self.byte()?;
                a[13..].copy_from_slice(&self.take::<3>()?);
            }
            3 => (a[1], a[15]) = (2, self.byte()?),
            _ => return None,
        }
        Some(a)
    }
}

/// The beginning of the IPv6 packet, or all of it if `size` is None. `size` is
/// its whole length.
fn decompress(b: &[u8], from: u8, to: u8, size: Option<usize>, prefix: [u8; 8]) -> Option<Vec<u8>> {
    let mut b = Bytes(b);
    let first = b.byte()?;
    if matches!(first, 0x41 | IPV4) {
        return Some(b.0.to_vec());
    }
    let second = b.byte()?;
    // No other contexts than 0.
    if first >> 5 != 0b011 || second & 0x80 != 0 && b.byte()? != 0 {
        return None;
    }
    let (class, label) = match first >> 3 & 3 {
        0 => {
            let [c, l, m, n] = b.take()?;
            (c, [l & 0xF, m, n])
        }
        1 => {
            let [c, m, n] = b.take()?;
            (c & 0xC0, [c & 0xF, m, n])
        }
        2 => (b.byte()?, [0; 3]),
        _ => (0, [0; 3]),
    };
    let class = class.rotate_left(2);
    let next = if first & 4 == 0 { Some(b.byte()?) } else { None };
    let hops = match first & 3 {
        0 => b.byte()?,
        1 => 1,
        2 => 64,
        _ => 255,
    };
    let source = match second >> 4 & 7 {
        4 => [0; 16],
        mode => b.address(mode, from, prefix)?,
    };
    let destination = match second & 15 {
        4 => return None,
        mode @ 8.. => b.multicast(mode & 7)?,
        mode => b.address(mode, to, prefix)?,
    };
    let mut udp = None;
    if next.is_none() {
        let kind = b.byte()?;
        (kind >> 3 == 0b11110).then_some(())?;
        let ports = match kind & 3 {
            0 => b.take()?,
            1 => {
                let [s, t, d] = b.take()?;
                [s, t, 0xF0, d]
            }
            2 => {
                let [s, d, e] = b.take()?;
                [0xF0, s, d, e]
            }
            _ => {
                let both = b.byte()?;
                [0xF0, 0xB0 | both >> 4, 0xF0, 0xB0 | both & 0xF]
            }
        };
        udp = Some((ports, if kind & 4 == 0 { Some(b.take::<2>()?) } else { None }));
    }
    let before = HEADER + if udp.is_some() { 8 } else { 0 };
    let size = size.unwrap_or(before + b.0.len());
    let len = u16::try_from(size.checked_sub(HEADER)?).ok()?.to_be_bytes();
    let mut p = Vec::with_capacity(size);
    p.extend([0x60 | class >> 4, class << 4 | label[0], label[1], label[2]]);
    p.extend(len);
    p.extend([next.unwrap_or(UDP), hops]);
    p.extend(source);
    p.extend(destination);
    if let Some((ports, sum)) = udp {
        p.extend(ports);
        p.extend(len);
        p.extend(sum.unwrap_or_default());
        p.extend(b.0);
        if sum.is_none() {
            // Only possible with all of the packet at hand.
            let sum = match Ipv6::parse(&p)?.sum() {
                0 => 0xFFFF,
                n => n,
            };
            p[HEADER + 6..HEADER + 8].copy_from_slice(&sum.to_be_bytes());
        }
    } else {
        p.extend(b.0);
    }
    (p.len() <= size).then_some(p)
}

fn frame(from: u8, body: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(OVERHEAD + body.len());
    b.extend(HEAD);
    b.push(from);
    b.extend(body);
    b.extend(crc16(&b).to_be_bytes());
    b
}

/// `packet` as radio packets of at most `max` bytes. `tag` has to change from
/// one packet to the next. None if it isn't IPv6, or too long.
pub fn split(packet: &[u8], from: u8, to: u8, tag: u16, max: usize) -> Option<Vec<Vec<u8>>> {
    Ipv6::parse(packet)?;
    let bodies = bodies(packet, from, to, tag, max.checked_sub(OVERHEAD)?, PREFIX)?;
    Some(bodies.iter().map(|b| frame(from, b)).collect())
}

/// `packet`, IPv6 or IPv4, as 6LoWPAN of at most `room` bytes each, for a radio
/// that brings its own frame. `prefix` is context 0.
pub fn bodies(packet: &[u8], from: u8, to: u8, tag: u16, room: usize, prefix: [u8; 8]) -> Option<Vec<Vec<u8>>> {
    let (header, done) = match packet.first()? >> 4 {
        4 => (alloc::vec![IPV4], 0),
        _ => compress(packet, from, to, prefix)?,
    };
    let mut rest = &packet[done..];
    if header.len() + rest.len() <= room {
        return Some(alloc::vec![[&header, rest].concat()]);
    }
    if packet.len() > MTU {
        return None;
    }
    // Positions count in units of 8 bytes of the uncompressed packet.
    let [hi, lo] = (packet.len() as u16).to_be_bytes();
    let [t, u] = tag.to_be_bytes();
    let first = room.checked_sub(4 + header.len())? & !7;
    let later = room.checked_sub(5)? & !7;
    if later == 0 {
        return None;
    }
    let (data, after) = rest.split_at(first.min(rest.len()));
    let mut out = alloc::vec![[&[0b11000 << 3 | hi, lo, t, u], &header[..], data].concat()];
    rest = after;
    while !rest.is_empty() {
        let at = ((packet.len() - rest.len()) / 8) as u8;
        let (data, after) = rest.split_at(later.min(rest.len()));
        out.push([&[0b11100 << 3 | hi, lo, t, u, at], data].concat());
        rest = after;
    }
    Some(out)
}

/// Whether `b` is a radio packet of this kind, and undamaged. Gives the sender.
pub fn sender(b: &[u8]) -> Option<u8> {
    let (body, crc) = b.split_last_chunk::<2>()?;
    (body.len() > 3 && body[..2] == HEAD && crc16(body) == u16::from_be_bytes(*crc)).then(|| body[2])
}

/// Makes IPv6 packets of the radio packets again, from one sender at a time.
/// They come in order, or not at all: a missing one costs the whole packet.
#[derive(Default)]
pub struct Assembler {
    from: u8,
    tag: [u8; 2],
    size: usize,
    data: Vec<u8>,
}

impl Assembler {
    /// `me` is the station that `b` was sent to.
    pub fn feed(&mut self, b: &[u8], me: u8) -> Piece {
        let Some(from) = sender(b) else { return Piece::Other };
        self.body(&b[3..b.len() - 2], from, me, PREFIX)
    }

    /// The same for one of [`bodies`].
    pub fn body(&mut self, body: &[u8], from: u8, me: u8, prefix: [u8; 8]) -> Piece {
        let whole = |packet: Vec<u8>| {
            let four = packet.len() >= 20 && packet[0] >> 4 == 4 && packet[2..4] == (packet.len() as u16).to_be_bytes();
            match four || Ipv6::parse(&packet).is_some() {
                true => Piece::Done { from, packet },
                false => Piece::Useless,
            }
        };
        let (first, rest) = match *body {
            [a, b, t, u, ref rest @ ..] if a >> 3 == 0b11000 => {
                (self.from, self.tag, self.size) = (from, [t, u], u16::from_be_bytes([a & 7, b]) as usize);
                self.data.clear();
                (true, rest)
            }
            [a, b, t, u, at, ref rest @ ..] if a >> 3 == 0b11100 => {
                let size = u16::from_be_bytes([a & 7, b]) as usize;
                let next = !self.data.is_empty() && at as usize * 8 == self.data.len();
                if (self.from, self.tag, self.size) != (from, [t, u], size) || !next {
                    self.data.clear();
                    return Piece::Useless;
                }
                (false, rest)
            }
            _ => return decompress(body, from, me, None, prefix).map_or(Piece::Useless, whole),
        };
        if first {
            match decompress(rest, from, me, Some(self.size), prefix) {
                Some(p) if self.size <= MTU => self.data = p,
                _ => return Piece::Useless,
            }
        } else {
            self.data.extend(rest);
        }
        if self.data.len() < self.size {
            return Piece::More;
        }
        let packet = core::mem::take(&mut self.data);
        if packet.len() > self.size {
            return Piece::Useless;
        }
        whole(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn udp(source: u16, destination: u16, len: usize) -> Vec<u8> {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        udp_packet((address(1), source), (address(3), destination), &data).unwrap()
    }

    fn there_and_back(p: &[u8]) -> Vec<Vec<u8>> {
        let pieces = split(p, 1, 3, 7, 197).unwrap();
        let mut a = Assembler::default();
        for b in &pieces[..pieces.len() - 1] {
            assert_eq!(a.feed(b, 3), Piece::More);
        }
        assert_eq!(a.feed(pieces.last().unwrap(), 3), Piece::Done { from: 1, packet: p.to_vec() });
        pieces
    }

    #[test]
    fn addresses() {
        assert_eq!(address(2), [0xFD, 0x0A, 0xDC, 0, 0xE2, 0x20, 0, 0, 0, 0, 0, 0xFF, 0xFE, 0, 0, 2]);
        assert_eq!(station(&address(2)), Some(2));
        assert_eq!(station(&with(LINK_LOCAL, [0, 0, 0, 0xFF, 0xFE, 0, 0, 9])), Some(9));
        assert_eq!((station(&address(0)), station(&address(255)), station(&[0; 16])), (None, None, None));
    }

    #[test]
    fn bytes_as_the_rfc_says() {
        // 011 11 1 10: no traffic class, UDP compressed, 64 hops.
        // 0 1 11 0 1 11: both addresses from context 0 and the radio's.
        // 11110 0 00: checksum and both ports follow.
        let b = &split(&udp(40000, 5683, 2), 1, 3, 0, 197).unwrap()[0];
        assert_eq!(b[..10], [b'L', b'6', 1, 0x7E, 0x77, 0xF0, 0x9C, 0x40, 0x16, 0x33]);
        assert_eq!((b.len(), &b[12..14]), (5 + 9 + 2, &[0, 1][..]));
        let b = &split(&udp(0xF0B1, 0xF0B2, 0), 1, 3, 0, 197).unwrap()[0];
        assert_eq!((&b[3..7], b.len()), (&[0x7E, 0x77, 0xF3, 0x12][..], 5 + 6));
    }

    #[test]
    fn every_length_and_port() {
        for len in [0, 1, 100, 181, 182, 183, 184, 185, 400, 1000, 1231, 1232] {
            let pieces = there_and_back(&udp(40000, 5683, len));
            assert!(pieces.iter().all(|p| p.len() <= 197));
            assert_eq!(pieces.len() == 1, len <= 183, "{len}");
        }
        assert_eq!(there_and_back(&udp(1, 2, 1232)).len(), 7);
        for (s, d) in [(0xF0B0, 0xF0BF), (0xF001, 5), (5, 0xF0FF), (0xF0B0, 0xF0C0), (0xF0C0, 0xF0B0)] {
            there_and_back(&udp(s, d, 5));
        }
        assert_eq!(split(&[&udp(1, 2, 1232)[..], &[0]].concat(), 1, 3, 0, 197), None);
    }

    #[test]
    fn every_kind_of_header() {
        let other = [0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let long = with(PREFIX, [1, 2, 3, 4, 5, 6, 7, 8]);
        let local = with(LINK_LOCAL, [0, 0, 0, 0xFF, 0xFE, 0, 1, 1]);
        let group = |a: [u8; 16]| [&[0xFF][..], &a[1..]].concat().try_into().unwrap();
        let groups: [Address; 4] = [
            group([0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFB]),
            group([0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3]),
            group([0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0, 0, 3]),
            group([0, 2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0, 0, 3]),
        ];
        let sources = [address(1), address(9), [0; 16], other, long, local];
        for source in sources {
            for destination in [address(3), address(1), other, long, local].into_iter().chain(groups) {
                for (class, label) in [(0, 0), (1, 0), (0xB8, 0), (0, 0xABCDE), (3, 0xABCDE), (0xBA, 0x12345)] {
                    for (protocol, hops) in [(UDP, 64), (TCP, 1), (ICMP, 255), (0, 63)] {
                        let mut p = build(protocol, source, destination, &[9; 20]).unwrap();
                        p[..4].copy_from_slice(&(6u32 << 28 | class << 20 | label).to_be_bytes());
                        p[7] = hops;
                        there_and_back(&p);
                    }
                }
            }
        }
    }

    #[test]
    fn from_other_programs() {
        let p = udp(40000, 5683, 3);
        // Uncompressed, and without the UDP checksum.
        let raw = frame(1, &[&[0x41][..], &p].concat());
        let none = frame(1, &[&[0x7E, 0x77, 0xF4], &p[40..44], &p[48..]].concat());
        for b in [raw, none] {
            assert_eq!(Assembler::default().feed(&b, 3), Piece::Done { from: 1, packet: p.clone() });
        }
        // Another context, a reserved mode, another next header, nothing.
        for b in [&[0x7E, 0xF7, 1, 0xF0, 0, 0, 0, 0, 0, 0][..], &[0x7A, 0x74, 6, 0, 0], &[0x7E, 0x77, 0xE0, 0, 0], &[0]] {
            assert_eq!(Assembler::default().feed(&frame(1, b), 3), Piece::Useless);
        }
    }

    #[test]
    fn lost_and_damaged_pieces() {
        let p = udp(1, 2, 500);
        let b = split(&p, 1, 3, 7, 197).unwrap();
        assert_eq!(b.len(), 3);
        let mut a = Assembler::default();
        assert_eq!(a.feed(&b[1], 3), Piece::Useless);
        assert_eq!((a.feed(&b[0], 3), a.feed(&b[2], 3), a.feed(&b[1], 3)), (Piece::More, Piece::Useless, Piece::Useless));
        a.feed(&b[0], 3);
        assert_eq!(a.feed(&split(&p, 1, 3, 8, 197).unwrap()[1], 3), Piece::Useless, "of another packet");
        for i in 0..b[0].len() {
            let mut bad = b[0].clone();
            bad[i] ^= 0x10;
            assert_eq!(a.feed(&bad, 3), Piece::Other);
            assert_eq!(a.feed(&b[0][..i], 3), Piece::Other);
        }
        // Whatever comes, it must not panic.
        let mut n = 1u32;
        for len in 0..4000 {
            let junk: Vec<u8> = (0..len % 60).map(|_| { n = n.wrapping_mul(1664525).wrapping_add(1013904223); (n >> 24) as u8 }).collect();
            for start in [&[][..], &[0x7E], &[0x60], &[0xC4, 0], &[0xC0, 45, 0, 7], &[0xE1, 0xF4, 0, 7, 28]] {
                a.feed(&frame(1, &[start, &junk].concat()), 3);
            }
        }
    }

    #[test]
    fn answers() {
        let mut d = vec![128, 0, 0, 0, 0, 1, 0, 2];
        d.extend(b"abc");
        let ping = build_summed(ICMP, address(1), address(3), d, 2).unwrap();
        let answer = echo_reply(&ping).unwrap();
        let a = Ipv6::parse(&answer).unwrap();
        assert_eq!((a.source, a.destination, a.data[0], a.sum()), (address(3), address(1), 129, 0));
        assert_eq!(a.data[4..], ping[44..]);
        assert_eq!(echo_reply(&answer), None);
        for i in 40..ping.len() {
            let mut bad = ping.clone();
            bad[i] ^= 4;
            assert_eq!(echo_reply(&bad), None);
        }
        let u = unreachable(&ping, false).unwrap();
        let q = Ipv6::parse(&u).unwrap();
        assert_eq!((q.destination, &q.data[..2], &q.data[8..], q.sum()), (address(1), &[1, 3][..], &ping[..], 0));
        assert_eq!(unreachable(&u, true), None);
        let mut p = ping.clone();
        p[1..4].copy_from_slice(&[0x3F, 1, 2]);
        clear_flow_label(&mut p);
        assert_eq!(p[..4], [0x60, 0x30, 0, 0]);
    }

    #[test]
    fn pings_to_all() {
        let mut all = [0; 16];
        (all[0], all[1], all[15]) = (0xFF, 2, 1);
        let ping = |to| build_summed(ICMP, link_local(2), to, vec![128, 0, 0, 0, 0, 1, 0, 1], 2).unwrap();
        assert!(is_ping_to_all(&ping(all)) && !is_ping_to_all(&ping(address(1))));
        assert_eq!(echo_reply(&ping(all)), None);
        let answer = answer_to_all(&ping(all), 3).unwrap();
        let a = Ipv6::parse(&answer).unwrap();
        assert_eq!((a.source, a.destination, a.data[0], a.sum()), (link_local(3), link_local(2), 129, 0));
        all[15] = 2;
        assert!(!is_ping_to_all(&ping(all)));
    }

    #[test]
    fn tells_what_is_too_big() {
        let packet = |n| {
            let mut p = build(TCP, address(2), address(1), &[]).unwrap();
            p.extend(vec![0; n]);
            p[4..6].copy_from_slice(&(n as u16).to_be_bytes());
            p
        };
        assert_eq!(too_big(&packet(MTU - HEADER)), None);
        let answer = too_big(&packet(MTU - HEADER + 1)).unwrap();
        let p = Ipv6::parse(&answer).unwrap();
        assert_eq!((p.source, p.destination, p.protocol, p.sum()), (address(1), address(2), ICMP, 0));
        assert_eq!((p.data[0], &p.data[4..8], answer.len()), (2, &1280u32.to_be_bytes()[..], MTU));
    }
}
