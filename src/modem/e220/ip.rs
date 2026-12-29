//! IPv4 helpers of `e220 net` from lora-e220: cutting packets that don't fit,
//! and answers on behalf of a station.
//!
//! ```text
//! 'L' 'I'  from  id  index (bit 7: last)  data ...  CRC-16 of all before
//! ```
//!
//! The CRC is needed: at the edge of the range the modem hands out damaged
//! packets. Nothing is repeated; that is left to TCP or the program.

use alloc::vec::Vec;

use super::ping::crc16;
use super::sixlowpan::{self, Ipv6};

const HEAD: [u8; 2] = *b"LI";
/// Bytes a radio packet needs besides the data.
pub const OVERHEAD: usize = 7;
const LAST: u8 = 0x80;
/// Longest IP packet put together from pieces.
const MAX_PACKET: usize = 1500;
/// Lowest port that programs get when they don't ask for one (Linux default).
const FIRST_DYNAMIC_PORT: u16 = 32768;
/// Packets that [`Repeats`] remembers.
const MAX_RECENT: usize = 64;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
/// TCP flags.
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;

/// Cuts `packet` into radio packets of at most `max` bytes. None if that is
/// too small, or the packet too long.
pub fn split(packet: &[u8], from: u8, id: u8, max: usize) -> Option<Vec<Vec<u8>>> {
    let room = max.checked_sub(OVERHEAD).filter(|&r| r > 0)?;
    let count = packet.len().div_ceil(room);
    if packet.is_empty() || packet.len() > MAX_PACKET || count > LAST as usize {
        return None;
    }
    let piece = |(i, data): (usize, &[u8])| {
        let last = if i + 1 == count { LAST } else { 0 };
        let mut b = Vec::with_capacity(data.len() + OVERHEAD);
        b.extend(HEAD);
        b.extend([from, id, i as u8 | last]);
        b.extend(data);
        b.extend(crc16(&b).to_be_bytes());
        b
    };
    Some(packet.chunks(room).enumerate().map(piece).collect())
}

/// Puts the pieces from one sender at a time together again. They come in
/// order, or not at all: a missing one costs the whole packet.
#[derive(Default)]
pub struct Assembler {
    from: u8,
    id: u8,
    next: u8,
    data: Vec<u8>,
}

/// What [`Assembler::feed`] made of a radio packet.
#[derive(Debug, PartialEq, Eq)]
pub enum Piece {
    /// Not one of ours, or damaged.
    Other,
    /// More pieces should follow right away: better not send now.
    More,
    /// A piece before it is missing.
    Useless,
    Done {
        from: u8,
        packet: Vec<u8>,
    },
}

impl Assembler {
    pub fn feed(&mut self, b: &[u8]) -> Piece {
        let Some((body, crc)) = b.split_last_chunk::<2>() else { return Piece::Other };
        let &[a, l, from, id, index, ref data @ ..] = body else { return Piece::Other };
        if [a, l] != HEAD || crc16(body) != u16::from_be_bytes(*crc) {
            return Piece::Other;
        }
        let (index, last) = (index & !LAST, index & LAST != 0);
        if index == 0 {
            (self.from, self.id, self.next) = (from, id, 0);
            self.data.clear();
        }
        if (from, id, index) != (self.from, self.id, self.next) || self.data.len() + data.len() > MAX_PACKET {
            self.next = LAST; // matches no index: waits for the next first piece
            return Piece::Useless;
        }
        self.data.extend_from_slice(data);
        if last {
            self.next = LAST;
            return Piece::Done { from, packet: core::mem::take(&mut self.data) };
        }
        self.next += 1;
        Piece::More
    }
}

pub fn is_ipv6(packet: &[u8]) -> bool {
    packet.first().is_some_and(|b| b >> 4 == 6)
}

/// Protocol and data of an IP packet of either version.
fn content(packet: &[u8]) -> Option<(u8, &[u8])> {
    match Ipv6::parse(packet) {
        Some(p) => Some((p.protocol, p.data)),
        None => Ip::parse(packet).map(|p| (p.protocol, p.data)),
    }
}

fn ports(protocol: u8, data: &[u8]) -> Option<(u16, u16)> {
    let &[a, b, c, d, ..] = data else { return None };
    matches!(protocol, TCP | UDP).then(|| (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])))
}

/// Whether `packet` asks for an answer to a ping; false for the answer. None
/// if it is something else.
pub fn is_echo_request(packet: &[u8]) -> Option<bool> {
    let (protocol, data) = content(packet)?;
    match (protocol, data.first()?) {
        (ICMP, 8) | (sixlowpan::ICMP, 128) => Some(true),
        (ICMP, 0) | (sixlowpan::ICMP, 129) => Some(false),
        _ => None,
    }
}

pub fn is_tcp(packet: &[u8]) -> bool {
    content(packet).is_some_and(|(p, _)| p == TCP)
}

/// Whether a TCP segment has nothing that has to be acknowledged.
fn only_acknowledges(segment: &[u8]) -> bool {
    let (Some(offset), Some(flags)) = (segment.get(12), segment.get(13)) else { return false };
    segment.len() == (offset >> 4) as usize * 4 && flags & (SYN | FIN) == 0
}

/// Whether the other side may have something to say to `packet`.
pub fn wants_answer(packet: &[u8]) -> bool {
    let tcp = content(packet).is_some_and(|(p, data)| p == TCP && only_acknowledges(data));
    !tcp && is_echo_request(packet) != Some(false)
}

/// Whether `packet` wants to begin a TCP connection.
pub fn is_connect(packet: &[u8]) -> bool {
    content(packet).is_some_and(|(p, data)| p == TCP && data.get(13).is_some_and(|f| f & 0x12 == 2))
}

/// Tells the sender of `packet` that it can't be delivered: with `closed`,
/// because it isn't allowed, otherwise because the station isn't there. None
/// for what must not be answered like that.
pub fn unreachable(packet: &[u8], closed: bool) -> Option<Vec<u8>> {
    if is_ipv6(packet) {
        return sixlowpan::unreachable(packet, closed);
    }
    // Of a packet cut up by the computer, the first part is enough.
    let mut whole = packet.to_vec();
    if whole.get(6..8)?[0] & 0x1F != 0 || whole[7] != 0 {
        return None;
    }
    whole[6] &= 0x40;
    let p = Ip::parse(&whole)?;
    if p.protocol == ICMP && p.data.first() != Some(&8) || p.destination[0] >= 224 || p.destination[3] == 255 {
        return None;
    }
    let mut data = alloc::vec![3, if closed { 13 } else { 1 }, 0, 0, 0, 0, 0, 0];
    data.extend(packet.iter().take(p.header.len() + 8));
    let sum = checksum(&[&data]);
    data[2..4].copy_from_slice(&sum.to_be_bytes());
    build(ICMP, p.destination, p.source, &data)
}

struct Ip<'a> {
    header: &'a [u8],
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    data: &'a [u8],
}

impl<'a> Ip<'a> {
    fn parse(p: &'a [u8]) -> Option<Self> {
        let header = p.first_chunk::<20>()?;
        let size = (header[0] & 0xF) as usize * 4;
        let total = u16::from_be_bytes([header[2], header[3]]) as usize;
        // Only whole packets: later fragments don't show their ports.
        let fragment = u16::from_be_bytes([header[6], header[7]]) & 0x3FFF != 0;
        if header[0] >> 4 != 4 || size < 20 || total != p.len() || fragment {
            return None;
        }
        Some(Self {
            header: p.get(..size)?,
            source: [header[12], header[13], header[14], header[15]],
            destination: [header[16], header[17], header[18], header[19]],
            protocol: header[9],
            data: p.get(size..)?,
        })
    }

    fn harmless_icmp(&self) -> bool {
        // Echo and its answer, unreachable, time exceeded.
        self.protocol == ICMP && matches!(self.data.first(), Some(0 | 3 | 8 | 11))
    }
}

/// Echo and its answer, and errors. Not the search for neighbours and routers:
/// the addresses say all, and anyone could answer.
fn harmless_icmp6(p: &Ipv6) -> bool {
    p.protocol == sixlowpan::ICMP && matches!(p.data.first(), Some(1..=4 | 128 | 129))
}

/// Whether only these ports are used. Ping and errors always pass. What comes
/// in has to go to such a port, or be an answer from one.
pub fn allowed(packet: &[u8], open: &[u16], incoming: bool) -> bool {
    let harmless = match Ipv6::parse(packet) {
        Some(p) => harmless_icmp6(&p),
        None => Ip::parse(packet).is_some_and(|p| p.harmless_icmp()),
    };
    let port = |(s, d)| open.contains(&d) || open.contains(&s) && (!incoming || d >= FIRST_DYNAMIC_PORT);
    harmless || content(packet).and_then(|(p, data)| ports(p, data)).is_some_and(port)
}

/// Finds TCP packets the computer sends again too early: it expects an answer
/// within a second, and the radio takes longer. Sent anyway, they would run
/// into that answer.
#[derive(Default)]
pub struct Repeats {
    /// Ports, sequence and acknowledgement number, flags, length; and until when.
    recent: Vec<([u8; 12], u8, usize, u64)>,
    /// What the newest needs, until it is written.
    unwritten: Option<u64>,
}

impl Repeats {
    /// Whether the same was sent, and the time it needs isn't over. If not,
    /// notes this one, which needs `needs_ms`.
    pub fn check(&mut self, now_ms: u64, needs_ms: u64, packet: &[u8]) -> bool {
        let Some((TCP, data)) = content(packet) else { return false };
        let (Some(&key), Some(&flags)) = (data.first_chunk::<12>(), data.get(13)) else { return false };
        // Only an acknowledgement: if it got lost, the next one is needed.
        if only_acknowledges(data) && flags & RST == 0 {
            return false;
        }
        self.recent.retain(|r| now_ms < r.3);
        let known = self.recent.iter().any(|r| (r.0, r.1, r.2) == (key, flags, packet.len()));
        if !known {
            if self.recent.len() >= MAX_RECENT {
                self.recent.remove(0);
            }
            self.recent.push((key, flags, packet.len(), now_ms + needs_ms));
            self.unwritten = Some(needs_ms);
        }
        known
    }

    /// The newest goes to the modem only now: it may have waited for the
    /// answer to another one.
    pub fn written(&mut self, now_ms: u64) {
        if let (Some(needs), Some(newest)) = (self.unwritten.take(), self.recent.last_mut()) {
            newest.3 = now_ms + needs;
        }
    }
}

/// The Internet checksum over all parts, of which only the last may have an
/// odd length. 0 over data that includes a correct one.
pub(crate) fn checksum(parts: &[&[u8]]) -> u16 {
    let words = parts.iter().flat_map(|p| p.chunks(2));
    let sum: u32 = words.map(|w| (w[0] as u32) << 8 | w.get(1).copied().unwrap_or(0) as u32).sum();
    let sum = (sum & 0xFFFF) + (sum >> 16);
    !((sum & 0xFFFF) + (sum >> 16)) as u16
}

pub(super) fn build(protocol: u8, source: [u8; 4], destination: [u8; 4], data: &[u8]) -> Option<Vec<u8>> {
    let total = u16::try_from(20 + data.len()).ok().filter(|&n| n as usize <= MAX_PACKET)?;
    let [hi, lo] = total.to_be_bytes();
    // Not to be fragmented, 64 hops.
    let mut p = alloc::vec![0x45, 0, hi, lo, 0, 0, 0x40, 0, 64, protocol, 0, 0];
    p.extend(source);
    p.extend(destination);
    let sum = checksum(&[&p]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(data);
    Some(p)
}

/// The answer to a ping, if `packet` is one.
pub fn echo_reply(packet: &[u8]) -> Option<Vec<u8>> {
    if is_ipv6(packet) {
        return sixlowpan::echo_reply(packet);
    }
    let p = Ip::parse(packet)?;
    let whole = checksum(&[p.header]) == 0 && checksum(&[p.data]) == 0;
    if !whole || p.protocol != ICMP || p.data.len() < 8 || p.data[..2] != [8, 0] {
        return None;
    }
    let mut data = p.data.to_vec();
    data[0] = 0;
    data[2..4].fill(0);
    let sum = checksum(&[&data]);
    data[2..4].copy_from_slice(&sum.to_be_bytes());
    build(ICMP, p.destination, p.source, &data)
}

/// Contents of a UDP packet.
#[derive(Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub source: ([u8; 4], u16),
    pub destination: ([u8; 4], u16),
    pub data: &'a [u8],
}

fn pseudo_header(source: [u8; 4], destination: [u8; 4], len: u16) -> [u8; 12] {
    let ([a, b, c, d], [e, f, g, h], [hi, lo]) = (source, destination, len.to_be_bytes());
    [a, b, c, d, e, f, g, h, 0, UDP, hi, lo]
}

/// What `packet` carries, if it is UDP and undamaged.
pub fn datagram(packet: &[u8]) -> Option<Datagram<'_>> {
    let p = Ip::parse(packet)?;
    let (from, to) = ports(p.protocol, p.data).filter(|_| p.protocol == UDP)?;
    let &[_, _, _, _, l0, l1, c0, c1, ref data @ ..] = p.data else { return None };
    let len = u16::from_be_bytes([l0, l1]);
    // A checksum of 0 means that there is none.
    let good = [c0, c1] == [0, 0] || checksum(&[&pseudo_header(p.source, p.destination, len), p.data]) == 0;
    (checksum(&[p.header]) == 0 && len as usize == p.data.len() && good).then_some(Datagram {
        source: (p.source, from),
        destination: (p.destination, to),
        data,
    })
}

/// None if `data` is too long.
pub fn udp_packet(source: ([u8; 4], u16), destination: ([u8; 4], u16), data: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(8 + data.len()).ok()?;
    let mut d = Vec::with_capacity(len as usize);
    for n in [source.1, destination.1, len, 0] {
        d.extend(n.to_be_bytes());
    }
    d.extend_from_slice(data);
    let sum = match checksum(&[&pseudo_header(source.0, destination.0, len), &d]) {
        0 => 0xFFFF,
        n => n,
    };
    d[6..8].copy_from_slice(&sum.to_be_bytes());
    build(UDP, source.0, destination.0, &d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn ip(protocol: u8, from: u8, to: [u8; 4], data: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 20 + data.len() as u8, 0, 0, 0x40, 0, 64, protocol, 0, 0, 10, 220, 0, from];
        p.extend(to);
        p.extend(data);
        p
    }

    fn udp(from: u8, to: u8, source: u16, destination: u16) -> Vec<u8> {
        let mut d = source.to_be_bytes().to_vec();
        d.extend(destination.to_be_bytes());
        ip(UDP, from, [10, 220, 0, to], &d)
    }

    #[test]
    fn packets_survive_splitting() {
        for len in [1usize, 189, 190, 191, 570, 1500] {
            let packet: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let pieces = split(&packet, 2, 9, 197).unwrap();
            assert_eq!(pieces.len(), len.div_ceil(190));
            assert!(pieces.iter().all(|p| p.len() <= 197));
            let mut a = Assembler::default();
            for p in &pieces[..pieces.len() - 1] {
                assert_eq!(a.feed(p), Piece::More);
            }
            assert_eq!(a.feed(pieces.last().unwrap()), Piece::Done { from: 2, packet });
        }
        assert_eq!(split(&[], 2, 9, 197), None);
        assert_eq!(split(&[0; 1501], 2, 9, 197), None);
        assert_eq!(split(&[0; 10], 2, 9, OVERHEAD), None);
    }

    #[test]
    fn lost_repeated_and_damaged_pieces() {
        let p = split(&[7; 570], 2, 1, 197).unwrap();
        let mut a = Assembler::default();
        assert_eq!(a.feed(&p[1]), Piece::Useless);
        assert_eq!(a.feed(&p[0]), Piece::More);
        assert_eq!(a.feed(&p[2]), Piece::Useless);
        assert_eq!(a.feed(&p[1]), Piece::Useless);
        // Starts over, and doesn't deliver twice.
        assert_eq!((a.feed(&p[0]), a.feed(&p[1])), (Piece::More, Piece::More));
        assert!(matches!(a.feed(&p[2]), Piece::Done { from: 2, .. }));
        assert_eq!(a.feed(&p[2]), Piece::Useless);
        // Someone else in between.
        a.feed(&p[0]);
        assert_eq!(a.feed(&split(&[7; 570], 3, 1, 197).unwrap()[1]), Piece::Useless);
        for i in 0..p[2].len() {
            let mut bad = p[2].clone();
            bad[i] ^= 0x10;
            assert_eq!(a.feed(&bad), Piece::Other);
        }
        assert!((0..8).all(|n| a.feed(&p[0][..n]) == Piece::Other));
    }

    const A: [u8; 4] = [10, 220, 0, 1];
    const B: [u8; 4] = [10, 220, 0, 3];

    #[test]
    fn unreachable_is_told() {
        let p = udp_packet((A, 40000), (B, 53), b"hello").unwrap();
        let u = unreachable(&p, true).unwrap();
        assert_eq!((&u[12..16], &u[16..20], &u[20..22]), (&B[..], &A[..], &[3, 13][..]));
        assert_eq!(&u[28..], &p[..28]);
        assert_eq!((checksum(&[&u[..20]]), checksum(&[&u[20..]])), (0, 0));
        assert_eq!(unreachable(&u, false), None, "not about another one");
        let all = udp_packet((A, 1), ([10, 220, 0, 255], 53), b"").unwrap();
        assert_eq!(unreachable(&all, true), None);
    }

    #[test]
    fn checksums_as_in_a_known_packet() {
        // Header from the literature (RFC 1071 method): 0xB861.
        let mut h = [0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xC0, 0xA8, 0, 1, 0xC0, 0xA8, 0, 0xC7];
        assert_eq!(checksum(&[&h]), 0xB861);
        h[10..12].copy_from_slice(&[0xB8, 0x61]);
        assert_eq!(checksum(&[&h]), 0);
        assert_eq!(checksum(&[&[0xFF, 0xFF], &[1]]), !0x100);
    }

    #[test]
    fn pings_are_answered() {
        let mut data = vec![8, 0, 0, 0, 0x12, 0x34, 0, 7, b'a', b'b', b'c'];
        let sum = checksum(&[&data]);
        data[2..4].copy_from_slice(&sum.to_be_bytes());
        let ping = build(ICMP, A, B, &data).unwrap();
        let answer = echo_reply(&ping).unwrap();
        assert_eq!((&answer[12..16], &answer[16..20]), (&B[..], &A[..]));
        assert_eq!((answer[20], &answer[24..]), (0, &data[4..]));
        assert_eq!((checksum(&[&answer[..20]]), checksum(&[&answer[20..]])), (0, 0));
        // Not to an answer, nor to anything damaged or cut.
        assert_eq!(echo_reply(&answer), None);
        for i in 0..ping.len() {
            let mut bad = ping.clone();
            bad[i] ^= 4;
            assert_eq!(echo_reply(&bad), None, "byte {i}");
            assert_eq!(echo_reply(&ping[..i]), None);
        }
    }

    #[test]
    fn udp_there_and_back() {
        for text in ["", "a", "こんにちは"] {
            let p = udp_packet((A, 40000), (B, 5000), text.as_bytes()).unwrap();
            let want = Datagram { source: (A, 40000), destination: (B, 5000), data: text.as_bytes() };
            assert_eq!(datagram(&p), Some(want));
            for i in 0..p.len() {
                let mut bad = p.clone();
                bad[i] ^= 4;
                assert_eq!(datagram(&bad), None, "byte {i}");
                assert_eq!(datagram(&p[..i]), None);
            }
        }
        assert_eq!(udp_packet((A, 1), (B, 2), &[0; MAX_PACKET - 27]), None);
        assert!(udp_packet((A, 1), (B, 2), &[0; MAX_PACKET - 28]).is_some());
        assert_eq!(datagram(&build(TCP, A, B, &[0; 20]).unwrap()), None);
    }

    #[test]
    fn an_acknowledgement_gets_no_answer() {
        let tcp = |flags: u8, size: usize| {
            let mut d = vec![0; 20 + size];
            (d[12], d[13]) = (0x50, flags);
            wants_answer(&ip(TCP, 1, [10, 220, 0, 2], &d))
        };
        assert!(!tcp(0x10, 0) && !tcp(0x14, 0));
        assert!(tcp(0x10, 1) && tcp(SYN, 0) && tcp(0x12, 0) && tcp(0x11, 0));
        assert!(wants_answer(&udp(1, 2, 5000, 5000)));
    }

    /// Linux sends the first packet of a connection again after 1, 2, 3 and
    /// 4 s. The answer needs 1.2 s, so only the first of these is too early.
    #[test]
    fn a_lost_beginning_goes_out_again_after_2_s() {
        let needs = super::super::airtime_ms(60) + super::super::REPEAT_MS;
        assert!((1500..2000).contains(&needs), "{needs}");
    }

    #[test]
    fn early_tcp_repeats_are_found() {
        let tcp = |sequence: u8, time: u8| {
            let mut d = vec![0x9C, 0x40, 0x13, 0x88, 0, 0, 0, sequence, 0, 0, 0, 0, 0x80, 2];
            d.extend([0, 0, 0, 0, 0, 0, time]);
            ip(TCP, 1, [10, 220, 0, 2], &d)
        };
        let mut r = Repeats::default();
        assert!(!r.check(0, 4000, &tcp(1, 1)));
        // Same but for the time stamp.
        assert!(r.check(1000, 4000, &tcp(1, 2)));
        assert!(!r.check(1000, 4000, &tcp(2, 2)));
        assert!(!r.check(4000, 4000, &tcp(1, 3)));
        assert!(r.check(5000, 4000, &tcp(1, 4)));
        // UDP may repeat itself on purpose.
        assert!(!r.check(0, 4000, &udp(1, 2, 5000, 5000)) && !r.check(1, 4000, &udp(1, 2, 5000, 5000)));
    }

    #[test]
    fn the_first_part_of_a_cut_packet_is_refused() {
        let mut p = udp_packet(([10, 220, 0, 2], 40000), ([10, 220, 0, 1], 5000), &[7; 40]).unwrap();
        p[6] = 0x20; // more follow
        let answer = unreachable(&p, true).unwrap();
        assert_eq!((answer[20], &answer[28..56]), (3, &p[..28]));
        p[7] = 5; // a later part
        assert_eq!(unreachable(&p, true), None);
        assert_eq!(unreachable(&p[..7], true), None);
    }
}
