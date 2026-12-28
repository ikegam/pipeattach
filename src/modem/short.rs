//! IPv4 between two computers of one /24, without what the other side knows or
//! can work out: most of the IP header, the UDP length, and the KISS frame.
//! For modems that keep packets apart by themselves.
//!
//! ```text
//! form  from  to  [service]  [id]  [protocol]  data ...
//! ```
//!
//! Form is 0x80 plus 1: UDP, whose length is left out and the protocol too;
//! 2: may be fragmented on its way, so that the id is needed; 4: has a type of
//! service. A KISS frame starts with 0xc0, so both can be told apart. All
//! checksums above IP are sent: at the edge of the range, damage must show.

const FORM: u8 = 0x80;
const UDP: u8 = 17;
/// Flags and ethertype for IPv4, in front of each packet as in tncattach.
const PI: [u8; 4] = [0, 0, 8, 0];

/// `frame` in the short form, or None if something would get lost.
pub fn shorten(frame: &[u8], net: [u8; 3]) -> Option<Vec<u8>> {
    let ip = frame.strip_prefix(&PI)?;
    let (h, data) = ip.split_first_chunk::<20>()?;
    let whole = u16::from_be_bytes([h[2], h[3]]) as usize == ip.len();
    let direct = h[12..15] == net && h[16..19] == net;
    let fixed = h[6] & 0x40 != 0;
    // No options, no fragment, 64 hops.
    if h[0] != 0x45 || !whole || !direct || h[6] & 0xbf != 0 || h[7] != 0 || h[8] != 64 || sum(h) != 0 {
        return None;
    }
    let udp = h[9] == UDP;
    let mut b = vec![FORM | udp as u8 | (!fixed as u8) << 1 | ((h[1] != 0) as u8) << 2, h[15], h[19]];
    if h[1] != 0 {
        b.push(h[1]);
    }
    if !fixed {
        b.extend(&h[4..6]);
    }
    if udp {
        if data.len() < 8 || u16::from_be_bytes([data[4], data[5]]) as usize != data.len() {
            return None;
        }
        b.extend(&data[..4]);
        b.extend(&data[6..]);
    } else {
        b.push(h[9]);
        b.extend(data);
    }
    Some(b)
}

/// The frame that [`shorten`] was given, but with id 0 if it had been fixed as
/// not to be fragmented: nobody may use the id then (RFC 6864).
pub fn lengthen(short: &[u8], net: [u8; 3]) -> Option<Vec<u8>> {
    let mut rest = short;
    let mut take = |n: usize| {
        let (a, b) = rest.split_at_checked(n)?;
        rest = b;
        Some(a)
    };
    let &[form, from, to] = take(3)? else { return None };
    if form & !7 != FORM {
        return None;
    }
    let service = if form & 4 != 0 { take(1)?[0] } else { 0 };
    let id = if form & 2 != 0 { take(2)? } else { &[0, 0] };
    let (protocol, ports) = if form & 1 != 0 { (UDP, take(4)?) } else { (take(1)?[0], &[][..]) };
    let mut data = ports.to_vec();
    if form & 1 != 0 {
        if rest.len() < 2 {
            return None;
        }
        data.extend((rest.len() as u16 + 6).to_be_bytes());
    }
    data.extend(rest);

    let mut h = [0x45, service, 0, 0, id[0], id[1], 0, 0, 64, protocol, 0, 0, 0, 0, 0, from, 0, 0, 0, to];
    h[2..4].copy_from_slice(&(20 + data.len() as u16).to_be_bytes());
    h[6] = if form & 2 != 0 { 0 } else { 0x40 };
    h[12..15].copy_from_slice(&net);
    h[16..19].copy_from_slice(&net);
    let check = sum(&h).to_be_bytes();
    h[10..12].copy_from_slice(&check);
    Some([&PI[..], &h, &data].concat())
}

/// `frame` as KISS, the way KISS.c takes it.
pub fn kiss(frame: &[u8]) -> Vec<u8> {
    let mut b = vec![0xc0, 0];
    for byte in frame {
        match byte {
            0xc0 => b.extend([0xdb, 0xdc]),
            0xdb => b.extend([0xdb, 0xdd]),
            _ => b.push(*byte),
        }
    }
    b.push(0xc0);
    b
}

/// The checksum of a header, or 0 if the one in it is right.
fn sum(header: &[u8; 20]) -> u16 {
    let mut s: u32 = header.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]]) as u32).sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: [u8; 3] = [10, 220, 0];

    /// A frame as Linux makes it; `data` starts with the UDP or other header.
    fn frame(protocol: u8, service: u8, id: u16, flags: u8, data: &[u8]) -> Vec<u8> {
        let [i, d] = id.to_be_bytes();
        let mut h = [0x45, service, 0, 20 + data.len() as u8, i, d, flags, 0, 64, protocol, 0, 0, 10, 220, 0, 3, 10, 220, 0, 255];
        let check = sum(&h).to_be_bytes();
        h[10..12].copy_from_slice(&check);
        [&PI[..], &h, data].concat()
    }
    const BEACON: [u8; 10] = [0xad, 0x5c, 0x13, 0x91, 0, 10, 0x12, 0x34, b'5', b'\n'];

    #[test]
    fn a_beacon_takes_11_bytes() {
        let short = shorten(&frame(UDP, 0, 0, 0x40, &BEACON), NET).unwrap();
        assert_eq!(short, [0x81, 3, 255, 0xad, 0x5c, 0x13, 0x91, 0x12, 0x34, b'5', b'\n']);
        assert_eq!(kiss(&frame(UDP, 0, 0, 0x40, &BEACON)).len(), 37);
        // The id of a packet that may not be fragmented is dropped.
        assert_eq!(shorten(&frame(UDP, 0, 77, 0x40, &BEACON), NET), Some(short));
    }

    #[test]
    fn everything_comes_back() {
        for f in [
            frame(UDP, 0, 0, 0x40, &BEACON),
            frame(UDP, 0x48, 77, 0, &BEACON),
            frame(1, 0, 77, 0, &[0, 0, 1, 2, 3, 4]),
            frame(6, 0x10, 0, 0x40, &[7; 40]),
        ] {
            assert_eq!(lengthen(&shorten(&f, NET).unwrap(), NET), Some(f));
        }
    }

    #[test]
    fn what_would_get_lost_stays_long() {
        let good = frame(UDP, 0, 0, 0x40, &BEACON);
        assert_eq!(shorten(&good, [10, 220, 1]), None);
        assert_eq!(shorten(&frame(UDP, 0, 9, 0x20, &BEACON), NET), None);
        assert_eq!(shorten(&good[..good.len() - 1], NET), None);
        for at in [4, 12, 14] {
            let mut f = good.clone();
            f[at] ^= 1; // options, hops, checksum
            assert_eq!(shorten(&f, NET), None);
        }
        assert_eq!(shorten(&frame(UDP, 0, 0, 0x40, &BEACON[..9]), NET), None);
        assert_eq!(shorten(&[0, 0, 0x86, 0xdd, 0x60], NET), None);
    }

    #[test]
    fn rubbish_is_refused() {
        let short = shorten(&frame(UDP, 4, 9, 0, &BEACON), NET).unwrap();
        for n in 0..12 {
            assert_eq!(lengthen(&short[..n], NET), None, "{n}");
        }
        assert_eq!(lengthen(b"\xc0\x00\x00\x00\x08\x00", NET), None);
    }
}
