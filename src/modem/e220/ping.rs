//! A ping of 16 bytes, which takes the place of one that takes 91: the packets
//! of `e220 net` in lora-e220, which has them in `spec/protocol.md`.

pub const LEN: usize = 16;
/// In a ping and its answer, where the count is: this station knows the short
/// form of IPv4 ...
pub const SHORT_KNOWN: u16 = 0xCA01;
/// ... and IPv6 as [`super::sixlowpan`] makes it.
pub const SIX_KNOWN: u16 = 0xCA02;
/// As the destination of a ping: whoever hears it answers, in turn.
pub const EVERYONE: u8 = 255;
/// All answers to a ping to everyone are in by then.
pub const EVERYONE_MS: u64 = 3500;
const VERSION: u8 = 1;
const MAGIC: [u8; 2] = *b"LR";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Ping = 1,
    Pong = 2,
}

/// How long station `me` waits before it answers a ping to everyone. An answer
/// takes 0.4 s (SF9), and those of six stations must not meet.
pub fn turn_ms(me: u8) -> u64 {
    50 + me.wrapping_sub(1) as u64 % 6 * 500
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    pub kind: Kind,
    pub from: u8,
    pub to: u8,
    /// An answer repeats the number of what it answers.
    pub seq: u16,
    /// Sender's clock, 0 if it isn't set.
    pub unix: u32,
    /// Pong: how strongly what it answers was received, in dBm.
    pub home_rssi: Option<i16>,
    /// Pong: pings home has received so far (wraps).
    pub home_count: u16,
}

impl Packet {
    pub fn ping(from: u8, to: u8, seq: u16, unix: u32) -> Self {
        Self { kind: Kind::Ping, from, to, seq, unix, home_rssi: None, home_count: 0 }
    }

    pub fn encode(&self) -> [u8; LEN] {
        let mut b = [0; LEN];
        b[..2].copy_from_slice(&MAGIC);
        b[2] = VERSION << 4 | self.kind as u8;
        b[3] = self.from;
        b[4] = self.to;
        b[5..7].copy_from_slice(&self.seq.to_be_bytes());
        b[7..11].copy_from_slice(&self.unix.to_be_bytes());
        b[11] = self.home_rssi.map_or(0, |r| (r.clamp(-256, -1) + 256) as u8);
        b[12..14].copy_from_slice(&self.home_count.to_be_bytes());
        let crc = crc16(&b[..14]);
        b[14..].copy_from_slice(&crc.to_be_bytes());
        b
    }

    /// The packet at the start of `b`, if there is a valid one.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let b = b.get(..LEN)?;
        if b[..2] != MAGIC || crc16(&b[..14]) != u16::from_be_bytes([b[14], b[15]]) {
            return None;
        }
        let kind = match (b[2] >> 4, b[2] & 15) {
            (VERSION, 1) => Kind::Ping,
            (VERSION, 2) => Kind::Pong,
            _ => return None,
        };
        Some(Self {
            kind,
            from: b[3],
            to: b[4],
            seq: u16::from_be_bytes([b[5], b[6]]),
            unix: u32::from_be_bytes([b[7], b[8], b[9], b[10]]),
            home_rssi: (b[11] != 0).then(|| b[11] as i16 - 256),
            home_count: u16::from_be_bytes([b[12], b[13]]),
        })
    }
}

/// CRC-16/CCITT-FALSE: polynomial 0x1021, initial value 0xFFFF, no reflection.
pub fn crc16(data: &[u8]) -> u16 {
    data.iter().fold(0xFFFF, |crc, &b| {
        (0..8).fold(crc ^ (b as u16) << 8, |c, _| if c & 0x8000 != 0 { c << 1 ^ 0x1021 } else { c << 1 })
    })
}

