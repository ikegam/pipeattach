//! Layer 2 and below, one file per kind of modem. What every modem shares
//! stays in main.rs. To add a modem: a file here, and a line in `ALL`.

use std::time::Duration;

mod e220;

pub struct Modem {
    pub name: &'static str,
    /// What the modem wants before each packet.
    pub prefix: &'static [u8],
    /// After a write, nothing more is written until an answer came or this time
    /// passed. Zero: the modem can be written to at any time.
    pub wait: Duration,
    /// Bytes that arrive this soon after a write are the end of an earlier
    /// packet, not an answer. After an answer, the next write waits as long.
    pub tail: Duration,
}

/// Any modem that speaks KISS and needs nothing else.
const KISS: Modem = Modem { name: "kiss", prefix: &[], wait: Duration::ZERO, tail: Duration::ZERO };

/// The first is the default.
pub const ALL: &[Modem] = &[KISS, e220::MODEM];

pub fn find(name: &str) -> Option<&'static Modem> {
    ALL.iter().find(|m| m.name == name)
}
