//! Layer 2 and below, one file or folder per kind of modem. What every modem
//! shares is in lib.rs. To add a modem: a file here, a name, and a line in
//! `find`.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::fmt;

mod e220;
mod ieee802154;
mod modem73;

/// See [`Modem::keep`].
const KEEP: usize = 64;

pub const NAMES: &str = "kiss|e220|direwolf|modem73|bluetooth|ieee802154";

pub fn find(name: &str, seed: u16) -> Option<Box<dyn Modem>> {
    match name {
        // These need nothing but KISS so far. Dire Wolf waits for a free channel
        // itself, and Bluetooth's RFCOMM loses nothing.
        "kiss" | "direwolf" | "bluetooth" => Some(Box::<Kiss>::default()),
        "modem73" => Some(Box::<modem73::Modem73>::default()),
        "ieee802154" => Some(Box::new(ieee802154::Ieee802154::new(seed))),
        "e220" => Some(Box::new(e220::E220::new(seed))),
        _ => None,
    }
}

/// What the interface is like.
pub struct Interface {
    pub address: [u8; 4],
    pub ipv6: bool,
    /// The only TCP and UDP ports that may be used, if there is such a list.
    pub ports: Option<Vec<u16>>,
}

/// One write to the modem.
pub struct Write {
    pub bytes: Vec<u8>,
    /// How long the modem is busy with it. Nothing is written meanwhile.
    pub busy_ms: u64,
    /// So long nothing more is written, unless an answer comes.
    pub wait_ms: u64,
}

/// After something was received: how long to write nothing.
pub struct Quiet {
    pub ms: u64,
    /// Ends the wait for an answer.
    pub answer: bool,
}

/// What is worth a line in the log.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The modem is the right one. The noise on the channel, in dBm.
    Ready(i16),
    /// The 802.15.4 modem has taken our address.
    Attached,
    NoAnswer,
    /// How long the data was, how strong in dBm unless too close to measure,
    /// and the start of it, enough for IP and what is right above it.
    Received { len: usize, rssi: Option<i16>, start: Vec<u8> },
    /// So many bytes were no whole packet.
    Incomplete(usize),
    Damaged,
    PortClosed,
    /// A broadcast, dropped for the sake of a TCP connection.
    NotNow,
    /// This station didn't acknowledge a part of a packet.
    NotTaken(u8),
    /// Another station has our number.
    SameNumber(u8),
    TooLong,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Event::Ready(noise) => write!(f, "modem: E220 in Strict Mode, noise {noise} dBm"),
            Event::Attached => write!(f, "modem: IEEE 802.15.4, ready"),
            Event::NoAnswer => write!(f, "modem: no answer. Is it the right --modem, with the right settings?"),
            Event::Received { len, rssi, start } => {
                write!(f, "rx: {len} bytes, ")?;
                match rssi {
                    Some(rssi) => write!(f, "{rssi} dBm, ")?,
                    None => write!(f, "very strong, ")?,
                }
                start.iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
            Event::Incomplete(len) => write!(f, "rx: {len} bytes that are no whole packet"),
            Event::Damaged => write!(f, "rx: damaged, or the modem is not in Strict Mode"),
            Event::PortClosed => write!(f, "rx: dropped, port not open"),
            Event::NotNow => write!(f, "tx: broadcast dropped, TCP is busy"),
            Event::NotTaken(n) => write!(f, "tx: not acknowledged by station {n}"),
            Event::SameNumber(n) => write!(f, "rx: another station has our number, {n}"),
            Event::TooLong => write!(f, "tx: too long"),
        }
    }
}

/// Frames are what the interface gives: 4 bytes of flags and ethertype, then
/// IP. Times are in ms. The defaults are for a modem that needs nothing but KISS.
pub trait Modem {
    /// A question that only this kind of modem answers, asked once at the start.
    fn question(&self) -> Option<&'static [u8]> {
        None
    }
    fn answered(&self) -> bool {
        true
    }
    /// None came in time.
    fn no_answer(&mut self) {}
    /// False if it can't do what is asked for.
    fn interface(&mut self, interface: Interface) -> bool {
        interface.ports.is_none()
    }
    /// Of each kind of thing that is kept, at most this many.
    fn keep(&mut self, _n: usize) {}
    /// Takes a frame, which `kiss` holds as KISS. Only called when `idle`.
    fn send(&mut self, now: u64, frame: &[u8], kiss: Vec<u8>);
    /// Whether it takes another frame. The others wait in the interface's queue.
    fn idle(&self) -> bool;
    /// What to write next.
    fn next(&mut self, now: u64) -> Option<Write>;
    /// When to call `next`, 0 for at once.
    fn wake(&self) -> Option<u64>;
    /// Takes bytes from the modem and passes on those that are KISS.
    fn receive(&mut self, _now: u64, bytes: &[u8], kiss: &mut dyn FnMut(&[u8])) -> Option<Quiet> {
        kiss(bytes);
        None
    }
    /// A frame for the interface that didn't come as KISS.
    fn take(&mut self) -> Option<Vec<u8>> {
        None
    }
    fn log(&mut self) -> Option<Event> {
        None
    }
}

/// Any modem that speaks KISS.
#[derive(Default)]
pub struct Kiss(VecDeque<Vec<u8>>);

impl Modem for Kiss {
    fn send(&mut self, _: u64, _: &[u8], kiss: Vec<u8>) {
        self.0.push_back(kiss);
    }
    fn idle(&self) -> bool {
        self.0.is_empty()
    }
    fn next(&mut self, _: u64) -> Option<Write> {
        self.0.pop_front().map(|bytes| Write { bytes, busy_ms: 0, wait_ms: 0 })
    }
    fn wake(&self) -> Option<u64> {
        (!self.idle()).then_some(0)
    }
}
