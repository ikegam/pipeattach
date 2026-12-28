//! What pipeattach does between IP and a serial modem, for Linux and firmware
//! alike. No input or output, clock, thread or file in here: bytes and the time
//! go into a [`Link`]; bytes to write, packets, a deadline and log lines come
//! out. main.rs is the Linux program around it.
//!
//! ```
//! # fn uart_write(_: &[u8]) {}
//! # fn uart_read(_until: Option<u64>) -> Vec<u8> { vec![] }
//! # fn to_ip(_: &[u8]) {}
//! # fn from_ip() -> Option<Vec<u8>> { None }
//! # fn now() -> u64 { 0 }
//! use pipeattach::{kiss, wanted, Interface, Link};
//!
//! let mut link = Link::new("e220", 0x1234 /* random */).unwrap();
//! link.interface(Interface { address: [10, 9, 0, 1], ipv6: false, ports: None });
//! let mut decoder = kiss::Decoder::default();
//! # for _ in 0..1 {
//! // again and again:
//! if let Some(bytes) = link.next(now()) {
//!     uart_write(&bytes);
//!     link.sent(now());
//! }
//! while let Some(frame) = link.take() {
//!     to_ip(&frame);
//! }
//! while let Some(event) = link.log() {
//!     println!("{event}");
//! }
//! if link.idle() {
//!     if let Some(frame) = from_ip().filter(|f| wanted(f, false)) {
//!         link.send(now(), &frame, kiss::encode(&frame));
//!     }
//! }
//! let bytes = uart_read(link.wake()); // waits until then at most
//! link.receive(now(), &bytes, &mut |b| decoder.feed(b, &mut |frame| to_ip(frame)));
//! # }
//! ```
//!
//! It needs an allocator, since packets differ in size and coap-lite needs one
//! too. For the E220 it keeps at most 64 packets that wait for a station, 64 for
//! the interface, 64 CoAP answers and 64 log lines ([`Link::keep`] sets
//! this number): 350 KB if all have 1500 bytes. A test with one other station
//! needed 15 KB.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod kiss;
mod modem;

use alloc::{boxed::Box, vec::Vec};
use modem::Modem;
pub use modem::{Event, Interface, NAMES};

/// Flags and ethertype in front of each packet, which tncattach also sends over
/// the air.
pub const PI: usize = 4;
/// How long a modem may take to answer the question at the start.
const QUESTION_MS: u64 = 1000;

/// A modem, and when it may be written to. Times are in ms, from any start.
/// Frames are IP packets with the [`PI`] in front.
pub struct Link {
    modem: Box<dyn Modem>,
    start: Start,
    /// The last write, until [`Link::sent`]: how long the modem is busy with
    /// it, and how long to wait for an answer.
    writing: Option<(u64, u64)>,
    busy_until: u64,
    quiet_until: u64,
}

#[derive(PartialEq)]
enum Start {
    Ask,
    Asked,
    Done,
}

impl Link {
    /// For one of [`NAMES`]. `seed` numbers the first packets, and should not
    /// be the same after each start.
    pub fn new(modem: &str, seed: u16) -> Option<Self> {
        let modem = modem::find(modem, seed)?;
        Some(Self { modem, start: Start::Ask, writing: None, busy_until: 0, quiet_until: 0 })
    }

    /// False if the modem can't do what is asked for.
    pub fn interface(&mut self, interface: Interface) -> bool {
        self.modem.interface(interface)
    }

    /// Limits the memory: of the packets that wait for a station, those for the
    /// interface, CoAP answers and log lines, at most `n` each (at least 1). 64
    /// if this isn't called.
    pub fn keep(&mut self, n: usize) {
        self.modem.keep(n.max(1));
    }

    /// Bytes to write to the modem now. Call [`Link::sent`] once they are written.
    pub fn next(&mut self, now: u64) -> Option<Vec<u8>> {
        if self.writing.is_some() || now < self.quiet_until {
            return None;
        }
        if self.start == Start::Ask {
            if let Some(question) = self.modem.question() {
                self.start = Start::Asked;
                self.writing = Some((0, QUESTION_MS));
                return Some(question.to_vec());
            }
        }
        if self.start == Start::Asked {
            self.modem.no_answer();
        }
        self.start = Start::Done;
        let write = self.modem.next(now)?;
        self.writing = Some((write.busy_ms, write.wait_ms));
        Some(write.bytes)
    }

    /// What [`Link::next`] gave has been written.
    pub fn sent(&mut self, now: u64) {
        if let Some((busy_ms, wait_ms)) = self.writing.take() {
            self.busy_until = now + busy_ms;
            self.quiet_until = self.busy_until.max(now + wait_ms);
        }
    }

    /// Takes bytes from the modem. Those that are KISS go on to `kiss`.
    pub fn receive(&mut self, now: u64, bytes: &[u8], kiss: &mut dyn FnMut(&[u8])) {
        let quiet = self.modem.receive(now, bytes, kiss);
        if self.start == Start::Asked {
            if self.modem.answered() {
                (self.start, self.quiet_until) = (Start::Done, now);
            }
        } else if let Some(quiet) = quiet {
            let until = self.busy_until.max(now + quiet.ms);
            self.quiet_until = if quiet.answer { until } else { until.max(self.quiet_until) };
        }
    }

    /// Whether another frame may be sent. Until then, leave them in the queue.
    pub fn idle(&self) -> bool {
        self.start == Start::Done && self.modem.idle()
    }

    /// Takes a frame, and the same as KISS. Dropped unless [`Link::idle`].
    pub fn send(&mut self, now: u64, frame: &[u8], kiss: Vec<u8>) {
        if self.idle() {
            self.modem.send(now, frame, kiss);
        }
    }

    /// A frame for the interface that didn't come as KISS.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        self.modem.take()
    }

    /// Something to log.
    pub fn log(&mut self) -> Option<Event> {
        self.modem.log()
    }

    /// When to call [`Link::next`] at the latest. It may have passed already.
    pub fn wake(&self) -> Option<u64> {
        let wake = if self.start == Start::Done { self.modem.wake() } else { Some(0) };
        wake.map(|w| w.max(self.quiet_until))
    }
}

/// Not what the system tells to everyone by itself: mDNS alone would fill the
/// air. For the same reason IPv6 passes only when asked for.
pub fn wanted(frame: &[u8], ipv6: bool) -> bool {
    match frame.get(PI).map(|b| b >> 4) {
        Some(4) => frame.get(PI + 16).is_some_and(|b| *b < 224),
        Some(6) => ipv6 && (frame.get(PI + 24) != Some(&0xff) || ping_to_all(frame)),
        _ => false,
    }
}

/// `ping ff02::1`: whoever is there answers.
fn ping_to_all(frame: &[u8]) -> bool {
    frame.get(PI + 24..PI + 41).is_some_and(|b| b[..2] == [0xff, 2] && b[2..15] == [0; 13] && b[15..] == [1, 128])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 4 bytes in front, then an IP header with this destination.
    fn frame(version: u8, to: &[u8]) -> Vec<u8> {
        let mut f = vec![0; PI + 40];
        f[PI] = version << 4;
        let at = PI + if version == 4 { 16 } else { 24 };
        f[at..at + to.len()].copy_from_slice(to);
        f
    }

    #[test]
    fn multicast_is_dropped_and_ipv6_is_optional() {
        assert!(wanted(&frame(4, &[10, 9, 0, 1]), false));
        assert!(!wanted(&frame(4, &[224, 0, 0, 251]), false));
        assert!(!wanted(&frame(4, &[255, 255, 255, 255]), false));
        assert!(wanted(&frame(6, &[0xfd, 0]), true));
        assert!(!wanted(&frame(6, &[0xfd, 0]), false));
        assert!(!wanted(&frame(6, &[0xff, 2]), true));
        assert!(!wanted(&[], true));
    }

    #[test]
    fn modems_are_found_by_name() {
        assert!(NAMES.split('|').all(|n| Link::new(n, 0).is_some()));
        assert!(Link::new("e22", 0).is_none());
    }
}
