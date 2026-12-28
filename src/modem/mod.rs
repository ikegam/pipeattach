//! Layer 2 and below, one file or folder per kind of modem. What every modem
//! shares stays in main.rs. To add a modem: a file here, a name, and a line in
//! `find`.

use std::collections::VecDeque;

mod e220;

pub const NAMES: &str = "kiss|e220";

pub fn find(name: &str) -> Option<Box<dyn Modem>> {
    match name {
        "kiss" => Some(Box::<Kiss>::default()),
        "e220" => Some(Box::<e220::E220>::default()),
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
    /// False if it can't do what is asked for.
    fn interface(&mut self, interface: Interface) -> bool {
        interface.ports.is_none()
    }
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
