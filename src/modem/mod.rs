//! Layer 2 and below, one file per kind of modem. What every modem shares
//! stays in main.rs. To add a modem: a file here, a name, and a line in `find`.

use std::time::Duration;

mod e220;
mod short;

pub const NAMES: &str = "kiss|e220";

pub fn find(name: &str) -> Option<Box<dyn Modem>> {
    match name {
        "kiss" => Some(Box::new(Kiss)),
        "e220" => Some(Box::<e220::E220>::default()),
        _ => None,
    }
}

/// The defaults are for a modem that needs nothing but KISS.
pub trait Modem {
    /// A question that only this kind of modem answers, asked once at the start.
    fn question(&self) -> Option<&'static [u8]> {
        None
    }
    fn answered(&self) -> bool {
        true
    }
    /// What the modem wants before each packet.
    fn prefix(&self) -> &'static [u8] {
        &[]
    }
    /// The first three bytes of the interface's own IPv4 address.
    fn network(&mut self, _net: [u8; 3]) {}
    /// A frame in a form of its own instead of KISS.
    fn encode(&self, _frame: &[u8]) -> Option<Vec<u8>> {
        None
    }
    /// How long the modem is busy with a packet of this many bytes. Nothing is
    /// written meanwhile.
    fn busy(&self, _bytes: usize) -> Duration {
        Duration::ZERO
    }
    /// After a packet that may be answered, nothing more is written until a
    /// packet came or this time passed.
    fn wait(&self) -> Duration {
        Duration::ZERO
    }
    /// Pause between the end of a received packet and the next write.
    fn pause(&self) -> Duration {
        Duration::ZERO
    }
    /// Takes bytes from the modem and passes on those that are KISS. True if a
    /// packet ended.
    fn receive(&mut self, bytes: &[u8], kiss: &mut dyn FnMut(&[u8])) -> bool {
        kiss(bytes);
        false
    }
}

/// Any modem that speaks KISS.
pub struct Kiss;
impl Modem for Kiss {}
