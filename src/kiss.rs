//! KISS for firmware. The Linux program uses tncattach's KISS.c, which needs
//! file descriptors, printf and exit; a test in main.rs compares the two.

use alloc::{vec, vec::Vec};

const FEND: u8 = 0xc0;
const FESC: u8 = 0xdb;
const TFEND: u8 = 0xdc;
const TFESC: u8 = 0xdd;
/// tncattach's MTU_MAX: longer frames are cut there.
const MAX_FRAME: usize = 1522;
/// tncattach's TUN_MIN_FRAME_SIZE.
const MIN_FRAME: usize = 5;

pub fn encode(frame: &[u8]) -> Vec<u8> {
    let mut b = vec![FEND, 0];
    for byte in frame {
        match *byte {
            FEND => b.extend([FESC, TFEND]),
            FESC => b.extend([FESC, TFESC]),
            byte => b.push(byte),
        }
    }
    b.push(FEND);
    b
}

/// Finds the frames in what comes, in pieces of any size.
#[derive(Default)]
pub struct Decoder {
    inside: bool,
    /// The low half of the first byte: 0 for data.
    command: Option<u8>,
    escape: bool,
    frame: Vec<u8>,
}

impl Decoder {
    pub fn feed(&mut self, bytes: &[u8], frame: &mut dyn FnMut(&[u8])) {
        for &byte in bytes {
            match (byte, self.command) {
                (FEND, Some(0)) if self.inside => {
                    self.inside = false;
                    if self.frame.len() >= MIN_FRAME {
                        frame(&self.frame);
                    }
                }
                (FEND, _) => {
                    (self.inside, self.command, self.escape) = (true, None, false);
                    self.frame.clear();
                }
                _ if !self.inside || self.frame.len() >= MAX_FRAME => {}
                (_, None) => self.command = Some(byte & 0xf),
                (FESC, Some(0)) => self.escape = true,
                (_, Some(0)) => self.frame.push(match (core::mem::take(&mut self.escape), byte) {
                    (true, TFEND) => FEND,
                    (true, TFESC) => FESC,
                    _ => byte,
                }),
                _ => {}
            }
        }
    }
}
