//! KISS framing by tncattach's KISS.c, on Linux and in firmware. That file is
//! unchanged: build.rs makes it call [`pipeattach_write`] instead of `write`.
//! Its state is global, so each use here takes a lock, and a [`Decoder`] puts its
//! own state in and takes it out again.

use alloc::vec::Vec;
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicBool, Ordering};

/// tncattach's MTU_MAX: longer frames are cut there.
const MAX_FRAME: usize = 1522;
const CMD_UNKNOWN: u8 = 0xfe;

extern "C" {
    static mut frame_len: c_int;
    static mut IN_FRAME: bool;
    static mut ESCAPE: bool;
    static mut kiss_command: u8;
    static mut frame_buffer: [u8; MAX_FRAME];
    fn kiss_serial_read(byte: u8);
    fn kiss_write_frame(port: c_int, buffer: *const u8, len: c_int) -> c_int;
}

#[no_mangle]
static mut pipeattach_verbose: bool = false;
#[no_mangle]
static mut pipeattach_daemonize: bool = false;
#[no_mangle]
static mut pipeattach_attached_if: c_int = -1;
#[no_mangle]
static mut pipeattach_device_type: c_int = 2; // IF_TUN
#[no_mangle]
extern "C" fn pipeattach_cleanup() {}

/// What KISS.c wrote, to the modem or to the interface.
static mut WRITTEN: Vec<u8> = Vec::new();

#[no_mangle]
unsafe extern "C" fn pipeattach_write(_file: c_int, data: *const c_void, len: usize) -> isize {
    let written = &raw mut WRITTEN;
    (*written).extend_from_slice(core::slice::from_raw_parts(data.cast(), len));
    len as isize
}

static BUSY: AtomicBool = AtomicBool::new(false);

/// Nobody else uses KISS.c while `f` runs, which must not panic.
fn alone<T>(f: impl FnOnce() -> T) -> T {
    while BUSY.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
    let result = f();
    BUSY.store(false, Ordering::Release);
    result
}

pub fn encode(frame: &[u8]) -> Vec<u8> {
    let len = frame.len().min(MAX_FRAME);
    alone(|| unsafe {
        kiss_write_frame(0, frame.as_ptr(), len as c_int);
        core::ptr::replace(&raw mut WRITTEN, Vec::new())
    })
}

/// Finds the frames in what comes, in pieces of any size.
pub struct Decoder {
    inside: bool,
    escape: bool,
    command: u8,
    /// Begun, but not complete.
    frame: Vec<u8>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self { inside: false, escape: false, command: CMD_UNKNOWN, frame: Vec::new() }
    }
}

impl Decoder {
    pub fn feed(&mut self, bytes: &[u8], frame: &mut dyn FnMut(&[u8])) {
        let mut frames = Vec::new();
        alone(|| unsafe {
            let buffer = (&raw mut frame_buffer).cast::<u8>();
            (IN_FRAME, ESCAPE, kiss_command, frame_len) = (self.inside, self.escape, self.command, self.frame.len() as c_int);
            buffer.copy_from_nonoverlapping(self.frame.as_ptr(), self.frame.len());
            for byte in bytes {
                kiss_serial_read(*byte);
                let written = core::ptr::replace(&raw mut WRITTEN, Vec::new());
                if !written.is_empty() {
                    frames.push(written);
                }
            }
            (self.inside, self.escape, self.command) = (IN_FRAME, ESCAPE, kiss_command);
            self.frame.clear();
            if self.inside {
                self.frame.extend_from_slice(core::slice::from_raw_parts(buffer, frame_len as usize));
            }
        });
        frames.iter().for_each(|f| frame(f));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(len: usize) -> Vec<u8> {
        let edges = [0xc0, 0xdb, 0xdc, 0xdd, 0];
        (0..len).map(|i| if i % 3 == 0 { edges[(i * len / 3) % 5] } else { (i * len) as u8 }).collect()
    }

    #[test]
    fn the_bytes_on_the_line() {
        assert_eq!(encode(&[1, 0xc0, 2, 0xdb, 3]), [0xc0, 0, 1, 0xdb, 0xdc, 2, 0xdb, 0xdd, 3, 0xc0]);
        assert_eq!(encode(&[1; MAX_FRAME + 9]).len(), MAX_FRAME + 3);
    }

    /// Two decoders by turns, in pieces, with noise and another command in front.
    #[test]
    fn frames_come_back() {
        for len in (5..300).chain([MAX_FRAME]) {
            let sent = [frame(len), frame(len / 2 + 5)];
            let lines = sent.each_ref().map(|f| [&[1, 2, 0xc0, 0xc0, 6, 9][..], &encode(f)].concat());
            let mut decoders = [Decoder::default(), Decoder::default()];
            let mut got = [Vec::new(), Vec::new()];
            for piece in 0..lines[0].len().max(lines[1].len()).div_ceil(7) {
                for i in 0..2 {
                    let bytes = lines[i].chunks(7).nth(piece).unwrap_or_default();
                    decoders[i].feed(bytes, &mut |f| got[i].push(f.to_vec()));
                }
            }
            assert_eq!(got, sent.map(|f| [f].to_vec()));
        }
    }
}
