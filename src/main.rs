//! `pipeattach PORT [IFACE] [--prefix ffff00] [--wait 2400] [--ipv6]`: joins a serial radio and a TUN interface with
//! tncattach's code, and speaks the same bytes on the air as tncattach.
//!
//! The interface exists already and belongs to the user (NetworkManager makes
//! it), so this needs no root. Address, MTU and "up" are set there too.
//! `--prefix` is what the modem wants before each packet, in hex: for an E220
//! with fixed addressing, the address (ffff: everyone) and the channel. KISS
//! ignores the RSSI byte that such a modem adds after a packet.
//!
//! `--wait` is for a radio that loses what it is receiving when it is written
//! to: after a packet, nothing more is written until an answer came or this
//! many milliseconds passed. The packets wait in the interface's queue.
//!
//! Any error ends the program: systemd starts it again.

use std::ffi::{c_char, c_int, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};

const BAUD: c_int = 115_200;
/// tncattach's MTU_MAX.
const BUFFER: usize = 1522;
/// Longer than the pauses inside one packet from the radio, shorter than any
/// packet takes on the air.
const TAIL: Duration = Duration::from_millis(50);
/// Flags and ethertype, which tncattach also sends over the air.
const PI: usize = 4;

/// What KISS.c and Serial.c expect their main program to define.
mod globals {
    use std::ffi::c_int;
    #[no_mangle]
    pub static mut verbose: bool = false;
    #[no_mangle]
    pub static mut daemonize: bool = false;
    #[no_mangle]
    pub static mut attached_if: c_int = -1;
    #[no_mangle]
    pub static mut device_type: c_int = 2; // IF_TUN
    #[no_mangle]
    pub extern "C" fn cleanup() {}
}

extern "C" {
    fn open_port(port: *const c_char) -> c_int;
    fn setup_port(fd: c_int, speed: c_int) -> bool;
    fn kiss_serial_read(byte: u8);
    fn kiss_write_frame(port: c_int, buffer: *const u8, len: c_int) -> c_int;
}

fn main() {
    if let Err(e) = run() {
        eprintln!("pipeattach: {e}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    const USAGE: &str = "usage: pipeattach PORT [IFACE] [--prefix HEX] [--wait MS] [--ipv6]";
    let (mut names, mut prefix, mut ipv6, mut wait) = (Vec::new(), Vec::new(), false, 0);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ipv6" => ipv6 = true,
            "--prefix" => prefix = args.next().and_then(|h| hex(&h)).ok_or(io::Error::other(USAGE))?,
            "--wait" => wait = args.next().and_then(|n| n.parse().ok()).ok_or(io::Error::other(USAGE))?,
            a if a.starts_with("--") => return Err(io::Error::other(USAGE)),
            _ => names.push(arg),
        }
    }
    if names.is_empty() || names.len() > 2 {
        return Err(io::Error::other(USAGE));
    }
    let mut tun = open_tun(names.get(1).map_or("lora0", |s| s))?;
    let path = CString::new(names[0].as_str())?;
    let port = unsafe { open_port(path.as_ptr()) }; // ends the program if it fails
    if !unsafe { setup_port(port, BAUD) } {
        return Err(io::Error::other("cannot set up the serial port"));
    }
    let mut port_out = unsafe { File::from_raw_fd(check(libc::dup(port))?) };
    // KISS.c writes to a file: a pipe, so that prefix and frame go out as one write.
    let (mut framed, kiss_out) = io::pipe()?;
    unsafe { globals::attached_if = tun.as_raw_fd() };

    let mut buffer = [0u8; BUFFER];
    let mut quiet_until = Instant::now();
    let mut written = Instant::now();
    loop {
        let quiet = quiet_until.saturating_duration_since(Instant::now());
        let entry = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // poll skips negative numbers.
        let mut fds = [entry(if quiet.is_zero() { tun.as_raw_fd() } else { -1 }), entry(port)];
        let timeout = if quiet.is_zero() { -1 } else { quiet.as_millis() as c_int + 1 };
        check(unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) })?;
        if fds.iter().any(|f| f.revents & !libc::POLLIN != 0) {
            return Err(io::Error::other("the radio or the interface is gone"));
        }
        if fds[0].revents != 0 {
            let n = tun.read(&mut buffer)?;
            if wanted(&buffer[..n], ipv6) {
                let len = check(unsafe { kiss_write_frame(kiss_out.as_raw_fd(), buffer.as_ptr(), n as c_int) })?;
                let mut packet = prefix.clone();
                packet.resize(prefix.len() + len as usize, 0);
                framed.read_exact(&mut packet[prefix.len()..])?;
                port_out.write_all(&packet)?;
                written = Instant::now();
                quiet_until = written + Duration::from_millis(wait);
            }
        }
        if fds[1].revents != 0 {
            let n = check(unsafe { libc::read(port, buffer.as_mut_ptr().cast(), buffer.len()) } as c_int)?;
            if n == 0 {
                return Err(io::Error::other("the radio is gone"));
            }
            // An answer, whose last bytes may still be on their way. What comes right
            // after a write is the end of an earlier packet instead.
            if wait > 0 && written.elapsed() > TAIL {
                quiet_until = Instant::now() + TAIL;
            }
            // Whole frames go to the interface from inside KISS.c.
            buffer[..n as usize].iter().for_each(|b| unsafe { kiss_serial_read(*b) });
        }
    }
}

/// Attaches to an existing TUN interface, with the 4 bytes that tncattach has.
fn open_tun(name: &str) -> io::Result<File> {
    let index = CString::new(name)?;
    if name.len() >= libc::IFNAMSIZ || unsafe { libc::if_nametoindex(index.as_ptr()) } == 0 {
        return Err(io::Error::other(format!("no interface {name}")));
    }
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = from as c_char;
    }
    request.ifr_ifru.ifru_flags = libc::IFF_TUN as i16;
    check(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut request) })?;
    Ok(file)
}

/// Not what the system tells to everyone by itself: mDNS alone would fill the
/// air. For the same reason IPv6 passes only when asked for.
fn wanted(frame: &[u8], ipv6: bool) -> bool {
    match frame.get(PI).map(|b| b >> 4) {
        Some(4) => frame.get(PI + 16).is_some_and(|b| *b < 224),
        Some(6) => ipv6 && frame.get(PI + 24) != Some(&0xff),
        _ => false,
    }
}

fn hex(text: &str) -> Option<Vec<u8>> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

fn check(result: c_int) -> io::Result<c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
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
    fn prefix_is_hex() {
        assert_eq!(hex("ffff00"), Some(vec![255, 255, 0]));
        assert_eq!(hex("fff"), None);
        assert_eq!(hex("zz"), None);
    }
}
