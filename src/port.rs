//! The ways to a modem: a serial port, with tncattach's code, or a stream of
//! the same bytes over TCP or Bluetooth.

use crate::check;
use std::ffi::{c_char, c_int, CString};
use std::fs::File;
use std::io;
use std::net::TcpStream;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const BAUD: c_int = 115_200;
/// The RFCOMM channel, if none is given.
const CHANNEL: u8 = 22;

extern "C" {
    fn open_port(port: *const c_char) -> c_int;
    fn setup_port(fd: c_int, speed: c_int) -> bool;
}

/// `/dev/...`, `tcp:HOST:PORT`, `bluetooth:ADDRESS[/CHANNEL]`, or
/// `bluetooth:listen[/CHANNEL]`, which waits for the other side.
pub fn open(name: &str) -> io::Result<File> {
    if let Some(to) = name.strip_prefix("tcp:") {
        let stream = TcpStream::connect(to)?;
        stream.set_nodelay(true)?;
        return Ok(OwnedFd::from(stream).into());
    }
    if let Some(to) = name.strip_prefix("bluetooth:") {
        let (address, channel) = bluetooth(to).ok_or_else(|| io::Error::other(format!("no Bluetooth address: {to}")))?;
        return rfcomm(address, channel);
    }
    let path = CString::new(name)?;
    let port = unsafe { open_port(path.as_ptr()) }; // ends the program if it fails
    if !unsafe { setup_port(port, BAUD) } {
        return Err(io::Error::other("cannot set up the serial port"));
    }
    Ok(unsafe { File::from_raw_fd(port) })
}

/// The address, None for `listen`, and the channel.
fn bluetooth(name: &str) -> Option<(Option<[u8; 6]>, u8)> {
    let (address, channel) = match name.split_once('/') {
        Some((address, channel)) => (address, channel.parse().ok().filter(|c| (1..=30).contains(c))?),
        None => (name, CHANNEL),
    };
    if address == "listen" {
        return Some((None, channel));
    }
    let bytes = address.split(':').map(|b| u8::from_str_radix(b, 16).ok().filter(|_| b.len() == 2));
    Some((Some(bytes.collect::<Option<Vec<u8>>>()?.try_into().ok()?), channel))
}

/// From Linux's bluetooth/rfcomm.h, which libc lacks.
#[repr(C)]
struct SockaddrRc {
    family: libc::sa_family_t,
    /// Last byte first.
    address: [u8; 6],
    channel: u8,
}
const BTPROTO_RFCOMM: c_int = 3;
const SOL_BLUETOOTH: c_int = 274;
const BT_SECURITY: c_int = 4;
/// Level medium, which is encrypted, and any key size.
const ENCRYPTED: [u8; 2] = [2, 0];

/// Connects, or waits for one connection. The two must be paired.
fn rfcomm(to: Option<[u8; 6]>, channel: u8) -> io::Result<File> {
    let socket = unsafe { File::from_raw_fd(check(libc::socket(libc::AF_BLUETOOTH, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, BTPROTO_RFCOMM))?) };
    let fd = socket.as_raw_fd();
    let mut address = to.unwrap_or_default();
    address.reverse();
    let name = SockaddrRc { family: libc::AF_BLUETOOTH as _, address, channel };
    let (name, len) = ((&raw const name).cast::<libc::sockaddr>(), size_of::<SockaddrRc>() as libc::socklen_t);
    check(unsafe { libc::setsockopt(fd, SOL_BLUETOOTH, BT_SECURITY, ENCRYPTED.as_ptr().cast(), 2) })?;
    if to.is_some() {
        check(unsafe { libc::connect(fd, name, len) })?;
        return Ok(socket);
    }
    check(unsafe { libc::bind(fd, name, len) })?;
    check(unsafe { libc::listen(fd, 1) })?;
    let null = std::ptr::null_mut();
    Ok(unsafe { File::from_raw_fd(check(libc::accept4(fd, null, null.cast(), libc::SOCK_CLOEXEC))?) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bluetooth_names() {
        assert_eq!(bluetooth("listen"), Some((None, 22)));
        assert_eq!(bluetooth("02:00:00:00:0a:FF/3"), Some((Some([2, 0, 0, 0, 10, 255]), 3)));
        for bad in ["", "02:00:00:00:0a", "02:00:00:00:0a:fff", "listen/0", "listen/31", "2:0:0:0:0:0"] {
            assert_eq!(bluetooth(bad), None, "{bad}");
        }
        assert_eq!(size_of::<SockaddrRc>(), 10);
    }
}
