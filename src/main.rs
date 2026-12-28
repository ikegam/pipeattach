//! `pipeattach PORT [IFACE] [--modem NAME] [--ipv6]`: joins a serial modem and a TUN
//! interface with tncattach's code, and speaks the same bytes as tncattach.
//!
//! The interface exists already and belongs to the user (NetworkManager makes
//! it), so this needs no root. Address, MTU and "up" are set there too. Packets
//! that cannot be written yet wait in the interface's queue.
//!
//! What only one kind of modem needs is in modem/.
//!
//! Any error ends the program: systemd starts it again.

mod modem;

use std::ffi::{c_char, c_int, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};

const BAUD: c_int = 115_200;
/// tncattach's MTU_MAX.
const BUFFER: usize = 1522;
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
    let usage = || io::Error::other(format!("usage: pipeattach PORT [IFACE] [--modem {}] [--ipv6]", modem::NAMES));
    let (mut names, mut modem, mut ipv6) = (Vec::new(), Box::new(modem::Kiss) as Box<dyn modem::Modem>, false);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ipv6" => ipv6 = true,
            "--modem" => modem = args.next().and_then(|n| modem::find(&n)).ok_or_else(usage)?,
            a if a.starts_with("--") => return Err(usage()),
            _ => names.push(arg),
        }
    }
    if names.is_empty() || names.len() > 2 {
        return Err(usage());
    }
    let mut tun = open_tun(names.get(1).map_or("lora0", |s| s))?;
    if let Some(net) = network(names.get(1).map_or("lora0", |s| s)) {
        modem.network(net);
    }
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
    if let Some(question) = modem.question() {
        port_out.write_all(question)?;
        let end = Instant::now() + Duration::from_secs(1);
        while !modem.answered() && Instant::now() < end {
            let mut fd = libc::pollfd { fd: port, events: libc::POLLIN, revents: 0 };
            if check(unsafe { libc::poll(&mut fd, 1, 100) })? > 0 {
                let n = read_port(port, &mut buffer)?;
                modem.receive(&buffer[..n], &mut to_kiss);
            }
        }
        if !modem.answered() {
            println!("modem: no answer. Is it the right --modem, with the right settings?");
        }
    }
    let mut quiet_until = Instant::now();
    let mut busy_until = quiet_until;
    loop {
        let quiet = quiet_until.saturating_duration_since(Instant::now());
        let entry = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // poll skips negative numbers.
        let mut fds = [entry(if quiet.is_zero() { tun.as_raw_fd() } else { -1 }), entry(port)];
        let timeout = if quiet.is_zero() { -1 } else { quiet.as_millis() as c_int + 1 };
        check(unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) })?;
        if fds.iter().any(|f| f.revents & !libc::POLLIN != 0) {
            return Err(io::Error::other("the modem or the interface is gone"));
        }
        if fds[0].revents != 0 {
            let n = tun.read(&mut buffer)?;
            if wanted(&buffer[..n], ipv6) {
                let mut packet = modem.prefix().to_vec();
                let start = packet.len();
                if let Some(short) = modem.encode(&buffer[..n]) {
                    packet.extend(short);
                } else {
                    let len = check(unsafe { kiss_write_frame(kiss_out.as_raw_fd(), buffer.as_ptr(), n as c_int) })?;
                    packet.resize(start + len as usize, 0);
                    framed.read_exact(&mut packet[start..])?;
                }
                port_out.write_all(&packet)?;
                let written = Instant::now();
                busy_until = written + modem.busy(packet.len() - start);
                quiet_until = if one_way(&buffer[..n]) { busy_until } else { busy_until.max(written + modem.wait()) };
            }
        }
        if fds[1].revents != 0 {
            let n = read_port(port, &mut buffer)?;
            if modem.receive(&buffer[..n], &mut to_kiss) {
                quiet_until = busy_until.max(Instant::now() + modem.pause());
            }
        }
    }
}

fn read_port(port: c_int, buffer: &mut [u8]) -> io::Result<usize> {
    match check(unsafe { libc::read(port, buffer.as_mut_ptr().cast(), buffer.len()) } as c_int)? {
        0 => Err(io::Error::other("the modem is gone")),
        n => Ok(n as usize),
    }
}

/// Whole frames go to the interface from inside KISS.c.
fn to_kiss(bytes: &[u8]) {
    bytes.iter().for_each(|b| unsafe { kiss_serial_read(*b) });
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

/// The first three bytes of the interface's IPv4 address, if it has one.
fn network(name: &str) -> Option<[u8; 3]> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().take(libc::IFNAMSIZ - 1).zip(name.bytes()) {
        *to = from as c_char;
    }
    check(unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFADDR as _, &mut request) }).ok()?;
    // Port, then the address.
    let address = unsafe { request.ifr_ifru.ifru_addr.sa_data };
    Some([address[2] as u8, address[3] as u8, address[4] as u8])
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

/// To everyone, so that no answer is waited for. The netmask is not known here:
/// where .255 is a computer, it only goes without the wait.
fn one_way(frame: &[u8]) -> bool {
    frame.get(PI).is_some_and(|b| b >> 4 == 4) && frame.get(PI + 19) == Some(&255)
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
    fn broadcast_is_one_way() {
        assert!(one_way(&frame(4, &[10, 9, 0, 255])));
        assert!(!one_way(&frame(4, &[10, 9, 0, 1])));
        assert!(!one_way(&frame(6, &[0xff; 16])));
    }

    #[test]
    fn modems_are_found_by_name() {
        assert!(modem::NAMES.split('|').all(|n| modem::find(n).is_some()));
        assert!(modem::find("e22").is_none());
    }
}
