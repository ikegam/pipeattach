//! `pipeattach PORT [IFACE] [--modem NAME] [--ipv6] [--ports LIST]`: joins a serial modem and a TUN
//! interface with tncattach's code, and speaks the same bytes as tncattach.
//!
//! The interface exists already and belongs to the user (NetworkManager makes
//! it), so this needs no root. Address, MTU and "up" are set there too. Packets
//! that cannot be written yet wait in the interface's queue.
//!
//! This is only the Linux side. What goes to the modem and when is in lib.rs,
//! which knows nothing of Linux.
//!
//! Any error ends the program: systemd starts it again.

use pipeattach::{wanted, Interface, Link, NAMES};
use std::ffi::{c_char, c_int, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Instant, UNIX_EPOCH};

const BAUD: c_int = 115_200;
/// tncattach's MTU_MAX.
const BUFFER: usize = 1522;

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
    let usage = || io::Error::other(format!("usage: pipeattach PORT [IFACE] [--modem {}] [--ipv6] [--ports 22,5683]", NAMES));
    let seed = UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u16);
    let (mut names, mut link, mut ipv6, mut ports) = (Vec::new(), Link::new("kiss", seed).ok_or_else(usage)?, false, None);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ipv6" => ipv6 = true,
            "--modem" => link = args.next().and_then(|n| Link::new(&n, seed)).ok_or_else(usage)?,
            "--ports" => {
                let list = args.next().and_then(|l| l.split(',').map(|n| n.parse().ok()).collect::<Option<Vec<u16>>>());
                ports = Some(list.ok_or_else(usage)?);
            }
            a if a.starts_with("--") => return Err(usage()),
            _ => names.push(arg),
        }
    }
    if names.is_empty() || names.len() > 2 {
        return Err(usage());
    }
    let mut tun = open_tun(names.get(1).map_or("lora0", |s| s))?;
    match address(names.get(1).map_or("lora0", |s| s)) {
        Some(address) => {
            if !link.interface(Interface { address, ipv6, ports }) {
                return Err(io::Error::other("--ports needs --modem e220"));
            }
        }
        None if ports.is_some() => return Err(io::Error::other("--ports needs an IPv4 address on the interface")),
        None => {}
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
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    loop {
        if let Some(bytes) = link.next(now()) {
            port_out.write_all(&bytes)?;
            link.sent(now());
        }
        while let Some(event) = link.log() {
            println!("{event}");
        }
        while let Some(frame) = link.take() {
            tun.write_all(&frame)?;
        }
        let entry = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // poll skips negative numbers.
        let mut fds = [entry(if link.idle() { tun.as_raw_fd() } else { -1 }), entry(port)];
        let timeout = link.wake().map_or(-1, |w| w.saturating_sub(now()).min(60_000) as c_int);
        check(unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) })?;
        if fds.iter().any(|f| f.revents & !libc::POLLIN != 0) {
            return Err(io::Error::other("the modem or the interface is gone"));
        }
        if fds[0].revents != 0 {
            let n = tun.read(&mut buffer)?;
            if wanted(&buffer[..n], ipv6) {
                let len = check(unsafe { kiss_write_frame(kiss_out.as_raw_fd(), buffer.as_ptr(), n as c_int) })?;
                let mut kiss = vec![0; len as usize];
                framed.read_exact(&mut kiss)?;
                link.send(now(), &buffer[..n], kiss);
            }
        }
        if fds[1].revents != 0 {
            let n = read_port(port, &mut buffer)?;
            link.receive(now(), &buffer[..n], &mut to_kiss);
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

/// The interface's IPv4 address, if it has one.
fn address(name: &str) -> Option<[u8; 4]> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().take(libc::IFNAMSIZ - 1).zip(name.bytes()) {
        *to = from as c_char;
    }
    check(unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFADDR as _, &mut request) }).ok()?;
    // Port, then the address.
    let address = unsafe { request.ifr_ifru.ifru_addr.sa_data };
    Some([2, 3, 4, 5].map(|i| address[i] as u8))
}

fn check(result: c_int) -> io::Result<c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pipeattach::kiss;

    /// kiss.rs against KISS.c, both ways.
    #[test]
    fn firmware_speaks_the_same_kiss() {
        let (mut from_c, to_pipe) = io::pipe().unwrap();
        unsafe { globals::attached_if = to_pipe.as_raw_fd() };
        let mut decoder = kiss::Decoder::default();
        let mut buffer = [0; 2 * BUFFER + 3];
        let edges = [0xc0, 0xdb, 0xdc, 0xdd, 0];
        for len in (5..300).chain([BUFFER]) {
            let mut frame: Vec<u8> = (0..len).map(|i| if i % 3 == 0 { edges[(i * len / 3) % 5] } else { (i * len) as u8 }).collect();
            frame[0] = 0;
            unsafe { kiss_write_frame(to_pipe.as_raw_fd(), frame.as_ptr(), len as c_int) };
            let n = from_c.read(&mut buffer).unwrap();
            assert_eq!(buffer[..n], kiss::encode(&frame));

            // Noise and another command in front.
            let line = [&[1, 2, 0xc0, 0xc0, 6, 9][..], &buffer[..n]].concat();
            to_kiss(&line);
            let n = from_c.read(&mut buffer).unwrap();
            let mut got = vec![];
            line.chunks(7).for_each(|b| decoder.feed(b, &mut |f| got.push(f.to_vec())));
            assert_eq!((&buffer[..n], got), (&frame[..], vec![frame.clone()]));
        }
    }
}
