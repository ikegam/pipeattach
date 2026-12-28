//! Two stations with only the library: a simulated E220 on each side, a clock
//! that is a number, and nothing of an operating system.

use pipeattach::{kiss, wanted, Event, Interface, Link};

const QUESTION: [u8; 5] = [0xff, 0xff, 0xc1, 0xa0, 5];

struct Station {
    link: Link,
    decoder: kiss::Decoder,
    log: Vec<Event>,
    frames: Vec<Vec<u8>>,
}

fn station(n: u8) -> Station {
    let mut link = Link::new("e220", n as u16).unwrap();
    assert!(link.interface(Interface { address: [10, 9, 0, n], ipv6: false, ports: None }));
    Station { link, decoder: Default::default(), log: vec![], frames: vec![] }
}

/// As the modem hands a packet over: size, contents, checksum.
fn strict(contents: &[u8]) -> Vec<u8> {
    let mut b = vec![contents.len() as u8 + 1];
    b.extend(contents);
    b.push(b.iter().fold(0, |x, b| x ^ b));
    b
}

/// Sets the clock to each deadline in turn, until nothing is left to do. Gives
/// the times of all writes, by whom, and how long they were.
fn run(now: &mut u64, stations: &mut [Station; 2]) -> Vec<(u64, usize, usize)> {
    let mut writes = vec![];
    loop {
        for i in [0, 1] {
            let Some(bytes) = stations[i].link.next(*now) else { continue };
            stations[i].link.sent(*now);
            writes.push((*now, i, bytes.len()));
            let (to, came) = if bytes == QUESTION {
                (i, strict(&[&bytes[..], &[0, 0, 9, 0x88, 0xc7]].concat()))
            } else {
                (1 - i, strict(&[&bytes[..2], &bytes[3..], &[0xd0]].concat()))
            };
            let Station { link, decoder, frames, .. } = &mut stations[to];
            link.receive(*now, &came, &mut |b| decoder.feed(b, &mut |f| frames.push(f.to_vec())));
        }
        for s in stations.iter_mut() {
            s.log.extend(std::iter::from_fn(|| s.link.log()));
            s.frames.extend(std::iter::from_fn(|| s.link.take()));
        }
        match stations.iter().filter_map(|s| s.link.wake()).min() {
            Some(wake) => *now = wake.max(*now + 1),
            None => return writes,
        }
        assert!(writes.len() < 100, "no end");
    }
}

/// UDP from station 1.
fn udp(to: u8, size: usize) -> Vec<u8> {
    let mut f = vec![0, 0, 8, 0, 0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 9, 0, 1, 10, 9, 0, to];
    f[6..8].copy_from_slice(&(28 + size as u16).to_be_bytes());
    let sum: u32 = f[4..].chunks(2).map(|w| u16::from_be_bytes([w[0], w[1]]) as u32).sum();
    f[14..16].copy_from_slice(&(!(sum + (sum >> 16)) as u16).to_be_bytes());
    f.extend([0x9c, 0x40, 0x13, 0x88]);
    f.extend((8 + size as u16).to_be_bytes());
    f.extend([1, 2]);
    f.extend((0..size).map(|i| i as u8));
    f
}

#[test]
fn packets_cross_without_an_operating_system() {
    let mut now = 5;
    let mut s = [station(1), station(2)];
    assert!(!s[0].link.idle(), "asks its modem first");
    assert_eq!(run(&mut now, &mut s), [(5, 0, 5), (5, 1, 5)]);
    assert!(s.iter().all(|s| s.log == [Event::Ready(-120)]));

    // A small ping, its answer, and the packet; then one in pieces, after the
    // wait for an answer. Each is 3 bytes shorter on air.
    let short = vec![(0, 0, 19), (50, 1, 19), (516, 0, 22)];
    let long = vec![(2400, 0, 200), (3981, 0, 200), (5562, 0, 58)];
    for (size, expected) in [(10, short), (400, long)] {
        let frame = udp(2, size);
        assert!(wanted(&frame, false) && s[0].link.idle());
        s[0].link.send(now, &frame, kiss::encode(&frame));
        let (begin, writes) = (now, run(&mut now, &mut s));
        let writes: Vec<_> = writes.iter().map(|w| (w.0 - begin, w.1, w.2)).collect();
        assert_eq!(writes, expected);
        assert_eq!(std::mem::take(&mut s[1].frames), [frame]);
    }

    // To another network, which only goes as KISS.
    let mut frame = udp(2, 10);
    frame[21] = 8;
    s[0].link.send(now, &frame, kiss::encode(&frame));
    run(&mut now, &mut s);
    assert_eq!(s[1].frames, [frame]);
    let last = s[1].log.last();
    assert!(matches!(last, Some(Event::Received { len: 45, rssi: Some(-48), start }) if start[..2] == [0xc0, 0]));
}

#[test]
fn a_silent_modem_is_noted_and_used() {
    let mut link = Link::new("e220", 0).unwrap();
    assert_eq!(link.next(0).as_deref(), Some(&QUESTION[..]));
    link.sent(3);
    assert_eq!((link.wake(), link.idle()), (Some(1003), false));
    assert_eq!((link.next(1002), link.log()), (None, None));
    assert_eq!((link.next(1003), link.log(), link.idle()), (None, Some(Event::NoAnswer), true));
    assert_eq!(link.wake(), None);
}

/// Station 1 sends to many that aren't there, and nobody takes the answers.
#[test]
fn no_more_is_kept_than_allowed() {
    for keep in [1, 5] {
        let mut s = station(1);
        s.link.keep(keep);
        s.link.next(0);
        s.link.sent(0);
        s.link.next(1000);
        for to in 2..60 {
            let frame = udp(to, 1000);
            s.link.send(1000, &frame, kiss::encode(&frame));
        }
        let mut now = 1000;
        while let Some(wake) = s.link.wake().filter(|w| *w < 10_000_000) {
            now = wake.max(now + 1);
            if s.link.next(now).is_some() {
                s.link.sent(now);
            }
        }
        let frames = std::iter::from_fn(|| s.link.take()).count();
        let log = std::iter::from_fn(|| s.link.log()).count();
        assert!(frames <= keep && (1..=keep).contains(&log), "{frames} {log}");
    }
}
