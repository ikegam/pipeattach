//! Ebyte E220-900T22S(JP) with firmware 2.0, a LoRa modem on a UART: normal
//! mode, fixed addressing, and Strict Mode with size, destination, RSSI and
//! checksum. Measured at SF9/125 kHz; a slower setting needs a longer wait.
//!
//! It hands over a packet as: size, destination (2 bytes), data, RSSI,
//! checksum. The size counts what follows it; all bytes XOR to 0.

use super::{short, Modem};
use std::time::{Duration, Instant};

/// Reads the status registers A0 to A4: three of Strict Mode, the noise on the
/// channel, and the RSSI of the last packet. Not sent over the air.
const QUESTION: &[u8] = &[0xff, 0xff, 0xc1, 0xa0, 5];
/// Longer than any pause within one packet.
const GAP: Duration = Duration::from_millis(100);

#[derive(Default)]
pub struct E220 {
    packet: Vec<u8>,
    last: Option<Instant>,
    answered: bool,
    net: Option<[u8; 3]>,
}

impl Modem for E220 {
    fn question(&self) -> Option<&'static [u8]> {
        Some(QUESTION)
    }
    fn answered(&self) -> bool {
        self.answered
    }
    /// Address ffff, which is everyone, and channel 0.
    fn prefix(&self) -> &'static [u8] {
        &[0xff, 0xff, 0x00]
    }
    fn network(&mut self, net: [u8; 3]) {
        self.net = Some(net);
    }
    fn encode(&self, frame: &[u8]) -> Option<Vec<u8>> {
        short::shorten(frame, self.net?)
    }
    /// Time on air at SF9/125 kHz, by a formula that was checked against the
    /// modem, plus up to 0.1 s of waiting for a free channel, and some room.
    fn busy(&self, bytes: usize) -> Duration {
        let symbols = 47.25 + ((8 * bytes + 32) as f64 / 28.0).ceil() * 5.0;
        Duration::from_secs_f64(symbols * 0.004096 + 0.2)
    }
    /// It seems to lose what it is receiving when it is written to. A round
    /// trip takes 1.4 to 1.7 s.
    fn wait(&self) -> Duration {
        Duration::from_millis(2400)
    }
    fn pause(&self) -> Duration {
        Duration::from_millis(50)
    }

    fn receive(&mut self, bytes: &[u8], kiss: &mut dyn FnMut(&[u8])) -> bool {
        if self.last.replace(Instant::now()).is_some_and(|t| t.elapsed() > GAP) && !self.packet.is_empty() {
            println!("rx: {} bytes that are no whole packet", self.packet.len());
            self.packet.clear();
        }
        self.packet.extend_from_slice(bytes);
        let mut ended = false;
        while let Some(size) = self.packet.first().map(|b| *b as usize) {
            if self.packet.len() <= size {
                break;
            }
            let packet: Vec<u8> = self.packet.drain(..=size).collect();
            if size < 4 || packet.iter().fold(0, |x, b| x ^ b) != 0 {
                println!("rx: damaged, or the modem is not in Strict Mode");
                self.packet.clear();
                break;
            }
            let body = &packet[1..size];
            if let (false, Some(&[_, _, _, noise, _])) = (self.answered, body.strip_prefix(QUESTION)) {
                self.answered = true;
                println!("modem: E220 in Strict Mode, noise {} dBm", dbm(noise));
                continue;
            }
            let (data, rssi) = (&body[2..body.len() - 1], body[body.len() - 1]);
            // 0 comes when the sender is too close to measure.
            let level = if rssi == 0 { "very strong".into() } else { format!("{} dBm", dbm(rssi)) };
            let long = self.net.and_then(|net| short::lengthen(data, net)).map(|frame| short::kiss(&frame));
            let on_air = data.len();
            let data = long.as_deref().unwrap_or(data);
            // The start, enough for IP and what is right above it.
            let start: String = data.iter().take(48).map(|b| format!("{b:02x}")).collect();
            println!("rx: {on_air} bytes, {level}, {start}");
            kiss(data);
            ended = true;
        }
        ended
    }
}

fn dbm(byte: u8) -> i16 {
    byte as i16 - 256
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(modem: &mut E220, bytes: &[u8]) -> (bool, Vec<u8>) {
        let mut got = Vec::new();
        let ended = modem.receive(bytes, &mut |b| got.extend_from_slice(b));
        (ended, got)
    }

    #[test]
    fn time_on_air() {
        let air = |n| E220::default().busy(n).as_millis() - 200;
        assert_eq!((air(6), air(38)), (254, 439));
    }

    /// As it came from a real modem, very close.
    const HELLO: [u8; 10] = [9, 0, 4, b'H', b'E', b'L', b'L', b'O', 0, 0x4f];

    #[test]
    fn packets_come_whole_in_pieces_or_together() {
        let mut m = E220::default();
        assert_eq!(feed(&mut m, &HELLO), (true, b"HELLO".to_vec()));
        assert_eq!(feed(&mut m, &HELLO[..9]), (false, vec![]));
        assert_eq!(feed(&mut m, &HELLO[9..]), (true, b"HELLO".to_vec()));
        assert_eq!(feed(&mut m, &[HELLO, HELLO].concat()), (true, b"HELLOHELLO".to_vec()));
    }

    #[test]
    fn damaged_packets_are_dropped() {
        let mut m = E220::default();
        let mut bad = HELLO;
        bad[4] ^= 1;
        assert_eq!(feed(&mut m, &bad), (false, vec![]));
        assert_eq!(feed(&mut m, &HELLO), (true, b"HELLO".to_vec()));
    }

    #[test]
    fn half_a_packet_is_forgotten() {
        let mut m = E220::default();
        assert_eq!(feed(&mut m, &HELLO[..5]), (false, vec![]));
        std::thread::sleep(GAP * 2);
        assert_eq!(feed(&mut m, &HELLO), (true, b"HELLO".to_vec()));
    }

    #[test]
    fn the_answer_is_no_packet() {
        let mut m = E220::default();
        let mut answer = vec![11, 0xff, 0xff, 0xc1, 0xa0, 5, 0, 0, 9, 0x88, 0xc7];
        answer.push(answer.iter().fold(0, |x, b| x ^ b));
        assert_eq!(feed(&mut m, &answer), (false, vec![]));
        assert!(m.answered());
    }
}
