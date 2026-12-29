//! MODEM73, a software modem for sound, over its KISS port on TCP.
//!
//! It waits for a free channel itself, at random and for seconds, and a packet
//! takes 1 to 3 s. Linux sends TCP again after 1 s, so the modem's queue filled
//! with copies, which went out in one go while the answer was due. So here:
//! one packet at a time, a wait for its answer, and no early resends.

use alloc::vec::Vec;

use super::e220::ip::{wants_answer, Repeats};
use super::{Modem, Quiet, Write};
use crate::PI;

/// A `ping` took 8 s there and back through the air.
const ANSWER_MS: u64 = 8000;

#[derive(Default)]
pub struct Modem73 {
    out: Option<Write>,
    repeats: Repeats,
}

impl Modem for Modem73 {
    fn send(&mut self, now: u64, frame: &[u8], kiss: Vec<u8>) {
        let packet = frame.get(PI..).unwrap_or_default();
        if !self.repeats.check(now, ANSWER_MS, packet) {
            let wait_ms = if wants_answer(packet) { ANSWER_MS } else { 0 };
            self.out = Some(Write { bytes: kiss, busy_ms: 0, wait_ms });
        }
    }
    fn idle(&self) -> bool {
        self.out.is_none()
    }
    fn next(&mut self, now: u64) -> Option<Write> {
        let write = self.out.take()?;
        self.repeats.written(now);
        Some(write)
    }
    fn wake(&self) -> Option<u64> {
        self.out.as_ref().map(|_| 0)
    }
    fn receive(&mut self, _: u64, bytes: &[u8], kiss: &mut dyn FnMut(&[u8])) -> Option<Quiet> {
        kiss(bytes);
        Some(Quiet { ms: 0, answer: true })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TCP packet with these flags and this sequence number.
    fn tcp(flags: u8, seq: u8) -> Vec<u8> {
        let mut p = alloc::vec![0; PI + 40];
        p[PI] = 0x45;
        p[PI + 3] = 40;
        p[PI + 9] = 6;
        (p[PI + 27], p[PI + 32], p[PI + 33]) = (seq, 0x50, flags);
        p
    }

    #[test]
    fn early_resends_are_dropped_and_answers_end_the_wait() {
        let mut m = Modem73::default();
        m.send(0, &tcp(2, 1), alloc::vec![1]);
        assert!(!m.idle());
        assert_eq!(m.next(0).unwrap().wait_ms, ANSWER_MS);
        m.send(1000, &tcp(2, 1), alloc::vec![1]);
        assert!(m.idle() && m.next(1000).is_none());
        // Another one is not a resend, and a late one is needed.
        m.send(1000, &tcp(2, 2), alloc::vec![2]);
        assert!(m.next(1000).is_some());
        m.send(ANSWER_MS, &tcp(2, 1), alloc::vec![1]);
        assert!(m.next(ANSWER_MS).is_some());
        // Nothing answers a bare acknowledgement.
        m.send(9000, &tcp(16, 3), alloc::vec![3]);
        assert_eq!(m.next(9000).unwrap().wait_ms, 0);
        let mut got = Vec::new();
        assert!(m.receive(9000, &[7], &mut |b| got.extend_from_slice(b)).unwrap().answer);
        assert_eq!(got, [7]);
    }
}
