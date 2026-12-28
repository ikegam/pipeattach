//! Ebyte E220-900T22S(JP), a LoRa modem on a UART, in normal mode with fixed
//! addressing. Measured at SF9/125 kHz; a slower setting needs a longer wait.

use super::Modem;
use std::time::Duration;

pub const MODEM: Modem = Modem {
    name: "e220",
    // Address ffff, which is everyone, and channel 0.
    prefix: &[0xff, 0xff, 0x00],
    // It seems to lose what it is receiving when it is written to. A round trip
    // takes 1.4 to 1.7 s.
    wait: Duration::from_millis(2400),
    // It adds an RSSI byte after each packet, a little late. Longer than that
    // delay, shorter than any packet takes on the air.
    tail: Duration::from_millis(50),
};
