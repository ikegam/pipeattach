//! An ESP32-C6 on USB as an IEEE 802.15.4 modem that speaks KISS.
//!
//! One KISS frame is one 802.15.4 frame, from its frame control field on. To the
//! radio it comes without the checksum, which the chip adds. From the radio it
//! has the signal strength (dBm, signed) and the link quality in place of it.
//!
//! A frame from an address to itself is not sent: it sets the PAN and the
//! address, and comes back, so that the computer knows the modem is there.
//!
//! Of each frame that was sent, the header comes back, with 0 in place of the
//! signal strength, or 1 if it got no acknowledgement or no free channel. The
//! computer has to wait for that: the USB driver drops what its buffer can't hold.
//!
//! The chip checks addresses and checksums and acknowledges. The standard's
//! random wait for a free channel and its repeats are here, since a computer
//! behind USB is too slow for them.

use esp_idf_svc::sys::*;
use pipeattach::kiss;
use std::ffi::c_void;
use std::sync::atomic::{AtomicPtr, Ordering};

const CHANNEL: u8 = 25;
/// dBm. Japan allows 10 mW per MHz.
const POWER: i8 = 8;
/// With the length in front, as the driver has it.
type Frame = [u8; 128];
const CHECKSUM: usize = 2;
/// Frame control, number, PAN, destination, source.
const HEADER: usize = 9;

/// The standard's macMinBE, macMaxBE, macMaxCSMABackoffs and, at its largest,
/// macMaxFrameRetries.
const MIN_BE: u32 = 3;
const MAX_BE: u32 = 5;
const BACKOFFS: u32 = 4;
const RETRIES: u32 = 7;
/// aUnitBackoffPeriod: 20 symbols.
const BACKOFF_US: u32 = 320;

extern "C" {
    fn esp_ieee802154_enable() -> esp_err_t;
    fn esp_ieee802154_set_channel(channel: u8) -> esp_err_t;
    fn esp_ieee802154_set_txpower(power: i8) -> esp_err_t;
    fn esp_ieee802154_set_panid(pan: u16) -> esp_err_t;
    fn esp_ieee802154_set_short_address(address: u16) -> esp_err_t;
    fn esp_ieee802154_set_rx_when_idle(enable: bool) -> esp_err_t;
    fn esp_ieee802154_receive() -> esp_err_t;
    fn esp_ieee802154_transmit(frame: *const u8, cca: bool) -> esp_err_t;
    fn esp_ieee802154_receive_handle_done(frame: *const u8) -> esp_err_t;
}

/// Frames for the computer.
static UP: AtomicPtr<QueueDefinition> = AtomicPtr::new(std::ptr::null_mut());
/// How sending went: the driver's error, 0 for none.
static SENT: AtomicPtr<QueueDefinition> = AtomicPtr::new(std::ptr::null_mut());

fn queue(length: u32, size: usize) -> *mut QueueDefinition {
    let q = unsafe { xQueueGenericCreate(length, size as u32, 0) };
    assert!(!q.is_null());
    q
}

/// Waits a while if the queue is full.
fn put<T>(queue: &AtomicPtr<QueueDefinition>, item: &T) {
    unsafe { xQueueGenericSend(queue.load(Ordering::Relaxed), (item as *const T).cast(), 300, 0) };
}

/// If the queue is full, the item is lost.
fn put_from_interrupt(queue: &AtomicPtr<QueueDefinition>, item: *const c_void) {
    unsafe { xQueueGenericSendFromISR(queue.load(Ordering::Relaxed), item, std::ptr::null_mut(), 0) };
}

fn get<T>(queue: &AtomicPtr<QueueDefinition>, item: &mut T, ticks: u32) -> bool {
    unsafe { xQueueReceive(queue.load(Ordering::Relaxed), (item as *mut T).cast(), ticks) != 0 }
}

// The driver calls these in its interrupt.

#[no_mangle]
unsafe extern "C" fn esp_ieee802154_receive_done(frame: *mut u8, _info: *mut c_void) {
    put_from_interrupt(&UP, frame.cast());
    esp_ieee802154_receive_handle_done(frame);
}

#[no_mangle]
unsafe extern "C" fn esp_ieee802154_transmit_done(_frame: *const u8, ack: *const u8, _info: *mut c_void) {
    if !ack.is_null() {
        esp_ieee802154_receive_handle_done(ack);
    }
    put_from_interrupt(&SENT, (&0u32 as *const u32).cast());
}

#[no_mangle]
unsafe extern "C" fn esp_ieee802154_transmit_failed(_frame: *const u8, error: u32) {
    put_from_interrupt(&SENT, (&error as *const u32).cast());
}

/// Sends once the channel is free, and again if no acknowledgement comes. False
/// if none came at all.
fn transmit(frame: &Frame) -> bool {
    const BUSY: u32 = 1;
    const COEXIST: u32 = 5;
    let mut error = 0u32;
    for _ in 0..=RETRIES {
        for n in 0..=BACKOFFS {
            let slots = unsafe { esp_random() } % (1 << (MIN_BE + n).min(MAX_BE));
            unsafe { esp_rom_delay_us(slots * BACKOFF_US) };
            // One from before that came too late.
            while get(&SENT, &mut error, 0) {}
            if unsafe { esp_ieee802154_transmit(frame.as_ptr(), true) } != ESP_OK || !get(&SENT, &mut error, 50) {
                error = BUSY;
            }
            if !matches!(error, BUSY | COEXIST) {
                break;
            }
        }
        if error == 0 {
            return true;
        }
    }
    false
}

fn from_computer(data: &[u8]) {
    if data.len() < HEADER || data.len() + CHECKSUM >= size_of::<Frame>() {
        return;
    }
    let mut frame: Frame = [0; 128];
    frame[0] = (data.len() + CHECKSUM) as u8;
    frame[1..=data.len()].copy_from_slice(data);
    let field = |at| u16::from_le_bytes([data[at], data[at + 1]]);
    if field(5) == field(7) {
        unsafe {
            esp_ieee802154_set_panid(field(3));
            esp_ieee802154_set_short_address(field(7));
            esp_ieee802154_receive();
        }
        put(&UP, &frame);
    } else {
        let failed = !transmit(&frame);
        frame[0] = (HEADER + CHECKSUM) as u8;
        frame[1 + HEADER] = failed as u8;
        frame[2 + HEADER] = 0;
        put(&UP, &frame);
    }
}

fn to_computer() {
    let mut frame: Frame = [0; 128];
    loop {
        if !get(&UP, &mut frame, u32::MAX) {
            continue;
        }
        let len = (frame[0] as usize).min(127);
        let bytes = kiss::encode(&frame[1..=len]);
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            // Nobody reads: the rest is lost.
            let n = unsafe { usb_serial_jtag_write_bytes(rest.as_ptr().cast(), rest.len(), 200) };
            if n <= 0 {
                break;
            }
            rest = &rest[n as usize..];
        }
    }
}

/// If the computer sent something while the chip was starting, ESP-IDF's driver
/// hangs as it is installed: the boot ROM left the interrupt for it on. So that is
/// turned off, and what came is thrown away.
unsafe fn clear_usb() {
    const DATA: *mut u32 = 0x6000_F000 as _;
    const STATUS: *mut u32 = 0x6000_F004 as _;
    const AVAILABLE: u32 = 1 << 2;
    const ENABLE: *mut u32 = 0x6000_F010 as _;
    const CLEAR: *mut u32 = 0x6000_F014 as _;
    const RECEIVED: u32 = 1 << 2;
    ENABLE.write_volatile(0);
    for _ in 0..64 {
        if STATUS.read_volatile() & AVAILABLE == 0 {
            break;
        }
        DATA.read_volatile();
    }
    CLEAR.write_volatile(RECEIVED);
}

fn main() {
    link_patches();
    UP.store(queue(48, size_of::<Frame>()), Ordering::Relaxed);
    SENT.store(queue(4, size_of::<u32>()), Ordering::Relaxed);
    unsafe {
        // Seeed XIAO: the antenna switch on, and to the antenna on the board.
        for pin in [3, 14] {
            gpio_reset_pin(pin);
            gpio_set_direction(pin, gpio_mode_t_GPIO_MODE_OUTPUT);
            gpio_set_level(pin, 0);
        }
        clear_usb();
        let mut usb = usb_serial_jtag_driver_config_t { tx_buffer_size: 4096, rx_buffer_size: 8192 };
        esp!(usb_serial_jtag_driver_install(&mut usb)).unwrap();
        esp!(esp_ieee802154_enable()).unwrap();
        esp!(esp_ieee802154_set_channel(CHANNEL)).unwrap();
        esp!(esp_ieee802154_set_txpower(POWER)).unwrap();
        esp!(esp_ieee802154_set_rx_when_idle(true)).unwrap();
        esp!(esp_ieee802154_receive()).unwrap();
    }
    std::thread::Builder::new().stack_size(8192).spawn(to_computer).unwrap();
    let (mut decoder, mut buffer) = (kiss::Decoder::default(), [0u8; 256]);
    loop {
        let n = unsafe { usb_serial_jtag_read_bytes(buffer.as_mut_ptr().cast(), buffer.len() as u32, 20) };
        decoder.feed(&buffer[..n.max(0) as usize], &mut from_computer);
    }
}
