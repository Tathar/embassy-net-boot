//! `defmt` logger over UDP.
//!
//! Implements the [`defmt::Logger`] trait to encode each complete message into
//! a numbered UDP packet (without ACK) to the active client.
//!
//! Each `defmt` macro call produces several `write` fragments between
//! `acquire` and `release`. They are encoded and assembled into a frame before
//! obtaining a single sequence number.
//!
//! # Multicore safety
//!
//! The frame assembly state (`frame`, `encoder`, `critical_section_state`) is
//! protected **only** by the critical section held continuously from
//! `GlobalLogger::acquire` to `GlobalLogger::release`: the `spin::Mutex`
//! is acquired and released inside each of those calls, not across them.
//! Multicore safety therefore depends entirely on the platform's
//! `critical-section` implementation providing **cross-core** exclusion,
//! which is not part of the `critical-section` crate contract.
//!
//! Implementations verified on 2026-12-22:
//!
//! | Platform | Version verified | Mechanism | Cross-core safe |
//! |---|---|---|---|
//! | `embassy-rp` | 0.10.0 (`critical-section-impl`) | Hardware spinlock SIO 31 + interrupt masking | Yes |
//! | `esp-hal` | main branch (esp-hal 1.3.0, `esp-sync`, feature `rt`) | Software atomic spinlock on core id (`esp_sync::RawMutex`) + interrupt masking | Yes |
//! | `embassy-stm32` | main branch | No implementation provided; the usual `cortex-m` `critical-section-single-core` impl is core-local (primask only) | No (dual-core chips, e.g. STM32H7) |
//! | `embassy-nrf` | main branch | No implementation provided; core-local impls only | Not applicable (single-core, or asymmetric dual-core without shared RAM) |
//!
//! With a core-local implementation, concurrent logging from two cores
//! interleaves fragments into a single frame and overwrites
//! `critical_section_state`: a core can end up with interrupts permanently
//! disabled (watchdog reset). Memory safety is preserved (all frame appends
//! are bounds-checked), but logs are corrupted and the system can hang.
//!
//! Constraints when using a cross-core implementation:
//!
//! - Both cores must run the same `critical-section` implementation.
//! - With `embassy-rp`, the SIO spinlock 31 is reserved for the critical
//!   section: it must not be claimed elsewhere.
//! - Code running inside a critical section must not wait on a resource held
//!   by the other core while that core logs (ABBA deadlock, interrupts
//!   masked on both sides).

use crate::error::Error;
use byteorder::{ByteOrder, LittleEndian};

/// Size of a message header in the ring: seq u32 + len u16 = 6 B.
const MSG_HEADER: usize = 6;

/// Absolute maximum size of a log packet, in bytes.
///
/// Any `MAX_LOG` greater than this value causes a **compile error** (const
/// assert in [`UdpDefmtLogger::new`]).
pub const ABSOLUT_MAX_LOG: usize = 1024;

/// Fixed buffer of an encoded frame before its UDP queuing.
struct EncodedFrame<const CAP: usize> {
    /// Bytes of the frame produced by the defmt encoder.
    bytes: [u8; CAP],
    /// Number of valid bytes in `bytes`.
    len: usize,
    /// `true` if the frame exceeds capacity and must be dropped entirely.
    overflowed: bool,
}

impl<const CAP: usize> EncodedFrame<CAP> {
    /// Create an empty frame buffer.
    ///
    /// # Return
    /// Returns a reset buffer, without error.
    const fn new() -> Self {
        Self {
            bytes: [0; CAP],
            len: 0,
            overflowed: false,
        }
    }

    /// Add an encoded fragment, or mark the entire frame invalid if it
    /// overflows.
    ///
    /// # Parameters
    /// - `fragment`: bytes emitted by `defmt::Encoder`.
    ///
    /// # Return
    /// Returns no value; oversized fragments make the entire frame
    /// non-transmissible.
    fn append(&mut self, fragment: &[u8]) {
        if self.overflowed {
            return;
        }
        let Some(end) = self.len.checked_add(fragment.len()) else {
            self.overflowed = true;
            return;
        };
        let Some(destination) = self.bytes.get_mut(self.len..end) else {
            self.overflowed = true;
            return;
        };
        destination.copy_from_slice(fragment);
        self.len = end;
    }

    /// Return the accumulated encoded bytes.
    ///
    /// # Return
    /// Returns an empty slice if the length invariant is invalid.
    fn as_slice(&self) -> &[u8] {
        if let Some(bytes) = self.bytes.get(..self.len) {
            bytes
        } else {
            &[]
        }
    }

    /// Indicate whether a fragment exceeded capacity.
    ///
    /// # Return
    /// Returns `true` if the frame must be dropped.
    fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Reset the buffer for the next frame.
    ///
    /// # Return
    /// Returns no value.
    fn clear(&mut self) {
        self.len = 0;
        self.overflowed = false;
    }
}

/// Circular byte ring buffer for log packets.
///
/// Each message: `[seq u32 LE][len u16 LE][payload len B]`.
/// The number of stored messages depends on their individual size: a large
/// message evicts several small ones (drop-oldest policy).
pub struct RingLog<const CAP: usize> {
    buf: [u8; CAP],
    /// Read index (next message to drain).
    head: usize,
    /// Write index (next free byte).
    tail: usize,
    /// Number of bytes used.
    used: usize,
}

impl<const CAP: usize> Default for RingLog<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> RingLog<CAP> {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; CAP],
            head: 0,
            tail: 0,
            used: 0,
        }
    }

    /// Number of free bytes.
    fn free(&self) -> usize {
        CAP - self.used
    }

    /// Push a message. If not enough space, the oldest are removed; if the
    /// message alone exceeds `CAP`, it is truncated.
    pub fn push(&mut self, seq: u32, payload: &[u8]) {
        // `plen` is stored as u16 in the message header: the clamp avoids
        // silent truncation if LOG_CAP > 65541.
        let plen = payload
            .len()
            .min(CAP.saturating_sub(MSG_HEADER))
            .min(u16::MAX as usize);
        let need = MSG_HEADER + plen;
        while self.free() < need && self.used > 0 {
            self.drop_oldest();
        }
        if self.free() < need {
            return;
        }
        self.write_bytes(&seq.to_le_bytes());
        self.write_bytes(&(plen as u16).to_le_bytes());
        self.write_bytes(&payload[..plen]);
    }

    /// Remove the oldest message.
    fn drop_oldest(&mut self) {
        if self.used < MSG_HEADER {
            self.head = self.tail;
            self.used = 0;
            return;
        }
        let len_bytes = self.read_at((self.head + 4) % CAP, 2);
        let plen = LittleEndian::read_u16(&len_bytes[..2]) as usize;
        let total = MSG_HEADER + plen;
        self.head = (self.head + total) % CAP;
        self.used = self.used.saturating_sub(total);
    }

    /// Write bytes at the tail, with wrap.
    fn write_bytes(&mut self, data: &[u8]) {
        for &b in data {
            self.buf[self.tail] = b;
            self.tail = (self.tail + 1) % CAP;
        }
        self.used += data.len();
    }

    /// Read `n` bytes at `offset` (without advancing head), with wrap.
    fn read_at(&self, offset: usize, n: usize) -> [u8; 4] {
        let mut out = [0u8; 4];
        for (i, o) in out.iter_mut().enumerate().take(n.min(4)) {
            *o = self.buf[(offset + i) % CAP];
        }
        out
    }

    /// Remove the oldest message. Copy the payload into `out`, return
    /// `(seq, len)` or `None` if empty.
    pub fn pop(&mut self, out: &mut [u8]) -> Option<(u32, usize)> {
        if self.used < MSG_HEADER {
            return None;
        }
        let seq_b = self.read_at(self.head, 4);
        let len_b = self.read_at((self.head + 4) % CAP, 2);
        let seq = LittleEndian::read_u32(&seq_b);
        let plen = LittleEndian::read_u16(&len_b[..2]) as usize;
        let copy_len = plen.min(out.len());
        for (i, o) in out.iter_mut().enumerate().take(copy_len) {
            *o = self.buf[(self.head + MSG_HEADER + i) % CAP];
        }
        let total = MSG_HEADER + plen;
        self.head = (self.head + total) % CAP;
        self.used = self.used.saturating_sub(total);
        Some((seq, copy_len))
    }

    /// Number of bytes used in the ring.
    pub fn used(&self) -> usize {
        self.used
    }
}

/// `defmt` logger sending logs over UDP.
///
/// **One UDP packet per complete `defmt` message**. Fragments are encoded
/// between `acquire` and `release`; an encoded frame exceeding `MAX_LOG` is
/// dropped entirely. Packets are stored in a circular ring buffer of `LOG_CAP`
/// bytes.
pub struct UdpDefmtLogger<const MAX_LOG: usize = 256, const LOG_CAP: usize = 512> {
    /// Sequence number of the next log packet.
    seq: u32,
    /// Ring buffer of packets awaiting sending.
    ring: RingLog<LOG_CAP>,
    /// Encoder of defmt fragments into transportable frames.
    encoder: defmt::Encoder,
    /// Current frame, assembled without allocation.
    frame: EncodedFrame<MAX_LOG>,
    /// State allowing release of the critical section at end of frame.
    critical_section_state: Option<critical_section::RestoreState>,
}

impl<const MAX_LOG: usize, const LOG_CAP: usize> UdpDefmtLogger<MAX_LOG, LOG_CAP> {
    /// `MAX_LOG` check: evaluated at compile time when `new()` is called in a
    /// const context (e.g. `static`), compilation fails with an `assert!` if
    /// `MAX_LOG > ABSOLUT_MAX_LOG`.
    const fn check_max_log() {
        const {
            assert!(
                MAX_LOG <= ABSOLUT_MAX_LOG,
                "MAX_LOG exceeds ABSOLUT_MAX_LOG (1024 bytes)"
            )
        }
    }
}

impl<const MAX_LOG: usize, const LOG_CAP: usize> UdpDefmtLogger<MAX_LOG, LOG_CAP> {
    /// Build an uninitialized logger.
    pub const fn new() -> Self {
        Self::check_max_log();
        Self {
            seq: 0,
            ring: RingLog::new(),
            encoder: defmt::Encoder::new(),
            frame: EncodedFrame::new(),
            critical_section_state: None,
        }
    }

    /// Register the logger as the global `defmt` logger.
    ///
    /// In defmt 1.x, registration is static via `#[defmt::global_logger]` on
    /// `GlobalLogger` (default values `MAX_LOG=256, LOG_CAP=512`): no runtime
    /// action is needed. This method exists for API compatibility and always
    /// returns `Ok(())` when the `udp-log` feature is active.
    ///
    /// # Return
    /// - `Ok(())` — the global logger is already registered at compile time.
    pub fn init() -> Result<(), Error> {
        Ok(())
    }

    /// Next log sequence number.
    pub fn next_seq(&self) -> u32 {
        self.seq
    }

    /// Queue an already-encoded payload in the ring buffer.
    ///
    /// This method preserves the direct queuing API; the global logger uses
    /// `start_frame`, `write_fragment`, and `finish_frame`.
    ///
    /// # Parameters
    /// - `bytes`: complete log packet content.
    ///
    /// # Return
    /// - `Some(seq)`: sequence of the queued packet.
    /// - `None` if `bytes` is empty.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Option<u32> {
        if bytes.is_empty() {
            return None;
        }
        let len = bytes.len().min(MAX_LOG);
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        self.ring.push(seq, &bytes[..len]);
        Some(seq)
    }

    /// Start encoding a `defmt` message.
    ///
    /// # Return
    /// Returns no value; subsequent fragments belong to this frame.
    fn start_frame(&mut self) {
        self.frame.clear();
        let encoder = &mut self.encoder;
        let frame = &mut self.frame;
        encoder.start_frame(|fragment| frame.append(fragment));
    }

    /// Encode and add a fragment of the current message.
    ///
    /// # Parameters
    /// - `bytes`: raw fragment provided by `defmt::Logger::write`.
    ///
    /// # Return
    /// Returns no value; an oversized frame will be dropped at the end.
    fn write_fragment(&mut self, bytes: &[u8]) {
        let encoder = &mut self.encoder;
        let frame = &mut self.frame;
        encoder.write(bytes, |fragment| frame.append(fragment));
    }

    /// Finish, number, and queue the current `defmt` message.
    ///
    /// # Return
    /// Returns the assigned sequence number, even if the frame overflows and
    /// must be dropped.
    fn finish_frame(&mut self) -> u32 {
        let encoder = &mut self.encoder;
        let frame = &mut self.frame;
        encoder.end_frame(|fragment| frame.append(fragment));

        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        if !self.frame.overflowed() && !self.frame.as_slice().is_empty() {
            self.ring.push(seq, self.frame.as_slice());
        }
        self.frame.clear();
        seq
    }

    /// Remove the oldest packet from the ring buffer.
    /// Copy the payload into `out`, return `(seq, len)` or `None`.
    pub fn drain(&mut self, out: &mut [u8]) -> Option<(u32, usize)> {
        self.ring.pop(out)
    }

    /// Number of bytes used in the ring buffer.
    pub fn buffered_len(&self) -> usize {
        self.ring.used()
    }

    /// Maximum capacity of a log packet (`MAX_LOG`).
    pub fn capacity(&self) -> usize {
        MAX_LOG
    }

    /// Total capacity of the ring buffer (`LOG_CAP`).
    pub fn ring_capacity(&self) -> usize {
        LOG_CAP
    }
}

impl<const MAX_LOG: usize, const LOG_CAP: usize> Default for UdpDefmtLogger<MAX_LOG, LOG_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "udp-log")]
mod global {
    use super::UdpDefmtLogger;
    use spin::Mutex;

    /// Global defmt logger with default values (MAX_LOG=256, LOG_CAP=512).
    pub static LOGGER: Mutex<UdpDefmtLogger<256, 512>> = Mutex::new(UdpDefmtLogger::new());
}

#[cfg(feature = "udp-log")]
/// Drain a pending log packet from the global logger.
/// Copy the payload into `out`, return `(seq, len)` or `None` if empty.
///
/// The critical section is acquired **before** locking the mutex, with the
/// same ordering as `GlobalLogger::acquire`: the thread then never holds the
/// spin mutex with interrupts enabled. Otherwise an interrupt firing during
/// the drain would mask interrupts in `acquire` and spin forever on the mutex
/// held by the interrupted thread (deadlock).
pub fn drain_pending_log(out: &mut [u8]) -> Option<(u32, usize)> {
    // SAFETY: the token is released below in the same execution context,
    // after the mutex guard is dropped.
    let restore_state = unsafe { critical_section::acquire() };
    let drained = global::LOGGER.lock().drain(out);
    // SAFETY: this token was returned by acquire in this execution context
    // and has not yet been released.
    unsafe { critical_section::release(restore_state) };
    drained
}

#[cfg(feature = "udp-log")]
/// Global `defmt` logger registered via the `#[defmt::global_logger]`
/// attribute. Uses default values `MAX_LOG=256, LOG_CAP=512`.
#[defmt::global_logger]
struct GlobalLogger;

#[cfg(feature = "udp-log")]
// `unsafe` unavoidable: the `defmt::Logger` trait declares `unsafe fn
// write/flush`.
unsafe impl defmt::Logger for GlobalLogger {
    /// Acquire a critical section until `release` and start a frame.
    fn acquire() {
        // SAFETY: defmt pairs each acquire with exactly one release in the
        // same execution context.
        let restore_state = unsafe { critical_section::acquire() };
        let mut logger = global::LOGGER.lock();
        logger.start_frame();
        logger.critical_section_state = Some(restore_state);
    }

    /// Return without blocking; frames are transmitted later over UDP.
    unsafe fn flush() {}

    /// Finish the frame and release the critical section acquired by
    /// `acquire`.
    unsafe fn release() {
        let restore_state = {
            let mut logger = global::LOGGER.lock();
            logger.finish_frame();
            logger.critical_section_state.take()
        };
        if let Some(restore_state) = restore_state {
            // SAFETY: this token was returned by acquire in this execution
            // context and has not yet been released.
            unsafe { critical_section::release(restore_state) };
        }
    }

    /// Encode and add a fragment to the current acquired frame.
    ///
    /// # Parameters
    /// - `bytes`: raw fragment produced by the defmt macro.
    unsafe fn write(bytes: &[u8]) {
        global::LOGGER.lock().write_fragment(bytes);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// Encode fragments with the same public protocol as the logger.
    ///
    /// # Parameters
    /// - `fragments`: raw pieces of a message.
    ///
    /// # Return
    /// Returns the encoded defmt frame, without error.
    fn encode_fragments(fragments: &[&[u8]]) -> std::vec::Vec<u8> {
        let mut encoder = defmt::Encoder::new();
        let mut output = std::vec::Vec::new();
        encoder.start_frame(|bytes| output.extend_from_slice(bytes));
        for fragment in fragments {
            encoder.write(fragment, |bytes| output.extend_from_slice(bytes));
        }
        encoder.end_frame(|bytes| output.extend_from_slice(bytes));
        output
    }

    /// Verify that multiple writes become a single encoded frame.
    #[test]
    fn frame_fragments_are_encoded_and_enqueued_once() {
        let fragments: &[&[u8]] = &[&[0x12, 0x34], &[], &[0x56, 0x78, 0x9A]];
        let expected = encode_fragments(fragments);
        let mut logger = UdpDefmtLogger::<64, 128>::new();
        logger.start_frame();
        for fragment in fragments {
            logger.write_fragment(fragment);
        }
        assert_eq!(logger.finish_frame(), 0);

        let mut output = [0u8; 64];
        let (seq, len) = logger.drain(&mut output).expect("encoded frame");
        assert_eq!(seq, 0);
        assert_eq!(output.get(..len), Some(expected.as_slice()));
        assert_eq!(logger.next_seq(), 1);
        assert!(logger.drain(&mut output).is_none());
    }

    /// Verify that an oversized frame is dropped without corrupting the next.
    #[test]
    fn oversized_encoded_frame_is_dropped_and_sequence_advances() {
        let mut logger = UdpDefmtLogger::<0, 64>::new();
        logger.start_frame();
        logger.write_fragment(&[0x12, 0x34]);
        assert_eq!(logger.finish_frame(), 0);
        assert_eq!(logger.next_seq(), 1);

        let mut output = [0u8; 64];
        assert!(logger.drain(&mut output).is_none());
    }

    /// Verify exact write at capacity and rejection of an extra byte.
    #[test]
    fn encoded_frame_buffer_boundary() {
        let mut frame = EncodedFrame::<4>::new();
        frame.append(&[1, 2, 3, 4]);
        assert_eq!(frame.as_slice(), &[1, 2, 3, 4]);
        assert!(!frame.overflowed());

        frame.append(&[5]);
        assert!(frame.overflowed());
        frame.clear();
        assert!(frame.as_slice().is_empty());
        assert!(!frame.overflowed());
    }

    #[test]
    fn new_logger_is_empty() {
        let l = UdpDefmtLogger::<64, 256>::new();
        assert_eq!(l.buffered_len(), 0);
        assert_eq!(l.next_seq(), 0);
        assert_eq!(l.capacity(), 64);
        assert_eq!(l.ring_capacity(), 256);
    }

    #[test]
    fn write_bytes_enqueues_and_increments_seq() {
        let mut l = UdpDefmtLogger::<64, 256>::new();
        let seq = l.write_bytes(&[1, 2, 3]).expect("write");
        assert_eq!(seq, 0);
        assert_eq!(l.next_seq(), 1);
        assert!(l.buffered_len() > 0);
    }

    #[test]
    fn write_bytes_empty_returns_none() {
        let mut l = UdpDefmtLogger::<64, 256>::new();
        assert!(l.write_bytes(&[]).is_none());
        assert_eq!(l.next_seq(), 0);
    }

    #[test]
    fn write_bytes_truncates_to_max_log() {
        let mut l = UdpDefmtLogger::<8, 64>::new();
        let data = [0xAAu8; 20];
        let seq = l.write_bytes(&data).expect("write");
        assert_eq!(seq, 0);
        let mut out = [0u8; 64];
        let (s, len) = l.drain(&mut out).expect("drain");
        assert_eq!(s, 0);
        assert_eq!(len, 8); // truncated to MAX_LOG
        assert_eq!(&out[..8], &data[..8]);
    }

    #[test]
    fn drain_fifo_order() {
        let mut l = UdpDefmtLogger::<64, 256>::new();
        l.write_bytes(&[1]).expect("w1");
        l.write_bytes(&[2, 3]).expect("w2");
        let mut out = [0u8; 64];
        let (s1, l1) = l.drain(&mut out).expect("d1");
        assert_eq!((s1, l1), (0, 1));
        assert_eq!(out[0], 1);
        let (s2, l2) = l.drain(&mut out).expect("d2");
        assert_eq!((s2, l2), (1, 2));
        assert_eq!(&out[..2], &[2, 3]);
        assert!(l.drain(&mut out).is_none());
    }

    #[test]
    fn ring_drops_oldest_when_full() {
        // LOG_CAP=64, each 10 B message = 16 B total → max 4 messages.
        let mut l = UdpDefmtLogger::<16, 64>::new();
        for i in 0..10u32 {
            l.write_bytes(&[i as u8; 10]);
        }
        let mut out = [0u8; 64];
        let (first, _) = l.drain(&mut out).expect("first");
        assert!(first >= 6, "oldest evicted, first={}", first);
    }

    #[test]
    fn ring_wrap_around() {
        let mut l = UdpDefmtLogger::<32, 128>::new();
        let mut out = [0u8; 64];
        for i in 0..20u32 {
            l.write_bytes(&[i as u8; 20]);
            let (seq, len) = l.drain(&mut out).expect("pop");
            assert_eq!(seq, i);
            assert_eq!(len, 20);
            assert_eq!(out[0], i as u8);
        }
    }

    #[test]
    fn ring_oversized_message_truncated_to_cap() {
        let mut l = UdpDefmtLogger::<1024, 64>::new();
        l.write_bytes(&[0xFFu8; 1000]);
        let mut out = [0u8; 1024];
        let (_, len) = l.drain(&mut out).expect("drain");
        assert_eq!(len, 64 - MSG_HEADER); // truncated to LOG_CAP - header
    }

    #[test]
    fn ring_plen_clamped_to_u16_max() {
        // CAP > 65541: without clamp, `plen as u16` would truncate and corrupt
        // the ring. The payload is clamped to u16::MAX.
        let mut ring = RingLog::<70000>::new();
        ring.push(0, &[0xAAu8; 69000]);
        let mut out = [0u8; 70000];
        let (_, len) = ring.pop(&mut out).expect("pop");
        assert_eq!(len, u16::MAX as usize);
    }

    #[test]
    fn seq_wraps() {
        let mut l = UdpDefmtLogger::<8, 64>::new();
        l.seq = u32::MAX;
        let seq = l.write_bytes(&[1]).expect("w");
        assert_eq!(seq, u32::MAX);
        assert_eq!(l.next_seq(), 0);
    }

    #[test]
    fn default_works() {
        let l = UdpDefmtLogger::<32, 128>::default();
        assert_eq!(l.buffered_len(), 0);
        assert_eq!(l.capacity(), 32);
        assert_eq!(l.ring_capacity(), 128);
    }
}
