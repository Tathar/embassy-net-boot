//! Reliable ordered transport (stop-and-wait) for the OTA flow.
//!
//! - [`ReliableSender`]: sender with retransmission after timeout.
//! - [`OrderedReceiver`]: strict ordering receiver, single-chunk buffer.
//!
//! # Chunk size fallback
//!
//! After `MAX_RETRIES` consecutive failures of the same packet, the
//! transmission is abandoned (`Error::Timeout`): a fallback to smaller chunks
//! is therefore necessary for degraded links. The chunk size in case of
//! fallback, and the possibility of defining multiple successive fallback
//! sizes, are the responsibility of the sender implementation (PC) — the
//! receiver accepts any payload of size less than or equal to its `CHUNK`,
//! **unless a fallback probe announced an exact size for the expected seq**:
//! a `Probe` packet (see the `protocol` module doc "Chunk size fallback
//! probe") records an announcement `(seq, size)` via
//! [`OrderedReceiver::receive_probe`], and [`OrderedReceiver::receive`]
//! then rejects any `Data` packet for that seq whose payload length differs
//! from the announced size (`Error::SizeMismatch`). This prevents a delayed
//! pre-probe emission (UDP reordering) from being accepted at an obsolete
//! size while the PC has shrunk the chunk.

use crate::error::Error;
use crate::protocol::{self, HEADER_SIZE, MAX_RETRIES, Packet, PacketType};
use byteorder::{ByteOrder, LittleEndian};
use embassy_net::IpEndpoint;
use embassy_net::udp::UdpSocket;

/// Outcome of a packet received while [`ReliableSender`] waits for the ACK
/// of a chunk (see [`ReliableSender::classify_response`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AckVerdict {
    /// `Ok` carrying the awaited seq: chunk acknowledged, advance.
    Acked,
    /// NACK re-requesting the awaited seq: retransmit immediately.
    Retry,
    /// NACK carrying the next seq: the peer already accepted the chunk
    /// (its `Ok` was lost), advance without waiting for the `Ok`.
    Accepted,
    /// Anything else (error code, foreign seq, malformed packet): keep
    /// waiting until the current deadline.
    Ignore,
}

/// Reliable stop-and-wait sender.
///
/// Splits data into `chunk`-byte packets, sends each packet, waits for the
/// corresponding ACK, and retransmits after `retransmit_ms` if no ACK is
/// received, up to [`MAX_RETRIES`] attempts.
pub struct ReliableSender<const CHUNK: usize = 1024, const RETRANSMIT_MS: u32 = 500> {
    /// Address (IP + port) of the destination peer.
    peer: IpEndpoint,
    /// Sequence number of the next packet to emit.
    next: u32,
}

impl<const CHUNK: usize, const RETRANSMIT_MS: u32> ReliableSender<CHUNK, RETRANSMIT_MS> {
    /// Build a sender to `peer` (IP + port of the client).
    ///
    /// # Parameters
    /// - `peer`: UDP endpoint of the recipient.
    pub fn new(peer: IpEndpoint) -> Self {
        Self { peer, next: 0 }
    }

    /// Endpoint of the destination peer.
    pub fn peer(&self) -> IpEndpoint {
        self.peer
    }

    /// Return the next sequence number that will be used.
    pub fn next_seq(&self) -> u32 {
        self.next
    }

    /// Build the next `Data` packet from `data`. Returns the packet and
    /// advances the sequence.
    ///
    /// # Errors
    /// - `Error::BufferFull` if `data` is empty, exceeds `CHUNK` bytes, or
    ///   exceeds the protocol maximum payload ([`protocol::MAX_PAYLOAD`]):
    ///   [`Packet::new`] refuses such payloads, which would otherwise lose
    ///   data while the sequence number advances.
    pub fn build_packet<'a>(&mut self, data: &'a [u8]) -> Result<Packet<'a>, Error> {
        // The payload must fit both the configured chunk and the protocol
        // maximum: beyond MAX_PAYLOAD, Packet::new refuses the frame.
        if data.is_empty() || data.len() > CHUNK || data.len() > protocol::MAX_PAYLOAD {
            return Err(Error::BufferFull);
        }
        // The length checks above guarantee acceptance by Packet::new.
        let pkt = Packet::new(PacketType::Data, self.next, data).ok_or(Error::BufferFull)?;
        self.next = protocol::next_seq(self.next);
        Ok(pkt)
    }

    /// Indicate whether a received ACK corresponds to the packet with
    /// sequence `seq`.
    ///
    /// The ACK must carry the same sequence number as the emitted packet.
    pub fn is_ack_for(&self, seq: u32, ack: &Packet) -> bool {
        ack.header.ptype == PacketType::Ok && ack.header.seq == seq
    }

    /// Classify a packet received from the peer while waiting for the ACK
    /// of the chunk with sequence `seq`.
    ///
    /// - `Ok` carrying `seq` → [`AckVerdict::Acked`].
    /// - NACK (discriminant `payload == header.seq`, see the `protocol`
    ///   module doc) re-requesting `seq` → [`AckVerdict::Retry`]: retransmit
    ///   immediately instead of waiting for the deadline.
    /// - NACK carrying `next_seq(seq)` → [`AckVerdict::Accepted`]: the peer
    ///   already accepted the chunk and moved on (its `Ok` was lost);
    ///   waiting for that `Ok` would end in a timeout despite the
    ///   acceptance.
    /// - Anything else (error-code form, foreign seq, malformed payload)
    ///   → [`AckVerdict::Ignore`].
    fn classify_response(&self, seq: u32, pkt: &Packet) -> AckVerdict {
        if self.is_ack_for(seq, pkt) {
            return AckVerdict::Acked;
        }
        if pkt.header.ptype == PacketType::Error {
            // NACK discriminant: the u32 LE payload equals header.seq. An
            // error-code packet (header.seq = 0, code >= 1) never satisfies
            // it, even when the code numerically equals a seq.
            let val = pkt
                .payload
                .get(..4)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_le_bytes);
            if let Some(val) = val
                && val == pkt.header.seq
            {
                if val == seq {
                    return AckVerdict::Retry;
                }
                if val == protocol::next_seq(seq) {
                    return AckVerdict::Accepted;
                }
            }
        }
        AckVerdict::Ignore
    }

    /// Delay before retransmission (generic const `RETRANSMIT_MS`).
    pub fn retransmit_ms() -> u32 {
        RETRANSMIT_MS
    }

    /// Maximum number of retries ([`MAX_RETRIES`]).
    pub fn max_retries() -> u8 {
        MAX_RETRIES
    }

    /// Configured chunk size (generic const `CHUNK`).
    pub fn chunk_size() -> usize {
        CHUNK
    }

    /// Send `data` reliably and in order via `socket`: split into `chunk`-byte
    /// packets, send each packet, wait for the corresponding "OK" ACK, and
    /// retransmit after `retransmit_ms` if no ACK is received, up to
    /// `max_retries` attempts.
    ///
    /// Only packets originating from `peer` are considered (source endpoint
    /// verification): an ACK or NACK spoofed by a third party is ignored.
    /// A NACK from the peer is acted upon immediately rather than ignored:
    /// - re-requesting the current seq → immediate retransmission (bounded
    ///   by `max_retries` like deadline expirations);
    /// - carrying the next seq → the peer already accepted the chunk (its
    ///   OK was lost): the sender advances without waiting for that OK,
    ///   which would otherwise end in a timeout despite the acceptance.
    ///
    /// # Parameters
    /// - `socket`: shared UDP socket (already bound).
    /// - `data`: complete data to transfer.
    ///
    /// # Errors
    /// - `Error::Timeout` if a packet is not acknowledged after `max_retries`.
    /// - `Error::Socket` on I/O error.
    /// - `Error::InvalidPacket` if the received response is malformed.
    pub async fn send(&mut self, socket: &mut UdpSocket<'_>, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() {
            return Ok(());
        }
        // Single buffer for both emission and ACK reception. The packet is
        // re-serialized before each send (including retransmissions) so the
        // ACK received into the same buffer never corrupts the next emission.
        // Saves HEADER_SIZE + 4 bytes compared to separate rx/tx buffers.
        let mut buf = [0u8; crate::protocol::RX_BUF];
        // CHUNK == 0 would cause an infinite loop (offset never advances);
        // CHUNK > CHUNK_SIZE does not fit in tx_buf.
        if CHUNK == 0 || CHUNK > crate::protocol::CHUNK_SIZE as usize {
            return Err(Error::InvalidPacket);
        }
        // Split into `chunk`-byte pieces.
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + CHUNK).min(data.len());
            let chunk_data = &data[offset..end];
            // Build the packet (advances the sequence).
            let seq = self.next;
            // chunk_data.len() <= CHUNK <= CHUNK_SIZE == MAX_PAYLOAD (checked
            // on entry), so Packet::new accepts the payload.
            let pkt = Packet::new(PacketType::Data, seq, chunk_data).ok_or(Error::InvalidPacket)?;
            // `wire_size` <= buf.len() because chunk_data.len() <= chunk.
            let wire = pkt.wire_size();

            // Send + wait for ACK with retransmission. Each retransmission
            // window is bounded by an ABSOLUTE deadline: a continuous stream
            // of unrecognized packets must neither postpone the
            // retransmission nor prevent the timeout (only the deadline
            // decides, never the arriving traffic).
            let mut retries: u8 = 0;
            let window = embassy_time::Duration::from_millis(RETRANSMIT_MS as u64);
            // Serialize the packet into buf before the first send.
            {
                let tx_slice = buf.get_mut(..wire).ok_or(Error::InvalidPacket)?;
                pkt.write_to(tx_slice).ok_or(Error::InvalidPacket)?;
            }
            embassy_time::with_timeout(window, socket.send_to(&buf[..wire], self.peer))
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(|_| Error::Socket)?;
            let mut deadline = embassy_time::Instant::now() + window;
            'wait: loop {
                let now = embassy_time::Instant::now();
                let remaining = deadline.saturating_duration_since(now);
                // Retransmit when the window expired, or when a NACK
                // explicitly re-requests the chunk (see below).
                let mut retransmit = remaining <= embassy_time::Duration::from_millis(0);
                if !retransmit {
                    // Wait for the ACK only until the current deadline: an
                    // unrecognized packet consumes the remainder of the window
                    // without re-arming it. The ACK (max HEADER_SIZE + 4 bytes)
                    // is received into the same buffer; the packet is
                    // re-serialized before any retransmission.
                    let ack_wait = embassy_time::with_timeout(
                        remaining,
                        socket.recv_from(&mut buf[..HEADER_SIZE + 4]),
                    );
                    match ack_wait.await {
                        Ok(Ok((len, meta))) => {
                            // Source verification: only the configured peer
                            // may acknowledge or NACK this chunk. A packet
                            // from any other endpoint is ignored until the
                            // same deadline: a spoofed ACK must not advance
                            // the sender.
                            if meta.endpoint != self.peer {
                                continue 'wait;
                            }
                            let Some(response) = Packet::read_from(&buf[..len]) else {
                                continue 'wait;
                            };
                            match self.classify_response(seq, &response) {
                                // ACK received, or chunk already accepted by
                                // the peer (its Ok was lost): move to the
                                // next chunk.
                                AckVerdict::Acked | AckVerdict::Accepted => break 'wait,
                                // NACK re-requesting this chunk: retransmit
                                // now rather than waiting for the deadline.
                                AckVerdict::Retry => retransmit = true,
                                // Unrecognized packet: keep waiting until the
                                // same deadline without re-emitting.
                                AckVerdict::Ignore => continue 'wait,
                            }
                        }
                        // Truncated datagram (larger than rx slice) or receive
                        // timeout: unrecognized, keep waiting until the same
                        // deadline (the loop top retransmits once it expires).
                        Ok(Err(_)) | Err(_) => continue 'wait,
                    }
                }
                // Retransmission (deadline expired or NACK), bounded by
                // MAX_RETRIES whatever the cause.
                retries += 1;
                if retries > MAX_RETRIES {
                    return Err(Error::Timeout);
                }
                // Re-serialize: the ACK reception may have overwritten the
                // beginning of buf.
                {
                    let tx_slice = buf.get_mut(..wire).ok_or(Error::InvalidPacket)?;
                    pkt.write_to(tx_slice).ok_or(Error::InvalidPacket)?;
                }
                embassy_time::with_timeout(window, socket.send_to(&buf[..wire], self.peer))
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(|_| Error::Socket)?;
                deadline = embassy_time::Instant::now() + window;
            }
            self.next = protocol::next_seq(self.next);
            offset = end;
        }
        Ok(())
    }
}

/// Strict ordering receiver with single-chunk buffer.
///
/// Only accepts the packet whose `seq` is strictly the next expected. The
/// payload is copied into the internal buffer. In stop-and-wait, the sender
/// waits for the ACK (sent after flash write) before emitting the next
/// chunk, so a single buffer suffices: reception and flash write never
/// overlap. A retransmitted packet arriving during flash write stays queued
/// in the UDP stack and is processed after the write completes.
pub struct OrderedReceiver<const CHUNK: usize = 1024> {
    /// Next expected sequence number.
    expected: u32,
    /// Last accepted sequence number (for the "OK" ACK).
    last_accepted: Option<u32>,
    /// Single buffer for the received chunk.
    buffer: [u8; CHUNK],
    /// Actual data size in the buffer.
    len: usize,
    /// `true` if the buffer contains a chunk ready to be written to flash.
    pending: bool,
    /// Size announced by a fallback `Probe` packet for the expected seq:
    /// while set, [`Self::receive`] rejects any `Data` packet for that seq
    /// whose payload length differs from the announced size
    /// (`Error::SizeMismatch`), so a delayed pre-probe emission cannot be
    /// accepted at an obsolete size. Consumed by the acceptance of the
    /// chunk, cleared by [`Self::rollback_last`], overwritten by a new
    /// probe.
    announced: Option<(u32, usize)>,
}

impl<const CHUNK: usize> OrderedReceiver<CHUNK> {
    /// Build a fresh receiver (expected sequence = 0).
    pub fn new() -> Self {
        Self {
            expected: 0,
            last_accepted: None,
            buffer: [0u8; CHUNK],
            len: 0,
            pending: false,
            announced: None,
        }
    }

    /// Next expected sequence number.
    pub fn expected(&self) -> u32 {
        self.expected
    }

    /// Last accepted sequence number (`None` if none).
    pub fn last_accepted(&self) -> Option<u32> {
        self.last_accepted
    }

    /// `true` if the buffer holds a chunk awaiting flash write (not yet
    /// consumed via [`Self::take_for_flash`]).
    ///
    /// Used to pace re-acknowledgements: an `Ok` must never be re-emitted
    /// for a chunk whose flash write has not completed.
    pub fn is_pending(&self) -> bool {
        self.pending
    }

    /// Process a received packet (CRC already verified by the caller).
    ///
    /// # Return
    /// - `Ok(Some(seq))`: packet accepted, `expected` incremented.
    ///
    /// # Errors
    /// - `Error::OutOfOrder` if `seq > expected`.
    /// - `Error::Duplicate` if `seq < expected`.
    /// - `Error::InvalidPacket` if the payload is empty (invalid chunk).
    /// - `Error::BufferFull` if the payload exceeds `CHUNK` or if a previous
    ///   chunk has not yet been consumed via [`Self::take_for_flash`].
    /// - `Error::SizeMismatch` if a fallback probe announced an exact size
    ///   for this seq ([`Self::receive_probe`]) and the payload length
    ///   differs from it: a delayed pre-probe emission (obsolete size) is
    ///   rejected instead of being accepted while the PC has shrunk the
    ///   chunk. The announcement stays pending, so the retransmissions at
    ///   the announced size are still accepted.
    pub fn receive(&mut self, seq: u32, payload: &[u8]) -> Result<Option<u32>, Error> {
        // An empty data chunk is an OTA protocol violation.
        if payload.is_empty() {
            return Err(Error::InvalidPacket);
        }
        if payload.len() > CHUNK {
            return Err(Error::BufferFull);
        }
        if seq < self.expected {
            return Err(Error::Duplicate);
        }
        if seq > self.expected {
            return Err(Error::OutOfOrder);
        }
        // seq == expected: accept, but the buffer must be free.
        if self.pending {
            return Err(Error::BufferFull);
        }
        // Stale-size rejection: while a probe announcement is pending for
        // this seq, only the announced size is accepted. A delayed emission
        // sent before the probe (UDP reordering) carries the obsolete size
        // and is rejected here — accepting it would desynchronize the PC
        // offset, which has already shrunk the chunk.
        if let Some((announced_seq, announced_size)) = self.announced
            && announced_seq == seq
            && payload.len() != announced_size
        {
            return Err(Error::SizeMismatch);
        }
        self.buffer[..payload.len()].copy_from_slice(payload);
        self.len = payload.len();
        self.pending = true;
        let accepted = self.expected;
        self.expected = protocol::next_seq(self.expected);
        self.last_accepted = Some(accepted);
        // The chunk is accepted at the announced size: the announcement is
        // consumed (any later packet for this seq is a duplicate anyway).
        self.announced = None;
        Ok(Some(accepted))
    }

    /// Process a control packet (e.g. `Fin`) whose payload is **not** flash
    /// data. The sequence ordering is validated exactly like
    /// [`Self::receive`] and the expected sequence advances, but the payload
    /// is never copied into the buffer: no chunk becomes pending
    /// for flash write. This prevents a control payload (global CRC,
    /// signature) from being written to flash by a later non-control packet.
    /// The size announcement of a fallback probe is **not** enforced here:
    /// the PC only emits `Fin` after the last chunk was acknowledged, so no
    /// announcement can be pending for the `Fin` seq, and a control payload
    /// (4-byte CRC or 64-byte signature) must never be confused with a chunk
    /// size. A pending announcement is simply cleared on acceptance.
    ///
    /// # Return
    /// - `Ok(Some(seq))`: packet accepted, `expected` incremented.
    ///
    /// # Errors
    /// - `Error::OutOfOrder` if `seq > expected`.
    /// - `Error::Duplicate` if `seq < expected`.
    /// - `Error::InvalidPacket` if the payload is empty.
    /// - `Error::BufferFull` if the payload exceeds `CHUNK` or if a previous
    ///   chunk has not yet been consumed via [`Self::take_for_flash`].
    pub fn receive_control(&mut self, seq: u32, payload: &[u8]) -> Result<Option<u32>, Error> {
        // Same acceptance rules as `receive`, minus the buffer copy: a
        // control payload must never reach the flash write path.
        if payload.is_empty() {
            return Err(Error::InvalidPacket);
        }
        if payload.len() > CHUNK {
            return Err(Error::BufferFull);
        }
        if seq < self.expected {
            return Err(Error::Duplicate);
        }
        if seq > self.expected {
            return Err(Error::OutOfOrder);
        }
        // A control packet must not overtake a chunk awaiting flash write.
        if self.pending {
            return Err(Error::BufferFull);
        }
        let accepted = self.expected;
        self.expected = protocol::next_seq(self.expected);
        self.last_accepted = Some(accepted);
        // The expected seq advances: any pending announcement is obsolete.
        self.announced = None;
        Ok(Some(accepted))
    }

    /// Process a fallback `Probe` packet: record the announced chunk size
    /// for the probed seq so that [`Self::receive`] rejects any `Data`
    /// packet for that seq whose payload length differs from the announced
    /// size (`Error::SizeMismatch`). The probe itself never becomes a
    /// pending chunk and never advances `expected`: the caller answers with
    /// a NACK carrying the expected seq (see the `protocol` module doc
    /// "Chunk size fallback probe").
    ///
    /// # Parameters
    /// - `seq`: probed sequence number.
    /// - `payload`: announced chunk size, `u32` LE, exactly 4 bytes.
    ///
    /// # Return
    /// - `Ok(())`: announcement recorded for `seq == expected` (a previous
    ///   announcement is overwritten).
    ///
    /// # Errors
    /// - `Error::InvalidPacket` if the payload is not exactly 4 bytes or
    ///   announces a size outside `1..=CHUNK`. No announcement is recorded:
    ///   a PC that would shrink its chunk on the NACK answer alone falls
    ///   back to the legacy unprotected behavior.
    /// - `Error::OutOfOrder` if `seq > expected`.
    /// - `Error::Duplicate` if `seq < expected`: the probed chunk was
    ///   already accepted (at its frozen size); the caller re-emits the
    ///   `Ok` of the last accepted chunk.
    pub fn receive_probe(&mut self, seq: u32, payload: &[u8]) -> Result<(), Error> {
        // Strict 4-byte payload carrying the announced size (u32 LE): a
        // malformed probe is rejected without recording anything.
        if payload.len() != 4 {
            return Err(Error::InvalidPacket);
        }
        let Some(bytes) = payload.get(..4).and_then(|b| <[u8; 4]>::try_from(b).ok()) else {
            return Err(Error::InvalidPacket);
        };
        let announced_size = u32::from_le_bytes(bytes) as usize;
        // The announced size must be a valid chunk size for this receiver.
        if announced_size == 0 || announced_size > CHUNK {
            return Err(Error::InvalidPacket);
        }
        if seq < self.expected {
            return Err(Error::Duplicate);
        }
        if seq > self.expected {
            return Err(Error::OutOfOrder);
        }
        // seq == expected: record the announcement. The probe needs no
        // buffer (it never becomes a pending chunk), so a chunk awaiting
        // flash write does not prevent the recording.
        self.announced = Some((seq, announced_size));
        Ok(())
    }

    /// Cancel the last accepted reception: decrement `expected` to allow
    /// retransmission of the same packet after a flash write failure. Does
    /// nothing if no packet has been accepted yet. Any pending probe
    /// announcement is cleared: after a rollback the PC retransmits the
    /// same packet at the same size, so no size enforcement is needed.
    pub fn rollback_last(&mut self) {
        if let Some(last) = self.last_accepted {
            self.expected = last;
            self.last_accepted = None;
            self.pending = false;
            self.announced = None;
        }
    }

    /// Return the complete received chunk to be written to flash and free
    /// the buffer for the next reception.
    ///
    /// # Return
    /// - `Some(slice)` if a chunk is pending flash write.
    /// - `None` if no chunk is pending.
    pub fn take_for_flash(&mut self) -> Option<&[u8]> {
        if !self.pending {
            return None;
        }
        let slice = &self.buffer[..self.len];
        self.pending = false;
        Some(slice)
    }

    /// Build the "OK" packet to emit after flash write of the previous chunk,
    /// to pace the sending of the next packet.
    ///
    /// The carried sequence number is that of the **last accepted chunk**; if
    /// no chunk has been received yet, emit `seq = 0`.
    ///
    /// Also used to re-acknowledge a duplicate chunk (retransmission after a
    /// lost `Ok`): re-emitting this `Ok` lets the sender advance instead of
    /// retrying until timeout. Callers must only do so once the chunk's
    /// flash write has completed ([`Self::is_pending`] is `false`).
    ///
    /// # Errors
    /// Returns `None` if the payload exceeds [`protocol::MAX_PAYLOAD`] —
    /// impossible here (empty payload), kept for signature consistency with
    /// [`Packet::new`].
    pub fn ack_ok(&self) -> Option<Packet<'static>> {
        let seq = self.last_accepted.unwrap_or(0);
        Packet::new(PacketType::Ok, seq, &[])
    }

    /// Build the error packet to emit to the PC in case of an invalid packet
    /// or timeout; the payload contains the expected packet number (u32 LE)
    /// that the PC must retransmit.
    ///
    /// This is the **NACK** form of an `Error` packet: `header.seq` and the
    /// payload both carry the expected seq, which is the receiver-side
    /// discriminant against an error-code packet (`header.seq` = 0, code
    /// ≥ 1 — see the `protocol` module doc). The two forms can therefore
    /// never be confused, even when a code numerically equals a seq.
    ///
    /// # Parameters
    /// - `reason`: error reason (ignored, kept for the API).
    /// - `buf`: 4-byte buffer provided by the caller for the payload.
    ///
    /// # Errors
    /// Returns `None` if the payload exceeds [`protocol::MAX_PAYLOAD`] —
    /// impossible here (4-byte payload), kept for signature consistency with
    /// [`Packet::with_crc`].
    pub fn nack<'b>(&self, _reason: Error, buf: &'b mut [u8; 4]) -> Option<Packet<'b>> {
        LittleEndian::write_u32(buf, self.expected);
        Packet::with_crc(PacketType::Error, self.expected, buf, crc32fast::hash(buf))
    }
}

impl<const CHUNK: usize> Default for OrderedReceiver<CHUNK> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- ReliableSender ---

    #[test]
    fn sender_build_packet_advances_seq() {
        let mut s = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        assert_eq!(s.next_seq(), 0);
        let data = [1u8; 32];
        let p = s.build_packet(&data).expect("build");
        assert_eq!(p.header.seq, 0);
        assert_eq!(p.header.ptype, PacketType::Data);
        assert_eq!(s.next_seq(), 1);
        let p2 = s.build_packet(&data).expect("build2");
        assert_eq!(p2.header.seq, 1);
        assert_eq!(s.next_seq(), 2);
    }

    #[test]
    fn sender_build_packet_empty_rejected() {
        let mut s = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        assert_eq!(s.build_packet(&[]), Err(Error::BufferFull));
    }

    #[test]
    fn sender_build_packet_too_large_rejected() {
        let mut s = ReliableSender::<16, 100>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        let data = [0u8; 17];
        assert_eq!(s.build_packet(&data), Err(Error::BufferFull));
    }

    #[test]
    fn sender_build_packet_exact_chunk_ok() {
        let mut s = ReliableSender::<16, 100>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        let data = [0u8; 16];
        assert!(s.build_packet(&data).is_ok());
    }

    #[test]
    fn sender_build_packet_beyond_protocol_max_rejected() {
        // CHUNK larger than the protocol maximum: Packet::new would refuse
        // the frame, so build_packet must refuse first.
        let mut s = ReliableSender::<{ crate::protocol::MAX_PAYLOAD + 512 }, 100>::new(
            embassy_net::IpEndpoint {
                addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
                port: 4242,
            },
        );
        let exact = [0u8; crate::protocol::MAX_PAYLOAD];
        assert!(s.build_packet(&exact).is_ok());
        let too_large = [0u8; crate::protocol::MAX_PAYLOAD + 1];
        assert_eq!(s.build_packet(&too_large), Err(Error::BufferFull));
        // The sequence must not have advanced on the rejected packet.
        assert_eq!(s.next_seq(), 1);
    }

    #[test]
    fn sender_seq_wraps() {
        let mut s = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        // Force the sequence to u32::MAX to test the wrap.
        s.next = u32::MAX;
        let data = [1u8; 4];
        let p = s.build_packet(&data).expect("build");
        assert_eq!(p.header.seq, u32::MAX);
        assert_eq!(s.next_seq(), 0);
    }

    #[test]
    fn sender_is_ack_for() {
        let s = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        let ack = Packet::new(PacketType::Ok, 5, &[]).expect("empty payload");
        assert!(s.is_ack_for(5, &ack));
        assert!(!s.is_ack_for(4, &ack));
        let data_pkt = Packet::new(PacketType::Data, 5, &[]).expect("empty payload");
        assert!(!s.is_ack_for(5, &data_pkt));
    }

    fn test_sender() -> ReliableSender<64, 100> {
        ReliableSender::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        })
    }

    #[test]
    fn sender_classify_ack_and_foreign_packets() {
        let s = test_sender();
        // Ok carrying the awaited seq: acknowledged.
        let ack = Packet::new(PacketType::Ok, 5, &[]).expect("empty payload");
        assert_eq!(s.classify_response(5, &ack), AckVerdict::Acked);
        // Ok with a foreign seq, or a non-Ok packet: ignored.
        let wrong_seq = Packet::new(PacketType::Ok, 4, &[]).expect("empty payload");
        assert_eq!(s.classify_response(5, &wrong_seq), AckVerdict::Ignore);
        let data_pkt = Packet::new(PacketType::Data, 5, &[]).expect("empty payload");
        assert_eq!(s.classify_response(5, &data_pkt), AckVerdict::Ignore);
    }

    #[test]
    fn sender_classify_nack_requeries_current_seq() {
        let s = test_sender();
        // NACK re-requesting the awaited seq: immediate retransmission.
        let b = 5u32.to_le_bytes();
        let nack = Packet::new(PacketType::Error, 5, &b).expect("4-byte payload");
        assert_eq!(s.classify_response(5, &nack), AckVerdict::Retry);
    }

    #[test]
    fn sender_classify_nack_next_seq_means_accepted() {
        let s = test_sender();
        // NACK carrying the next seq: the chunk was accepted (Ok lost).
        let b = 6u32.to_le_bytes();
        let nack = Packet::new(PacketType::Error, 6, &b).expect("4-byte payload");
        assert_eq!(s.classify_response(5, &nack), AckVerdict::Accepted);
        // Wrap-around: next seq of u32::MAX is 0.
        let b = 0u32.to_le_bytes();
        let nack = Packet::new(PacketType::Error, 0, &b).expect("4-byte payload");
        assert_eq!(s.classify_response(u32::MAX, &nack), AckVerdict::Accepted);
    }

    #[test]
    fn sender_classify_nack_foreign_seq_ignored() {
        let s = test_sender();
        // NACK carrying any other seq (desync): ignored, the deadline
        // decides.
        let b = 9u32.to_le_bytes();
        let nack = Packet::new(PacketType::Error, 9, &b).expect("4-byte payload");
        assert_eq!(s.classify_response(5, &nack), AckVerdict::Ignore);
        let b = 4u32.to_le_bytes();
        let nack = Packet::new(PacketType::Error, 4, &b).expect("4-byte payload");
        assert_eq!(s.classify_response(5, &nack), AckVerdict::Ignore);
    }

    #[test]
    fn sender_classify_error_code_is_not_a_nack() {
        let s = test_sender();
        // Error-code form (header.seq = 0, code >= 1): never a NACK, even
        // when the code numerically equals the awaited seq (Flash = 7 on a
        // Data seq 7) — the discriminant is payload == header.seq.
        let b = Error::Flash.code().to_le_bytes();
        let err = Packet::new(PacketType::Error, 0, &b).expect("4-byte payload");
        assert_eq!(s.classify_response(7, &err), AckVerdict::Ignore);
        // Malformed Error packet (payload shorter than 4 bytes): ignored,
        // never interpreted as a NACK.
        let short = Packet::new(PacketType::Error, 5, &[5, 0]).expect("2-byte payload");
        assert_eq!(s.classify_response(5, &short), AckVerdict::Ignore);
    }

    #[test]
    fn receiver_is_pending_tracks_buffer_state() {
        let mut rx = OrderedReceiver::<64>::new();
        assert!(!rx.is_pending());
        let p = [1u8; 10];
        rx.receive(0, &p).expect("recv 0");
        assert!(rx.is_pending());
        rx.take_for_flash().expect("take");
        assert!(!rx.is_pending());
        // A control packet never makes the buffer pending.
        let c = [0xAAu8; 4];
        rx.receive_control(1, &c).expect("control 1");
        assert!(!rx.is_pending());
    }

    #[test]
    fn sender_accessors() {
        let s = ReliableSender::<256, 500>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        assert_eq!(ReliableSender::<256, 500>::chunk_size(), 256);
        assert_eq!(ReliableSender::<256, 500>::retransmit_ms(), 500);
        assert_eq!(ReliableSender::<256, 500>::max_retries(), MAX_RETRIES);
    }

    // --- OrderedReceiver ---

    #[test]
    fn receiver_accepts_in_order() {
        let mut rx = OrderedReceiver::<64>::new();
        assert_eq!(rx.expected(), 0);
        let p1 = [1u8; 10];
        let r = rx.receive(0, &p1).expect("recv 0");
        assert_eq!(r, Some(0));
        assert_eq!(rx.expected(), 1);
    }

    #[test]
    fn receiver_rejects_out_of_order() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [1u8; 10];
        assert_eq!(rx.receive(1, &p), Err(Error::OutOfOrder));
        assert_eq!(rx.expected(), 0);
    }

    #[test]
    fn receiver_rejects_duplicate() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [1u8; 10];
        rx.receive(0, &p).expect("recv 0");
        assert_eq!(rx.receive(0, &p), Err(Error::Duplicate));
        assert_eq!(rx.expected(), 1);
    }

    #[test]
    fn receiver_rejects_oversized_payload() {
        let mut rx = OrderedReceiver::<8>::new();
        let p = [0u8; 9];
        assert_eq!(rx.receive(0, &p), Err(Error::BufferFull));
    }

    #[test]
    fn receiver_exact_chunk_ok() {
        let mut rx = OrderedReceiver::<8>::new();
        let p = [0u8; 8];
        assert!(rx.receive(0, &p).is_ok());
    }

    #[test]
    fn receiver_empty_payload_rejected() {
        let mut rx = OrderedReceiver::<8>::new();
        assert_eq!(rx.receive(0, &[]), Err(Error::InvalidPacket));
        assert_eq!(rx.expected(), 0);
    }

    #[test]
    fn receiver_buffer_full_when_pending() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [1u8; 10];
        rx.receive(0, &p).expect("recv 0");
        // Without take_for_flash, the buffer is still occupied.
        assert_eq!(rx.receive(1, &p), Err(Error::BufferFull));
    }

    #[test]
    fn receiver_control_accepts_in_order_without_pending() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [0xAAu8; 4];
        assert_eq!(rx.receive_control(0, &p), Ok(Some(0)));
        assert_eq!(rx.expected(), 1);
        assert_eq!(rx.last_accepted(), Some(0));
        // No chunk pending: the control payload never reaches the buffers.
        assert!(rx.take_for_flash().is_none());
    }

    #[test]
    fn receiver_control_rejects_out_of_order_and_duplicate() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [0xAAu8; 4];
        assert_eq!(rx.receive_control(1, &p), Err(Error::OutOfOrder));
        assert_eq!(rx.expected(), 0);
        rx.receive_control(0, &p).expect("recv 0");
        assert_eq!(rx.receive_control(0, &p), Err(Error::Duplicate));
        assert_eq!(rx.expected(), 1);
    }

    #[test]
    fn receiver_control_rejects_empty_and_oversized_payload() {
        let mut rx = OrderedReceiver::<8>::new();
        assert_eq!(rx.receive_control(0, &[]), Err(Error::InvalidPacket));
        let p = [0u8; 9];
        assert_eq!(rx.receive_control(0, &p), Err(Error::BufferFull));
        assert_eq!(rx.expected(), 0);
    }

    #[test]
    fn receiver_control_rejected_while_chunk_pending() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [1u8; 10];
        rx.receive(0, &p).expect("recv 0");
        // A control packet must not overtake a chunk awaiting flash write.
        assert_eq!(rx.receive_control(1, &p), Err(Error::BufferFull));
        // The pending chunk is untouched.
        assert_eq!(rx.take_for_flash(), Some(&p[..]));
    }

    #[test]
    fn receiver_control_does_not_disturb_buffer() {
        let mut rx = OrderedReceiver::<64>::new();
        let d = [1u8; 10];
        let c = [2u8; 4];
        rx.receive(0, &d).expect("recv 0");
        assert_eq!(rx.take_for_flash(), Some(&d[..]));
        rx.receive_control(1, &c).expect("control 1");
        assert!(rx.take_for_flash().is_none());
        // The next Data chunk is received normally after the control packet.
        rx.receive(2, &d).expect("recv 2");
        assert_eq!(rx.take_for_flash(), Some(&d[..]));
    }

    #[test]
    fn receiver_take_for_flash_returns_data() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [0xABu8; 20];
        rx.receive(0, &p).expect("recv");
        let taken = rx.take_for_flash().expect("take");
        assert_eq!(taken, &p[..]);
        // After take, the next can be received.
        rx.receive(1, &p).expect("recv 1");
        let taken2 = rx.take_for_flash().expect("take2");
        assert_eq!(taken2, &p[..]);
    }

    #[test]
    fn receiver_take_for_flash_none_when_empty() {
        let mut rx = OrderedReceiver::<64>::new();
        assert!(rx.take_for_flash().is_none());
    }

    #[test]
    fn receiver_sequential_chunks_reuse_single_buffer() {
        // With a single buffer, sequential receive/take cycles must work:
        // each chunk is copied into the same buffer after the previous one
        // has been consumed by take_for_flash.
        let mut rx = OrderedReceiver::<32>::new();
        let p1 = [1u8; 10];
        let p2 = [2u8; 10];
        let p3 = [3u8; 10];
        rx.receive(0, &p1).expect("recv 0");
        assert_eq!(rx.take_for_flash(), Some(&p1[..]));
        rx.receive(1, &p2).expect("recv 1");
        assert_eq!(rx.take_for_flash(), Some(&p2[..]));
        rx.receive(2, &p3).expect("recv 2");
        assert_eq!(rx.take_for_flash(), Some(&p3[..]));
    }

    #[test]
    fn receiver_ack_ok_has_last_seq() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [1u8; 4];
        rx.receive(0, &p).expect("recv 0");
        rx.take_for_flash().expect("take");
        rx.receive(1, &p).expect("recv 1");
        let ack = rx.ack_ok().expect("empty payload");
        assert_eq!(ack.header.ptype, PacketType::Ok);
        assert_eq!(ack.header.seq, 1); // last received
    }

    #[test]
    fn receiver_nack_has_expected_seq() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [1u8; 4];
        rx.receive(0, &p).expect("recv 0");
        let mut buf = [0u8; 4];
        let nack = rx.nack(Error::OutOfOrder, &mut buf).expect("4-byte payload");
        assert_eq!(nack.header.ptype, PacketType::Error);
        assert_eq!(nack.header.seq, 1); // expected number
        assert_eq!(nack.payload, &1u32.to_le_bytes());
        // NACK discriminant: payload == header.seq, which an error-code
        // packet (header.seq = 0, code >= 1) can never satisfy.
        assert_eq!(nack.payload, nack.header.seq.to_le_bytes().as_slice());
    }

    #[test]
    fn receiver_seq_wraps() {
        let mut rx = OrderedReceiver::<64>::new();
        // Force expected to u32::MAX.
        rx.expected = u32::MAX;
        let p = [1u8; 4];
        let r = rx.receive(u32::MAX, &p).expect("recv max");
        assert_eq!(r, Some(u32::MAX));
        assert_eq!(rx.expected(), 0);
    }

    #[test]
    fn receiver_default_works() {
        let rx = OrderedReceiver::<16>::default();
        assert_eq!(rx.expected(), 0);
    }

    // --- Fallback probe: announced size enforcement ---

    #[test]
    fn receiver_probe_records_announcement() {
        let mut rx = OrderedReceiver::<64>::new();
        // Nominal probe: 4-byte LE announced size for the expected seq.
        assert_eq!(rx.receive_probe(0, &8u32.to_le_bytes()), Ok(()));
        // The probe neither advances the expected seq nor pends a chunk.
        assert_eq!(rx.expected(), 0);
        assert!(!rx.is_pending());
        // The announced size is accepted.
        let p = [1u8; 8];
        assert_eq!(rx.receive(0, &p), Ok(Some(0)));
        assert_eq!(rx.expected(), 1);
    }

    #[test]
    fn receiver_probe_rejects_malformed_payload() {
        let mut rx = OrderedReceiver::<64>::new();
        // Wrong payload lengths: 0, 3, 5 bytes.
        assert_eq!(rx.receive_probe(0, &[]), Err(Error::InvalidPacket));
        assert_eq!(rx.receive_probe(0, &[0u8; 3]), Err(Error::InvalidPacket));
        assert_eq!(rx.receive_probe(0, &[0u8; 5]), Err(Error::InvalidPacket));
        // Announced size out of range: 0 and CHUNK + 1.
        assert_eq!(rx.receive_probe(0, &0u32.to_le_bytes()), Err(Error::InvalidPacket));
        assert_eq!(
            rx.receive_probe(0, &65u32.to_le_bytes()),
            Err(Error::InvalidPacket)
        );
        // No announcement recorded: any size remains acceptable.
        assert_eq!(rx.expected(), 0);
        let p = [1u8; 4];
        assert_eq!(rx.receive(0, &p), Ok(Some(0)));
    }

    #[test]
    fn receiver_probe_rejects_out_of_order_and_duplicate() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [1u8; 8];
        // Probe for a seq above the expected one.
        assert_eq!(
            rx.receive_probe(1, &8u32.to_le_bytes()),
            Err(Error::OutOfOrder)
        );
        // Accept chunk 0, then probe it again: duplicate.
        rx.receive(0, &p).expect("recv 0");
        assert_eq!(
            rx.receive_probe(0, &8u32.to_le_bytes()),
            Err(Error::Duplicate)
        );
        assert_eq!(rx.expected(), 1);
    }

    #[test]
    fn receiver_rejects_stale_size_after_probe() {
        // Regression: a delayed pre-probe emission (obsolete size) arrives
        // after the probe NACK. It must be rejected, not accepted at the
        // obsolete size while the PC has shrunk the chunk.
        let mut rx = OrderedReceiver::<64>::new();
        assert_eq!(rx.receive_probe(0, &8u32.to_le_bytes()), Ok(()));
        // Stale emission at the obsolete size: rejected, nothing changes.
        let stale = [0xAAu8; 16];
        assert_eq!(rx.receive(0, &stale), Err(Error::SizeMismatch));
        assert_eq!(rx.expected(), 0);
        assert!(!rx.is_pending());
        // The announcement stays pending: the announced size is accepted.
        let fresh = [1u8; 8];
        assert_eq!(rx.receive(0, &fresh), Ok(Some(0)));
        rx.take_for_flash().expect("take");
        // The announcement is consumed: the next seq accepts any size.
        let small = [2u8; 4];
        assert_eq!(rx.receive(1, &small), Ok(Some(1)));
    }

    #[test]
    fn receiver_probe_announcement_overwritten_by_new_probe() {
        let mut rx = OrderedReceiver::<64>::new();
        assert_eq!(rx.receive_probe(0, &8u32.to_le_bytes()), Ok(()));
        // A new probe for the same seq replaces the previous announcement.
        assert_eq!(rx.receive_probe(0, &4u32.to_le_bytes()), Ok(()));
        let eight = [1u8; 8];
        assert_eq!(rx.receive(0, &eight), Err(Error::SizeMismatch));
        let four = [1u8; 4];
        assert_eq!(rx.receive(0, &four), Ok(Some(0)));
    }

    #[test]
    fn receiver_rollback_clears_announcement() {
        let mut rx = OrderedReceiver::<64>::new();
        assert_eq!(rx.receive_probe(0, &8u32.to_le_bytes()), Ok(()));
        let p = [1u8; 8];
        rx.receive(0, &p).expect("recv 0");
        rx.take_for_flash().expect("take");
        rx.rollback_last();
        // After the rollback the PC retransmits at the same size; no
        // enforcement remains (the announcement was consumed anyway).
        assert_eq!(rx.expected(), 0);
        let small = [1u8; 4];
        assert_eq!(rx.receive(0, &small), Ok(Some(0)));
    }

    #[test]
    fn receiver_control_clears_announcement() {
        let mut rx = OrderedReceiver::<64>::new();
        assert_eq!(rx.receive_probe(0, &8u32.to_le_bytes()), Ok(()));
        // A control packet at the expected seq is accepted without size
        // enforcement and clears the announcement.
        let c = [0xAAu8; 4];
        assert_eq!(rx.receive_control(0, &c), Ok(Some(0)));
        assert_eq!(rx.expected(), 1);
        let small = [1u8; 4];
        assert_eq!(rx.receive(1, &small), Ok(Some(1)));
    }

    // --- Acceptance criterion: disorder reordered, lost packet retransmitted ---

    #[test]
    fn acceptance_out_of_order_rejected_and_then_accepted_in_order() {
        // Simulate: packet 1 arrives before 0 → rejected (OutOfOrder), then 0
        // arrives → accepted, then 1 → accepted.
        let mut rx = OrderedReceiver::<64>::new();
        let p = [0x42u8; 8];
        assert_eq!(rx.receive(1, &p), Err(Error::OutOfOrder));
        assert_eq!(rx.receive(0, &p), Ok(Some(0)));
        rx.take_for_flash().expect("take");
        assert_eq!(rx.receive(1, &p), Ok(Some(1)));
        assert_eq!(rx.expected(), 2);
    }

    #[test]
    fn acceptance_lost_packet_retransmitted_via_sender() {
        // Simulate: the sender sends seq 0, the packet is "lost" (no ACK),
        // it retransmits seq 0, the receiver accepts it.
        let mut tx = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        let mut rx = OrderedReceiver::<64>::new();
        let data = [0x55u8; 16];
        // First send.
        let pkt0 = tx.build_packet(&data).expect("build 0");
        assert_eq!(pkt0.header.seq, 0);
        // "Lost": no ACK. Reset the seq to retransmit.
        let mut tx2 = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint {
            addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192, 168, 0, 1)),
            port: 4242,
        });
        tx2.next = 0; // retransmission of the same packet
        let pkt0_re = tx2.build_packet(&data).expect("rebuild 0");
        assert_eq!(pkt0_re.header.seq, 0);
        // The receiver accepts.
        assert_eq!(rx.receive(0, &data), Ok(Some(0)));
    }
}
