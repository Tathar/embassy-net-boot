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
//! receiver accepts any payload of size less than or equal to its `CHUNK`.

use crate::error::Error;
use crate::protocol::{self, Packet, PacketType, HEADER_SIZE, MAX_RETRIES};
use byteorder::{ByteOrder, LittleEndian};
use embassy_net::udp::UdpSocket;
use embassy_net::IpEndpoint;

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
        Self {
            peer,
            next: 0,
        }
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
    ///   [`Packet::new`] silently truncates to that maximum, which would lose
    ///   data while the sequence number advances.
    pub fn build_packet<'a>(&mut self, data: &'a [u8]) -> Result<Packet<'a>, Error> {
        // The payload must fit both the configured chunk and the protocol
        // maximum: beyond MAX_PAYLOAD, Packet::new truncates silently.
        if data.is_empty() || data.len() > CHUNK || data.len() > protocol::MAX_PAYLOAD {
            return Err(Error::BufferFull);
        }
        let pkt = Packet::new(PacketType::Data, self.next, data);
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
            let pkt = Packet::new(PacketType::Data, seq, chunk_data);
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
            loop {
                let now = embassy_time::Instant::now();
                let remaining = deadline.saturating_duration_since(now);
                if remaining <= embassy_time::Duration::from_millis(0) {
                    // Window expired without a valid ACK: retransmission.
                    retries += 1;
                    if retries > MAX_RETRIES {
                        return Err(Error::Timeout);
                    }
                    // Re-serialize: the ACK reception may have overwritten
                    // the beginning of buf.
                    {
                        let tx_slice = buf.get_mut(..wire).ok_or(Error::InvalidPacket)?;
                        pkt.write_to(tx_slice).ok_or(Error::InvalidPacket)?;
                    }
                    embassy_time::with_timeout(
                        window,
                        socket.send_to(&buf[..wire], self.peer),
                    )
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(|_| Error::Socket)?;
                    deadline = embassy_time::Instant::now() + window;
                    continue;
                }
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
                    Ok(Ok((len, _meta))) => {
                        if let Some(ack) = Packet::read_from(&buf[..len])
                            && self.is_ack_for(seq, &ack)
                        {
                            break; // ACK received, move to the next chunk.
                        }
                        // Unrecognized packet: keep waiting until the same
                        // deadline without re-emitting.
                    }
                    Ok(Err(_)) => {
                        // Truncated datagram (larger than rx slice): unrecognized
                        // packet, ignore it and wait until the same deadline.
                    }
                    Err(_) => {
                        // Receive timeout: the deadline is reached, the loop
                        // top handles the retransmission.
                    }
                }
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
        self.buffer[..payload.len()].copy_from_slice(payload);
        self.len = payload.len();
        self.pending = true;
        let accepted = self.expected;
        self.expected = protocol::next_seq(self.expected);
        self.last_accepted = Some(accepted);
        Ok(Some(accepted))
    }

    /// Process a control packet (e.g. `Fin`) whose payload is **not** flash
    /// data. The sequence ordering is validated exactly like
    /// [`Self::receive`] and the expected sequence advances, but the payload
    /// is never copied into the buffer: no chunk becomes pending
    /// for flash write. This prevents a control payload (global CRC,
    /// signature) from being written to flash by a later non-control packet.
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
        Ok(Some(accepted))
    }

    /// Cancel the last accepted reception: decrement `expected` to allow
    /// retransmission of the same packet after a flash write failure. Does
    /// nothing if no packet has been accepted yet.
    pub fn rollback_last(&mut self) {
        if let Some(last) = self.last_accepted {
            self.expected = last;
            self.last_accepted = None;
            self.pending = false;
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
    pub fn ack_ok(&self) -> Packet<'static> {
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
    pub fn nack<'b>(&self, _reason: Error, buf: &'b mut [u8; 4]) -> Packet<'b> {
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
        let mut s = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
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
        let mut s = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
        assert_eq!(s.build_packet(&[]), Err(Error::BufferFull));
    }

    #[test]
    fn sender_build_packet_too_large_rejected() {
        let mut s = ReliableSender::<16, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
        let data = [0u8; 17];
        assert_eq!(s.build_packet(&data), Err(Error::BufferFull));
    }

    #[test]
    fn sender_build_packet_exact_chunk_ok() {
        let mut s = ReliableSender::<16, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
        let data = [0u8; 16];
        assert!(s.build_packet(&data).is_ok());
    }

    #[test]
    fn sender_build_packet_beyond_protocol_max_rejected() {
        // CHUNK larger than the protocol maximum: Packet::new would silently
        // truncate to MAX_PAYLOAD, so build_packet must refuse first.
        let mut s = ReliableSender::<{ crate::protocol::MAX_PAYLOAD + 512 }, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
        let exact = [0u8; crate::protocol::MAX_PAYLOAD];
        assert!(s.build_packet(&exact).is_ok());
        let too_large = [0u8; crate::protocol::MAX_PAYLOAD + 1];
        assert_eq!(s.build_packet(&too_large), Err(Error::BufferFull));
        // The sequence must not have advanced on the rejected packet.
        assert_eq!(s.next_seq(), 1);
    }

    #[test]
    fn sender_seq_wraps() {
        let mut s = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
        // Force the sequence to u32::MAX to test the wrap.
        s.next = u32::MAX;
        let data = [1u8; 4];
        let p = s.build_packet(&data).expect("build");
        assert_eq!(p.header.seq, u32::MAX);
        assert_eq!(s.next_seq(), 0);
    }

    #[test]
    fn sender_is_ack_for() {
        let s = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
        let ack = Packet::new(PacketType::Ok, 5, &[]);
        assert!(s.is_ack_for(5, &ack));
        assert!(!s.is_ack_for(4, &ack));
        let data_pkt = Packet::new(PacketType::Data, 5, &[]);
        assert!(!s.is_ack_for(5, &data_pkt));
    }

    #[test]
    fn sender_accessors() {
        let s = ReliableSender::<256, 500>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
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
        let ack = rx.ack_ok();
        assert_eq!(ack.header.ptype, PacketType::Ok);
        assert_eq!(ack.header.seq, 1); // last received
    }

    #[test]
    fn receiver_nack_has_expected_seq() {
        let mut rx = OrderedReceiver::<64>::new();
        let p = [1u8; 4];
        rx.receive(0, &p).expect("recv 0");
        let mut buf = [0u8; 4];
        let nack = rx.nack(Error::OutOfOrder, &mut buf);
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
        let mut tx = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
        let mut rx = OrderedReceiver::<64>::new();
        let data = [0x55u8; 16];
        // First send.
        let pkt0 = tx.build_packet(&data).expect("build 0");
        assert_eq!(pkt0.header.seq, 0);
        // "Lost": no ACK. Reset the seq to retransmit.
        let mut tx2 = ReliableSender::<64, 100>::new(embassy_net::IpEndpoint { addr: embassy_net::IpAddress::Ipv4(embassy_net::Ipv4Address::new(192,168,0,1)), port: 4242 });
        tx2.next = 0; // retransmission of the same packet
        let pkt0_re = tx2.build_packet(&data).expect("rebuild 0");
        assert_eq!(pkt0_re.header.seq, 0);
        // The receiver accepts.
        assert_eq!(rx.receive(0, &data), Ok(Some(0)));
    }
}
