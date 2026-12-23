//! Normative binary definition of `embassy-net-boot` protocol frames.
//!
//! This module is **always compiled**, independently of feature flags: it
//! serves as the single reference for packet serialization/deserialization,
//! reusable by the PC tool (which depends on the crate without the embedded
//! features).
//!
//! # Protocol operation
//!
//! The protocol operates over UDP on a fixed port (default 4242). Only one PC
//! connection is active at a time: the first sender to send a session request
//! (`SessionLogs` or `SessionOta`) becomes the active client; any packet from
//! another sender is ignored. The PC maintains the connection with a
//! [`PacketType::Keepalive`] packet every second; after the inactivity
//! threshold [`IDLE_MS`], the board resets the session.
//!
//! ## Log flow (`SessionLogs`)
//!
//! 1. PC → board: `SessionLogs` (any seq, empty payload).
//! 2. Board → PC: `Ack` (same seq, empty payload).
//! 3. Board → PC: numbered `Log` packets (increasing seq), **not
//!    acknowledged**, one per complete `defmt` frame. The payload is the
//!    serialized frame **in `defmt` version 1.0 format** (see [`defmt`]):
//!    the PC application must refer to the `defmt` 1.x documentation
//!    (`defmt-decoder` decoder) to interpret these bytes.
//!
//! ## OTA flow (`SessionOta`)
//!
//! 1. PC → board: `SessionOta` with, for a flash, an 8-byte payload containing
//!    the candidate firmware size (`u32` LE) then its CRC-32 (`u32` LE). Size
//!    and CRC are computed after truncation of trailing `0xFF` bytes according
//!    to [`firmware_content_len`]. An empty payload is reserved for probes and
//!    `Validate`.
//! 2. Without the `check` feature, the board ignores this payload and responds
//!    `Ack` as in the initial protocol. With `check`, it compares the candidate
//!    to the ACTIVE image delimited by `__BL_NET_START`/`__BL_NET_LEN`: `Ack`
//!    if the candidate differs, or `Error`
//!    [`Error::SameFirmware`](crate::error::Error::SameFirmware) if its useful
//!    size and CRC match. In the latter case, no `Data` packet is accepted and
//!    no flash write occurs. An invalid ACTIVE range produces
//!    `Error(InvalidActiveRange)` then `Ack`, and the flash continues without
//!    comparison. The `Ack` carries [`BOOT_PENDING_MARKER`] if a swap awaits
//!    validation.
//! 3. PC → board: `Data` packets (seq = 0, 1, 2…), payload = firmware chunk of
//!    `CHUNK` bytes (1024 max). Each packet is acknowledged by an `Ok` packet
//!    carrying the same seq, emitted **after** writing the chunk to flash
//!    (stop-and-wait pacing).
//! 4. PC → board: `Fin` packet whose payload contains the global CRC-32 of the
//!    firmware in `u32` little-endian (4 bytes) — or, with the `secure`
//!    feature, the 64-byte Ed25519 signature of the firmware's SHA-512 digest,
//!    verified with the public key compiled into the firmware. As with any
//!    frame, the header `crc` field carries the CRC-32 of the payload.
//! 5. Board → PC: [`PacketType::OtaStatus`] packets (payload = [`OtaStatus`]
//!    `u8` code) indicating progress: `Fin` reception complete, start of
//!    CRC/signature verification, result (valid/invalid), then imminent restart
//!    to switch to the new version. Each status carries a distinct `seq`
//!    (Fin seq + offset: `Received` +0, `Verifying` +1, `Verified`/`Invalid`
//!    +2, `Rebooting` +3) and is **acknowledged by the PC** via an `Ack` packet
//!    carrying the same `seq`; the board re-emits the status until receiving
//!    this acknowledgement (bounded attempts) before moving to the next step.
//!    These statuses allow the PC to distinguish end of reception from end of
//!    verification (which can take several seconds in `secure` mode), to wait
//!    long enough for the final ACK, and to know that restart is imminent even
//!    if the final `Ok` is lost in the reset.
//! 6. Board → PC: `Ok` if the global CRC (recalculated from flash) or the
//!    signature is valid, otherwise `Error` (payload = error code `u32` LE,
//!    `header.seq` = 0, see the discriminant below).
//!
//! ## NACK vs error code discriminant
//!
//! An `Error` packet carries a `u32` LE payload with two possible meanings,
//! distinguished **structurally** so the two formats can never collide:
//!
//! - **NACK** (retransmission request): `header.seq` **and** payload both
//!   carry the expected sequence number. Emitted when a `Data`/`Fin` packet
//!   is rejected (out of order, duplicate, empty payload, buffer full).
//! - **Error code**: `header.seq` is **0** and the payload is the error code
//!   ([`crate::error::Error::code`], always ≥ 1; code 0 is reserved and
//!   never emitted). Emitted when a packet was accepted but its processing
//!   failed (flash write, global CRC/signature, handshake refusal).
//!
//! Discriminant for the receiver: **payload == `header.seq` ⟺ NACK**. An
//! error code never satisfies this (code ≥ 1 with `header.seq` = 0), and a
//! NACK always does. This matters because a code can numerically equal a
//! sequence number (e.g. `Flash` = 7 on a `Data` seq 7): with the
//! discriminant, the PC never mistakes an error code for a NACK (which
//! masked the real error behind retries) nor a delayed error packet for a
//! resync request.
//!
//! ## Boot validation after update
//!
//! After the restart following an OTA, the PC that performed the update
//! reconnects and sends a [`PacketType::Validate`] frame **after** the
//! `SessionOta` → `Ack` handshake (the `Ack` response proves the board → PC
//! direction, the `Validate` frame proves the PC → board direction:
//! communication is indeed bidirectional). On reception, the firmware confirms
//! the boot (mark OK to the bootloader). If no `Validate` frame is received
//! within the [`VALIDATE_TIMEOUT_MS`] window, the boot is not confirmed and
//! rollback applies at the next reset. The `Validate` frame carries neither
//! CRC nor signature: it does not authenticate the sender (trusted network);
//! the integrity of the flashed firmware is guaranteed separately by the
//! global CRC of the `Fin` (or the Ed25519 signature of the SHA-512 digest
//! with `secure`).
//!
//! # Frame format (14-byte header, little-endian, no alignment)
//!
//! | Offset | Size | Field    | Description                          |
//! |--------|------|----------|--------------------------------------|
//! | 0      | 2    | `magic`  | Fixed value [`MAGIC`] (0xD7F1)       |
//! | 2      | 1    | `version`| Protocol version [`VERSION`]         |
//! | 3      | 1    | `ptype`  | Packet type ([`PacketType`])         |
//! | 4      | 4    | `seq`    | Global sequence number `u32` LE      |
//! | 8      | 2    | `len`    | Payload length in bytes, LE          |
//! | 10     | 4    | `crc`    | IEEE CRC-32 of payload, LE           |
//! | 14     | `len`| payload  | Data (can be empty)                  |

use byteorder::{ByteOrder, LittleEndian};

/// Magic value identifying a `embassy-net-boot` frame (little-endian on the wire).
pub const MAGIC: u16 = 0xD7F1;

/// Current version of the binary protocol.
///
/// The OTA candidate handshake (size + CRC-32) is part of version 1. It is
/// only exploited with the `check` feature; without it, the `SessionOta`
/// payload is ignored as in the initial protocol.
pub const VERSION: u8 = 1;

/// Fixed header size in bytes.
pub const HEADER_SIZE: usize = 14;

/// Nominal size of an OTA chunk in bytes.
pub const CHUNK_SIZE: u16 = 1024;

/// Maximum payload size of a frame: a complete chunk.
pub const MAX_PAYLOAD: usize = CHUNK_SIZE as usize;

/// UDP reception buffer size: header + a complete chunk.
pub const RX_BUF: usize = HEADER_SIZE + CHUNK_SIZE as usize;

/// Maximum number of packet retransmissions before giving up
/// (`Error::Timeout`). After this many consecutive failures, the transmission
/// is considered broken.
pub const MAX_RETRIES: u8 = 10;

/// Delay before retransmitting an unacknowledged packet, in milliseconds.
///
/// Paces stop-and-wait: on the board side, bounds emissions (send timeouts);
/// on the PC side, defines the wait window for the response to a `Data`
/// packet before retransmission (PC tool `retransmit` option, aligned by
/// default on this value).
pub const RETRANSMIT_MS: u32 = 500;

/// Session inactivity threshold, in milliseconds.
///
/// Without any packet from the client during this delay, the board resets the
/// connection (log and OTA sessions). The PC maintains the session by emitting
/// a `Keepalive` at least every `IDLE_MS` milliseconds (1 s in practice).
pub const IDLE_MS: u32 = 10_000;

/// Boot validation window after a swap, in milliseconds.
///
/// After a post-OTA restart, the firmware arms this window: without a
/// `Validate` frame received within this delay, the boot is not confirmed and
/// rollback to the old firmware applies at the next reset.
pub const VALIDATE_TIMEOUT_MS: u32 = 60_000;

/// Payload of the `SessionOta` ACK when the firmware awaits `Validate`.
pub const BOOT_PENDING_MARKER: [u8; 4] = *b"BOOT";

/// Return the useful length of an image after truncation of trailing `0xFF`.
///
/// `0xFF` bytes located before the last non-erased byte are preserved. This
/// shared rule allows the board to read a zone larger than the image, then
/// truncate excess read values before the CRC.
///
/// # Parameters
/// - `data`: image or flash block read, potentially followed by `0xFF`.
///
/// # Return
/// The length of the useful prefix, or `0` if `data` is empty or entirely
/// `0xFF`.
pub fn firmware_content_len(data: &[u8]) -> usize {
    data.iter()
        .rposition(|byte| *byte != 0xFF)
        .map_or(0, |index| index + 1)
}

/// Size of the `SessionOta` payload describing a candidate firmware.
pub const CANDIDATE_PAYLOAD_SIZE: usize = 8;

/// Encode the size and CRC-32 of a candidate firmware for `SessionOta`.
///
/// # Parameters
/// - `firmware_len`: useful size returned by [`firmware_content_len`].
/// - `firmware_crc`: IEEE CRC-32 computed on this useful prefix only.
///
/// # Return
/// The 8 bytes to carry in the `SessionOta` payload.
pub fn encode_candidate(firmware_len: u32, firmware_crc: u32) -> [u8; CANDIDATE_PAYLOAD_SIZE] {
    let mut payload = [0u8; CANDIDATE_PAYLOAD_SIZE];
    // Both halves are written separately to preserve a stable LE format.
    if let Some(destination) = payload.get_mut(..4) {
        destination.copy_from_slice(&firmware_len.to_le_bytes());
    }
    if let Some(destination) = payload.get_mut(4..) {
        destination.copy_from_slice(&firmware_crc.to_le_bytes());
    }
    payload
}

/// Decode the `SessionOta` payload describing a candidate firmware.
///
/// # Parameters
/// - `payload`: received payload, whose size must be exactly 8 bytes.
///
/// # Return
/// `Some((size, crc32))` if the payload is valid, `None` otherwise. An empty
/// payload does not describe a candidate: it serves probes and `Validate`.
pub fn decode_candidate(payload: &[u8]) -> Option<(u32, u32)> {
    // Strict rejection avoids interpreting a validation handshake as a flash.
    if payload.len() != CANDIDATE_PAYLOAD_SIZE {
        return None;
    }
    let len = <[u8; 4]>::try_from(payload.get(..4)?).ok()?;
    let crc = <[u8; 4]>::try_from(payload.get(4..8)?).ok()?;
    Some((u32::from_le_bytes(len), u32::from_le_bytes(crc)))
}

/// Types of packets exchanged on the UDP stream.
///
/// Each variant corresponds to a role in the protocol (session opening,
/// acknowledgement, error, OTA data, log, end of transfer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// Log session opening request (PC → crate).
    SessionLogs = 0x01,
    /// OTA session opening request (PC → crate). For a flash, the payload is
    /// [`encode_candidate`]; empty for a probe or `Validate`.
    SessionOta = 0x02,
    /// Generic acknowledgement / initial OTA ACK (empty payload).
    Ack = 0x10,
    /// "OK" packet emitted after flash write of a chunk (pacing).
    Ok = 0x11,
    /// Error packet. Two structurally distinct forms (see the module doc
    /// "NACK vs error code discriminant"): a NACK carries the expected seq
    /// in both `header.seq` and the payload (u32 LE); an error code carries
    /// `header.seq` = 0 and the code (u32 LE, ≥ 1) in the payload.
    Error = 0x12,
    /// OTA data packet (payload = firmware chunk).
    Data = 0x20,
    /// FIN packet: without `secure`, the payload contains the global CRC-32 of
    /// the firmware (u32 LE, 4 bytes). With `secure`, the payload contains the
    /// Ed25519 signature of the firmware's SHA-512 digest (64 B), verified with
    /// the public key compiled into the firmware. In both cases, the header
    /// `crc` field carries the CRC-32 of the payload, as for any frame.
    Fin = 0x21,
    /// OTA status packet (board → PC, emitted during `Fin` processing): the
    /// payload is a 1-byte [`OtaStatus`] code. Allows the PC to distinguish end
    /// of reception, start of CRC/signature verification, its result, and
    /// imminent restart. The PC acknowledges each status with an `Ack` packet
    /// carrying the same `seq`; the board re-emits it until acknowledgement
    /// (bounded attempts).
    OtaStatus = 0x22,
    /// `defmt` log packet (payload = serialized frame, not acknowledged). The
    /// `seq` field is a log line number (incremented for each frame, even
    /// lost): allows reordering logs and detecting missing ones.
    Log = 0x30,
    /// Keepalive emitted by the PC every second.
    Keepalive = 0x40,
    /// Validation frame sent by the PC **after** the `SessionOta` → `Ack`
    /// handshake, once the firmware has restarted: confirms that communication
    /// is bidirectional. On reception, the firmware can confirm the boot (mark
    /// OK); without it within the allotted time, it does not confirm and
    /// rollback applies at the next reset. No CRC or signature in this frame
    /// (trusted network): firmware integrity is guaranteed separately by the
    /// global CRC of the `Fin` packet (or the Ed25519 signature of the SHA-512
    /// digest with `secure`).
    Validate = 0x41,
}

impl PacketType {
    /// Convert a raw byte to a `PacketType`.
    ///
    /// # Return
    /// - `Some(PacketType)` if the byte corresponds to a known variant.
    /// - `None` otherwise (unknown / reserved value).
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::SessionLogs),
            0x02 => Some(Self::SessionOta),
            0x10 => Some(Self::Ack),
            0x11 => Some(Self::Ok),
            0x12 => Some(Self::Error),
            0x20 => Some(Self::Data),
            0x21 => Some(Self::Fin),
            0x22 => Some(Self::OtaStatus),
            0x30 => Some(Self::Log),
            0x40 => Some(Self::Keepalive),
            0x41 => Some(Self::Validate),
            _ => None,
        }
    }

    /// Return the byte value of this packet type.
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// OTA status codes transmitted in the payload (1 byte) of a
/// [`PacketType::OtaStatus`] packet, emitted by the board during `Fin` packet
/// processing (before the final `Ok`/`Error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OtaStatus {
    /// The `Fin` packet was received: firmware reception is complete.
    Received = 1,
    /// Start of global CRC verification (insecure mode) or Ed25519 signature
    /// (`secure` mode) — this step can take several seconds.
    Verifying = 2,
    /// Global CRC or signature valid: the swap is marked, the new version will
    /// be active at the next boot.
    Verified = 3,
    /// Global CRC or signature wrong: the update is rejected.
    Invalid = 4,
    /// The firmware will restart to switch to the new version.
    Rebooting = 5,
}

impl OtaStatus {
    /// Convert a raw byte to an `OtaStatus`.
    ///
    /// # Return
    /// - `Some(OtaStatus)` if the byte corresponds to a known variant.
    /// - `None` otherwise (unknown / reserved value).
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Received),
            2 => Some(Self::Verifying),
            3 => Some(Self::Verified),
            4 => Some(Self::Invalid),
            5 => Some(Self::Rebooting),
            _ => None,
        }
    }

    /// Return the byte value of this status code.
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Fixed frame header (14 bytes, little-endian on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Frame magic ([`MAGIC`]).
    pub magic: u16,
    /// Protocol version ([`VERSION`]).
    pub version: u8,
    /// Packet type.
    pub ptype: PacketType,
    /// Global sequence number `u32`.
    pub seq: u32,
    /// Payload length in bytes.
    pub len: u16,
    /// IEEE CRC-32 of the payload.
    pub crc: u32,
}

impl Header {
    /// Serialize the header into `buf` (14 bytes minimum), little-endian.
    ///
    /// # Errors
    /// Returns `None` if `buf` is less than [`HEADER_SIZE`] bytes.
    pub fn write_to(&self, buf: &mut [u8]) -> Option<()> {
        let b = buf.get_mut(..HEADER_SIZE)?;
        LittleEndian::write_u16(&mut b[0..2], self.magic);
        b[2] = self.version;
        b[3] = self.ptype.to_u8();
        LittleEndian::write_u32(&mut b[4..8], self.seq);
        LittleEndian::write_u16(&mut b[8..10], self.len);
        LittleEndian::write_u32(&mut b[10..14], self.crc);
        Some(())
    }

    /// Deserialize a header from `buf` (14 bytes minimum), little-endian.
    ///
    /// # Errors
    /// - `None` if `buf` is less than [`HEADER_SIZE`] bytes.
    /// - `None` if the magic or version do not match.
    /// - `None` if the packet type is unknown.
    pub fn read_from(buf: &[u8]) -> Option<Self> {
        let b = buf.get(..HEADER_SIZE)?;
        let magic = LittleEndian::read_u16(&b[0..2]);
        if magic != MAGIC {
            return None;
        }
        let version = b[2];
        if version != VERSION {
            return None;
        }
        let ptype = PacketType::from_u8(b[3])?;
        let seq = LittleEndian::read_u32(&b[4..8]);
        let len = LittleEndian::read_u16(&b[8..10]);
        let crc = LittleEndian::read_u32(&b[10..14]);
        Some(Self {
            magic,
            version,
            ptype,
            seq,
            len,
            crc,
        })
    }
}

/// Complete frame: header + payload.
///
/// The payload is stored in a caller-provided buffer (no dynamic allocation);
/// the structure only references the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Frame header.
    pub header: Header,
    /// Payload (can be empty).
    pub payload: &'a [u8],
}

impl<'a> Packet<'a> {
    /// Build a frame from a type, sequence number, and payload. The CRC is
    /// computed automatically on the payload.
    pub fn new(ptype: PacketType, seq: u32, payload: &'a [u8]) -> Self {
        // Truncate the payload to MAX_PAYLOAD and compute the CRC on the
        // actually transmitted part (len/crc/payload consistency guaranteed).
        let len = payload.len().min(MAX_PAYLOAD);
        let truncated = &payload[..len];
        let crc = crc32fast::hash(truncated);
        Self {
            header: Header {
                magic: MAGIC,
                version: VERSION,
                ptype,
                seq,
                len: len as u16,
                crc,
            },
            payload: truncated,
        }
    }

    /// Build a frame preserving an explicit CRC (useful for propagating a
    /// global CRC in a FIN packet, for example).
    pub fn with_crc(ptype: PacketType, seq: u32, payload: &'a [u8], crc: u32) -> Self {
        let len = payload.len().min(MAX_PAYLOAD);
        Self {
            header: Header {
                magic: MAGIC,
                version: VERSION,
                ptype,
                seq,
                len: len as u16,
                crc,
            },
            payload: &payload[..len],
        }
    }

    /// Total serialized size (header + payload).
    pub fn wire_size(&self) -> usize {
        HEADER_SIZE + self.payload.len()
    }

    /// Serialize the complete frame into `buf`, little-endian.
    ///
    /// # Errors
    /// Returns `None` if `buf` is too small to contain the header + payload.
    pub fn write_to(&self, buf: &mut [u8]) -> Option<()> {
        let total = self.wire_size();
        let b = buf.get_mut(..total)?;
        self.header.write_to(&mut b[..HEADER_SIZE])?;
        b[HEADER_SIZE..].copy_from_slice(self.payload);
        Some(())
    }

    /// Deserialize a frame from a buffer of at least `HEADER_SIZE` bytes.
    ///
    /// Verifies the magic, version, consistency of the declared length with
    /// the actual buffer size, and the payload CRC.
    ///
    /// # Errors
    /// - `None` if the buffer is too short, malformed, or if the CRC is
    ///   invalid.
    pub fn read_from(buf: &'a [u8]) -> Option<Self> {
        let header = Header::read_from(buf)?;
        let payload_len = header.len as usize;
        // Reject frames whose payload exceeds the maximum size defined by the
        // protocol (a complete chunk).
        if payload_len > MAX_PAYLOAD {
            return None;
        }
        let payload = buf.get(HEADER_SIZE..HEADER_SIZE + payload_len)?;
        let crc = crc32fast::hash(payload);
        if crc != header.crc {
            return None;
        }
        Some(Self { header, payload })
    }
}

/// Compute the next sequence number with wrap at `u32::MAX` → 0.
///
/// Numbering is global since firmware startup; in case of `u32` counter
/// overflow, it restarts at zero.
pub fn next_seq(current: u32) -> u32 {
    current.wrapping_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_version_constants() {
        assert_eq!(MAGIC, 0xD7F1);
        assert_eq!(VERSION, 1);
        assert_eq!(HEADER_SIZE, 14);
    }

    #[test]
    fn firmware_content_len_truncates_only_erased_tail() {
        assert_eq!(firmware_content_len(&[]), 0);
        assert_eq!(firmware_content_len(&[0xFF, 0xFF]), 0);
        assert_eq!(firmware_content_len(&[0x00]), 1);
        assert_eq!(firmware_content_len(&[0x00, 0xFF, 0xFF]), 1);
        assert_eq!(firmware_content_len(&[0x00, 0xFF, 0x01, 0xFF]), 3);
        assert_eq!(firmware_content_len(&[0xAA, 0xBB]), 2);
    }

    #[test]
    fn candidate_payload_roundtrip_and_boundaries() {
        for (len, crc) in [(0, 0), (1, u32::MAX), (u32::MAX, 0xCBF4_3926)] {
            let encoded = encode_candidate(len, crc);
            assert_eq!(encoded.len(), CANDIDATE_PAYLOAD_SIZE);
            assert_eq!(decode_candidate(&encoded), Some((len, crc)));
        }
        assert_eq!(decode_candidate(&[]), None);
        assert_eq!(decode_candidate(&[0u8; CANDIDATE_PAYLOAD_SIZE - 1]), None);
        assert_eq!(decode_candidate(&[0u8; CANDIDATE_PAYLOAD_SIZE + 1]), None);
    }

    #[test]
    fn packet_type_roundtrip() {
        for v in [
            0x01u8, 0x02, 0x10, 0x11, 0x12, 0x20, 0x21, 0x22, 0x30, 0x40, 0x41,
        ] {
            let pt = PacketType::from_u8(v).expect("known type");
            assert_eq!(pt.to_u8(), v);
        }
        assert_eq!(PacketType::from_u8(0x00), None);
        assert_eq!(PacketType::from_u8(0xFF), None);
        assert_eq!(PacketType::from_u8(0x13), None);
    }

    #[test]
    fn ota_status_roundtrip() {
        for v in [1u8, 2, 3, 4, 5] {
            let st = OtaStatus::from_u8(v).expect("known status");
            assert_eq!(st.to_u8(), v);
        }
        assert_eq!(OtaStatus::from_u8(0x00), None);
        assert_eq!(OtaStatus::from_u8(0x06), None);
        assert_eq!(OtaStatus::from_u8(0xFF), None);
    }

    #[test]
    fn header_roundtrip() {
        let h = Header {
            magic: MAGIC,
            version: VERSION,
            ptype: PacketType::Data,
            seq: 0xDEAD_BEEF,
            len: 512,
            crc: 0x1234_5678,
        };
        let mut buf = [0u8; HEADER_SIZE];
        h.write_to(&mut buf).expect("header write");
        let h2 = Header::read_from(&buf).expect("header read");
        assert_eq!(h, h2);
    }

    #[test]
    fn header_write_too_small() {
        let h = Header {
            magic: MAGIC,
            version: VERSION,
            ptype: PacketType::Ack,
            seq: 0,
            len: 0,
            crc: 0,
        };
        let mut buf = [0u8; HEADER_SIZE - 1];
        assert_eq!(h.write_to(&mut buf), None);
    }

    #[test]
    fn header_bad_magic_rejected() {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0] = 0x00;
        buf[1] = 0x00;
        assert_eq!(Header::read_from(&buf), None);
    }

    #[test]
    fn header_bad_version_rejected() {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..2].copy_from_slice(&MAGIC.to_le_bytes());
        buf[2] = 0xFF;
        assert_eq!(Header::read_from(&buf), None);
    }

    #[test]
    fn header_unknown_type_rejected() {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..2].copy_from_slice(&MAGIC.to_le_bytes());
        buf[2] = VERSION;
        buf[3] = 0x77;
        assert_eq!(Header::read_from(&buf), None);
    }

    #[test]
    fn packet_roundtrip_empty_payload() {
        let p = Packet::new(PacketType::Keepalive, 42, &[]);
        assert_eq!(p.header.len, 0);
        assert_eq!(p.header.crc, crc32fast::hash(&[]));
        let mut buf = [0u8; HEADER_SIZE];
        p.write_to(&mut buf).expect("empty frame write");
        let p2 = Packet::read_from(&buf).expect("empty frame read");
        assert_eq!(p2.header, p.header);
        assert!(p2.payload.is_empty());
    }

    #[test]
    fn packet_roundtrip_with_payload() {
        let payload = [0xAAu8; 256];
        let p = Packet::new(PacketType::Data, 7, &payload);
        assert_eq!(p.header.len as usize, payload.len());
        assert_eq!(p.wire_size(), HEADER_SIZE + 256);
        let mut buf = [0u8; HEADER_SIZE + 256];
        p.write_to(&mut buf).expect("frame write");
        let p2 = Packet::read_from(&buf).expect("frame read");
        assert_eq!(p2.payload, &payload[..]);
        assert_eq!(p2.header.seq, 7);
    }

    #[test]
    fn packet_bad_crc_rejected() {
        let payload = [1u8, 2, 3, 4];
        let p = Packet::new(PacketType::Data, 1, &payload);
        let mut buf = [0u8; HEADER_SIZE + 4];
        p.write_to(&mut buf).expect("write");
        buf[HEADER_SIZE] ^= 0xFF;
        assert_eq!(Packet::read_from(&buf), None);
    }

    #[test]
    fn packet_len_mismatch_rejected() {
        let payload = [0u8; 10];
        let p = Packet::new(PacketType::Data, 0, &payload);
        let mut buf = [0u8; HEADER_SIZE + 10];
        p.write_to(&mut buf).expect("write");
        let short = &buf[..HEADER_SIZE + 5];
        assert_eq!(Packet::read_from(short), None);
    }

    #[test]
    fn packet_write_too_small() {
        let payload = [0u8; 100];
        let p = Packet::new(PacketType::Data, 0, &payload);
        let mut buf = [0u8; HEADER_SIZE + 50];
        assert_eq!(p.write_to(&mut buf), None);
    }

    #[test]
    fn packet_with_explicit_crc() {
        let payload = [9u8; 8];
        let p = Packet::with_crc(PacketType::Fin, 99, &payload, 0xCAFE_BABE);
        assert_eq!(p.header.crc, 0xCAFE_BABE);
        assert_eq!(p.header.len as usize, 8);
    }

    #[test]
    fn next_seq_wraps() {
        assert_eq!(next_seq(0), 1);
        assert_eq!(next_seq(1), 2);
        assert_eq!(next_seq(u32::MAX - 1), u32::MAX);
        assert_eq!(next_seq(u32::MAX), 0);
    }

    #[test]
    fn header_read_too_small() {
        let buf = [0u8; HEADER_SIZE - 1];
        assert_eq!(Header::read_from(&buf), None);
    }

    #[test]
    fn packet_read_too_small() {
        let buf = [0u8; 5];
        assert_eq!(Packet::read_from(&buf), None);
    }
}
