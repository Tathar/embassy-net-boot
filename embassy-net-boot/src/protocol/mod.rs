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
//!    (stop-and-wait pacing). If that `Ok` is lost, the PC retransmits the
//!    chunk and the board **re-emits the same `Ok`** (duplicate of an
//!    already-written chunk), so the transfer recovers without timeout.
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
//! ## Chunk size fallback probe (`Probe`)
//!
//! When the PC switches to a smaller chunk size (link-quality fallback), an
//! emission sent *before* the switch but delayed by the network (UDP
//! reordering) can reach the board after its NACK. Without a guard, the
//! board would accept it at the obsolete size while the PC has shrunk the
//! chunk, desynchronizing the PC/board offsets (the PC sums the shrunk size
//! on a later resync). The `Probe` packet closes this hazard:
//!
//! 1. PC → board: `Probe` (seq = the in-flight chunk, payload = the exact
//!    size in bytes of the next emission for this seq, `u32` LE, 4 bytes).
//! 2. Board records the announcement `(seq, size)` and answers with a NACK
//!    carrying its expected seq (same discriminant as any NACK:
//!    `payload == header.seq`). A probe for a seq below the expected one is
//!    a duplicate: the board re-emits the `Ok` of the last accepted chunk
//!    (the probed chunk was already accepted at its frozen size).
//! 3. While the announcement is pending, any `Data` packet for that seq
//!    whose payload length differs from the announced size is rejected with
//!    a NACK (`Error::SizeMismatch`, reason not carried by the NACK form):
//!    a delayed pre-probe emission can no longer be accepted at an obsolete
//!    size. The announcement is consumed by the acceptance of the chunk (or
//!    cleared by a session reset or a flash-write rollback).
//!
//! A PC that receives no exploitable answer keeps the frozen size for the
//! in-flight chunk (safe default): if the probe reached the board but its
//! answer was lost, the board rejects the frozen-size retransmissions and
//! the transfer ends in a safe `Timeout` rather than a desynchronization.
//!
//! ## Restart flow (`RestartRequest`)
//!
//! 1. PC → board: `RestartRequest` (payload = device identifier with the
//!    `device-id` feature, empty otherwise).
//! 2. With the `secure` feature and a client not yet authenticated, board →
//!    PC: `SessionChallenge` (payload = 32-byte challenge). The challenge is
//!    `SHA-512(seed_de_boot || now_ms)[..32]`, where `seed_de_boot` is drawn
//!    once at boot from the hardware TRNG (mandatory `NetBootServer::new`
//!    parameter) and `now_ms` is the embassy-time monotonic clock
//!    (`Instant::now()`, fed by the `run()` loop) — not an operation counter
//!    (RAM only, no flash write). If the client is already authenticated
//!    (session-level), the board skips to step 4. Without `secure`, the
//!    board also skips to step 4 (trusted network).
//! 3. PC → board: `SessionSignature` (payload = 64-byte Ed25519 signature).
//!    The signed message is the SHA-512 digest of
//!    `challenge || command_type` (see
//!    [`encode_session_signature_message`]; `command_type` is the
//!    `RestartRequest` packet byte `0x50`), verified with the public key
//!    compiled into the firmware. The device identifier is not bound into
//!    the signature: with the `device-id` feature it is enforced by the
//!    payload check of step 1, before the challenge is emitted. The challenge is single-use
//!    ([`SESSION_CHALLENGE_TIMEOUT_MS`] deadline) and consumed by any
//!    signature attempt.
//! 4. Board → PC: `Ok` (same seq as the signature/request) if the signature
//!    is valid — or directly in non-secure mode or for an authenticated
//!    client —, otherwise `Error` (error-code form, e.g.
//!    `Error::BadSignature`). On failure: no restart, the attempt is logged.
//! 5. PC → board: `Ack` carrying the `Ok` seq. This step only guarantees
//!    that the acknowledgement was drained by the network stack before the
//!    reset. If the `Ack` does not arrive within
//!    [`RESTART_ACK_TIMEOUT_MS`], the board restarts anyway: authentication
//!    already succeeded.
//! 6. Board restarts (watchdog or system reset, performed by the caller
//!    after `RunExit::RestartRequested`).
//!
//! ## Device identifier (`device-id` feature)
//!
//! When the firmware is compiled with the `device-id` feature, a device
//! identifier (mandatory `NetBootServer::new` parameter, at most
//! [`MAX_DEVICE_ID_LEN`] bytes) is verified in **every session-opening
//! request**:
//!
//! - `SessionLogs` and `RestartRequest` carry the identifier as their whole
//!   payload;
//! - `SessionOta` carries `[candidate (8 bytes, optional)] || device_id` —
//!   the firmware knows its own identifier length, so the split is
//!   unambiguous.
//!
//! A request whose identifier is absent or different is refused with
//! `Error::BadState` (error-code form) before any state change. Intra-session
//! frames (`Data`, `Fin`, `Keepalive`, `Validate`) are not checked: they
//! inherit the session opened by an identifier-verified request. Without the
//! feature, request payloads are interpreted as before (identifier ignored).
//!
//! ## NACK vs error code discriminant
//!
//! An `Error` packet carries a `u32` LE payload with two possible meanings,
//! distinguished **structurally** so the two formats can never collide:
//!
//! - **NACK** (retransmission request): `header.seq` **and** payload both
//!   carry the expected sequence number. Emitted when a `Data`/`Fin` packet
//!   is rejected (out of order, empty payload, buffer full, or duplicate of
//!   a chunk still awaiting flash write). A duplicate of an **already
//!   written** chunk is not NACKed: the board re-emits the `Ok` of the last
//!   accepted chunk, so a sender whose `Ok` was lost can advance instead of
//!   retrying until timeout.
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

/// Maximum length of the device identifier carried in session-opening
/// request payloads (`device-id` feature). The identifier length is enforced
/// statically at compile time by `NetBootServer::new` (const generic array
/// parameter, 1..=MAX_DEVICE_ID_LEN).
pub const MAX_DEVICE_ID_LEN: usize = 16;

/// Maximum wait for the PC acknowledgement of the restart `Ok`, in
/// milliseconds. Past this delay without an `Ack`, the board restarts
/// anyway: the authentication already succeeded and the wait only serves to
/// drain the acknowledgement from the network stack.
pub const RESTART_ACK_TIMEOUT_MS: u32 = 2_000;

/// Size of a session challenge in bytes (payload of `SessionChallenge`).
pub const SESSION_CHALLENGE_SIZE: usize = 32;

/// Size of a session Ed25519 signature in bytes (payload of
/// `SessionSignature`).
pub const SESSION_SIGNATURE_SIZE: usize = 64;

/// Command type byte included in the signed session-logs message (the
/// `SessionLogs` packet type): prevents reuse of a signature from another
/// command.
pub const SESSION_LOGS_COMMAND_TYPE: u8 = 0x01;

/// Command type byte included in the signed session-OTA message (the
/// `SessionOta` packet type): prevents reuse of a signature from another
/// command.
pub const SESSION_OTA_COMMAND_TYPE: u8 = 0x02;

/// Maximum size of a session signed message: `challenge || command_type`.
/// The device identifier is NOT bound into the signature: a firmware
/// compiled without the `device-id` feature cannot know the identifier
/// length and could not verify a signature binding it. The identifier
/// remains enforced, when the feature is enabled, by the payload check of
/// every session-opening request (before any challenge is emitted).
pub const SESSION_MESSAGE_MAX: usize = SESSION_CHALLENGE_SIZE + 1;

/// Validity window of a session challenge, in milliseconds. A signature
/// received after this delay is rejected (single-use, short-lived challenge).
pub const SESSION_CHALLENGE_TIMEOUT_MS: u32 = 5_000;

/// Minimum interval between two session challenge emissions, in
/// milliseconds (rate limiting against spam).
pub const SESSION_CHALLENGE_MIN_INTERVAL_MS: u32 = 1_000;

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

/// Encode the message signed by the PC in the session challenge-response
/// (`SessionSignature` packet): `challenge || command_type`.
///
/// Binding the command type ([`SESSION_LOGS_COMMAND_TYPE`] or
/// [`SESSION_OTA_COMMAND_TYPE`]) to the challenge prevents replaying a
/// signature captured for another command. The device identifier is
/// deliberately NOT part of the signed message: a firmware without the
/// `device-id` feature ignores the identifier carried in request payloads
/// and cannot know its length, so binding it would make any client
/// presenting an identifier fail verification (`BadSignature`). When the
/// feature is enabled, the identifier is enforced by the payload check
/// performed before the challenge is emitted. The Ed25519 signature itself
/// covers the SHA-512 digest of this message (same convention as the OTA
/// `Fin` signature).
///
/// # Parameters
/// - `out`: destination buffer ([`SESSION_MESSAGE_MAX`] bytes suffice).
/// - `challenge`: 32-byte challenge received in `SessionChallenge`.
/// - `command_type`: session command type byte ([`SESSION_LOGS_COMMAND_TYPE`]
///   or [`SESSION_OTA_COMMAND_TYPE`]).
///
/// # Return
/// The encoded message slice, or `None` if `out` is too small.
pub fn encode_session_signature_message<'a>(
    out: &'a mut [u8],
    challenge: &[u8; SESSION_CHALLENGE_SIZE],
    command_type: u8,
) -> Option<&'a [u8]> {
    let total = SESSION_CHALLENGE_SIZE + 1;
    let b = out.get_mut(..total)?;
    // Fixed layout: challenge, then the command type byte — identical on
    // the firmware and PC sides.
    if let Some(dst) = b.get_mut(..SESSION_CHALLENGE_SIZE) {
        dst.copy_from_slice(challenge);
    }
    if let Some(dst) = b.get_mut(SESSION_CHALLENGE_SIZE..SESSION_CHALLENGE_SIZE + 1) {
        dst[0] = command_type;
    }
    out.get(..total)
}

/// Types of packets exchanged on the UDP stream.
///
/// Each variant corresponds to a role in the protocol (session opening,
/// acknowledgement, error, OTA data, log, end of transfer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// Log session opening request (PC → crate). With the `device-id`
    /// feature, the payload carries the device identifier.
    SessionLogs = 0x01,
    /// OTA session opening request (PC → crate). For a flash, the payload is
    /// [`encode_candidate`]; empty for a probe or `Validate`. With the
    /// `device-id` feature, the device identifier trails the payload
    /// (`[candidate] || device_id`).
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
    /// Fallback probe (PC → board): the payload is the announced chunk size
    /// for the probed `seq` (`u32` LE, exactly 4 bytes). The board records
    /// the announcement and answers with a NACK carrying its expected seq;
    /// until that seq is accepted, any `Data` packet whose payload length
    /// differs from the announced size is rejected (`Error::SizeMismatch`),
    /// which prevents a delayed pre-probe emission (UDP reordering) from
    /// being accepted at an obsolete size while the PC has shrunk the chunk
    /// (see the module doc "Chunk size fallback probe").
    Probe = 0x23,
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
    /// Restart request (PC → board). With `secure`, the board responds
    /// `SessionChallenge` if the client is not yet authenticated; without
    /// `secure`, it authorizes the restart directly with `Ok` (trusted
    /// network). With the `device-id` feature, the payload carries the
    /// device identifier.
    RestartRequest = 0x50,
    /// Session challenge (board → PC, `secure` mode only): payload = 32-byte
    /// challenge (`SHA-512(seed_de_boot || now_ms)[..32]`). Emitted in
    /// response to a `SessionLogs` or `SessionOta` request when the `secure`
    /// feature is active, before the session is opened.
    SessionChallenge = 0x53,
    /// Session challenge signature (PC → board, `secure` mode only): payload
    /// = 64-byte Ed25519 signature of the SHA-512 digest of
    /// `challenge || session_command_type` (see
    /// [`encode_session_signature_message`]); the device identifier is not
    /// bound into the signature. The board responds `Ack` (session
    /// opened) if valid, `Error` otherwise.
    SessionSignature = 0x54,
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
            0x23 => Some(Self::Probe),
            0x30 => Some(Self::Log),
            0x40 => Some(Self::Keepalive),
            0x41 => Some(Self::Validate),
            0x50 => Some(Self::RestartRequest),
            0x53 => Some(Self::SessionChallenge),
            0x54 => Some(Self::SessionSignature),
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
    ///
    /// # Errors
    /// Returns `None` if the payload exceeds [`MAX_PAYLOAD`] bytes: the
    /// frame would not fit the protocol maximum, and silently truncating it
    /// would lose data while the sequence number advances.
    pub fn new(ptype: PacketType, seq: u32, payload: &'a [u8]) -> Option<Self> {
        // Refuse (never truncate) payloads beyond the protocol maximum: a
        // truncated frame would lose data silently.
        if payload.len() > MAX_PAYLOAD {
            return None;
        }
        let crc = crc32fast::hash(payload);
        Some(Self {
            header: Header {
                magic: MAGIC,
                version: VERSION,
                ptype,
                seq,
                len: payload.len() as u16,
                crc,
            },
            payload,
        })
    }

    /// Build a frame preserving an explicit CRC (useful for propagating a
    /// global CRC in a FIN packet, for example).
    ///
    /// # Errors
    /// Returns `None` if the payload exceeds [`MAX_PAYLOAD`] bytes (same
    /// reason as [`Packet::new`]).
    pub fn with_crc(ptype: PacketType, seq: u32, payload: &'a [u8], crc: u32) -> Option<Self> {
        // Same refusal rule as `new`: no silent truncation.
        if payload.len() > MAX_PAYLOAD {
            return None;
        }
        Some(Self {
            header: Header {
                magic: MAGIC,
                version: VERSION,
                ptype,
                seq,
                len: payload.len() as u16,
                crc,
            },
            payload,
        })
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

    /// Deserialize a frame from a buffer containing exactly one frame
    /// (header + payload, no trailing byte).
    ///
    /// Verifies the magic, version, consistency of the declared length with
    /// the actual buffer size, and the payload CRC.
    ///
    /// # Errors
    /// - `None` if the buffer is too short, malformed, carries trailing
    ///   bytes after the payload (not covered by the CRC), or if the CRC is
    ///   invalid.
    pub fn read_from(buf: &'a [u8]) -> Option<Self> {
        let header = Header::read_from(buf)?;
        let payload_len = header.len as usize;
        // Reject frames whose payload exceeds the maximum size defined by the
        // protocol (a complete chunk).
        if payload_len > MAX_PAYLOAD {
            return None;
        }
        // The datagram must contain exactly one frame: any trailing byte
        // would escape the CRC coverage and could smuggle unverified data.
        if buf.len() != HEADER_SIZE + payload_len {
            return None;
        }
        let payload = buf.get(HEADER_SIZE..)?;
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
            0x01u8, 0x02, 0x10, 0x11, 0x12, 0x20, 0x21, 0x22, 0x23, 0x30, 0x40, 0x41, 0x50, 0x53,
            0x54,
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
        let p = Packet::new(PacketType::Keepalive, 42, &[]).expect("empty payload");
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
        let p = Packet::new(PacketType::Data, 7, &payload).expect("256-byte payload");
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
        let p = Packet::new(PacketType::Data, 1, &payload).expect("4-byte payload");
        let mut buf = [0u8; HEADER_SIZE + 4];
        p.write_to(&mut buf).expect("write");
        buf[HEADER_SIZE] ^= 0xFF;
        assert_eq!(Packet::read_from(&buf), None);
    }

    #[test]
    fn packet_len_mismatch_rejected() {
        let payload = [0u8; 10];
        let p = Packet::new(PacketType::Data, 0, &payload).expect("10-byte payload");
        let mut buf = [0u8; HEADER_SIZE + 10];
        p.write_to(&mut buf).expect("write");
        let short = &buf[..HEADER_SIZE + 5];
        assert_eq!(Packet::read_from(short), None);
    }

    #[test]
    fn packet_write_too_small() {
        let payload = [0u8; 100];
        let p = Packet::new(PacketType::Data, 0, &payload).expect("100-byte payload");
        let mut buf = [0u8; HEADER_SIZE + 50];
        assert_eq!(p.write_to(&mut buf), None);
    }

    #[test]
    fn packet_with_explicit_crc() {
        let payload = [9u8; 8];
        let p = Packet::with_crc(PacketType::Fin, 99, &payload, 0xCAFE_BABE).expect("8-byte payload");
        assert_eq!(p.header.crc, 0xCAFE_BABE);
        assert_eq!(p.header.len as usize, 8);
    }

    #[test]
    fn packet_new_rejects_oversized_payload() {
        // Boundary: exactly MAX_PAYLOAD is accepted, MAX_PAYLOAD + 1 is
        // refused (no silent truncation).
        let exact = [0u8; MAX_PAYLOAD];
        let p = Packet::new(PacketType::Data, 0, &exact).expect("exact MAX_PAYLOAD");
        assert_eq!(p.header.len as usize, MAX_PAYLOAD);
        assert_eq!(p.payload.len(), MAX_PAYLOAD);
        let oversized = [0u8; MAX_PAYLOAD + 1];
        assert_eq!(Packet::new(PacketType::Data, 0, &oversized), None);
    }

    #[test]
    fn packet_with_crc_rejects_oversized_payload() {
        let exact = [0u8; MAX_PAYLOAD];
        assert!(Packet::with_crc(PacketType::Fin, 0, &exact, 0x1234).is_some());
        let oversized = [0u8; MAX_PAYLOAD + 1];
        assert_eq!(Packet::with_crc(PacketType::Fin, 0, &oversized, 0x1234), None);
    }

    #[test]
    fn packet_read_rejects_trailing_bytes() {
        // A valid frame followed by extra bytes not covered by the CRC must
        // be rejected: the datagram must contain exactly one frame.
        let payload = [1u8, 2, 3, 4];
        let p = Packet::new(PacketType::Data, 1, &payload).expect("4-byte payload");
        let mut buf = [0u8; HEADER_SIZE + 4 + 8];
        p.write_to(&mut buf[..HEADER_SIZE + 4]).expect("write");
        // Trailing garbage after the payload.
        buf[HEADER_SIZE + 4] = 0xFF;
        assert_eq!(Packet::read_from(&buf), None);
        // The exact frame remains accepted.
        assert!(Packet::read_from(&buf[..HEADER_SIZE + 4]).is_some());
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

    #[test]
    fn session_message_encoding_boundaries() {
        let challenge = [0xAAu8; SESSION_CHALLENGE_SIZE];
        // Nominal: logs command.
        let mut buf = [0u8; SESSION_MESSAGE_MAX];
        let msg =
            encode_session_signature_message(&mut buf, &challenge, SESSION_LOGS_COMMAND_TYPE)
                .expect("logs");
        assert_eq!(msg.len(), SESSION_CHALLENGE_SIZE + 1);
        assert_eq!(&msg[..SESSION_CHALLENGE_SIZE], &challenge);
        assert_eq!(msg[SESSION_CHALLENGE_SIZE], SESSION_LOGS_COMMAND_TYPE);
        // OTA command type.
        let msg =
            encode_session_signature_message(&mut buf, &challenge, SESSION_OTA_COMMAND_TYPE)
                .expect("ota");
        assert_eq!(msg[SESSION_CHALLENGE_SIZE], SESSION_OTA_COMMAND_TYPE);
        // The message never carries a device identifier: its size is fixed.
        assert_eq!(msg.len(), SESSION_MESSAGE_MAX);
        // Buffer too small: one byte short of challenge || command_type.
        let mut small = [0u8; SESSION_CHALLENGE_SIZE];
        assert_eq!(
            encode_session_signature_message(&mut small, &challenge, SESSION_LOGS_COMMAND_TYPE),
            None
        );
    }

    #[test]
    fn session_constants_are_consistent() {
        assert_eq!(SESSION_LOGS_COMMAND_TYPE, PacketType::SessionLogs.to_u8());
        assert_eq!(SESSION_OTA_COMMAND_TYPE, PacketType::SessionOta.to_u8());
        assert_eq!(SESSION_MESSAGE_MAX, SESSION_CHALLENGE_SIZE + 1);
    }
}
