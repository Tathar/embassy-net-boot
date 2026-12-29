//! PC-side OTA flash: session handshake, stop-and-wait transfer of chunks
//! (`Data` acknowledged by `Ok`), `Fin` packet (global CRC-32 or Ed25519
//! signature of the SHA-512 digest in `secure` mode), and post-OTA boot
//! validation (`Validate` frame).
//!
//! # Flow (cf. `embassy-net-boot` documentation)
//! 1. `SessionOta` (seq 0, payload = useful length `u32` LE + CRC-32 of the
//!    prefix after truncation of trailing `0xFF` `u32` LE) → a board with
//!    `check` responds `Ack` if the candidate differs from the ACTIVE image,
//!    or `Error(SameFirmware)` and the flash stops before any `Data`. Without
//!    `check`, the payload is ignored. `Error(InvalidActiveRange)` is a
//!    non-fatal warning: the PC waits for the `Ack` and continues; it is
//!    reported in [`FlashReport::warning`], even if it arrives after the
//!    `Ack`.
//! 2. `Data` seq 0, 1, 2… (payload ≤ 1024 B) → each packet is acknowledged
//!    by `Ok` (same seq) emitted after flash write. A rejected packet
//!    produces a NACK: an `Error` packet whose payload **and** `header.seq`
//!    both carry the expected seq (`u32` LE).
//! 3. `Fin` (next seq): payload = global CRC-32 of the firmware (`u32` LE),
//!    or Ed25519 signature of the SHA-512 digest (64 B) with `secure` → `Ok`
//!    if verified, otherwise `Error` (payload = error code `u32` LE,
//!    `header.seq` = 0).
//!
//! # NACK vs error code discriminant
//! An `Error` packet is a NACK iff `payload == header.seq`; an error code
//! carries `header.seq` = 0 and a code ≥ 1 (code 0 is reserved), so the two
//! forms never collide — even when a code numerically equals a seq (e.g.
//! `Flash` = 7 on a `Data` seq 7). A malformed `Error` packet (payload not
//! exactly 4 bytes) is ignored, never interpreted as a NACK.
//! 4. After board reset: `SessionOta` → `Ack`, then `Validate` → `Ack`
//!    (confirms the boot, otherwise rollback at the next reset).
//!
//! # Fallback
//! After `fallback_after` retransmissions without `Ok` on the same packet,
//! the chunk size switches to `fallback_chunk` (512 B) for the rest of the
//! session. The emission size of an in-flight chunk is **frozen** across its
//! retries: it only shrinks if the board confirms (via the `probe_expected`
//! probe) that it still expects the chunk. Otherwise an accepted chunk whose
//! `Ok` was lost would see its recorded size overwritten by the smaller
//! retry, and a late NACK would resync at a wrong offset. The history of
//! accepted sizes therefore stays exact, so fallback and resync remain
//! consistent.
//!
//! The probe is a `Probe` packet carrying the exact size of the next
//! emission (`u32` LE): the board records the announcement and rejects any
//! `Data` packet for that seq at a different size (`SizeMismatch`). A
//! delayed pre-probe emission (UDP reordering) can therefore no longer be
//! accepted at the obsolete size while the PC shrinks the chunk on the
//! `NotAccepted` answer — the offset desynchronization hazard is closed
//! board-side (see the `embassy-net-boot` protocol doc "Chunk size fallback
//! probe"). Against a legacy board that ignores the `Probe` type, the probe
//! stays `Unknown` and the in-flight chunk keeps its frozen size: safe
//! degradation without desynchronization.

use std::fmt;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;

use embassy_net_boot::protocol::encode_candidate;
use embassy_net_boot::protocol::{
    BOOT_PENDING_MARKER, CANDIDATE_PAYLOAD_SIZE, CHUNK_SIZE, MAX_DEVICE_ID_LEN, MAX_RETRIES,
    OtaStatus, Packet, PacketType, RX_BUF, SESSION_CHALLENGE_SIZE, SESSION_LOGS_COMMAND_TYPE,
    SESSION_OTA_COMMAND_TYPE, next_seq,
};

use crate::crc32::{candidate_fingerprint, crc32_ieee};
use crate::error::{ClientError, ClientWarning};
use crate::logs::LogFrame;
use crate::sign::sign_session_challenge;
use crate::transport::{UdpTransport, packet_or_config_error};

/// OTA flash options (and session handshakes).
#[derive(Debug, Clone)]
pub struct FlashOptions {
    /// Nominal chunk size in bytes (1..=1024, default `CHUNK_SIZE` = 1024).
    pub chunk_size: usize,
    /// Fallback size in bytes after `fallback_after` retries (default 512).
    /// Applies to the next chunks; the in-flight chunk keeps its frozen size
    /// unless the board confirms it still expects it (see `probe_expected`).
    pub fallback_chunk: usize,
    /// Number of `Data` retransmissions without `Ok` before switching to
    /// `fallback_chunk` (default 3).
    pub fallback_after: u8,
    /// Delay before retransmitting an unacknowledged packet (default 500 ms).
    pub retransmit: Duration,
    /// Wait window for the final response (`Ok`/`Error`) to the `Fin` packet
    /// (default 30 s): Ed25519 signature verification in `secure` mode can
    /// take several seconds. Each `OtaStatus` packet received during this
    /// window refreshes the deadline.
    pub fin_ack_timeout: Duration,
    /// Maximum number of retransmissions per packet before giving up
    /// (`Error::Timeout` on the PC side; default `MAX_RETRIES` = 10).
    pub max_retries: u8,
    /// Wait timeout for the `Ack` of a handshake (default 1 s).
    pub handshake_timeout: Duration,
    /// Number of handshake attempts before giving up (default 5).
    pub handshake_retries: u8,
    /// `Keepalive` send period during log reading (default 1 s).
    pub keepalive: Duration,
    /// `secure` mode: the `Fin` packet carries an Ed25519 signature (64 B)
    /// instead of the global CRC-32.
    pub secure: bool,
    /// Ed25519 signature of the firmware (required if `secure` = true).
    pub signature: Option<[u8; 64]>,
    /// Ed25519 private key for session-level challenge-response
    /// authentication (`secure` firmware). When the firmware responds to a
    /// session-opening request with a `SessionChallenge` instead of an
    /// `Ack`, this key signs the challenge. `None` is only valid against a
    /// non-secure firmware (which responds `Ack` directly).
    pub signing_key: Option<SigningKey>,
}

impl Default for FlashOptions {
    fn default() -> Self {
        Self {
            chunk_size: CHUNK_SIZE as usize,
            fallback_chunk: 512,
            fallback_after: 3,
            retransmit: Duration::from_millis(500),
            fin_ack_timeout: Duration::from_secs(30),
            max_retries: MAX_RETRIES,
            handshake_timeout: Duration::from_secs(1),
            handshake_retries: 5,
            keepalive: Duration::from_secs(1),
            secure: false,
            signature: None,
            signing_key: None,
        }
    }
}

impl FlashOptions {
    /// Validate option consistency.
    ///
    /// # Errors
    /// - `ClientError::InvalidConfig` if a size is out of bounds.
    /// - `ClientError::SignatureMissing` if `secure` without `signature`.
    pub fn validate(&self) -> Result<(), ClientError> {
        if self.chunk_size == 0 || self.chunk_size > CHUNK_SIZE as usize {
            return Err(ClientError::InvalidConfig(format!(
                "chunk_size must be in 1..={CHUNK_SIZE}, received {}",
                self.chunk_size
            )));
        }
        if self.fallback_chunk == 0 || self.fallback_chunk > self.chunk_size {
            return Err(ClientError::InvalidConfig(format!(
                "fallback_chunk must be in 1..={}, received {}",
                self.chunk_size, self.fallback_chunk
            )));
        }
        if self.fallback_after == 0 {
            return Err(ClientError::InvalidConfig(
                "fallback_after must be >= 1".into(),
            ));
        }
        if self.retransmit.is_zero() {
            return Err(ClientError::InvalidConfig(
                "retransmit must not be zero".into(),
            ));
        }
        if self.fin_ack_timeout.is_zero() {
            return Err(ClientError::InvalidConfig(
                "fin_ack_timeout must not be zero".into(),
            ));
        }
        if self.max_retries == 0 {
            return Err(ClientError::InvalidConfig(
                "max_retries must be >= 1".into(),
            ));
        }
        if self.handshake_timeout.is_zero() || self.handshake_retries == 0 {
            return Err(ClientError::InvalidConfig(
                "handshake_timeout/handshake_retries must be >= 1".into(),
            ));
        }
        if self.secure && self.signature.is_none() {
            return Err(ClientError::SignatureMissing);
        }
        Ok(())
    }
}

/// Report of a successfully completed flash.
#[derive(Debug, Clone)]
pub struct FlashReport {
    /// Number of firmware bytes transferred.
    pub bytes: usize,
    /// Number of `Data` packets sent (chunks).
    pub chunks: u32,
    /// Total number of retransmissions (all packets combined).
    pub retries: u32,
    /// `true` if fallback to `fallback_chunk` was used.
    pub fallback_used: bool,
    /// Global CRC-32 of the firmware (transmitted in `Fin` in non-secure mode).
    pub global_crc: u32,
    /// Seq of the acknowledged `Fin` packet.
    pub fin_seq: u32,
    /// Total transfer duration (including handshake).
    pub elapsed: Duration,
    /// Non-fatal warning received during handshake or transfer.
    pub warning: Option<ClientWarning>,
}

impl fmt::Display for FlashReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "flash OK: {} bytes in {} chunks ({} retries{}, Fin seq={}, in {:.1?})",
            self.bytes,
            self.chunks,
            self.retries,
            if self.fallback_used {
                ", fallback 512 B"
            } else {
                ""
            },
            self.fin_seq,
            self.elapsed
        )
    }
}

/// Result of analyzing the response to an emitted packet.
enum Step {
    /// Packet acknowledged (`Ok` with the correct seq).
    Acked,
    /// Retransmit the same packet (window timeout, or NACK carrying the
    /// same seq).
    Retry,
    /// The board rejected the packet with an **error code** (payload of an
    /// `Error` packet with `header.seq` = 0) — distinct from a NACK. The
    /// caller may retransmit a `Data` (the board rolled back) but must
    /// surface the code if the retries are exhausted, instead of masking
    /// the real error behind a generic timeout.
    RemoteError(u32),
    /// The board expects another number: resume at `expected`.
    Resync(u32),
}

/// Packet whose response is awaited and associated timing window.
#[derive(Clone, Copy)]
enum WaitFor {
    /// `Data` chunk with the nominal retransmission delay.
    Data(u32),
    /// `Fin` packet with the window widened to final verification.
    Fin(u32),
}

/// Serialize `pkt` into `buf` (bound `RX_BUF`) and return the written slice.
fn serialize<'a>(pkt: &Packet<'_>, buf: &'a mut [u8; RX_BUF]) -> Result<&'a [u8], ClientError> {
    let n = pkt.wire_size();
    let slice = buf
        .get_mut(..n)
        .ok_or_else(|| ClientError::InvalidConfig("TX buffer too small".into()))?;
    pkt.write_to(slice)
        .ok_or_else(|| ClientError::InvalidConfig("packet serialization failed".into()))?;
    Ok(&buf[..n])
}

/// Send the `bytes` frame (packet with seq `seq`) and wait for the response
/// during `opts.retransmit`. `Log` packets received in the meantime are
/// passed to `on_log`. Does not handle the retry counter or fallback
/// (caller's responsibility).
///
/// # Parameters
/// - `t`, `bytes`: transport and serialized frame.
/// - `wait`: packet type and seq whose response is awaited.
/// - `opts`: retransmission timing.
/// - `on_log`: callback for received log frames.
/// - `on_status`: callback for received `OtaStatus` packets (each status is
///   acknowledged by an `Ack` with the same seq and refreshes the wait
///   deadline; `Rebooting` counts as success even if the final `Ok` is lost).
/// - `warning`: non-fatal warning received, notably a late code 14.
///
/// # Return
/// `Acked`, `Retry`, `RemoteError` (error code rejected by the board), or
/// `Resync` depending on the response received.
///
/// # Errors
/// Returns a transport error or the remote code if a `Fin` packet is
/// rejected.
fn send_and_wait(
    t: &UdpTransport,
    bytes: &[u8],
    wait: WaitFor,
    opts: &FlashOptions,
    on_log: &mut dyn FnMut(&LogFrame),
    on_status: &mut dyn FnMut(OtaStatus),
    warning: &mut Option<ClientWarning>,
) -> Result<Step, ClientError> {
    let (seq, is_fin) = match wait {
        WaitFor::Data(seq) => (seq, false),
        WaitFor::Fin(seq) => (seq, true),
    };
    t.send_raw(bytes)?;
    // Wait window: widened for the `Fin` packet (CRC or signature
    // verification potentially long on the board side).
    let window = if is_fin {
        opts.fin_ack_timeout
    } else {
        opts.retransmit
    };
    let mut deadline = Instant::now() + window;
    // Last notified status: avoids notifying twice a status duplicated by a
    // board retransmission (lost Ack).
    let mut last_status: Option<OtaStatus> = None;
    // `true` if the `Rebooting` status was received: it is only emitted
    // after `Verified`, so the update is accepted even if the final `Ok` is
    // lost in the reset.
    let mut rebooting_seen = false;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            // Window expired: if the swap was announced, success is
            // acquired despite the absence of the final `Ok`.
            return Ok(if is_fin && rebooting_seen {
                Step::Acked
            } else {
                Step::Retry
            });
        }
        let Some(p) = t.recv_packet(remaining)? else {
            return Ok(if is_fin && rebooting_seen {
                Step::Acked
            } else {
                Step::Retry
            });
        };
        match p.header.ptype {
            PacketType::OtaStatus => {
                // OTA status (end of reception, verification, result, swap):
                // report it (once per status) and acknowledge it so the board
                // knows it was received before continuing (blocking
                // verification, reset).
                if let Some(code) = p.payload.first().and_then(|b| OtaStatus::from_u8(*b)) {
                    if last_status != Some(code) {
                        on_status(code);
                        last_status = Some(code);
                    }
                    let ack = packet_or_config_error(Packet::new(PacketType::Ack, p.header.seq, &[]))?;
                    let mut abuf = [0u8; RX_BUF];
                    if let Ok(bytes) = serialize(&ack, &mut abuf) {
                        let _ = t.send_raw(bytes);
                    }
                    if code == OtaStatus::Rebooting {
                        // Swap announced: the final `Ok` is imminent.
                        // Only allow a short grace period (one retransmission
                        // cycle), then conclude success even if the `Ok` is
                        // lost.
                        rebooting_seen = true;
                        deadline = Instant::now() + opts.retransmit;
                    } else {
                        // Refresh the deadline to tolerate a multi-second
                        // verification on the board side.
                        deadline = Instant::now() + window;
                    }
                }
            }
            PacketType::Ok if p.header.seq == seq => return Ok(Step::Acked),
            PacketType::Error => {
                // Discriminant (see the module doc): a NACK carries
                // payload == header.seq (the expected seq); an error code
                // carries header.seq == 0 and a code >= 1 (code 0 is
                // reserved). The two forms never collide, even when a code
                // numerically equals a seq (e.g. Flash = 7 on a Data seq 7).
                // Strict 4-byte payload: a malformed Error packet is
                // ignored, never interpreted as a NACK.
                let Some(val) = p
                    .payload
                    .get(..4)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(u32::from_le_bytes)
                else {
                    continue;
                };
                if p.header.seq == 0
                    && val == embassy_net_boot::error::Error::InvalidActiveRange.code()
                {
                    // Handshake code 14 (seq 0) is a non-fatal warning, even
                    // if it arrives after the Ack.
                    *warning = Some(ClientWarning::InvalidActiveRange);
                    continue;
                }
                if val == p.header.seq {
                    // NACK: the board expects `val`.
                    if val == seq {
                        if is_fin {
                            return Err(ClientError::Remote(val));
                        }
                        return Ok(Step::Retry); // already on the correct seq
                    }
                    return Ok(Step::Resync(val));
                }
                // Error code (header.seq == 0 on current firmware; a legacy
                // firmware carries the failed packet's seq here, which a
                // code can numerically equal — that old form stays ambiguous
                // until both sides are updated). A `Fin` rejection is
                // definitive; a `Data` rejection is reported to the caller,
                // which may retransmit (the board did rollback_last) but
                // surfaces the code if the retries are exhausted.
                if is_fin {
                    return Err(ClientError::Remote(val));
                }
                return Ok(Step::RemoteError(val));
            }
            PacketType::Log => on_log(&LogFrame::new(p.header.seq, p.payload)),
            // Ack or other unexpected packet: ignore and keep waiting in the
            // current window.
            _ => {}
        }
    }
}

/// Session opening handshake: send `ptype` (seq 0, payload = device_id) and
/// wait for the `Ack` (seq 0) during `timeout`, `retries` times.
///
/// With a `secure` firmware, the board may respond `SessionChallenge`
/// instead of `Ack`: the challenge is then signed with `signing_key` and
/// returned in a `SessionSignature` packet, after which the board responds
/// `Ack`. Without `secure`, the board responds `Ack` directly and
/// `signing_key` is unused.
///
/// # Parameters
/// - `t`: transport connected to the board.
/// - `ptype`: session type to open.
/// - `device_id`: device identifier sent as payload (`device-id` firmware
///   feature; ignored by a firmware without the feature). It is NOT bound
///   into the signed challenge message (see `sign_session_challenge`).
/// - `signing_key`: Ed25519 private key for challenge-response (optional;
///   required only if the firmware demands a challenge).
/// - `timeout`, `retries`: window and number of attempts.
/// - `on_log`: callback for logs received during the wait.
///
/// # Return
/// `Ok(())` after the expected `Ack`.
///
/// # Errors
/// Returns `ClientError::Timeout` if no valid response arrives,
/// `ClientError::SignatureMissing` if the firmware demands a challenge but
/// no key was provided, or a transport/remote refusal error.
pub(crate) fn handshake(
    t: &UdpTransport,
    ptype: PacketType,
    device_id: &[u8],
    signing_key: Option<&SigningKey>,
    timeout: Duration,
    retries: u8,
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<(), ClientError> {
    // Session-opening requests carry the device identifier as their payload
    // (`device-id` firmware feature); empty when not configured.
    handshake_payload(
        t,
        ptype,
        device_id,
        signing_key,
        timeout,
        retries,
        on_log,
        &mut None,
    )
}

/// Send a handshake with payload and handle application-level refusals and
/// secure challenge-response.
///
/// # Parameters
/// - `t`: transport connected to the board.
/// - `ptype`: session request type.
/// - `payload`: request payload, empty for probes and `Validate`.
/// - `signing_key`: Ed25519 private key for challenge-response (optional).
/// - `timeout`, `retries`: window and number of attempts.
/// - `on_log`: callback for logs received during the wait.
/// - `warning`: receives `InvalidActiveRange` without interrupting the Ack
///   wait.
///
/// # Return
/// `Ok(())` after the `Ack` carrying the request seq.
///
/// # Errors
/// - `ClientError::SameFirmware` if the board refuses an identical candidate.
/// - `ClientError::SignatureMissing` if the board demands a challenge but
///   no signing key was provided.
/// - `ClientError::Remote` for any other fatal error code.
/// - `ClientError::Timeout` if all attempts expire.
fn handshake_payload(
    t: &UdpTransport,
    ptype: PacketType,
    payload: &[u8],
    signing_key: Option<&SigningKey>,
    timeout: Duration,
    retries: u8,
    on_log: &mut dyn FnMut(&LogFrame),
    warning: &mut Option<ClientWarning>,
) -> Result<(), ClientError> {
    // Command type bound in the signed challenge message: identifies the
    // request that triggered the challenge (prevents cross-command replay).
    let command_type: u8 = match ptype {
        PacketType::SessionLogs => SESSION_LOGS_COMMAND_TYPE,
        PacketType::SessionOta => SESSION_OTA_COMMAND_TYPE,
        other => other.to_u8(),
    };
    let req = packet_or_config_error(Packet::new(ptype, 0, payload))?;
    let mut tx = [0u8; RX_BUF];
    let req_bytes = serialize(&req, &mut tx)?;
    let req_seq = req.header.seq;
    for _ in 0..retries.max(1) {
        t.send_raw(req_bytes)?;
        let deadline = Instant::now() + timeout;
        // Expected Ack seq: the request seq initially; after sending a
        // SessionSignature, the firmware responds with the signature's seq.
        let mut expected_ack_seq = req_seq;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Some(p) = t.recv_packet(remaining)? else {
                break;
            };
            match p.header.ptype {
                PacketType::Ack if p.header.seq == expected_ack_seq => return Ok(()),
                PacketType::SessionChallenge if p.header.seq == req_seq => {
                    // Secure firmware: sign the challenge and send it back.
                    let Some(challenge) = p
                        .payload
                        .get(..SESSION_CHALLENGE_SIZE)
                        .and_then(|c| <[u8; SESSION_CHALLENGE_SIZE]>::try_from(c).ok())
                    else {
                        // Malformed challenge: ignore and keep waiting.
                        continue;
                    };
                    let Some(sk) = signing_key else {
                        return Err(ClientError::SignatureMissing);
                    };
                    // The signed message binds the challenge and the command
                    // type only (see sign_session_challenge): the device
                    // identifier carried in the payload is not signed, so a
                    // firmware without the `device-id` feature accepts any
                    // presented identifier.
                    let sig = sign_session_challenge(sk, &challenge, command_type);
                    let sig_seq = req_seq + 1;
                    let sig_pkt = packet_or_config_error(Packet::new(
                        PacketType::SessionSignature,
                        sig_seq,
                        &sig,
                    ))?;
                    let mut sig_tx = [0u8; RX_BUF];
                    let sig_bytes = serialize(&sig_pkt, &mut sig_tx)?;
                    t.send_raw(sig_bytes)?;
                    // The firmware responds to the SessionSignature with an
                    // Ack carrying the signature's seq.
                    expected_ack_seq = sig_seq;
                }
                PacketType::Error if p.header.seq == req_seq => {
                    // Handshake errors are definitive, except code 14 which
                    // announces an invalid range and precedes the fail-open Ack.
                    // Strict 4-byte payload: a malformed Error packet is
                    // ignored rather than reported as code 0.
                    let Some(code) = p
                        .payload
                        .get(..4)
                        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                        .map(u32::from_le_bytes)
                    else {
                        continue;
                    };
                    if code == embassy_net_boot::error::Error::SameFirmware.code() {
                        return Err(ClientError::SameFirmware);
                    }
                    if code == embassy_net_boot::error::Error::InvalidActiveRange.code() {
                        // The board will then send the Ack: the invalid range
                        // must not interrupt the fail-open flash.
                        *warning = Some(ClientWarning::InvalidActiveRange);
                        continue;
                    }
                    return Err(ClientError::Remote(code));
                }
                PacketType::Log => on_log(&LogFrame::new(p.header.seq, p.payload)),
                _ => {}
            }
        }
    }
    Err(ClientError::Timeout)
}

/// Open an OTA session after presenting the useful length and CRC of the
/// candidate after truncation of trailing `0xFF`.
///
/// # Parameters
/// - `t`: transport connected to the board.
/// - `firmware_len`: useful length of the candidate after truncation.
/// - `firmware_crc`: CRC-32 of the useful prefix of the candidate.
/// - `opts`: handshake timings and number of attempts.
/// - `on_log`: callback for logs received during the wait.
/// - `warning`: receives the invalid ACTIVE range warning, if any.
///
/// # Return
/// `Ok(())` if the board accepts the candidate, with no `Data` at this stage.
///
/// # Errors
/// Returns `ClientError::SameFirmware` before any `Data` if the active image
/// matches, or the errors of [`handshake_payload`].
fn handshake_ota(
    t: &UdpTransport,
    firmware_len: u32,
    firmware_crc: u32,
    device_id: &[u8],
    opts: &FlashOptions,
    on_log: &mut dyn FnMut(&LogFrame),
    warning: &mut Option<ClientWarning>,
) -> Result<(), ClientError> {
    if device_id.len() > MAX_DEVICE_ID_LEN {
        return Err(ClientError::InvalidConfig(format!(
            "device id too long: {} bytes (max {MAX_DEVICE_ID_LEN})",
            device_id.len()
        )));
    }
    // Payload layout (`device-id` firmware feature): the candidate
    // fingerprint followed by the device identifier. The firmware knows its
    // own identifier length, so the split is unambiguous.
    let candidate = encode_candidate(firmware_len, firmware_crc);
    let mut payload_buf = [0u8; CANDIDATE_PAYLOAD_SIZE + MAX_DEVICE_ID_LEN];
    let payload_len = CANDIDATE_PAYLOAD_SIZE + device_id.len();
    if let Some(dst) = payload_buf.get_mut(..CANDIDATE_PAYLOAD_SIZE) {
        dst.copy_from_slice(&candidate);
    }
    if let Some(dst) = payload_buf.get_mut(CANDIDATE_PAYLOAD_SIZE..payload_len) {
        dst.copy_from_slice(device_id);
    }
    let payload = &payload_buf[..payload_len];
    handshake_payload(
        t,
        PacketType::SessionOta,
        payload,
        opts.signing_key.as_ref(),
        opts.handshake_timeout,
        opts.handshake_retries,
        on_log,
        warning,
    )
}

/// Recalculate `seq`/`offset` after a resync to `expected`, from the history
/// of accepted chunk sizes (`sizes`).
///
/// `sizes` must hold the exact accepted size of each seq: the emission size
/// of a seq is frozen across its retries (see [`probe_expected`]), so
/// whichever emission the board accepted, the recorded size is the right one.
fn resync_to(sizes: &mut Vec<usize>, expected: u32) -> Result<(u32, usize), ClientError> {
    let e = expected as usize;
    if e > sizes.len() {
        return Err(ClientError::UnexpectedPacket {
            expected: "expected seq <= number of chunks sent",
            received: format!("{expected}"),
        });
    }
    sizes.truncate(e);
    let offset = sizes.iter().sum();
    Ok((expected, offset))
}

/// Number of probe attempts before concluding the board is unreachable
/// ([`Probe::Unknown`]).
const PROBE_RETRIES: u8 = 2;

/// Result of [`probe_expected`].
enum Probe {
    /// The board still expects the in-flight seq: none of its emissions was
    /// accepted, its size can be changed safely.
    NotAccepted,
    /// The board expects another seq (value carried by the NACK).
    Expects(u32),
    /// A delayed `Ok` of the in-flight seq arrived: the chunk was accepted at
    /// its frozen size.
    Accepted,
    /// No exploitable response: the probe or its response was lost.
    Unknown,
}

/// Ask the board which seq it expects, and announce the chunk size the PC
/// will use for that seq if the board still expects it (fallback shrink).
///
/// Sends a `Probe` packet whose payload is the announced size (`u32` LE,
/// 4 bytes): the board records the announcement and answers with a NACK
/// whose payload is its expected seq. The announcement makes the board
/// reject any `Data` packet for that seq whose size differs from the
/// announced one (`SizeMismatch`), so a delayed pre-probe emission (UDP
/// reordering) can no longer be accepted at the obsolete size while the PC
/// shrinks the chunk on the `NotAccepted` answer — the historical
/// desynchronization hazard is closed board-side. Used before shrinking an
/// in-flight chunk (fallback) to distinguish "chunk never received" from
/// "chunk accepted but `Ok` lost": in the second case the recorded size
/// must stay the accepted one, otherwise a late NACK would resync at a
/// wrong offset.
///
/// # Parameters
/// - `t`: transport connected to the board.
/// - `seq`: in-flight seq being retried.
/// - `announced`: exact size in bytes of the next emission for `seq` (the
///   shrunk chunk, possibly shorter for the last firmware chunk); the board
///   enforces it while the announcement is pending.
/// - `opts`: retransmission timing (window of each probe attempt).
/// - `on_log`: callback for received log frames.
///
/// # Return
/// `NotAccepted`, `Expects`, `Accepted` (delayed `Ok`) or `Unknown` if no
/// exploitable response arrives within [`PROBE_RETRIES`] windows.
///
/// # Residual cases
/// - Against a legacy board (unknown `Probe` type, silently ignored): the
///   probe stays `Unknown` and the caller keeps the frozen size — safe
///   degradation, the in-flight chunk is simply not shrunk.
/// - Probe received but answer lost: the board enforces the announced size
///   and rejects frozen-size retransmissions (NACK loop); the caller
///   re-probes once to recover, and ends in a safe `Timeout` if the link
///   stays mute — never in a desynchronization.
///
/// # Errors
/// Returns a transport error or a serialization failure.
fn probe_expected(
    t: &UdpTransport,
    seq: u32,
    announced: usize,
    opts: &FlashOptions,
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<Probe, ClientError> {
    // The announced size travels in the probe payload (u32 LE, 4 bytes):
    // the board enforces it until the chunk is accepted.
    let announced_bytes = (announced as u32).to_le_bytes();
    let probe = packet_or_config_error(Packet::new(PacketType::Probe, seq, &announced_bytes))?;
    let mut tx = [0u8; RX_BUF];
    let bytes = serialize(&probe, &mut tx)?;
    for _ in 0..PROBE_RETRIES {
        t.send_raw(bytes)?;
        let deadline = Instant::now() + opts.retransmit;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Some(p) = t.recv_packet(remaining)? else {
                break;
            };
            match p.header.ptype {
                PacketType::Error => {
                    // NACK discriminant: payload == header.seq (both carry
                    // the expected seq). An error code (header.seq = 0,
                    // code >= 1) never satisfies it and carries no
                    // exploitable information here: keep waiting. Strict
                    // 4-byte payload: a malformed Error packet is ignored,
                    // never read as a NACK.
                    let Some(val) = p
                        .payload
                        .get(..4)
                        .and_then(|b| <[u8; 4]>::try_from(b).ok())
                        .map(u32::from_le_bytes)
                    else {
                        continue;
                    };
                    if val == p.header.seq {
                        return Ok(if val == seq {
                            Probe::NotAccepted
                        } else {
                            Probe::Expects(val)
                        });
                    }
                }
                // Delayed Ok of the in-flight chunk: accepted at the frozen
                // size (all its emissions share the same size).
                PacketType::Ok if p.header.seq == seq => return Ok(Probe::Accepted),
                PacketType::Log => on_log(&LogFrame::new(p.header.seq, p.payload)),
                _ => {}
            }
        }
    }
    Ok(Probe::Unknown)
}

/// Flash firmware `fw` to the board via `t`: open the OTA session, send all
/// chunks then the `Fin`, and wait for the final `Ok`.
///
/// # Parameters
/// - `t`: transport connected to the board.
/// - `fw`: complete firmware content (non-empty).
/// - `opts`: transfer options (validated here).
/// - `device_id`: device identifier appended to the session-opening request
///   payload (`device-id` firmware feature); empty when not configured.
/// - `on_log`: callback called for each `Log` packet received during the flash.
///
/// # Errors
/// - `ClientError::EmptyFirmware` if `fw` is empty.
/// - `ClientError::SameFirmware` if the board detects the active image,
///   before `Data`.
/// - `ClientError::InvalidConfig` / `SignatureMissing` if `opts` is invalid,
///   or if `device_id` exceeds `MAX_DEVICE_ID_LEN` bytes.
/// - `ClientError::Timeout` if handshake or `Data` retransmissions fail.
/// - `ClientError::FinTimeout` if no final ACK is received for `Fin`.
/// - `ClientError::Remote(code)` if the board rejects the `Fin`
///   (CRC/signature) or refuses the device identifier (`BadState`).
pub fn flash_firmware_transport(
    t: &UdpTransport,
    fw: &[u8],
    opts: &FlashOptions,
    device_id: &[u8],
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<FlashReport, ClientError> {
    flash_firmware_transport_with_progress(
        t,
        fw,
        opts,
        device_id,
        on_log,
        &mut |_, _| {},
        &mut |_| {},
    )
}

/// Flash firmware while reporting acknowledged byte progress.
///
/// # Parameters
/// - `t`: transport connected to the board.
/// - `fw`: complete firmware content (non-empty).
/// - `opts`: transfer options (validated here).
/// - `device_id`: device identifier appended to the session-opening request
///   payload (`device-id` firmware feature); empty when not configured.
/// - `on_log`: callback called for each `Log` packet received during the flash.
/// - `on_progress`: callback called with acknowledged bytes and total size.
/// - `on_status`: callback called for each `OtaStatus` packet received during
///   `Fin` processing (end of reception, verification, result, imminent swap).
///
/// # Errors
/// - `ClientError::EmptyFirmware` if `fw` is empty.
/// - `ClientError::SameFirmware` if the board detects the active image,
///   before `Data`.
/// - `ClientError::InvalidConfig` / `SignatureMissing` if `opts` is invalid.
/// - `ClientError::Timeout` if handshake or `Data` retransmissions fail.
/// - `ClientError::FinTimeout` if no final ACK is received for `Fin`.
/// - `ClientError::Remote(code)` if the board rejects the `Fin`
///   (CRC/signature).
pub fn flash_firmware_transport_with_progress(
    t: &UdpTransport,
    fw: &[u8],
    opts: &FlashOptions,
    device_id: &[u8],
    on_log: &mut dyn FnMut(&LogFrame),
    on_progress: &mut dyn FnMut(usize, usize),
    on_status: &mut dyn FnMut(OtaStatus),
) -> Result<FlashReport, ClientError> {
    opts.validate()?;
    if fw.is_empty() {
        return Err(ClientError::EmptyFirmware);
    }
    on_progress(0, fw.len());
    let global_crc = crc32_ieee(fw);
    let (candidate_len, candidate_crc) = candidate_fingerprint(fw).ok_or_else(|| {
        ClientError::InvalidConfig(
            "firmware without useful content or too large for u32 handshake".into(),
        )
    })?;
    // The truncated candidate is validated by the board before the Data loop;
    // the raw global_crc remains unchanged for the Fin packet and the report.
    let mut warning = None;
    handshake_ota(
        t,
        candidate_len,
        candidate_crc,
        device_id,
        opts,
        on_log,
        &mut warning,
    )?;
    let start = Instant::now();
    let mut chunk_size = opts.chunk_size;
    let mut seq: u32 = 0;
    let mut offset: usize = 0;
    let mut sizes: Vec<usize> = Vec::new(); // exact accepted size per seq (frozen across retries)
    let mut retries: u32 = 0;
    let mut fallback_used = false;
    let mut tx = [0u8; RX_BUF];

    // Main loop: `continue 'flash` after a resync resumes `Data` from the
    // expected seq, then re-sends the `Fin`.
    'flash: loop {
        while offset < fw.len() {
            // Emission size of this seq, frozen across its retries: if it
            // changed mid-seq (fallback), the PC could no longer know which
            // emission the board accepted (lost Ok + late NACK) and a resync
            // would compute a wrong offset. It only shrinks if the board
            // confirms it still expects this seq (probe in the Retry arm).
            let mut seq_size = chunk_size;
            // u16: `max_retries` can be 255, a u8 counter would overflow
            // (panic in debug, wrap to 0 and infinite retry loop in release).
            let mut step_retries: u16 = 0;
            // Last error code reported by the board for this seq: surfaced
            // if the retries are exhausted, so the real error is not masked
            // behind a generic timeout.
            let mut last_remote: Option<u32> = None;
            'retry: loop {
                let end = (offset + seq_size).min(fw.len());
                let chunk_len = end - offset;
                // Record the emitted size for this seq: identical across
                // retries (frozen `seq_size`), unless the board confirmed
                // non-acceptance and the chunk was shrunk (probe below).
                let s = seq as usize;
                if sizes.len() == s {
                    sizes.push(chunk_len);
                } else if let Some(slot) = sizes.get_mut(s) {
                    *slot = chunk_len;
                }
                let pkt = packet_or_config_error(Packet::new(PacketType::Data, seq, &fw[offset..end]))?;
                let bytes = serialize(&pkt, &mut tx)?;
                match send_and_wait(
                    t,
                    bytes,
                    WaitFor::Data(seq),
                    opts,
                    on_log,
                    on_status,
                    &mut warning,
                )? {
                    Step::Acked => {
                        seq = next_seq(seq);
                        offset = end;
                        on_progress(offset, fw.len());
                        break;
                    }
                    Step::Retry => {
                        step_retries += 1;
                        retries += 1;
                        if step_retries > u16::from(opts.max_retries) {
                            // Retries exhausted: surface the last error code
                            // reported by the board if any, rather than
                            // masking the real error behind a timeout.
                            return Err(match last_remote {
                                Some(code) => ClientError::Remote(code),
                                None => ClientError::Timeout,
                            });
                        }
                        if step_retries >= u16::from(opts.fallback_after)
                            && chunk_size > opts.fallback_chunk
                        {
                            // Fallback decided: the next chunks will use
                            // `fallback_chunk`. For the in-flight chunk, ask
                            // the board its expected seq before shrinking it:
                            // an earlier emission may have been accepted (Ok
                            // lost), and overwriting `sizes[seq]` with the
                            // smaller retry would corrupt the offset of a
                            // late resync. The probe announces the exact size
                            // of the next emission: the board then rejects
                            // any delayed pre-probe emission at the obsolete
                            // size (SizeMismatch), so shrinking on
                            // `NotAccepted` can no longer desynchronize the
                            // PC/board offsets (UDP reordering hazard closed).
                            chunk_size = opts.fallback_chunk;
                            fallback_used = true;
                            // Exact size of the next emission for this seq:
                            // the last firmware chunk can be shorter than
                            // `fallback_chunk`.
                            let announced =
                                (offset + opts.fallback_chunk).min(fw.len()) - offset;
                            // Up to two probes: the second recovers the case
                            // where the first reached the board (announcement
                            // recorded) but its answer was lost — the board
                            // would otherwise reject the frozen-size
                            // retransmissions until a safe Timeout.
                            for attempt in 0..2 {
                                match probe_expected(t, seq, announced, opts, on_log)? {
                                    Probe::NotAccepted => {
                                        // The board still expects `seq`: no
                                        // emission was accepted, and it now
                                        // enforces the announced size, so
                                        // shrinking this chunk is safe.
                                        seq_size = opts.fallback_chunk;
                                        break;
                                    }
                                    Probe::Expects(expected) => {
                                        // The board moved on: an emission was
                                        // accepted at the frozen size; resync
                                        // on the exact history.
                                        let (s, o) = resync_to(&mut sizes, expected)?;
                                        seq = s;
                                        offset = o;
                                        on_progress(offset, fw.len());
                                        continue 'flash;
                                    }
                                    Probe::Accepted => {
                                        // Delayed Ok of this chunk: accepted
                                        // at the frozen size, advance normally.
                                        seq = next_seq(seq);
                                        offset = end;
                                        on_progress(offset, fw.len());
                                        break 'retry;
                                    }
                                    Probe::Unknown => {
                                        // No exploitable answer: re-probe once
                                        // (answer lost case); on the second
                                        // Unknown keep the frozen size for
                                        // this chunk — a late NACK will
                                        // resync on the exact history.
                                        if attempt == 1 {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Step::RemoteError(code) => {
                        // The board rejected the chunk with an error code
                        // (not a NACK): it rolled back, so retransmission is
                        // allowed, but a smaller chunk (link-quality
                        // fallback) would not fix a processing error — no
                        // fallback here. Remember the code to surface it if
                        // the retries are exhausted.
                        step_retries += 1;
                        retries += 1;
                        last_remote = Some(code);
                        if step_retries > u16::from(opts.max_retries) {
                            return Err(ClientError::Remote(code));
                        }
                    }
                    Step::Resync(expected) => {
                        let (s, o) = resync_to(&mut sizes, expected)?;
                        seq = s;
                        offset = o;
                        on_progress(offset, fw.len());
                        continue 'flash;
                    }
                }
            }
        }
        // Fin packet: global CRC-32 (u32 LE) or Ed25519 signature (64 B).
        let fin_payload: Vec<u8> = if opts.secure {
            opts.signature
                .map(|s| s.to_vec())
                .ok_or(ClientError::SignatureMissing)?
        } else {
            global_crc.to_le_bytes().to_vec()
        };
        // u16: `max_retries` can be 255, a u8 counter would overflow
        // (panic in debug, wrap to 0 and infinite retry loop in release).
        let mut step_retries: u16 = 0;
        loop {
            let fin = packet_or_config_error(Packet::new(PacketType::Fin, seq, &fin_payload))?;
            let bytes = serialize(&fin, &mut tx)?;
            match send_and_wait(
                t,
                bytes,
                WaitFor::Fin(seq),
                opts,
                on_log,
                on_status,
                &mut warning,
            )? {
                Step::Acked => {
                    return Ok(FlashReport {
                        bytes: fw.len(),
                        chunks: sizes.len() as u32,
                        retries,
                        fallback_used,
                        global_crc,
                        fin_seq: seq,
                        elapsed: start.elapsed(),
                        warning,
                    });
                }
                Step::Retry => {
                    step_retries += 1;
                    retries += 1;
                    if step_retries > u16::from(opts.max_retries) {
                        return Err(ClientError::FinTimeout);
                    }
                }
                Step::RemoteError(code) => {
                    // Defensive: send_and_wait already returns
                    // Err(Remote(code)) for a Fin error code; a coded
                    // rejection of the Fin must never be silently retried.
                    return Err(ClientError::Remote(code));
                }
                Step::Resync(expected) => {
                    let (s, o) = resync_to(&mut sizes, expected)?;
                    seq = s;
                    offset = o;
                    continue 'flash;
                }
            }
        }
    }
}

/// Post-reset boot validation after OTA: reopen an OTA session
/// (handshake `SessionOta` → `Ack`) then send `Validate` and wait for the
/// `Ack`.
///
/// # Parameters
/// - `device_id`: device identifier sent in the `SessionOta` handshake
///   payload (`device-id` firmware feature); empty when not configured.
///
/// # Errors
/// - `ClientError::Timeout` if no `Ack` within the allotted time.
/// - `ClientError::Remote(code)` if the board refuses the device identifier
///   (`BadState`).
pub fn validate_boot_transport(
    t: &UdpTransport,
    device_id: &[u8],
    signing_key: Option<&SigningKey>,
    timeout: Duration,
    retries: u8,
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<(), ClientError> {
    handshake(
        t,
        PacketType::SessionOta,
        device_id,
        signing_key,
        timeout,
        retries,
        on_log,
    )?;
    send_validate_packet(t, timeout, retries, on_log)
}

/// Validate boot only if the `SessionOta` ACK identifies a pending swap.
///
/// # Parameters
/// - `t`: UDP transport connected to the board.
/// - `device_id`: device identifier sent in the `SessionOta` handshake
///   payload (`device-id` firmware feature); empty when not configured.
/// - `timeout`: wait delay for each response.
/// - `retries`: number of handshake and validation attempts.
/// - `on_log`: callback called for each `Log` packet received.
///
/// # Return
/// Returns `Ok(true)` after validation, including when the firmware already
/// validated (first `Validate` ACK lost: the marker is no longer announced
/// but `Validate` is still acknowledged while the window is open).
/// Returns `Ok(false)` if the board announces no pending swap and does not
/// acknowledge `Validate` (old image still running).
///
/// # Errors
/// Returns `ClientError::Timeout` if the board does not respond, or an I/O
/// error other than a timeout.
pub fn validate_boot_if_pending_transport(
    t: &UdpTransport,
    device_id: &[u8],
    signing_key: Option<&SigningKey>,
    timeout: Duration,
    retries: u8,
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<bool, ClientError> {
    let pending = handshake_boot_pending(t, device_id, signing_key, timeout, retries, on_log)?;
    if pending {
        send_validate_packet(t, timeout, retries, on_log)?;
        return Ok(true);
    }
    // No pending marker: either the old image is still running, or the new
    // image already validated (mark_booted() stops the marker announcement)
    // and the first Validate ACK was lost. Send Validate anyway: only an
    // image whose validation window is still open acknowledges it — the old
    // image refuses Validate outside a pending swap. The acknowledgement
    // window is bounded by the firmware's validation window, which limits
    // this discrimination to the validation episode.
    match send_validate_packet(t, timeout, retries, on_log) {
        Ok(()) => Ok(true),
        Err(ClientError::Timeout) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Check the swap marker carried by the OTA handshake ACK.
///
/// # Parameters
/// - `t`: UDP transport connected to the board.
/// - `timeout`: wait delay for each response.
/// - `retries`: number of handshake attempts.
/// - `on_log`: callback called for each `Log` packet received.
///
/// # Return
/// Returns `true` if the ACK announces a pending swap, `false` otherwise.
///
/// # Errors
/// Returns `ClientError::Timeout` if no handshake ACK is received.
fn handshake_boot_pending(
    t: &UdpTransport,
    device_id: &[u8],
    signing_key: Option<&SigningKey>,
    timeout: Duration,
    retries: u8,
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<bool, ClientError> {
    let req = packet_or_config_error(Packet::new(PacketType::SessionOta, 0, device_id))?;
    let mut tx = [0u8; RX_BUF];
    let req_bytes = serialize(&req, &mut tx)?;
    for _ in 0..retries.max(1) {
        t.send_raw(req_bytes)?;
        let deadline = Instant::now() + timeout;
        let mut expected_ack_seq = req.header.seq;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Some(packet) = t.recv_packet(remaining)? else {
                break;
            };
            match packet.header.ptype {
                PacketType::Ack if packet.header.seq == expected_ack_seq => {
                    return Ok(packet.payload.as_slice() == BOOT_PENDING_MARKER);
                }
                PacketType::SessionChallenge if packet.header.seq == req.header.seq => {
                    // Secure firmware: sign the challenge and send it back.
                    let Some(challenge) = packet
                        .payload
                        .get(..SESSION_CHALLENGE_SIZE)
                        .and_then(|c| <[u8; SESSION_CHALLENGE_SIZE]>::try_from(c).ok())
                    else {
                        continue;
                    };
                    let Some(sk) = signing_key else {
                        return Err(ClientError::SignatureMissing);
                    };
                    let sig =
                        sign_session_challenge(sk, &challenge, SESSION_OTA_COMMAND_TYPE);
                    let sig_seq = req.header.seq + 1;
                    let sig_pkt = packet_or_config_error(Packet::new(
                        PacketType::SessionSignature,
                        sig_seq,
                        &sig,
                    ))?;
                    let mut sig_tx = [0u8; RX_BUF];
                    let sig_bytes = serialize(&sig_pkt, &mut sig_tx)?;
                    t.send_raw(sig_bytes)?;
                    expected_ack_seq = sig_seq;
                }
                PacketType::Log => {
                    on_log(&LogFrame::new(packet.header.seq, packet.payload.clone()))
                }
                _ => {}
            }
        }
    }
    Err(ClientError::Timeout)
}

/// Send `Validate` and wait for its ACK.
///
/// # Parameters
/// - `t`: UDP transport connected to the board.
/// - `timeout`: wait delay for each response.
/// - `retries`: number of validation attempts.
/// - `on_log`: callback called for each `Log` packet received.
///
/// # Return
/// Returns `Ok(())` after the validation ACK.
///
/// # Errors
/// Returns `ClientError::Timeout` if no validation ACK is received.
fn send_validate_packet(
    t: &UdpTransport,
    timeout: Duration,
    retries: u8,
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<(), ClientError> {
    let v = packet_or_config_error(Packet::new(PacketType::Validate, 1, &[]))?;
    let mut tx = [0u8; RX_BUF];
    let bytes = serialize(&v, &mut tx)?;
    for _ in 0..retries.max(1) {
        t.send_raw(bytes)?;
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Some(p) = t.recv_packet(remaining)? else {
                break;
            };
            match p.header.ptype {
                PacketType::Ack if p.header.seq == 1 => return Ok(()),
                PacketType::Log => on_log(&LogFrame::new(p.header.seq, p.payload)),
                _ => {}
            }
        }
    }
    Err(ClientError::Timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::{generate_keypair, verify};
    use embassy_net_boot::protocol::{
        SESSION_MESSAGE_MAX, SESSION_SIGNATURE_SIZE, encode_session_signature_message,
    };

    #[test]
    fn default_options_are_valid() {
        assert!(FlashOptions::default().validate().is_ok());
    }

    #[test]
    fn validate_chunk_size_zero() {
        let o = FlashOptions {
            chunk_size: 0,
            ..Default::default()
        };
        assert!(matches!(o.validate(), Err(ClientError::InvalidConfig(_))));
    }

    #[test]
    fn validate_chunk_size_too_large() {
        let o = FlashOptions {
            chunk_size: (CHUNK_SIZE as usize) + 1,
            ..Default::default()
        };
        assert!(matches!(o.validate(), Err(ClientError::InvalidConfig(_))));
        // The exact 1024 bound is valid.
        let o = FlashOptions {
            chunk_size: CHUNK_SIZE as usize,
            ..Default::default()
        };
        assert!(o.validate().is_ok());
    }

    #[test]
    fn validate_fallback_inconsistent() {
        let o = FlashOptions {
            fallback_chunk: 0,
            ..Default::default()
        };
        assert!(o.validate().is_err());
        let o = FlashOptions {
            chunk_size: 512,
            fallback_chunk: 1024,
            ..Default::default()
        };
        assert!(o.validate().is_err());
    }

    #[test]
    fn validate_retries_zero() {
        let o = FlashOptions {
            max_retries: 0,
            ..Default::default()
        };
        assert!(o.validate().is_err());
        let o = FlashOptions {
            retransmit: Duration::ZERO,
            ..Default::default()
        };
        assert!(o.validate().is_err());
        let o = FlashOptions {
            fin_ack_timeout: Duration::ZERO,
            ..Default::default()
        };
        assert!(o.validate().is_err());
        let o = FlashOptions {
            fin_ack_timeout: Duration::from_secs(60),
            ..Default::default()
        };
        assert!(o.validate().is_ok());
        let o = FlashOptions {
            handshake_retries: 0,
            ..Default::default()
        };
        assert!(o.validate().is_err());
        let o = FlashOptions {
            fallback_after: 0,
            ..Default::default()
        };
        assert!(o.validate().is_err());
    }

    #[test]
    fn validate_secure_without_signature() {
        let o = FlashOptions {
            secure: true,
            signature: None,
            ..Default::default()
        };
        assert!(matches!(o.validate(), Err(ClientError::SignatureMissing)));
        let o = FlashOptions {
            secure: true,
            signature: Some([0u8; 64]),
            ..Default::default()
        };
        assert!(o.validate().is_ok());
    }

    #[test]
    fn report_display() {
        let r = FlashReport {
            bytes: 2500,
            chunks: 3,
            retries: 1,
            fallback_used: false,
            global_crc: 0xDEAD_BEEF,
            fin_seq: 3,
            elapsed: Duration::from_millis(1200),
            warning: None,
        };
        let s = format!("{r}");
        assert!(s.contains("2500 bytes"));
        assert!(s.contains("3 chunks"));
        assert!(!s.contains("CRC"), "CRC must no longer be displayed: {s}");
        assert!(!s.contains("deadbeef") && !s.contains("DEADBEEF"));
    }

    #[test]
    fn resync_to_truncates_and_recalculates() {
        let mut sizes = vec![1024usize, 1024, 452];
        let (seq, offset) = resync_to(&mut sizes, 1).expect("resync");
        assert_eq!(seq, 1);
        assert_eq!(offset, 1024);
        assert_eq!(sizes.len(), 1);
        // Resync beyond history -> error.
        let mut sizes = vec![512usize];
        assert!(resync_to(&mut sizes, 5).is_err());
    }

    /// Spawn a mock board on loopback UDP answering `SessionOta` (with the
    /// pending marker if `marker`) and `Validate` (acknowledged if
    /// `ack_validate`, silent otherwise, like the old image).
    ///
    /// # Return
    /// The board address and the thread handle (bounded loop, exits on read
    /// timeout once the client is done).
    fn spawn_mock_board(
        marker: bool,
        ack_validate: bool,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("board bind");
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("board read timeout");
        let addr = socket.local_addr().expect("board addr");
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; RX_BUF];
            // Bounded loop: the test client drives the exchange.
            for _ in 0..8 {
                let Ok((len, src)) = socket.recv_from(&mut buf) else {
                    break;
                };
                let Some(pkt) = Packet::read_from(&buf[..len]) else {
                    continue;
                };
                // Respond per scenario; unknown requests stay silent.
                let (ptype, payload): (PacketType, &[u8]) = match pkt.header.ptype {
                    PacketType::SessionOta => (
                        PacketType::Ack,
                        if marker { &BOOT_PENDING_MARKER } else { &[] },
                    ),
                    PacketType::Validate if ack_validate => (PacketType::Ack, &[]),
                    _ => continue,
                };
                let resp = Packet::new(ptype, pkt.header.seq, payload).expect("payload within MAX_PAYLOAD");
                let mut out = [0u8; RX_BUF];
                if let Ok(bytes) = serialize(&resp, &mut out) {
                    let _ = socket.send_to(bytes, src);
                }
            }
        });
        (addr, handle)
    }

    /// Run `validate_boot_if_pending_transport` against a mock board.
    fn run_validate_if_pending(marker: bool, ack_validate: bool) -> Result<bool, ClientError> {
        let (addr, board) = spawn_mock_board(marker, ack_validate);
        let t = UdpTransport::bind("127.0.0.1:0").expect("client bind");
        t.connect(addr).expect("client connect");
        let result = validate_boot_if_pending_transport(
            &t,
            &[],
            None,
            Duration::from_millis(100),
            1,
            &mut |_| {},
        );
        board.join().expect("board thread");
        result
    }

    #[test]
    fn validate_if_pending_recovers_lost_validate_ack() {
        // New image already validated (marker no longer announced) but still
        // acknowledging Validate while its window is open: the lost first
        // ACK must be recovered as a success, not a timeout.
        assert!(matches!(run_validate_if_pending(false, true), Ok(true)));
    }

    #[test]
    fn validate_if_pending_old_image_stays_pending() {
        // Old image: handshake answered without marker, Validate refused
        // (silence): Ok(false), never a false success.
        assert!(matches!(run_validate_if_pending(false, false), Ok(false)));
    }

    #[test]
    fn validate_if_pending_marker_path() {
        // Pending swap announced and Validate acknowledged: Ok(true).
        assert!(matches!(run_validate_if_pending(true, true), Ok(true)));
    }

    /// Spawn a mock secure board on loopback UDP modeling the firmware
    /// challenge-response and, when `configured_id` is `Some`, the
    /// `device-id` payload check.
    ///
    /// - `configured_id: Some(id)`: firmware WITH the `device-id` feature —
    ///   a session-opening payload must end with `id`, otherwise
    ///   `Error(BadState)` (code 9) is returned before any challenge (case 1:
    ///   an empty or wrong client identifier is refused).
    /// - `configured_id: None`: firmware WITHOUT the feature — payloads are
    ///   ignored and any presented identifier is accepted (case 2).
    ///
    /// In both cases the returned `SessionSignature` is verified against
    /// `challenge || command_type` (no identifier bound), the exact firmware
    /// convention (SHA-512 digest, Ed25519), with `Ack` on success or
    /// `Error(BadSignature)` (code 15) on mismatch.
    ///
    /// # Return
    /// The board address and the thread handle (bounded loop, exits on read
    /// timeout once the client is done).
    fn spawn_secure_mock_board(
        configured_id: Option<&[u8]>,
        verifying_key: ed25519_dalek::VerifyingKey,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let challenge = [0x42u8; SESSION_CHALLENGE_SIZE];
        let configured_id = configured_id.map(|id| id.to_vec());
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("board bind");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("board read timeout");
        let addr = socket.local_addr().expect("board addr");
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; RX_BUF];
            // Last session-opening request type: it determines the command
            // type bound into the signed message.
            let mut last_request: Option<PacketType> = None;
            // Error-code form buffer (header.seq = 0, code u32 LE).
            let mut code_buf = [0u8; 4];
            for _ in 0..8 {
                let Ok((len, src)) = socket.recv_from(&mut buf) else {
                    break;
                };
                let Some(pkt) = Packet::read_from(&buf[..len]) else {
                    continue;
                };
                let resp = match pkt.header.ptype {
                    PacketType::SessionOta | PacketType::SessionLogs => {
                        // `device-id` feature modeled by a configured
                        // identifier: the payload must end with it, else the
                        // request is refused before any challenge.
                        if let Some(id) = &configured_id
                            && !pkt.payload.ends_with(id.as_slice())
                        {
                            code_buf.copy_from_slice(
                                &embassy_net_boot::error::Error::BadState.code().to_le_bytes(),
                            );
                            Packet::new(PacketType::Error, 0, &code_buf).expect("payload within MAX_PAYLOAD")
                        } else {
                            last_request = Some(pkt.header.ptype);
                            Packet::new(PacketType::SessionChallenge, pkt.header.seq, &challenge).expect("payload within MAX_PAYLOAD")
                        }
                    }
                    PacketType::SessionSignature => {
                        let command_type = match last_request {
                            Some(PacketType::SessionLogs) => SESSION_LOGS_COMMAND_TYPE,
                            _ => SESSION_OTA_COMMAND_TYPE,
                        };
                        // Firmware verification: Ed25519 over the SHA-512
                        // digest of `challenge || command_type` (no device
                        // identifier bound into the signature).
                        let verified = pkt
                            .payload
                            .get(..SESSION_SIGNATURE_SIZE)
                            .and_then(|s| <[u8; SESSION_SIGNATURE_SIZE]>::try_from(s).ok())
                            .is_some_and(|sig| {
                                let mut msg = [0u8; SESSION_MESSAGE_MAX];
                                match encode_session_signature_message(
                                    &mut msg,
                                    &challenge,
                                    command_type,
                                ) {
                                    Some(message) => verify(&verifying_key, message, &sig).is_ok(),
                                    None => false,
                                }
                            });
                        if verified {
                            Packet::new(PacketType::Ack, pkt.header.seq, &[]).expect("payload within MAX_PAYLOAD")
                        } else {
                            code_buf.copy_from_slice(
                                &embassy_net_boot::error::Error::BadSignature.code().to_le_bytes(),
                            );
                            Packet::new(PacketType::Error, 0, &code_buf).expect("payload within MAX_PAYLOAD")
                        }
                    }
                    _ => continue,
                };
                let mut out = [0u8; RX_BUF];
                if let Ok(bytes) = serialize(&resp, &mut out) {
                    let _ = socket.send_to(bytes, src);
                }
            }
        });
        (addr, handle)
    }

    /// Run a `handshake` against the secure mock board configured with
    /// `configured_id` (`Some` = firmware with the `device-id` feature),
    /// the client presenting `device_id`.
    fn run_secure_handshake(
        ptype: PacketType,
        device_id: &[u8],
        configured_id: Option<&[u8]>,
    ) -> Result<(), ClientError> {
        let kp = generate_keypair();
        let (addr, board) = spawn_secure_mock_board(configured_id, kp.verifying_key);
        let t = UdpTransport::bind("127.0.0.1:0").expect("client bind");
        t.connect(addr).expect("client connect");
        let result = handshake(
            &t,
            ptype,
            device_id,
            Some(&kp.signing_key),
            Duration::from_millis(100),
            2,
            &mut |_| {},
        );
        board.join().expect("board thread");
        result
    }

    /// Run a flash handshake (`handshake_ota`, payload = candidate || id)
    /// against the secure mock board configured with `configured_id`.
    fn run_secure_flash_handshake(
        device_id: &[u8],
        configured_id: Option<&[u8]>,
    ) -> Result<(), ClientError> {
        let kp = generate_keypair();
        let (addr, board) = spawn_secure_mock_board(configured_id, kp.verifying_key);
        let t = UdpTransport::bind("127.0.0.1:0").expect("client bind");
        t.connect(addr).expect("client connect");
        let opts = FlashOptions {
            signing_key: Some(kp.signing_key),
            handshake_timeout: Duration::from_millis(100),
            handshake_retries: 2,
            ..Default::default()
        };
        let mut warning = None;
        let result = handshake_ota(
            &t,
            1000,
            0x1234_5678,
            device_id,
            &opts,
            &mut |_| {},
            &mut warning,
        );
        board.join().expect("board thread");
        result
    }

    #[test]
    fn secure_device_id_feature_refuses_empty_or_wrong_id() {
        // Case 1: with the `device-id` feature, the identifier is mandatory
        // and verified in the payload before any challenge. An empty or
        // wrong client identifier is refused with BadState (code 9), on both
        // SessionOta layouts (probe: id alone; flash: candidate || id) and
        // on SessionLogs.
        let configured = b"ABCD";
        for ptype in [PacketType::SessionOta, PacketType::SessionLogs] {
            let empty = run_secure_handshake(ptype, &[], Some(configured));
            assert!(
                matches!(empty, Err(ClientError::Remote(9))),
                "empty id on {ptype:?}: {empty:?}"
            );
            let wrong = run_secure_handshake(ptype, b"WXYZ", Some(configured));
            assert!(
                matches!(wrong, Err(ClientError::Remote(9))),
                "wrong id on {ptype:?}: {wrong:?}"
            );
            let good = run_secure_handshake(ptype, configured, Some(configured));
            assert!(good.is_ok(), "matching id on {ptype:?}: {good:?}");
        }
        // Flash layout with an empty id: payload = candidate alone, which
        // does not end with the configured identifier.
        let flash_empty = run_secure_flash_handshake(&[], Some(configured));
        assert!(
            matches!(flash_empty, Err(ClientError::Remote(9))),
            "flash with empty id: {flash_empty:?}"
        );
        let flash_good = run_secure_flash_handshake(configured, Some(configured));
        assert!(flash_good.is_ok(), "flash with matching id: {flash_good:?}");
    }

    #[test]
    fn secure_without_device_id_feature_accepts_any_presented_id() {
        // Case 2: without the `device-id` feature, the payload identifier is
        // ignored and the signature binds no identifier: every client
        // identifier length is accepted, on both SessionOta layouts and on
        // SessionLogs.
        for len in 0..=MAX_DEVICE_ID_LEN {
            let id: Vec<u8> = (0..len as u8).map(|b| b.wrapping_add(1)).collect();
            let probe = run_secure_handshake(PacketType::SessionOta, &id, None);
            assert!(probe.is_ok(), "probe layout, len {len}: {probe:?}");
            let flash = run_secure_flash_handshake(&id, None);
            assert!(flash.is_ok(), "flash layout, len {len}: {flash:?}");
            let logs = run_secure_handshake(PacketType::SessionLogs, &id, None);
            assert!(logs.is_ok(), "logs layout, len {len}: {logs:?}");
        }
    }

    #[test]
    fn secure_handshake_wrong_key_rejected() {
        // Negative control: the mock board verifies the signature like the
        // firmware, so a client signing with a different key is refused with
        // BadSignature (code 15).
        let kp = generate_keypair();
        let other = generate_keypair();
        let (addr, board) = spawn_secure_mock_board(None, kp.verifying_key);
        let t = UdpTransport::bind("127.0.0.1:0").expect("client bind");
        t.connect(addr).expect("client connect");
        let result = handshake(
            &t,
            PacketType::SessionOta,
            b"ABCD",
            Some(&other.signing_key),
            Duration::from_millis(100),
            2,
            &mut |_| {},
        );
        board.join().expect("board thread");
        assert!(
            matches!(result, Err(ClientError::Remote(15))),
            "wrong key must be refused with code 15: {result:?}"
        );
    }
}
