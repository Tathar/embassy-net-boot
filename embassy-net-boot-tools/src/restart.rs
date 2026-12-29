//! PC-side restart command: challenge-response authentication (`secure`
//! firmware) or direct authorization (non-secure firmware, trusted network).
//!
//! Uses the same session-level challenge-response mechanism as
//! `SessionLogs`/`SessionOta`: the firmware responds `SessionChallenge`
//! (not a restart-specific challenge) when the client is not yet
//! authenticated.
//!
//! # Flow (cf. `embassy-net-boot` protocol documentation)
//! 1. PC → board: `RestartRequest` (seq 0, payload = device_id).
//! 2. Secure firmware, client not yet authenticated → `SessionChallenge`
//!    (32-byte challenge); non-secure firmware or already-authenticated
//!    client skips to step 4 with a direct `Ok`.
//! 3. PC → board: `SessionSignature` (seq 1, 64-byte Ed25519 signature of
//!    the SHA-512 digest of `challenge || RestartRequest byte`; no device
//!    identifier is bound into the signature).
//! 4. Board → PC: `Ok` (seq 1, signature valid) or `Error` (error-code
//!    form, e.g. `BadSignature`). On failure: no restart.
//! 5. PC → board: `Ack` carrying the `Ok` seq, so the board can drain the
//!    acknowledgement from its network stack before resetting (bounded wait
//!    on the firmware side: it restarts anyway on timeout).
//! 6. Board restarts (watchdog or system reset).
//!
//! No log is displayed before the end of the authentication: `Log` packets
//! received during the exchange are only forwarded to the `on_log` callback
//! chosen by the caller.

use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;

use embassy_net_boot::protocol::{Packet, PacketType, SESSION_CHALLENGE_SIZE};

use crate::error::ClientError;
use crate::logs::LogFrame;
use crate::sign::sign_session_challenge;
use crate::transport::{UdpTransport, packet_or_config_error};

/// Sequence number of the `RestartRequest` packet.
const REQUEST_SEQ: u32 = 0;
/// Sequence number of the `SessionSignature` packet.
const SIGNATURE_SEQ: u32 = 1;

/// Outcome of a restart request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartOutcome {
    /// Secure firmware: the challenge was signed and validated by the board.
    Authenticated,
    /// Non-secure firmware: the restart was authorized without key exchange
    /// (trusted network).
    Authorized,
}

/// Options of a restart request.
#[derive(Debug, Clone)]
pub struct RestartOptions {
    /// Ed25519 private key signing the challenge. `None` is only valid
    /// against a non-secure firmware; a secure firmware demanding a
    /// challenge produces [`ClientError::SignatureMissing`].
    pub signing_key: Option<SigningKey>,
    /// Device identifier sent in the `RestartRequest` payload (`device-id`
    /// firmware feature). It is NOT included in the signed message: with the
    /// feature enabled the firmware enforces it by payload check (a mismatch
    /// is refused with `BadState` before any challenge); without the feature
    /// a presented identifier is ignored and accepted. At most
    /// `MAX_DEVICE_ID_LEN` bytes. Empty by default.
    pub device_id: Vec<u8>,
    /// Wait window for each response (default 1 s). Aligned on the
    /// firmware's challenge rate-limit interval (1 s) so a retransmission
    /// is not silently dropped.
    pub timeout: Duration,
    /// Number of `RestartRequest` attempts before giving up (default 5).
    pub retries: u8,
}

impl Default for RestartOptions {
    fn default() -> Self {
        Self {
            signing_key: None,
            device_id: Vec::new(),
            timeout: Duration::from_secs(1),
            retries: 5,
        }
    }
}

/// Parse the error code of an `Error` packet, distinguishing the NACK form
/// (payload == header.seq, ignored) from the error-code form
/// (header.seq = 0, code >= 1) — see the protocol module doc.
///
/// # Parameters
/// - `p`: received packet.
///
/// # Return
/// `Some(code)` for an error-code packet, `None` for a NACK or a malformed
/// payload.
fn error_code(p: &crate::transport::OwnedPacket) -> Option<u32> {
    let bytes: [u8; 4] = p.payload.get(..4)?.try_into().ok()?;
    let code = u32::from_le_bytes(bytes);
    // NACK discriminant: payload == header.seq. Error codes are >= 1 with
    // header.seq = 0, so they never satisfy it (code 0 is reserved).
    if code == p.header.seq {
        return None;
    }
    Some(code)
}

/// Send the step-5 `Ack` carrying the seq of the received `Ok`.
///
/// # Errors
/// - `ClientError::Io` on send failure.
fn send_restart_ack(t: &UdpTransport, ok_seq: u32) -> Result<(), ClientError> {
    let ack = packet_or_config_error(Packet::new(PacketType::Ack, ok_seq, &[]))?;
    t.send_packet(&ack)?;
    Ok(())
}

/// Request a firmware restart via `t` (steps 1 to 5 of the restart flow).
///
/// The exchange adapts to the firmware: a `RestartChallenge` response
/// triggers the challenge-response (requires `opts.signing_key`), a direct
/// `Ok` means a non-secure firmware authorizing the restart immediately.
///
/// # Parameters
/// - `t`: transport connected to the board.
/// - `opts`: restart options (key, device id, timeouts).
/// - `on_log`: callback for `Log` packets received during the exchange
///   (the caller decides whether to display them — none before the end of
///   the authentication).
///
/// # Return
/// - `Ok(RestartOutcome::Authenticated)`: secure exchange validated, the
///   step-5 `Ack` was sent, the board is resetting.
/// - `Ok(RestartOutcome::Authorized)`: non-secure firmware, the step-5
///   `Ack` was sent, the board is resetting.
///
/// # Errors
/// - `ClientError::SignatureMissing` if the firmware demands a challenge
///   but no key was provided.
/// - `ClientError::Remote(code)` if the board rejects the request
///   (e.g. `BadSignature`, `BadState`).
/// - `ClientError::Timeout` if the firmware is unreachable or never
///   acknowledges.
/// - `ClientError::Io` on transport failure.
pub fn restart_transport(
    t: &UdpTransport,
    opts: &RestartOptions,
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<RestartOutcome, ClientError> {
    // The request carries the device identifier as its payload (`device-id`
    // firmware feature); empty when not configured.
    let req = packet_or_config_error(Packet::new(
        PacketType::RestartRequest,
        REQUEST_SEQ,
        &opts.device_id,
    ))?;
    for _ in 0..opts.retries.max(1) {
        t.send_packet(&req)?;
        let deadline = Instant::now() + opts.timeout;
        // Wait window for the response to this attempt: challenge, direct
        // Ok (non-secure), or error.
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Some(p) = t.recv_packet(remaining)? else {
                break;
            };
            match p.header.ptype {
                PacketType::SessionChallenge if p.header.seq == REQUEST_SEQ => {
                    // Secure firmware: sign the challenge and send it back.
                    let Some(challenge) = p
                        .payload
                        .get(..SESSION_CHALLENGE_SIZE)
                        .and_then(|c| <[u8; SESSION_CHALLENGE_SIZE]>::try_from(c).ok())
                    else {
                        // Malformed challenge: ignore and keep waiting.
                        continue;
                    };
                    let Some(sk) = opts.signing_key.as_ref() else {
                        return Err(ClientError::SignatureMissing);
                    };
                    let sig = sign_session_challenge(
                        sk,
                        &challenge,
                        PacketType::RestartRequest.to_u8(),
                    );
                    let sig_pkt = packet_or_config_error(Packet::new(
                        PacketType::SessionSignature,
                        SIGNATURE_SEQ,
                        &sig,
                    ))?;
                    t.send_packet(&sig_pkt)?;
                    // Wait for the verification result within the same
                    // window; on timeout, retry the whole request (a new
                    // challenge will be issued).
                    loop {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let Some(p2) = t.recv_packet(remaining)? else {
                            break;
                        };
                        match p2.header.ptype {
                            PacketType::Ok if p2.header.seq == SIGNATURE_SEQ => {
                                // Authenticated: acknowledge so the board
                                // drains the Ok before resetting.
                                send_restart_ack(t, p2.header.seq)?;
                                return Ok(RestartOutcome::Authenticated);
                            }
                            PacketType::Error => {
                                if let Some(code) = error_code(&p2) {
                                    return Err(ClientError::Remote(code));
                                }
                                // NACK form: ignore.
                            }
                            PacketType::Log => on_log(&LogFrame::new(p2.header.seq, p2.payload)),
                            _ => {}
                        }
                    }
                    // Signature wait expired: retry the request (outer loop).
                    break;
                }
                PacketType::Ok if p.header.seq == REQUEST_SEQ => {
                    // Non-secure firmware: authorized without key exchange.
                    send_restart_ack(t, p.header.seq)?;
                    return Ok(RestartOutcome::Authorized);
                }
                PacketType::Error => {
                    if let Some(code) = error_code(&p) {
                        return Err(ClientError::Remote(code));
                    }
                    // NACK form: ignore.
                }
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

    #[test]
    fn default_options_are_conservative() {
        let opts = RestartOptions::default();
        assert_eq!(opts.timeout, Duration::from_secs(1));
        assert_eq!(opts.retries, 5);
        assert!(opts.signing_key.is_none());
        assert!(opts.device_id.is_empty());
    }

    #[test]
    fn error_code_discriminant() {
        // Error-code form: header.seq = 0, code >= 1.
        let mut p = crate::transport::OwnedPacket {
            header: embassy_net_boot::protocol::Header {
                magic: embassy_net_boot::protocol::MAGIC,
                version: embassy_net_boot::protocol::VERSION,
                ptype: PacketType::Error,
                seq: 0,
                len: 4,
                crc: 0,
            },
            payload: 15u32.to_le_bytes().to_vec(),
        };
        assert_eq!(error_code(&p), Some(15));
        // NACK form: payload == header.seq (both carry the expected seq).
        p.header.seq = 7;
        p.payload = 7u32.to_le_bytes().to_vec();
        assert_eq!(error_code(&p), None);
        // NACK with expected seq 0: still a NACK, not error code 0
        // (code 0 is reserved and never emitted).
        p.header.seq = 0;
        p.payload = 0u32.to_le_bytes().to_vec();
        assert_eq!(error_code(&p), None);
        // Malformed payload.
        p.header.seq = 0;
        p.payload = vec![1, 2];
        assert_eq!(error_code(&p), None);
    }

    #[test]
    fn restart_timeout_without_board() {
        // Port 9 (discard) on loopback: nobody responds -> Timeout.
        let target: std::net::SocketAddr = "127.0.0.1:9".parse().expect("parse");
        let t = UdpTransport::bind("127.0.0.1:0").expect("bind");
        t.connect(target).expect("connect");
        let opts = RestartOptions {
            timeout: Duration::from_millis(50),
            retries: 2,
            ..Default::default()
        };
        let r = restart_transport(&t, &opts, &mut |_| {});
        assert!(matches!(r, Err(ClientError::Timeout)));
    }
}
