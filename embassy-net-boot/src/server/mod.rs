//! Permanent UDP server: listening, single connection, log/OTA dispatch.
//!
//! The [`NetBootServer`] listens permanently on a UDP port. The PC initiates
//! the session by sending a [`SessionRequest`]. Only one client connection is
//! active at a time (packets from other senders are ignored), but log and OTA
//! sessions of the same client are independent and can coexist. After
//! [`IDLE_MS`] without a packet, the connection is reset.

use crate::error::Error;
use crate::protocol::{
    IDLE_MS, Packet, PacketType, RESTART_ACK_TIMEOUT_MS, RETRANSMIT_MS, VALIDATE_TIMEOUT_MS,
};
#[cfg(feature = "secure")]
use crate::protocol::{
    SESSION_CHALLENGE_MIN_INTERVAL_MS, SESSION_CHALLENGE_SIZE, SESSION_CHALLENGE_TIMEOUT_MS,
    SESSION_LOGS_COMMAND_TYPE, SESSION_MESSAGE_MAX, SESSION_OTA_COMMAND_TYPE,
    SESSION_SIGNATURE_SIZE,
};
#[cfg(all(feature = "ota", feature = "check"))]
use crate::protocol::{decode_candidate, firmware_content_len};
// CANDIDATE_PAYLOAD_SIZE is used by the candidate extraction without
// `device-id` (run) and by the secure arming condition (with or without
// `device-id`).
#[cfg(all(
    feature = "ota",
    feature = "check",
    any(not(feature = "device-id"), feature = "secure")
))]
use crate::protocol::CANDIDATE_PAYLOAD_SIZE;
#[cfg(feature = "device-id")]
use crate::protocol::MAX_DEVICE_ID_LEN;
#[cfg(any(feature = "ota", feature = "secure", feature = "device-id"))]
use byteorder::{ByteOrder, LittleEndian};
use embassy_net::udp::UdpSocket;
use embassy_net::{IpEndpoint, IpListenEndpoint};

/// Maximum interval between log drains during an active session.
#[cfg(feature = "udp-log")]
const LOG_POLL_MS: u32 = 100;

/// Wait delay for the PC acknowledgement of an OTA status packet (ms).
/// Past this delay without an `Ack` carrying the same seq, the status is
/// re-emitted.
#[cfg(feature = "ota")]
const OTA_STATUS_ACK_TIMEOUT_MS: u32 = 1000;

/// Maximum number of emissions of an OTA status without PC acknowledgement
/// before moving to the next step (best effort).
#[cfg(feature = "ota")]
const OTA_STATUS_MAX_RETRIES: u8 = 3;

/// Delay between two bind attempts when the listening port cannot be bound
/// (e.g. already in use): the server retries forever instead of exiting the
/// loop, so this failure never causes a restart.
const BIND_RETRY_MS: u32 = 60_000;

/// Command sent by the PC as the first packet to open a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRequest {
    /// `defmt` log request (not acknowledged, numbered).
    #[cfg(feature = "udp-log")]
    Logs,
    /// OTA update request (available with the `ota` feature).
    #[cfg(feature = "ota")]
    OtaUpdate,
}

impl SessionRequest {
    /// Deserialize from a packet type.
    ///
    /// # Return
    /// - `Some(SessionRequest)` if the type matches.
    /// - `None` otherwise.
    pub fn from_packet_type(pt: PacketType) -> Option<Self> {
        match pt {
            #[cfg(feature = "udp-log")]
            PacketType::SessionLogs => Some(Self::Logs),
            #[cfg(feature = "ota")]
            PacketType::SessionOta => Some(Self::OtaUpdate),
            _ => None,
        }
    }

    /// Corresponding packet type.
    pub fn to_packet_type(self) -> PacketType {
        match self {
            #[cfg(feature = "udp-log")]
            Self::Logs => PacketType::SessionLogs,
            #[cfg(feature = "ota")]
            Self::OtaUpdate => PacketType::SessionOta,
        }
    }
}

/// State of an active connection.
///
/// Both sessions (log and OTA) are **independent**: the same client can have
/// both simultaneously, or one without the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionState {
    /// OTA session active with the client.
    pub ota: bool,
    /// Log session active (log target defined on the client).
    pub logs: bool,
}

impl ConnectionState {
    /// No active session.
    pub const IDLE: Self = Self {
        ota: false,
        logs: false,
    };

    /// `true` if no session is active.
    pub fn is_idle(&self) -> bool {
        !self.ota && !self.logs
    }
}

/// Reason for exiting the [`NetBootServer::run`] loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunExit {
    /// OTA update completed and DFU partition marked valid (swap at next
    /// boot): the caller must restart the SoC to switch.
    OtaCompleted,
    /// No `Validate` frame received within the automatically armed validation
    /// delay (pending swap): the boot was not confirmed. The caller must
    /// restart the SoC to let the bootloader perform rollback to the old
    /// firmware.
    BootNotValidated,
    /// Restart command authorized: authenticated challenge-response in
    /// `secure` mode, direct authorization without key exchange otherwise
    /// (trusted network). The caller must restart the SoC (watchdog or
    /// system reset).
    RestartRequested,
}

/// Metadata of a restart challenge awaiting its signature (`secure` mode).
///
/// The challenge bytes themselves live in
/// `NetBootServer::challenge_buf` (response payload borrow); this struct
/// only carries the emission timestamp for the validity deadline.
/// Maximum payload size stored for a pending session authentication
/// (candidate + device_id for SessionOta, device_id alone otherwise).
#[cfg(feature = "secure")]
const MAX_AUTH_PAYLOAD: usize = 32;

/// Metadata of a session-opening or restart request awaiting
/// challenge-response authentication (`secure` mode).
///
/// When a privileged request (`SessionLogs`, `SessionOta`, `RestartRequest`)
/// arrives from a client that has not yet authenticated, the request is
/// stored here and a `SessionChallenge` is emitted. Once a valid
/// `SessionSignature` is received, the client endpoint is marked as
/// authenticated and the stored request is processed.
#[cfg(feature = "secure")]
#[derive(Debug, Clone, Copy)]
struct PendingSessionAuth {
    /// Endpoint that sent the request triggering the challenge. The
    /// challenge-response is bound to this endpoint: a `SessionSignature`
    /// from any other sender is refused without consuming the pending
    /// request, so neither a denial of service against the legitimate
    /// client nor a replay hijack by another endpoint is possible.
    client: IpEndpoint,
    /// Packet type of the request that triggered the challenge
    /// (`SessionLogs`, `SessionOta`, or `RestartRequest`).
    request_ptype: PacketType,
    /// Sequence number of the original request.
    request_seq: u32,
    /// Original payload (device identifier already stripped when the
    /// `device-id` feature is active).
    payload_buf: [u8; MAX_AUTH_PAYLOAD],
    /// Number of valid bytes in `payload_buf`.
    #[cfg_attr(not(all(feature = "ota", feature = "check")), allow(dead_code))]
    payload_len: usize,
    /// Challenge emission timestamp (ms), for the
    /// [`SESSION_CHALLENGE_TIMEOUT_MS`] deadline.
    issued_ms: u32,
}

#[cfg(feature = "secure")]
impl PendingSessionAuth {
    /// Payload slice of the stored request.
    #[cfg_attr(not(all(feature = "ota", feature = "check")), allow(dead_code))]
    fn payload(&self) -> &[u8] {
        &self.payload_buf[..self.payload_len]
    }

    /// Command type byte bound in the signed message, derived from the
    /// request packet type. Prevents replaying a signature captured for
    /// another command.
    fn command_type(&self) -> u8 {
        match self.request_ptype {
            PacketType::SessionLogs => SESSION_LOGS_COMMAND_TYPE,
            PacketType::SessionOta => SESSION_OTA_COMMAND_TYPE,
            // RestartRequest and any other type use their own packet byte.
            other => other.to_u8(),
        }
    }
}

/// OTA update driver, as seen by [`NetBootServer::run`].
///
/// Implemented by [`crate::updater::FirmwareUpdater`] with the `ota` feature,
/// and by `()` without the feature (no-op implementation): a single
/// [`NetBootServer::run`] function in the API, regardless of the feature set.
#[allow(async_fn_in_trait)]
pub trait OtaDriver {
    /// `true` if a swap is awaiting boot confirmation (validation). Queries
    /// the bootloader state (embassy-boot `State::Swap`); `false` without the
    /// `ota` feature.
    async fn swap_pending(&mut self) -> bool;
    /// Reset the state for a new update.
    async fn reset(&mut self);
    /// Validate the CRC and write a chunk to flash.
    async fn write_chunk(&mut self, payload: &[u8], chunk_crc: u32) -> Result<(), Error>;
    /// Confirm the boot of the new firmware after a `Validate` frame.
    ///
    /// # Errors
    /// Returns `Error::Flash` if the bootloader state cannot be written.
    async fn mark_booted(&mut self) -> Result<(), Error>;
    /// Process the FIN packet: verify the global CRC (or the Ed25519 signature
    /// if `signature` is provided with `public_key`) then mark the swap. The
    /// read buffers of the verifications are internal to the driver (generic
    /// const `VERIFY_READ` of `FirmwareUpdater`).
    async fn finalize(
        &mut self,
        fin_crc: u32,
        public_key: Option<&[u8; 32]>,
        signature: Option<&[u8; 64]>,
    ) -> Result<(), Error>;
}

#[cfg(not(feature = "ota"))]
impl OtaDriver for () {
    async fn swap_pending(&mut self) -> bool {
        false
    }
    async fn reset(&mut self) {}
    async fn write_chunk(&mut self, _payload: &[u8], _chunk_crc: u32) -> Result<(), Error> {
        Ok(())
    }
    async fn mark_booted(&mut self) -> Result<(), Error> {
        Ok(())
    }
    async fn finalize(
        &mut self,
        _fin_crc: u32,
        _public_key: Option<&[u8; 32]>,
        _signature: Option<&[u8; 64]>,
    ) -> Result<(), Error> {
        Ok(())
    }
}

#[cfg(feature = "ota")]
impl<
    'd,
    DFU: embedded_storage_async::nor_flash::NorFlash,
    STATE: embedded_storage_async::nor_flash::NorFlash,
    const VERIFY_READ: usize,
> OtaDriver for crate::updater::FirmwareUpdater<'d, DFU, STATE, VERIFY_READ>
{
    async fn swap_pending(&mut self) -> bool {
        crate::updater::FirmwareUpdater::swap_pending(self).await
    }
    async fn reset(&mut self) {
        crate::updater::FirmwareUpdater::reset(self)
    }
    async fn write_chunk(&mut self, payload: &[u8], chunk_crc: u32) -> Result<(), Error> {
        crate::updater::FirmwareUpdater::write_chunk(self, payload, chunk_crc).await
    }
    async fn mark_booted(&mut self) -> Result<(), Error> {
        crate::updater::FirmwareUpdater::mark_booted(self).await
    }
    async fn finalize(
        &mut self,
        fin_crc: u32,
        public_key: Option<&[u8; 32]>,
        signature: Option<&[u8; 64]>,
    ) -> Result<(), Error> {
        #[cfg(not(feature = "secure"))]
        {
            let _ = (public_key, signature);
            self.set_expected_crc(fin_crc);
            if self.verify_global_crc().await.is_ok() {
                self.mark_valid().await
            } else {
                Err(Error::BadCrc)
            }
        }
        #[cfg(feature = "secure")]
        {
            let _ = fin_crc;
            match (public_key, signature) {
                (Some(pk), Some(sig)) => self.mark_valid_secure(pk, sig).await,
                _ => Err(Error::InvalidPacket),
            }
        }
    }
}

/// Result of candidate verification with the `check` feature.
#[cfg(all(feature = "ota", feature = "check"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CandidateVerdict {
    /// Different candidate: normal OTA opening.
    Accept,
    /// Fatal refusal before any write.
    Reject(Error),
    /// Invalid ACTIVE range: warning then fail-open OTA opening.
    AcceptWithWarning(Error),
}

/// Evaluate a candidate payload without modifying the connection state.
///
/// # Parameters
/// - `active`: ACTIVE image or linker range error.
/// - `payload`: `SessionOta` payload to decode.
///
/// # Return
/// The verdict to apply by the server loop.
#[cfg(all(feature = "ota", feature = "check"))]
async fn evaluate_candidate(active: &Result<&[u8], Error>, payload: &[u8]) -> CandidateVerdict {
    let Some((candidate_len, candidate_crc)) = decode_candidate(payload) else {
        return CandidateVerdict::Reject(Error::InvalidPacket);
    };
    match active {
        Ok(active) => match active_firmware_matches(active, candidate_len, candidate_crc).await {
            Ok(true) => CandidateVerdict::Reject(Error::SameFirmware),
            Ok(false) => CandidateVerdict::Accept,
            Err(error) => CandidateVerdict::Reject(error),
        },
        Err(Error::InvalidActiveRange) => {
            CandidateVerdict::AcceptWithWarning(Error::InvalidActiveRange)
        }
        Err(error) => CandidateVerdict::Reject(*error),
    }
}

/// Extract the candidate bytes from a stored `SessionOta` payload
/// (`secure` + `ota` + `check`): the payload was already stripped of the
/// device identifier when the challenge was issued
/// ([`NetBootServer::auth_payload`]).
///
/// With `device-id`, the whole stored payload is the candidate portion
/// (empty for a probe); a remainder longer than a candidate is preserved
/// as-is and will be refused by `decode_candidate` (`InvalidPacket`), like
/// the pre-dispatch path. Without the feature, the candidate is the first
/// [`CANDIDATE_PAYLOAD_SIZE`] bytes, like [`NetBootServer::candidate_payload`]
/// on the raw payload.
///
/// # Parameters
/// - `payload`: stored request payload (device identifier already stripped).
///
/// # Return
/// The candidate bytes to evaluate, or an empty slice when the payload
/// carries no candidate.
#[cfg(all(feature = "secure", feature = "ota", feature = "check"))]
fn stored_candidate_payload(payload: &[u8]) -> &[u8] {
    #[cfg(feature = "device-id")]
    {
        payload
    }
    #[cfg(not(feature = "device-id"))]
    {
        payload.get(..CANDIDATE_PAYLOAD_SIZE).unwrap_or(&[])
    }
}

/// Size of ACTIVE ranges processed between two yields during the handshake.
#[cfg(all(feature = "ota", feature = "check"))]
const ACTIVE_COMPARE_CHUNK: usize = 4096;

/// Determine the useful length of ACTIVE by truncating trailing `0xFF`.
///
/// # Parameters
/// - `active`: ACTIVE zone read, potentially larger than the useful image.
///
/// # Return
/// The length of the useful prefix, or `0` if the entire zone is erased. The
/// read descends in bounded blocks and yields between them.
#[cfg(all(feature = "ota", feature = "check"))]
async fn active_content_len(active: &[u8]) -> usize {
    let mut end = active.len();
    // Scanning from the end avoids hashing excess read bytes. The
    // firmware_content_len rule is identical to that applied to the PC
    // candidate.
    while end > 0 {
        let start = end.saturating_sub(ACTIVE_COMPARE_CHUNK);
        let Some(chunk) = active.get(start..end) else {
            return 0;
        };
        let chunk_content_len = firmware_content_len(chunk);
        if chunk_content_len > 0 {
            return start + chunk_content_len;
        }
        end = start;
        embassy_futures::yield_now().await;
    }
    0
}

/// Compare a candidate to the ACTIVE image without writing to flash.
///
/// The active length is deduced from the read content, not from the new
/// firmware size. Trailing `0xFF` are truncated on both sides, then the CRC is
/// computed only on the useful prefix, even if the last read overflows onto
/// erased bytes.
///
/// # Parameters
/// - `active`: ACTIVE zone delimited by `__BL_NET_START` and `__BL_NET_LEN`.
/// - `candidate_len`: useful length of the candidate, non-zero.
/// - `candidate_crc`: IEEE CRC-32 of the candidate's useful prefix.
///
/// # Errors
/// - `Error::InvalidPacket` if the size is zero, not representable, or if the
///   computed active prefix cannot be re-read.
#[cfg(all(feature = "ota", feature = "check"))]
async fn active_firmware_matches(
    active: &[u8],
    candidate_len: u32,
    candidate_crc: u32,
) -> Result<bool, Error> {
    if candidate_len == 0 {
        return Err(Error::InvalidPacket);
    }
    let candidate_len = usize::try_from(candidate_len).map_err(|_| Error::InvalidPacket)?;
    let active_len = active_content_len(active).await;
    // Any different useful length authorizes the flash, including for a larger
    // candidate or a simple prefix of the active image.
    if candidate_len != active_len {
        return Ok(false);
    }
    let content = active.get(..active_len).ok_or(Error::InvalidPacket)?;
    let mut hasher = crc32fast::Hasher::new();
    // Only useful bytes are hashed: the excess read tail is truncated.
    for chunk in content.chunks(ACTIVE_COMPARE_CHUNK) {
        hasher.update(chunk);
        embassy_futures::yield_now().await;
    }
    Ok(hasher.finalize() == candidate_crc)
}

/// Permanent UDP server.
///
/// - `PORT`: listening port (generic const, default 4242).
///
/// Protocol timings (retransmission delay, inactivity threshold, boot
/// validation window) are constants of the [`crate::protocol`] module:
/// [`crate::protocol::RETRANSMIT_MS`], [`crate::protocol::IDLE_MS`], and
/// [`crate::protocol::VALIDATE_TIMEOUT_MS`].
pub struct NetBootServer<'a, const PORT: u16 = 4242> {
    /// Shared UDP socket (log + OTA).
    socket: Option<UdpSocket<'a>>,
    /// State of the current connection.
    state: ConnectionState,
    /// Endpoint of the active client.
    client: Option<IpEndpoint>,
    /// Timestamp of the last received packet (ms).
    last_activity_ms: u32,
    /// `true` if a `Validate` frame was received since startup. After a swap,
    /// [`Self::run`] then confirms the image to the bootloader.
    boot_validated: bool,
    /// `true` once a `SessionOta` handshake has been accepted since the
    /// validation window was armed (or since [`Self::reset`]). The protocol
    /// requires this handshake before any `Validate` frame: a client that
    /// opened only a logs session must not be able to confirm the boot.
    ota_handshake_done: bool,
    /// Boot validation delay armed via [`Self::arm_boot_validation`]
    /// (`None` = validation not armed, normal behavior).
    validate_timeout_ms: Option<u32>,
    /// Instant (`now_ms`) of the start of the validation window, fixed at the
    /// first iteration of [`Self::run`] after arming.
    validate_start_ms: Option<u32>,
    /// Current time (ms) provided by the caller via [`Self::set_now_ms`].
    now_ms: u32,
    /// Internal buffer for the NACK / Error packet payload (u32 LE).
    #[cfg(feature = "ota")]
    nack_buf: [u8; 4],
    /// OTA receiver (single CHUNK_SIZE buffer).
    #[cfg(feature = "ota")]
    ota_rx: crate::transport::OrderedReceiver<{ crate::protocol::CHUNK_SIZE as usize }>,
    /// `true` if a new OTA session was opened and the updater must be reset
    /// before the next chunk (the updater is asynchronous: the reset is
    /// delegated to the `run()` loop).
    #[cfg(feature = "ota")]
    ota_reset_pending: bool,
    /// `true` after candidate validation with `check`. An empty handshake
    /// leaves this field at `false` and thus does not allow sending `Data`.
    #[cfg(all(feature = "ota", feature = "check"))]
    ota_armed: bool,
    /// Ed25519 public key hard-compiled into the firmware (static reference),
    /// used with the `secure` feature to verify the FIN packet signature.
    #[cfg(feature = "secure")]
    pub_key: &'a [u8; 32],
    /// Sequence number of the `Ok` authorizing a restart, set by
    /// [`Self::handle_packet`] and consumed by [`Self::run`] (bounded wait
    /// for the PC's `Ack`, then [`RunExit::RestartRequested`]). All modes:
    /// in non-secure mode the restart is authorized without key exchange.
    restart_authorized: Option<u32>,
    /// Buffer for the error-code payloads (u32 LE, error-code form
    /// with `header.seq` = 0 — NACK discriminant, see the protocol module
    /// doc) emitted by the restart and device-id refusals.
    #[cfg(any(feature = "secure", feature = "device-id"))]
    err_buf: [u8; 4],
    /// Boot seed drawn once at boot from the hardware TRNG by the
    /// application, provided at construction ([`Self::new`], `secure`
    /// feature). Mandatory: the constructor cannot be called without it.
    #[cfg(feature = "secure")]
    boot_seed: [u8; 32],
    /// Endpoint of the client that has completed challenge-response
    /// authentication (`secure` mode). Once set, all privileged requests
    /// (`SessionLogs`, `SessionOta`, `RestartRequest`) from this endpoint
    /// are processed directly without a new challenge, for the duration of
    /// the connection. Cleared on [`Self::reset`].
    #[cfg(feature = "secure")]
    authenticated_client: Option<IpEndpoint>,
    /// Session-opening or restart request awaiting challenge-response
    /// authentication (`secure` mode). Set when a privileged request arrives
    /// from a non-authenticated client; consumed by `SessionSignature`.
    /// Bound to the requesting endpoint: a signature from another sender is
    /// refused without consuming it.
    #[cfg(feature = "secure")]
    pending_session_auth: Option<PendingSessionAuth>,
    /// Stored payload of a `SessionOta` request authenticated by the last
    /// `SessionSignature` (`secure` + `ota` + `check`). The session is
    /// opened optimistically by [`Self::handle_packet`]; [`Self::run`]
    /// evaluates the candidate AFTER authentication (the pre-dispatch
    /// evaluation is skipped for unauthenticated senders, see
    /// [`Self::candidate_evaluation_allowed`]) and tears the session down
    /// on refusal, in the same loop iteration — before any `Data` can be
    /// processed. Consumed by [`Self::run`], cleared by [`Self::reset`].
    #[cfg(all(feature = "secure", feature = "ota", feature = "check"))]
    authenticated_ota_payload: Option<([u8; MAX_AUTH_PAYLOAD], usize)>,
    /// Bytes of the current session challenge (payload borrow of the
    /// `SessionChallenge` response).
    #[cfg(feature = "secure")]
    session_challenge_buf: [u8; SESSION_CHALLENGE_SIZE],
    /// Timestamp of the last session challenge emission (rate limiting).
    #[cfg(feature = "secure")]
    last_session_challenge_ms: Option<u32>,
    /// Device identifier verified in every session-opening request
    /// (`device-id` feature), provided at construction ([`Self::new`]).
    /// Session-opening requests (`SessionLogs`, `SessionOta`,
    /// `RestartRequest`) carry it in their payload; a mismatch is refused
    /// with `Error::BadState`. Intra-session frames inherit the verified
    /// session.
    #[cfg(feature = "device-id")]
    device_id: &'a [u8],
    /// Test-only: bypass session-level authentication. Set by
    /// [`Self::new_for_test`] so that tests unrelated to security keep the
    /// pre-auth behavior; secure-specific tests use [`Self::build`]
    /// directly (which leaves this `false`).
    #[cfg(all(test, feature = "secure"))]
    test_bypass_auth: bool,
}

impl<'a, const PORT: u16> NetBootServer<'a, PORT> {
    /// Shared constructor: feature-mandatory parameters are cfg-gated, so
    /// each public [`Self::new`] variant only forwards what its feature set
    /// requires. `socket` is `None` only for tests.
    fn build(
        socket: Option<UdpSocket<'a>>,
        #[cfg(feature = "secure")] pub_key: &'a [u8; 32],
        #[cfg(feature = "secure")] boot_seed: [u8; 32],
        #[cfg(feature = "device-id")] device_id: &'a [u8],
    ) -> Self {
        Self {
            socket,
            state: ConnectionState::IDLE,
            client: None,
            last_activity_ms: 0,
            boot_validated: false,
            ota_handshake_done: false,
            validate_timeout_ms: None,
            validate_start_ms: None,
            now_ms: 0,
            #[cfg(feature = "ota")]
            nack_buf: [0u8; 4],
            #[cfg(feature = "ota")]
            ota_rx: crate::transport::OrderedReceiver::new(),
            #[cfg(feature = "ota")]
            ota_reset_pending: false,
            #[cfg(all(feature = "ota", feature = "check"))]
            ota_armed: false,
            #[cfg(feature = "secure")]
            pub_key,
            restart_authorized: None,
            #[cfg(any(feature = "secure", feature = "device-id"))]
            err_buf: [0u8; 4],
            #[cfg(feature = "secure")]
            boot_seed,
            #[cfg(feature = "secure")]
            authenticated_client: None,
            #[cfg(feature = "secure")]
            pending_session_auth: None,
            #[cfg(all(feature = "secure", feature = "ota", feature = "check"))]
            authenticated_ota_payload: None,
            #[cfg(feature = "secure")]
            session_challenge_buf: [0u8; SESSION_CHALLENGE_SIZE],
            #[cfg(feature = "secure")]
            last_session_challenge_ms: None,
            #[cfg(feature = "device-id")]
            device_id,
            #[cfg(all(test, feature = "secure"))]
            test_bypass_auth: false,
        }
    }

    /// Initialize the server on port `PORT` with the provided socket.
    #[cfg(all(not(feature = "secure"), not(feature = "device-id")))]
    pub fn new(socket: UdpSocket<'a>) -> Self {
        Self::build(Some(socket))
    }

    /// Initialize the server on port `PORT` with the provided socket, the
    /// hard-compiled Ed25519 public key, and the boot seed (`secure`
    /// feature). Both are mandatory constructor parameters: impossible to
    /// forget to provide them at compile time. `boot_seed` is drawn once at
    /// boot from the hardware TRNG by the application (32 bytes, RAM only).
    #[cfg(all(feature = "secure", not(feature = "device-id")))]
    pub fn new(socket: UdpSocket<'a>, pub_key: &'a [u8; 32], boot_seed: [u8; 32]) -> Self {
        Self::build(Some(socket), pub_key, boot_seed)
    }

    /// Initialize the server on port `PORT` with the provided socket and the
    /// device identifier (`device-id` feature, mandatory constructor
    /// parameter). The identifier is verified in every session-opening
    /// request (`SessionLogs`, `SessionOta`, `RestartRequest` carry it in
    /// their payload; a mismatch is refused with `Error::BadState`).
    ///
    /// The identifier is a fixed-size array whose length `N` is checked
    /// **statically at compile time**: `N` must be in `1..=MAX_DEVICE_ID_LEN`,
    /// otherwise the crate does not compile (const assertion, error E0080) —
    /// the degenerate configuration "feature enabled, empty identifier"
    /// (which would let `strip_device_id` accept any payload) is impossible.
    /// A caller holding a slice converts it first, e.g.
    /// `<&[u8; 16]>::try_from(slice)?`.
    #[cfg(all(not(feature = "secure"), feature = "device-id"))]
    pub fn new<const N: usize>(socket: UdpSocket<'a>, device_id: &'a [u8; N]) -> Self {
        // Compile-time provisioning check: evaluated for each
        // monomorphization, a violation is a compilation error, never a
        // runtime error.
        const {
            assert!(
                N >= 1 && N <= MAX_DEVICE_ID_LEN,
                "device id must be 1..=MAX_DEVICE_ID_LEN bytes"
            )
        }
        Self::build(Some(socket), device_id)
    }

    /// Initialize the server on port `PORT` with the provided socket, the
    /// hard-compiled Ed25519 public key, the boot seed (`secure` feature),
    /// and the device identifier (`device-id` feature). All are mandatory
    /// constructor parameters: impossible to forget to provide them at
    /// compile time. See the other [`Self::new`] variants for the role of
    /// each parameter. The identifier length `N` is checked **statically at
    /// compile time** (must be in `1..=MAX_DEVICE_ID_LEN`, else compilation
    /// error E0080), like the non-secure variant.
    #[cfg(all(feature = "secure", feature = "device-id"))]
    pub fn new<const N: usize>(
        socket: UdpSocket<'a>,
        pub_key: &'a [u8; 32],
        boot_seed: [u8; 32],
        device_id: &'a [u8; N],
    ) -> Self {
        // Compile-time provisioning check (see the non-secure variant).
        const {
            assert!(
                N >= 1 && N <= MAX_DEVICE_ID_LEN,
                "device id must be 1..=MAX_DEVICE_ID_LEN bytes"
            )
        }
        Self::build(Some(socket), pub_key, boot_seed, device_id)
    }

    /// Internal constructor for tests (without a real socket). Tests needing
    /// specific keys, seed, or device id call [`Self::build`] directly.
    #[cfg(test)]
    fn new_for_test() -> Self {
        let mut s = Self::build(
            None,
            #[cfg(feature = "secure")]
            &[0u8; 32],
            #[cfg(feature = "secure")]
            [0u8; 32],
            #[cfg(feature = "device-id")]
            &[],
        );
        #[cfg(all(test, feature = "secure"))]
        {
            s.test_bypass_auth = true;
        }
        s
    }

    /// Update the current time (ms). To be called periodically by the caller
    /// (e.g. from `embassy_time`) before each loop iteration.
    pub fn set_now_ms(&mut self, now_ms: u32) {
        self.now_ms = now_ms;
    }

    /// Strip and verify the device identifier trailing a session-opening
    /// request payload (`device-id` feature).
    ///
    /// Session-opening requests carry the device identifier at the end of
    /// their payload: `SessionLogs` and `RestartRequest` carry it alone,
    /// `SessionOta` carries `[candidate (8 bytes, optional)] || device_id`.
    /// The firmware knows its own identifier length, so the split is
    /// unambiguous. Intra-session frames (`Data`, `Fin`, `Keepalive`,
    /// `Validate`) are not checked here: they inherit the session opened by
    /// an identifier-verified request.
    ///
    /// # Parameters
    /// - `payload`: raw payload of a session-opening request.
    ///
    /// # Return
    /// The payload without the trailing identifier, or `Err(Error::BadState)`
    /// if the identifier is absent or different (refusal).
    #[cfg(feature = "device-id")]
    fn strip_device_id<'b>(&self, payload: &'b [u8]) -> Result<&'b [u8], Error> {
        // ends_with is true for an empty configured identifier (degenerate
        // configuration: the payload is then unchanged).
        if payload.ends_with(self.device_id) {
            // The length was checked by ends_with: the subtraction cannot
            // underflow.
            Ok(&payload[..payload.len() - self.device_id.len()])
        } else {
            Err(Error::BadState)
        }
    }

    /// Extract the candidate portion of a `SessionOta` payload for
    /// evaluation (`ota` + `check` features).
    ///
    /// With `device-id`, the candidate is the payload without the trailing
    /// device identifier; on identifier mismatch the extraction is empty and
    /// no candidate is evaluated — `handle_packet` (called by `run` after
    /// this extraction) refuses the request with `Error::BadState`, which
    /// stays the authoritative refusal. Without the feature, the length of
    /// a trailing identifier is unknown: the client layout is
    /// `candidate (8 bytes) || device_id`, so the candidate is the first
    /// 8 bytes and any trailing bytes are ignored. A non-empty payload
    /// shorter than a candidate is a probe carrying a short identifier: no
    /// candidate is extracted (the session opens but Data stays disarmed).
    /// A probe whose identifier is 8 bytes or longer is indistinguishable
    /// from a candidate and is extracted as one — the `check` comparison is
    /// best-effort operational safety, not a security boundary (a client
    /// can already present a false candidate).
    ///
    /// # Parameters
    /// - `payload`: raw `SessionOta` payload.
    ///
    /// # Return
    /// The candidate bytes to evaluate, or an empty slice when the payload
    /// carries no candidate.
    #[cfg(all(feature = "ota", feature = "check"))]
    fn candidate_payload<'b>(&self, payload: &'b [u8]) -> &'b [u8] {
        #[cfg(feature = "device-id")]
        {
            match self.strip_device_id(payload) {
                Ok(stripped) => stripped,
                Err(_) => &[],
            }
        }
        #[cfg(not(feature = "device-id"))]
        {
            payload.get(..CANDIDATE_PAYLOAD_SIZE).unwrap_or(&[])
        }
    }

    /// Whether the candidate carried by a `SessionOta` from `src` may be
    /// evaluated before dispatch (`ota` + `check`).
    ///
    /// With `secure`, only an authenticated sender is evaluated: evaluating
    /// before authentication would let an unauthenticated client obtain the
    /// ACTIVE comparison verdict (a `SameFirmware` oracle revealing the
    /// presence of a known image) and trigger full-zone reads/CRC at will.
    /// The unauthenticated request is still stored and challenged by
    /// [`Self::handle_packet`]; its candidate is evaluated after the
    /// signature verification (see `authenticated_ota_payload`).
    ///
    /// # Parameters
    /// - `src`: endpoint of the `SessionOta` sender.
    ///
    /// # Return
    /// `true` if the pre-dispatch evaluation may run for this sender.
    #[cfg(all(feature = "ota", feature = "check"))]
    fn candidate_evaluation_allowed(&self, src: IpEndpoint) -> bool {
        #[cfg(feature = "secure")]
        {
            #[cfg(test)]
            {
                self.test_bypass_auth || self.authenticated_client == Some(src)
            }
            #[cfg(not(test))]
            {
                self.authenticated_client == Some(src)
            }
        }
        #[cfg(not(feature = "secure"))]
        {
            // Trusted network (non-secure mode): no authentication, the
            // evaluation is allowed for any sender.
            let _ = src;
            true
        }
    }

    /// Build an error-code form response (`header.seq` = 0, code u32 LE in
    /// the payload — NACK discriminant, see the protocol module doc) into
    /// the shared error buffer.
    ///
    /// # Errors
    /// Returns `None` if the payload exceeds [`MAX_PAYLOAD`] — impossible
    /// here (4-byte code), kept for consistency with [`Packet::new`].
    #[cfg(any(feature = "secure", feature = "device-id"))]
    fn error_response(&mut self, err: Error) -> Option<Packet<'_>> {
        LittleEndian::write_u32(&mut self.err_buf, err.code());
        Packet::new(PacketType::Error, 0, &self.err_buf)
    }

    /// Configured listening port (generic const `PORT`).
    pub fn port() -> u16 {
        PORT
    }

    /// Current connection state.
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    /// `true` if a `Validate` frame was received since the last [`Self::reset`].
    /// After a swap, [`Self::run`] automatically confirms the boot to the
    /// bootloader when this frame is accepted.
    pub fn is_boot_validated(&self) -> bool {
        self.boot_validated
    }

    /// Arm boot validation. Called automatically by [`Self::run`] when
    /// `validate_timeout_ms` is `Some`: if no `Validate` frame is received
    /// within this delay (e.g. 60,000 ms), the loop returns
    /// [`RunExit::BootNotValidated`] so the caller restarts the SoC and lets
    /// the bootloader perform rollback.
    fn arm_boot_validation(&mut self, timeout_ms: u32) {
        self.validate_timeout_ms = Some(timeout_ms);
        self.validate_start_ms = None;
        // A new window requires a new SessionOta handshake before Validate.
        self.ota_handshake_done = false;
    }

    /// Handle the expiry of the boot validation window, called at each
    /// iteration of [`Self::run`] once the window start is fixed.
    ///
    /// While the window is open, `Validate` frames are acknowledged, even
    /// after a successful [`OtaDriver::mark_booted`]: the first ACK may have
    /// been lost and the PC retransmits until it receives one.
    ///
    /// # Return
    /// - `Some(`[`RunExit::BootNotValidated`]`)` if the window elapsed without
    ///   any validation: the caller must restart the SoC to let the
    ///   bootloader roll back.
    /// - `None` if the window is still open, or if it elapsed after a
    ///   successful validation: the window is then disarmed so the image
    ///   returns to refusing `Validate` (an old validated image must not
    ///   acknowledge `Validate` during a future OTA wait loop).
    fn check_validate_window(&mut self) -> Option<RunExit> {
        let (Some(t), Some(start)) = (self.validate_timeout_ms, self.validate_start_ms) else {
            // Window not armed: nothing to do.
            return None;
        };
        // Window still open: nothing to do.
        if self.now_ms.wrapping_sub(start) < t {
            return None;
        }
        // Window elapsed: roll back without validation, otherwise disarm
        // after a successful validation (the marker is already withheld
        // via `boot_validated`).
        if self.boot_validated {
            self.validate_timeout_ms = None;
            self.validate_start_ms = None;
            None
        } else {
            Some(RunExit::BootNotValidated)
        }
    }

    /// Endpoint of the active client (`None` if none).
    pub fn client(&self) -> Option<IpEndpoint> {
        self.client
    }

    /// Payload of a privileged request after device-id stripping (`secure`
    /// mode). The identifier was already verified by the caller before any
    /// state change; the fallback keeps the raw payload if the strip fails.
    #[cfg(feature = "secure")]
    fn auth_payload<'b>(&self, payload: &'b [u8]) -> &'b [u8] {
        #[cfg(feature = "device-id")]
        {
            match self.strip_device_id(payload) {
                Ok(p) => p,
                Err(_) => payload,
            }
        }
        #[cfg(not(feature = "device-id"))]
        {
            payload
        }
    }

    /// Store a privileged request awaiting challenge-response authentication
    /// and emit the `SessionChallenge` (`secure` mode). Shared by the
    /// `SessionLogs`/`SessionOta` and `RestartRequest` branches: the request
    /// is bound to `src` and processed once a valid `SessionSignature` from
    /// the same endpoint is received.
    ///
    /// Rate-limited against spam: returns `None` (silent drop) if a challenge
    /// was emitted less than [`SESSION_CHALLENGE_MIN_INTERVAL_MS`] ago.
    ///
    /// Single pending slot: while a challenge is in progress (not expired),
    /// any new privileged request is silently dropped instead of overwriting
    /// the stored request — another endpoint could otherwise steal the slot
    /// and deny service to the legitimate client. An expired challenge
    /// recycles the slot, so a lost challenge packet only delays the client
    /// by [`SESSION_CHALLENGE_TIMEOUT_MS`].
    ///
    /// # Parameters
    /// - `src`: endpoint of the requesting client.
    /// - `ptype`, `seq`: packet type and sequence number of the request.
    /// - `payload`: request payload after device-id stripping.
    /// - `now_ms`: current timestamp (ms).
    #[cfg(feature = "secure")]
    fn issue_session_challenge(
        &mut self,
        src: IpEndpoint,
        ptype: PacketType,
        seq: u32,
        payload: &[u8],
        now_ms: u32,
    ) -> Option<Packet<'_>> {
        // Refuse any new privileged request while a challenge is in
        // progress: the single pending slot must not be stolen by another
        // endpoint (denial of service against the legitimate client).
        // Silent drop, like the rate limiting: no response that could be
        // mistaken for an acceptance by the `check` arming logic in `run()`.
        if let Some(pending) = self.pending_session_auth
            && now_ms.wrapping_sub(pending.issued_ms) <= SESSION_CHALLENGE_TIMEOUT_MS
        {
            #[cfg(feature = "defmt")]
            defmt::warn!("session: challenge already pending");
            return None;
        }
        // Rate limiting against spam.
        if let Some(last) = self.last_session_challenge_ms
            && now_ms.wrapping_sub(last) < SESSION_CHALLENGE_MIN_INTERVAL_MS
        {
            #[cfg(feature = "defmt")]
            defmt::warn!("session: challenge rate-limited");
            return None;
        }
        // Store the request (payload after device-id stripping) so it can be
        // processed once the signature is verified.
        let payload_len = payload.len().min(MAX_AUTH_PAYLOAD);
        let mut auth = PendingSessionAuth {
            client: src,
            request_ptype: ptype,
            request_seq: seq,
            payload_buf: [0u8; MAX_AUTH_PAYLOAD],
            payload_len,
            issued_ms: now_ms,
        };
        if let Some(dst) = auth.payload_buf.get_mut(..payload_len) {
            dst.copy_from_slice(&payload[..payload_len]);
        }
        self.pending_session_auth = Some(auth);
        // Challenge derives from the boot seed and the embassy-time monotonic
        // clock, same mechanism as the restart challenge-response.
        self.session_challenge_buf = crate::restart::derive_challenge(&self.boot_seed, now_ms);
        self.last_session_challenge_ms = Some(now_ms);
        Packet::new(
            PacketType::SessionChallenge,
            seq,
            &self.session_challenge_buf,
        )
    }

    /// Process a packet received from a sender.
    ///
    /// # Parameters
    /// - `src`: sender endpoint.
    /// - `packet`: deserialized packet.
    /// - `now_ms`: current timestamp in milliseconds.
    ///
    /// # Return
    /// - `Some(response)`: packet to send back to the client.
    /// - `None`: packet processed without response (or ignored sender).
    pub fn handle_packet(
        &mut self,
        src: IpEndpoint,
        packet: &Packet,
        now_ms: u32,
    ) -> Option<Packet<'_>> {
        // Single connection: if a session is active, ignore other senders
        // BEFORE updating activity.
        if let Some(c) = self.client
            && c != src
        {
            return None;
        }

        // Activity update (only for the active client). A Data/Fin/Probe
        // packet without an active OTA session does not update activity.
        let is_ota_traffic = matches!(
            packet.header.ptype,
            PacketType::Data | PacketType::Fin | PacketType::Probe
        );
        #[cfg(feature = "ota")]
        let ota_active = self.state.ota;
        #[cfg(not(feature = "ota"))]
        let ota_active = false;
        if !is_ota_traffic || ota_active {
            self.last_activity_ms = now_ms;
        }

        match packet.header.ptype {
            // Privileged requests: session opening (logs/OTA) and restart.
            // Same socket, same dispatch (no parallel channel), same
            // session-level challenge-response in `secure` mode.
            PacketType::SessionLogs | PacketType::SessionOta | PacketType::RestartRequest => {
                // Device identifier verification (`device-id` feature):
                // privileged requests carry the identifier at the end of
                // their payload. A mismatch is refused BEFORE any state
                // change (error-code form, header.seq = 0).
                #[cfg(feature = "device-id")]
                if let Err(err) = self.strip_device_id(packet.payload) {
                    return self.error_response(err);
                }

                // Session-level authentication (`secure` feature): if the
                // client has not yet proven possession of the private key,
                // store the request and emit a challenge instead of
                // processing it. Once authenticated, all subsequent requests
                // from this endpoint are processed directly. The sender
                // becomes the active client only once authenticated: while a
                // challenge is pending, `client` stays unset (the idle
                // timeout is disabled in the idle state, a client posed here
                // would never be released and would lock out every other
                // endpoint indefinitely if the challenge is never answered).
                #[cfg(feature = "secure")]
                let needs_auth = {
                    #[cfg(test)]
                    {
                        !self.test_bypass_auth && self.authenticated_client != Some(src)
                    }
                    #[cfg(not(test))]
                    {
                        self.authenticated_client != Some(src)
                    }
                };
                #[cfg(feature = "secure")]
                if needs_auth {
                    // Store the request and emit a challenge; the stored
                    // request is processed once a valid signature from the
                    // same endpoint arrives.
                    return self.issue_session_challenge(
                        src,
                        packet.header.ptype,
                        packet.header.seq,
                        self.auth_payload(packet.payload),
                        now_ms,
                    );
                }

                // Authenticated (`secure` mode) or trusted network
                // (non-secure mode): process the request directly.
                match packet.header.ptype {
                    #[cfg(feature = "udp-log")]
                    PacketType::SessionLogs => {
                        // The same client can open logs during OTA (and vice
                        // versa): both sessions are independent.
                        self.client = Some(src);
                        self.state.logs = true;
                        Packet::new(PacketType::Ack, packet.header.seq, &[])
                    }
                    #[cfg(feature = "ota")]
                    PacketType::SessionOta => {
                        self.client = Some(src);
                        // Handshake done: Validate frames are now acceptable
                        // while the validation window is open. Idempotent:
                        // a duplicate SessionOta keeps the flag set.
                        self.ota_handshake_done = true;
                        // A SessionOta received while an OTA session is already
                        // active is a duplicate (delayed or retransmitted
                        // datagram): the handshake is idempotent. Re-emit the
                        // Ack but do NOT reset the receiver, the flash offset
                        // (ota_reset_pending) or the `check` arming — that
                        // would restart the transfer at zero or disarm Data.
                        if !self.state.ota {
                            self.state.ota = true;
                            // New OTA session: reset the receiver to zero
                            // (expected sequence = 0) and request updater reset
                            // (flash offset / expected CRC) — executed in `run()`
                            // because asynchronous.
                            self.ota_rx = crate::transport::OrderedReceiver::new();
                            self.ota_reset_pending = true;
                            // With `check`, only `run()` re-arms after validation.
                            #[cfg(feature = "check")]
                            {
                                self.ota_armed = false;
                            }
                        }
                        // Also activate logs to the same client during OTA.
                        #[cfg(feature = "udp-log")]
                        {
                            self.state.logs = true;
                        }
                        // The PC can confirm it joined the image whose boot is
                        // pending, without confusing the old firmware. The
                        // marker is announced only while the validation is
                        // still awaited: once the boot is validated, the ACK
                        // no longer carries it even though the window stays
                        // open to acknowledge retransmitted Validate frames.
                        let ack_payload: &[u8] =
                            if self.validate_timeout_ms.is_some() && !self.boot_validated {
                                &crate::protocol::BOOT_PENDING_MARKER
                            } else {
                                &[]
                            };
                        Packet::new(PacketType::Ack, packet.header.seq, ack_payload)
                    }
                    // Restart: authorized directly in non-secure mode
                    // (trusted network, no key exchange); in `secure` mode
                    // the client is authenticated at this point (the
                    // challenge-response succeeded). Same single-connection
                    // convention as the session requests: the sender becomes
                    // the active client once authorized.
                    PacketType::RestartRequest => {
                        self.client = Some(src);
                        self.restart_authorized = Some(packet.header.seq);
                        Packet::new(PacketType::Ok, packet.header.seq, &[])
                    }
                    _ => None,
                }
            }
            PacketType::Keepalive => {
                // Keepalive: note activity, no response.
                None
            }
            PacketType::Validate => {
                // Validation sent by the PC after the SessionOta → Ack
                // handshake: the link is bidirectional. Refuse Validate outside
                // an open validation window or without the handshake: a client
                // that opened only a logs session must not confirm the boot.
                // The ACK serves the PC to
                // distinguish the new firmware from the still-active old image.
                // After a successful mark_booted() the window stays open until
                // its expiry, so a retransmitted Validate (first ACK lost) is
                // still acknowledged; `run()` does not call mark_booted() again
                // (`confirm_boot` requires !boot_validated). Once the window
                // expires it is disarmed and Validate is refused again, so an
                // old validated image cannot acknowledge Validate during a
                // future OTA wait loop.
                if self.state.is_idle()
                    || !self.ota_handshake_done
                    || self.validate_timeout_ms.is_none()
                {
                    return None;
                }
                self.boot_validated = true;
                Packet::new(PacketType::Ack, packet.header.seq, &[])
            }
            PacketType::Probe => {
                // Fallback probe: only accepted if an OTA session is active.
                #[cfg(not(feature = "ota"))]
                {
                    None
                }
                #[cfg(feature = "ota")]
                {
                    if !self.state.ota {
                        return None;
                    }
                    #[cfg(feature = "check")]
                    if !self.ota_armed {
                        // Same guard as Data: with `check`, an empty
                        // handshake is not enough (error-code form,
                        // header.seq = 0 — NACK discriminant).
                        LittleEndian::write_u32(&mut self.nack_buf, Error::BadState.code());
                        return Packet::new(PacketType::Error, 0, &self.nack_buf);
                    }
                    // Record the announced chunk size so that receive()
                    // rejects any Data for this seq at an obsolete size
                    // (delayed pre-probe emission, UDP reordering).
                    match self
                        .ota_rx
                        .receive_probe(packet.header.seq, packet.payload)
                    {
                        Ok(()) => {
                            // Announcement recorded: answer with a NACK
                            // carrying the expected seq so the PC learns
                            // whether it still expects the probed chunk
                            // (NotAccepted) or has moved on (Expects).
                            let nack = self.ota_rx.nack(Error::InvalidPacket, &mut self.nack_buf);
                            nack
                        }
                        Err(Error::Duplicate) if !self.ota_rx.is_pending() => {
                            // Probe for an already-accepted chunk: re-emit
                            // the Ok of the last accepted chunk, like a
                            // duplicated Data (the PC detects the delayed
                            // Ok and advances at the frozen size).
                            self.ota_rx.ack_ok()
                        }
                        Err(err) => {
                            // Out of order, malformed probe, or duplicate
                            // still pending: NACK with the expected seq.
                            let nack = self.ota_rx.nack(err, &mut self.nack_buf);
                            nack
                        }
                    }
                }
            }
            PacketType::Data | PacketType::Fin => {
                // OTA data: only accepted if an OTA session is active.
                #[cfg(not(feature = "ota"))]
                {
                    None
                }
                #[cfg(feature = "ota")]
                {
                    if !self.state.ota {
                        return None;
                    }
                    #[cfg(feature = "check")]
                    if !self.ota_armed {
                        // With `check`, an empty handshake is not enough:
                        // requiring prior comparison prevents any bypass by an
                        // old client. Without `check`, this guard is absent.
                        // Error-code form: header.seq = 0 (NACK discriminant,
                        // see the protocol module doc).
                        LittleEndian::write_u32(&mut self.nack_buf, Error::BadState.code());
                        return Packet::new(PacketType::Error, 0, &self.nack_buf);
                    }
                    // Process the packet via the ordered receiver (CRC already
                    // verified by Packet::read_from). A Data payload is a
                    // flash chunk: it stays in the receiver buffer (pending)
                    // for the `run()` loop to consume via `take_pending_chunk()`
                    // and write directly to flash BEFORE emitting the OK. A
                    // Fin payload (global CRC or signature) is control data:
                    // it is ordering-checked only and must NEVER become a
                    // pending chunk — otherwise the next non-Fin packet would
                    // consume it and write it to flash with its own CRC.
                    let received = if packet.header.ptype == PacketType::Fin {
                        self.ota_rx
                            .receive_control(packet.header.seq, packet.payload)
                    } else {
                        self.ota_rx.receive(packet.header.seq, packet.payload)
                    };
                    if let Err(err) = received {
                        // Duplicate of an already-written chunk (typically a
                        // retransmission after the Ok was lost on the return
                        // path): re-emit the Ok of the last accepted chunk so
                        // the sender can advance, instead of a NACK that would
                        // trap it in retransmissions until timeout. Guarded
                        // by `!is_pending()`: the Ok must never pace the
                        // sender ahead of the flash write — a duplicate of
                        // the chunk still awaiting write keeps the NACK
                        // behavior below.
                        if err == Error::Duplicate && !self.ota_rx.is_pending() {
                            return self.ota_rx.ack_ok();
                        }
                        // Other rejections (out of order, empty payload,
                        // buffer full, duplicate still pending): emit a NACK
                        // with the expected seq.
                        return self.ota_rx.nack(err, &mut self.nack_buf);
                    }
                    // A FIN packet closes the OTA session (logs can remain
                    // active if the client wishes).
                    if packet.header.ptype == PacketType::Fin {
                        self.state.ota = false;
                        #[cfg(feature = "check")]
                        {
                            self.ota_armed = false;
                        }
                        // If no session remains, release the client: the idle
                        // timeout is disabled in the idle state, so keeping a
                        // stale client would ignore any new endpoint (e.g. a
                        // new PC process with another UDP port) indefinitely,
                        // even after a verification failure reported to the
                        // old client.
                        if self.state.is_idle() {
                            self.client = None;
                        }
                    }
                    Packet::new(PacketType::Ok, packet.header.seq, &[])
                }
            }
            #[cfg(feature = "secure")]
            PacketType::SessionSignature => {
                let Some(pending) = self.pending_session_auth else {
                    return self.error_response(Error::BadState);
                };
                // The challenge is bound to the endpoint that requested it:
                // a signature from any other sender is refused WITHOUT
                // consuming the pending request, so another endpoint can
                // neither burn the challenge (denial of service against the
                // legitimate client) nor replay a captured signature to
                // become the authenticated client.
                if pending.client != src {
                    #[cfg(feature = "defmt")]
                    defmt::warn!(
                        "session: signature from unexpected port {}",
                        src.port
                    );
                    return self.error_response(Error::BadState);
                }
                // The challenge is single-use: consumed by ANY signature
                // attempt from the requesting endpoint, valid or not
                // (anti-replay).
                self.pending_session_auth = None;
                // Short-lived challenge: an answer after the deadline is
                // rejected (exactly at the deadline is still valid).
                if now_ms.wrapping_sub(pending.issued_ms) > SESSION_CHALLENGE_TIMEOUT_MS {
                    #[cfg(feature = "defmt")]
                    defmt::warn!("session: expired challenge");
                    return self.error_response(Error::BadState);
                }
                let Some(signature) = packet
                    .payload
                    .get(..SESSION_SIGNATURE_SIZE)
                    .and_then(|s| <[u8; SESSION_SIGNATURE_SIZE]>::try_from(s).ok())
                else {
                    return self.error_response(Error::InvalidPacket);
                };
                // The signed message binds the challenge and the command
                // type (derived from the original request packet type): a
                // signature captured for another command is rejected. The
                // device identifier is NOT bound into the signature (see
                // encode_session_signature_message): with the `device-id`
                // feature it is enforced by the payload check performed
                // before the challenge was emitted; without the feature a
                // client presenting an identifier must still authenticate.
                // Verify the signature using the shared session message
                // encoding (challenge || command_type).
                let verified = {
                    let mut buf = [0u8; SESSION_MESSAGE_MAX];
                    let Some(message) = crate::protocol::encode_session_signature_message(
                        &mut buf,
                        &self.session_challenge_buf,
                        pending.command_type(),
                    ) else {
                        return self.error_response(Error::InvalidPacket);
                    };
                    let mut hasher = salty::Sha512::new();
                    hasher.update(message);
                    let digest = hasher.finalize();
                    let Ok(pk) = salty::PublicKey::try_from(self.pub_key) else {
                        return self.error_response(Error::BadSignature);
                    };
                    let sig = salty::Signature::from(&signature);
                    pk.verify(&digest, &sig).is_ok()
                };
                if !verified {
                    #[cfg(feature = "defmt")]
                    defmt::warn!("session: invalid signature from port {}", src.port);
                    return self.error_response(Error::BadSignature);
                }
                // Authenticated: mark the client for the session, then
                // process the stored request as if it had just arrived.
                // The response carries the SessionSignature packet's seq
                // (not the original request's seq), so the PC can
                // unambiguously match it to the signature it just sent.
                self.authenticated_client = Some(src);
                self.client = Some(src);
                let resp_seq = packet.header.seq;
                match pending.request_ptype {
                    PacketType::SessionLogs => {
                        #[cfg(feature = "udp-log")]
                        {
                            self.state.logs = true;
                            Packet::new(PacketType::Ack, resp_seq, &[])
                        }
                        #[cfg(not(feature = "udp-log"))]
                        {
                            None
                        }
                    }
                    PacketType::SessionOta => {
                        #[cfg(feature = "ota")]
                        {
                            self.ota_handshake_done = true;
                            if !self.state.ota {
                                self.state.ota = true;
                                self.ota_rx = crate::transport::OrderedReceiver::new();
                                self.ota_reset_pending = true;
                                #[cfg(feature = "check")]
                                {
                                    // The session is opened optimistically: with
                                    // `secure` + `check`, the pre-dispatch
                                    // evaluation is skipped for unauthenticated
                                    // senders (see candidate_evaluation_allowed),
                                    // so run() evaluates the stored candidate
                                    // AFTER this authentication and tears the
                                    // session down on refusal (same loop
                                    // iteration, before any Data). Arm Data only
                                    // if a candidate prefix is present in the
                                    // stored payload: with `device-id` the
                                    // stored payload is the stripped candidate
                                    // (8 bytes) or empty (probe); without the
                                    // feature it is the whole payload
                                    // (`candidate || device_id` or a bare
                                    // identifier), and a short identifier
                                    // probe must NOT arm Data.
                                    self.ota_armed =
                                        pending.payload().len() >= CANDIDATE_PAYLOAD_SIZE;
                                    // Hand the stored payload to run() for the
                                    // post-authentication evaluation.
                                    let payload = pending.payload();
                                    let n = payload.len().min(MAX_AUTH_PAYLOAD);
                                    let mut buf = [0u8; MAX_AUTH_PAYLOAD];
                                    if let (Some(dst), Some(bytes)) =
                                        (buf.get_mut(..n), payload.get(..n))
                                    {
                                        dst.copy_from_slice(bytes);
                                        self.authenticated_ota_payload = Some((buf, n));
                                    }
                                }
                            }
                            #[cfg(feature = "udp-log")]
                            {
                                self.state.logs = true;
                            }
                            let ack_payload: &[u8] =
                                if self.validate_timeout_ms.is_some() && !self.boot_validated {
                                    &crate::protocol::BOOT_PENDING_MARKER
                                } else {
                                    &[]
                                };
                            Packet::new(PacketType::Ack, resp_seq, ack_payload)
                        }
                        #[cfg(not(feature = "ota"))]
                        {
                            None
                        }
                    }
                    PacketType::RestartRequest => {
                        self.restart_authorized = Some(resp_seq);
                        Packet::new(PacketType::Ok, resp_seq, &[])
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Check if the connection has been inactive for more than [`IDLE_MS`].
    ///
    /// # Return
    /// - `true` if the connection must be reset.
    pub fn is_idle_timeout(&self, now_ms: u32) -> bool {
        if self.state.is_idle() {
            return false;
        }
        now_ms.wrapping_sub(self.last_activity_ms) >= IDLE_MS
    }

    /// Limit the receive wait to regularly drain pending logs.
    ///
    /// # Parameters
    /// - `timeout_ms`: maximum delay computed by the server loop.
    ///
    /// # Return
    /// Returns the unchanged delay outside a log session, otherwise the minimum
    /// between this delay and `LOG_POLL_MS`.
    #[cfg(feature = "udp-log")]
    fn log_receive_timeout_ms(&self, timeout_ms: u32) -> u32 {
        if self.state.logs {
            timeout_ms.min(LOG_POLL_MS)
        } else {
            timeout_ms
        }
    }

    /// Reset the connection (called after inactivity timeout).
    pub fn reset(&mut self) {
        self.state = ConnectionState::IDLE;
        self.client = None;
        // A challenge issued on the previous connection must not be usable
        // by a new one, and an authorized restart does not survive a
        // connection reset. The anti-replay state (boot seed, counter) is
        // kept: it covers the whole boot duration.
        self.restart_authorized = None;
        #[cfg(feature = "secure")]
        {
            // Session-level authentication does not survive a connection
            // reset: the new client must re-authenticate.
            self.authenticated_client = None;
            self.pending_session_auth = None;
            #[cfg(all(feature = "ota", feature = "check"))]
            {
                // A candidate handed off for post-authentication evaluation
                // must not survive the connection it belongs to.
                self.authenticated_ota_payload = None;
            }
        }
        // The handshake does not carry over to a new connection: the client
        // must re-handshake (SessionOta) before any Validate.
        self.ota_handshake_done = false;
        // `boot_validated` is NOT cleared: it covers the entire boot duration,
        // not just the current connection. Also reset the OTA receiver to avoid
        // a dirty state at the next session.
        #[cfg(feature = "ota")]
        {
            self.ota_rx = crate::transport::OrderedReceiver::new();
            self.ota_reset_pending = false;
            #[cfg(feature = "check")]
            {
                self.ota_armed = false;
            }
        }
    }

    /// Return the OTA chunk pending flash write (receiver buffer), without
    /// intermediate copy. Frees the buffer for the next reception.
    ///
    /// # Return
    /// - `Some(slice)` if a received chunk is ready to be written to flash.
    /// - `None` if no chunk is pending.
    #[cfg(feature = "ota")]
    pub fn take_pending_chunk(&mut self) -> Option<&[u8]> {
        self.ota_rx.take_for_flash()
    }

    /// Send an OTA status packet ([`PacketType::OtaStatus`]) to the client and
    /// wait for its application-level acknowledgement: the PC responds with an
    /// `Ack` packet carrying the same `seq`. Until the `Ack` arrives, the status
    /// is re-emitted (bounded by [`OTA_STATUS_MAX_RETRIES`] attempts of
    /// [`OTA_STATUS_ACK_TIMEOUT_MS`] ms). This wait guarantees that the status
    /// was **received by the PC** before moving to the next step — the
    /// CRC/signature verification that follows can monopolize the loop for
    /// several seconds, and the reset following the `Rebooting` status would
    /// cut short any emission still queued.
    ///
    /// # Parameters
    /// - `status`: status code to transmit.
    /// - `seq`: status sequence number (distinct per status, derived from the
    ///   `Fin` seq); the expected `Ack` carries the same seq.
    /// - `dst`: client endpoint.
    ///
    /// # Return
    /// `true` if the PC acknowledged the status, `false` if the attempt budget
    /// is exhausted (the caller continues anyway: best effort).
    #[cfg(feature = "ota")]
    async fn send_ota_status(
        &mut self,
        status: crate::protocol::OtaStatus,
        seq: u32,
        dst: IpEndpoint,
    ) -> bool {
        let code = [status.to_u8()];
        // 1-byte payload, always accepted by Packet::new.
        let Some(pkt) = Packet::new(PacketType::OtaStatus, seq, &code) else {
            return false;
        };
        let n = pkt.wire_size();
        // Single buffer for both status emission and ACK reception. The
        // status is re-serialized before each send so the received ACK never
        // corrupts the next emission. Saves HEADER_SIZE + 1 bytes.
        let mut buf = [0u8; crate::protocol::RX_BUF];
        // Stop-and-wait: re-emit the status until receiving the PC's Ack.
        for _ in 0..OTA_STATUS_MAX_RETRIES {
            let Some(sock) = self.socket.as_mut() else {
                return false;
            };
            // Re-serialize the status into buf before each send: the ACK
            // reception may have overwritten the beginning of buf.
            {
                let Some(b) = buf.get_mut(..n) else {
                    return false;
                };
                if pkt.write_to(b).is_none() {
                    return false;
                }
            }
            // Time-bounded send to avoid blocking if the driver's emission
            // buffer is full.
            let sent = embassy_time::with_timeout(
                embassy_time::Duration::from_millis(RETRANSMIT_MS as u64),
                sock.send_to(&buf[..n], dst),
            )
            .await;
            if !matches!(sent, Ok(Ok(()))) {
                continue;
            }
            // Drain the emission queue so the status goes on the wire before
            // waiting for the acknowledgement.
            let _ = embassy_time::with_timeout(
                embassy_time::Duration::from_millis(RETRANSMIT_MS as u64),
                sock.flush(),
            )
            .await;
            // Wait for the PC's Ack until the deadline; other packets
            // (keepalive, retransmitted Fin) are ignored during this wait.
            let deadline = embassy_time::Instant::now()
                + embassy_time::Duration::from_millis(OTA_STATUS_ACK_TIMEOUT_MS as u64);
            loop {
                let remaining = deadline.saturating_duration_since(embassy_time::Instant::now());
                if remaining <= embassy_time::Duration::from_millis(0) {
                    break;
                }
                let Some(sock) = self.socket.as_mut() else {
                    return false;
                };
                let received =
                    embassy_time::with_timeout(remaining, sock.recv_from(&mut buf)).await;
                match received {
                    Ok(Ok((len, meta))) => {
                        // Only accept the Ack from the active client carrying
                        // the current status seq.
                        if meta.endpoint != dst {
                            continue;
                        }
                        // Any packet from the client during the status wait
                        // (keepalive, Ack, retransmitted Fin) proves it is
                        // alive: refresh the activity so the inactivity check
                        // cannot reset the session while the verification
                        // monopolizes the loop.
                        self.last_activity_ms = embassy_time::Instant::now().as_millis() as u32;
                        let Some(p) = Packet::read_from(&buf[..len]) else {
                            continue;
                        };
                        if p.header.ptype == PacketType::Ack && p.header.seq == seq {
                            return true;
                        }
                        // Unexpected packet: keep waiting.
                    }
                    // Receive timeout or error: re-emit the status.
                    _ => break,
                }
            }
        }
        false
    }

    /// Wait for the PC acknowledgement of the restart `Ok` (step 5 of the
    /// restart flow).
    ///
    /// This wait only guarantees that the acknowledgement packet was drained
    /// by the network stack before the reset (network latency issue already
    /// observed). It is **bounded** by [`RESTART_ACK_TIMEOUT_MS`]: on
    /// timeout, the caller restarts anyway — the authentication already
    /// succeeded and this wait must never block the firmware.
    ///
    /// # Parameters
    /// - `seq`: sequence number of the `Ok` packet; the expected `Ack`
    ///   carries the same seq.
    /// - `dst`: client endpoint.
    ///
    /// # Return
    /// `true` if the PC acknowledged, `false` on timeout or socket error.
    async fn wait_restart_ack(&mut self, seq: u32, dst: IpEndpoint) -> bool {
        let deadline = embassy_time::Instant::now()
            + embassy_time::Duration::from_millis(RESTART_ACK_TIMEOUT_MS as u64);
        let mut buf = [0u8; crate::protocol::RX_BUF];
        // Bounded wait loop: any packet from another sender or of another
        // type is ignored; only the client's Ack with the Ok seq completes.
        loop {
            let remaining = deadline.saturating_duration_since(embassy_time::Instant::now());
            if remaining <= embassy_time::Duration::from_millis(0) {
                return false;
            }
            let Some(sock) = self.socket.as_mut() else {
                return false;
            };
            let received = embassy_time::with_timeout(remaining, sock.recv_from(&mut buf)).await;
            match received {
                Ok(Ok((len, meta))) => {
                    if meta.endpoint != dst {
                        continue;
                    }
                    // Any packet from the client during this wait proves it
                    // is alive: refresh the activity so the inactivity check
                    // cannot reset the session.
                    self.last_activity_ms = embassy_time::Instant::now().as_millis() as u32;
                    let Some(p) = Packet::read_from(&buf[..len]) else {
                        continue;
                    };
                    if p.header.ptype == PacketType::Ack && p.header.seq == seq {
                        return true;
                    }
                    // Unexpected packet: keep waiting until the deadline.
                }
                // Receive timeout or error: give up (the caller restarts
                // anyway).
                _ => return false,
            }
        }
    }

    /// Serialize an `Error` packet carrying an error code (u32 LE) into `out`.
    ///
    /// This is the **error-code** form of an `Error` packet: `header.seq` is
    /// always **0** so the packet can never satisfy the NACK discriminant
    /// `payload == header.seq` (codes are ≥ 1 — see the `protocol` module
    /// doc). Emitting the failed packet's seq here would reintroduce the
    /// ambiguity when the code numerically equals that seq (e.g. `Flash` = 7
    /// on a `Data` seq 7), making the PC mistake the error for a NACK.
    ///
    /// # Return
    /// - `Some(n)`: number of bytes written into `out`.
    /// - `None` if `out` is too small.
    #[cfg(feature = "ota")]
    fn serialize_error<'b>(out: &'b mut [u8], err: Error, buf: &'b mut [u8; 4]) -> Option<usize> {
        LittleEndian::write_u32(buf, err.code());
        // header.seq = 0: discriminant against the NACK form (payload == seq).
        // 4-byte payload, always accepted by Packet::new.
        let pkt = Packet::new(PacketType::Error, 0, buf)?;
        let n = pkt.wire_size();
        let b = out.get_mut(..n)?;
        pkt.write_to(b).map(|_| n)
    }

    /// Permanent listening loop. **Only one connection at a time**, but log and
    /// OTA sessions of the same client are independent and can coexist.
    ///
    /// The PC sends a keepalive every 1 s; after [`IDLE_MS`] without a packet,
    /// the connection is reset. With the `ota` feature, the loop returns
    /// [`RunExit::OtaCompleted`] as soon as a FIN packet is accepted (firmware
    /// written, verified, and marked valid): the caller must then restart the
    /// SoC so the bootloader switches to the new firmware. If boot validation
    /// was armed (pending swap) and no `Validate` frame is received within the
    /// [`VALIDATE_TIMEOUT_MS`] window, the loop returns
    /// [`RunExit::BootNotValidated`]: the caller restarts the SoC to let the
    /// bootloader perform rollback. Without `ota` nor arming, the loop never
    /// returns.
    ///
    /// `updater` drives flash writing: [`crate::updater::FirmwareUpdater`]
    /// with the `ota` feature, `()` otherwise — a single `run` function in the
    /// API, regardless of the feature set. Each accepted OTA chunk is written
    /// **directly** from the receiver's buffer to the DFU flash,
    /// without intermediate buffer; the "OK" packet is only emitted after the
    /// write, to pace the sender. Pending `defmt` logs are drained and sent to
    /// the client after each processed packet.
    ///
    /// The current time is read via [`embassy_time::Instant::now`] at each
    /// iteration to feed `self.now_ms`.
    ///
    /// If a swap is awaiting confirmation (detected via
    /// [`OtaDriver::swap_pending`], embassy-boot `Swap` state), boot validation
    /// is automatically armed with the [`VALIDATE_TIMEOUT_MS`] window: if no
    /// `Validate` frame is received within this delay, the loop returns
    /// [`RunExit::BootNotValidated`] (the caller restarts the SoC → rollback).
    /// If the socket cannot be bound to the listening port (e.g. port already
    /// in use), the bind is retried every [`BIND_RETRY_MS`] ms forever: the
    /// loop never exits for this reason.
    /// An accepted `Validate` frame calls [`OtaDriver::mark_booted`] before its
    /// acknowledgement. The window then stays open until its expiry so that
    /// retransmitted `Validate` frames (first ACK lost) are still acknowledged,
    /// and is disarmed at expiry (`check_validate_window`). Normal boot:
    /// no wait, the user has nothing to do.
    ///
    /// # Parameters
    /// - `updater`: DFU write driver.
    ///
    /// With the `check` feature, the ACTIVE range is obtained from
    /// `__BL_NET_START` and `__BL_NET_LEN`. Without `check`, no symbol is
    /// required and the behavior is that of the initial protocol.
    pub async fn run<D: OtaDriver>(&mut self, updater: &mut D) -> RunExit {
        #[cfg(all(feature = "ota", feature = "check"))]
        let active = crate::active::from_linker();
        // Automatic detection: pending swap awaiting confirmation → arming.
        if updater.swap_pending().await {
            self.arm_boot_validation(VALIDATE_TIMEOUT_MS);
        }
        // Bind state: the socket is bound on the first loop iteration; while
        // the bind fails, it is retried every BIND_RETRY_MS (see the loop).
        let mut bound = false;
        let mut bind_retry_deadline = embassy_time::Instant::now();
        // Single buffer shared between packet reception and log drain.
        // Reception (recv_from + packet processing) and log drain never
        // overlap: the packet borrow ends when the processing block closes,
        // before log drain starts. Saves RX_BUF bytes.
        let mut buf = [0u8; crate::protocol::RX_BUF];
        loop {
            self.now_ms = embassy_time::Instant::now().as_millis() as u32;
            // Arm the validation window: the start is fixed at the first loop
            // iteration after `arm_boot_validation`.
            if self.validate_timeout_ms.is_some() && self.validate_start_ms.is_none() {
                self.validate_start_ms = Some(self.now_ms);
            }
            // Validation window expiry: without `Validate` received within the
            // armed delay, exit the loop so the caller restarts the SoC
            // (rollback); after a successful validation, the window is disarmed.
            if let Some(exit) = self.check_validate_window() {
                return exit;
            }
            if self.is_idle_timeout(self.now_ms) {
                self.reset();
                updater.reset().await;
            }
            // New OTA session opened from `handle_packet`: updater reset
            // (flash offset + expected CRC) before any chunk.
            #[cfg(feature = "ota")]
            if self.ota_reset_pending {
                self.ota_reset_pending = false;
                updater.reset().await;
            }
            // Reception with timeout: allows periodically checking inactivity
            // even if no packet arrives (otherwise recv_from would block
            // indefinitely and the reset would never trigger). Receive timeout:
            // bounded by the remaining time of the validation window, to not
            // exceed the deadline.
            let mut recv_ms = IDLE_MS;
            // During a log session, waking the server without waiting for a
            // keepalive allows sending frames as soon as they arrive.
            #[cfg(feature = "udp-log")]
            {
                recv_ms = self.log_receive_timeout_ms(recv_ms);
            }
            if let (Some(t), Some(start)) = (self.validate_timeout_ms, self.validate_start_ms)
                && !self.boot_validated
            {
                let elapsed = self.now_ms.wrapping_sub(start);
                if elapsed < t {
                    recv_ms = recv_ms.min(t - elapsed);
                }
            }
            // Bind retry: while the socket is not bound (e.g. port already in
            // use), retry every BIND_RETRY_MS instead of exiting the loop.
            // The wait is bounded by recv_ms so the validation window deadline
            // is never exceeded.
            if !bound && let Some(sock) = self.socket.as_mut() {
                let now = embassy_time::Instant::now();
                if now >= bind_retry_deadline {
                    match sock.bind(IpListenEndpoint {
                        addr: None,
                        port: PORT,
                    }) {
                        Ok(()) => bound = true,
                        Err(_) => {
                            bind_retry_deadline =
                                now + embassy_time::Duration::from_millis(BIND_RETRY_MS as u64);
                        }
                    }
                }
                if !bound {
                    let until_retry =
                        bind_retry_deadline.saturating_duration_since(embassy_time::Instant::now());
                    let wait_ms = recv_ms.min(until_retry.as_millis() as u32).max(1);
                    embassy_time::Timer::after(embassy_time::Duration::from_millis(wait_ms as u64))
                        .await;
                    continue;
                }
            }
            let received = if let Some(sock) = self.socket.as_mut() {
                embassy_time::with_timeout(
                    embassy_time::Duration::from_millis(recv_ms as u64),
                    sock.recv_from(&mut buf),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|(len, meta)| {
                    (
                        len,
                        IpEndpoint {
                            addr: meta.endpoint.addr,
                            port: meta.endpoint.port,
                        },
                    )
                })
            } else {
                None
            };
            // Processing outside the socket borrow.
            if let Some((len, src)) = received
                && let Some(pkt) = Packet::read_from(&buf[..len])
            {
                #[cfg(feature = "ota")]
                let is_fin = pkt.header.ptype == PacketType::Fin;
                #[cfg(feature = "ota")]
                let chunk_crc = pkt.header.crc;
                #[cfg(feature = "ota")]
                let confirm_boot = pkt.header.ptype == PacketType::Validate
                    && self.ota_handshake_done
                    && self.validate_timeout_ms.is_some()
                    && !self.boot_validated;
                // True if the current FIN packet was accepted (swap mark OK).
                #[cfg(feature = "ota")]
                let mut fin_ok = false;
                // With `check`, a non-empty candidate is evaluated before dispatch.
                // Without `check`, the payload is voluntarily ignored as in HEAD.
                // With `secure`, the evaluation only runs for an authenticated
                // sender (see candidate_evaluation_allowed): otherwise an
                // unauthenticated client would obtain the ACTIVE comparison
                // verdict (SameFirmware oracle) and trigger full-zone
                // reads/CRC at will. Its request is still challenged by
                // handle_packet and evaluated after authentication.
                #[cfg(all(feature = "ota", feature = "check"))]
                let sender_accepted = self.client.is_none() || self.client == Some(src);
                #[cfg(all(feature = "ota", feature = "check"))]
                let candidate = if sender_accepted
                    && pkt.header.ptype == PacketType::SessionOta
                    && !pkt.payload.is_empty()
                    && self.candidate_evaluation_allowed(src)
                {
                    // Extract the candidate portion (layout depends on the
                    // `device-id` feature, see candidate_payload); an empty
                    // extraction means no candidate is evaluated.
                    let candidate_payload: &[u8] = self.candidate_payload(pkt.payload);
                    if candidate_payload.is_empty() {
                        None
                    } else {
                        Some(evaluate_candidate(&active, candidate_payload).await)
                    }
                } else {
                    None
                };
                // The ACTIVE comparison can take time during which the
                // client's keepalives queue in the socket: refresh the
                // activity so the inactivity check does not reset the session
                // (and erase the flash offset) before they are read.
                #[cfg(all(feature = "ota", feature = "check"))]
                if candidate.is_some() && sender_accepted {
                    self.last_activity_ms = embassy_time::Instant::now().as_millis() as u32;
                }
                // Last sequence accepted before this dispatch: used below to
                // ensure a FIN triggers finalization only when THIS packet was
                // accepted by the receiver. A retransmitted or duplicate FIN
                // leaves `last_accepted` unchanged and must not re-run
                // finalization outside an OTA session.
                #[cfg(feature = "ota")]
                let prev_last_accepted = self.ota_rx.last_accepted();
                // OTA session state before this dispatch: `last_accepted`
                // persists after the session is closed by a FIN, so the
                // finalization guard below also requires the session to have
                // been active when this packet was dispatched. A retransmitted
                // FIN arriving after the closure (state.ota == false) can then
                // never re-run the statuses and the finalize.
                #[cfg(feature = "ota")]
                let ota_session_active = self.state.ota;
                // Serialize the response BEFORE the flash write to release the
                // borrow on self (resp borrows self via Packet<'_>).
                let mut out = [0u8; crate::protocol::RX_BUF];
                #[cfg(all(feature = "ota", feature = "check"))]
                let mut warning_out = [0u8; crate::protocol::HEADER_SIZE + 4];
                #[cfg_attr(not(feature = "ota"), allow(unused_mut))]
                let mut out_len = {
                    #[cfg(all(feature = "ota", feature = "check"))]
                    {
                        let verdict = candidate.unwrap_or(CandidateVerdict::Accept);
                        if let CandidateVerdict::Reject(error) = verdict {
                            // A refusal also closes any old OTA session: the
                            // client cannot continue sending Data.
                            self.state.ota = false;
                            self.ota_armed = false;
                            self.ota_rx = crate::transport::OrderedReceiver::new();
                            self.ota_reset_pending = true;
                            // Same stale-client release as the FIN path: without
                            // a remaining session, a kept client would block any
                            // new endpoint forever (idle timeout disabled).
                            if self.state.is_idle() {
                                self.client = None;
                            }
                            Self::serialize_error(&mut out, error, &mut self.nack_buf)
                        } else {
                            let response = self.handle_packet(src, &pkt, self.now_ms);
                            let serialized = match response {
                                Some(resp) => {
                                    let n = resp.wire_size();
                                    resp.write_to(&mut out[..n]).map(|_| n)
                                }
                                None => None,
                            };
                            // An accepted candidate, including with warning,
                            // authorizes Data after the Ack. An empty handshake
                            // does not authorize it with `check`. In `secure`
                            // mode, a SessionChallenge response means the
                            // client is not yet authenticated: Data must stay
                            // disarmed until the SessionSignature is verified
                            // (ota_armed is set by the SessionSignature
                            // handler in handle_packet).
                            let is_session_challenge = response
                                .map(|r| r.header.ptype == PacketType::SessionChallenge)
                                .unwrap_or(false);
                            if candidate.is_some() && serialized.is_some() && !is_session_challenge
                            {
                                self.ota_armed = true;
                            }
                            serialized
                        }
                    }
                    #[cfg(not(all(feature = "ota", feature = "check")))]
                    match self.handle_packet(src, &pkt, self.now_ms) {
                        Some(resp) => {
                            let n = resp.wire_size();
                            resp.write_to(&mut out[..n]).map(|_| n)
                        }
                        None => None,
                    }
                };
                // The range warning is best-effort and precedes the Ack. Its loss
                // does not block the flash: it is voluntarily fail-open.
                #[cfg(all(feature = "ota", feature = "check"))]
                #[cfg_attr(not(feature = "secure"), allow(unused_mut))]
                let mut warning_len = match candidate {
                    Some(CandidateVerdict::AcceptWithWarning(error)) if out_len.is_some() => {
                        Self::serialize_error(&mut warning_out, error, &mut self.nack_buf)
                    }
                    _ => None,
                };
                // Post-authentication candidate evaluation (`secure` + `check`):
                // an unauthenticated `SessionOta` is not evaluated before
                // dispatch (see candidate_evaluation_allowed); once its
                // `SessionSignature` is verified, `handle_packet` opens the
                // session optimistically and hands the stored payload here.
                // Evaluate the candidate NOW (authenticated) and tear the
                // session down on refusal — in the same loop iteration, before
                // any `Data` can be processed.
                #[cfg(all(feature = "secure", feature = "ota", feature = "check"))]
                if let Some((payload_buf, payload_len)) = self.authenticated_ota_payload.take()
                {
                    let candidate_bytes = stored_candidate_payload(&payload_buf[..payload_len]);
                    if !candidate_bytes.is_empty() {
                        match evaluate_candidate(&active, candidate_bytes).await {
                            CandidateVerdict::Reject(error) => {
                                // Same teardown as the pre-dispatch refusal: the
                                // optimistically opened session is closed before
                                // any Data is accepted.
                                self.state.ota = false;
                                self.ota_armed = false;
                                self.ota_rx = crate::transport::OrderedReceiver::new();
                                self.ota_reset_pending = true;
                                if self.state.is_idle() {
                                    self.client = None;
                                }
                                out_len =
                                    Self::serialize_error(&mut out, error, &mut self.nack_buf);
                                warning_len = None;
                            }
                            CandidateVerdict::AcceptWithWarning(error) => {
                                // Fail-open: the session stays open and the
                                // warning precedes the Ack, as in the
                                // pre-dispatch path.
                                warning_len = Self::serialize_error(
                                    &mut warning_out,
                                    error,
                                    &mut self.nack_buf,
                                );
                            }
                            CandidateVerdict::Accept => {}
                        }
                        // The ACTIVE comparison can take time during which the
                        // client's keepalives queue in the socket: refresh the
                        // activity like the pre-dispatch evaluation does.
                        self.last_activity_ms =
                            embassy_time::Instant::now().as_millis() as u32;
                    }
                }
                // Validate the new firmware before acknowledging Validate; a
                // failure leaves the delay active so the bootloader can rollback.
                #[cfg(feature = "ota")]
                if confirm_boot && out_len.is_some() {
                    match updater.mark_booted().await {
                        Ok(()) => {
                            // Boot confirmed: the BOOT_PENDING_MARKER is no
                            // longer announced (the SessionOta ACK payload is
                            // gated on `!boot_validated`), but the window stays
                            // open until its expiry so that retransmitted
                            // Validate frames — whose first ACK may have been
                            // lost — are still acknowledged. `confirm_boot`
                            // prevents a second mark_booted(); the window is
                            // disarmed at expiry by check_validate_window().
                        }
                        Err(e) => {
                            self.boot_validated = false;
                            out_len = Self::serialize_error(&mut out, e, &mut self.nack_buf);
                        }
                    }
                }
                // Direct flash write of the received chunk (without
                // intermediate buffer) BEFORE sending the OK (pacing).
                // A Fin payload never becomes pending (receive_control): the
                // `!is_fin` guard is defense in depth so a control payload
                // can never reach write_chunk, even with a stale buffer.
                #[cfg(feature = "ota")]
                if !is_fin && let Some(chunk) = self.take_pending_chunk() {
                    // On flash/CRC failure, the OK response is replaced by an
                    // Error packet carrying the error code, and the reception is
                    // cancelled to allow retransmission.
                    if let Err(e) = updater.write_chunk(chunk, chunk_crc).await {
                        self.ota_rx.rollback_last();
                        out_len = Self::serialize_error(&mut out, e, &mut self.nack_buf);
                    }
                }
                // FIN packet: verification (global CRC or Ed25519 signature
                // with `secure`) then swap marking via the OTA driver. Only
                // finalize if the FIN was accepted by the ordered receiver
                // during THIS dispatch (seq == last_accepted and
                // last_accepted changed) while the OTA session was active:
                // an out-of-sequence, duplicate or retransmitted FIN must
                // never trigger swap marking, even though `last_accepted`
                // persists after the session closure.
                #[cfg(feature = "ota")]
                if is_fin
                    && ota_session_active
                    && self.ota_rx.last_accepted() == Some(pkt.header.seq)
                    && prev_last_accepted != Some(pkt.header.seq)
                {
                    // OTA statuses: end of reception, then start of CRC/signature
                    // verification (can take several seconds in `secure` mode) —
                    // the PC thus distinguishes each phase and can refresh its
                    // wait. Each status carries a distinct seq (Fin seq + offset)
                    // and is only followed after its acknowledgement by the PC.
                    let fin_seq = pkt.header.seq;
                    let _ = self
                        .send_ota_status(crate::protocol::OtaStatus::Received, fin_seq, src)
                        .await;
                    let _ = self
                        .send_ota_status(
                            crate::protocol::OtaStatus::Verifying,
                            fin_seq.wrapping_add(1),
                            src,
                        )
                        .await;
                    // In `secure` mode, the FIN payload contains only the Ed25519
                    // signature (64 B); the public key is the generic const
                    // `PUB_KEY` compiled into the firmware.
                    #[cfg(feature = "secure")]
                    let pk: Option<&[u8; 32]> = Some(self.pub_key);
                    #[cfg(feature = "secure")]
                    let sig: Option<[u8; 64]> =
                        pkt.payload.get(..64).and_then(|s| s.try_into().ok());
                    // In non-secure mode, the Fin payload carries the global
                    // CRC-32 of the firmware (u32 LE, 4 bytes); the header `crc`
                    // field is the CRC-32 of this payload, verified by
                    // `Packet::read_from` like any frame. A payload of less than
                    // 4 bytes is an invalid packet.
                    #[cfg(not(feature = "secure"))]
                    let fin_crc: Option<u32> = pkt
                        .payload
                        .get(..4)
                        .and_then(|s| <[u8; 4]>::try_from(s).ok())
                        .map(u32::from_le_bytes);
                    #[cfg(not(feature = "secure"))]
                    let pk: Option<&[u8; 32]> = None;
                    #[cfg(not(feature = "secure"))]
                    let sig: Option<[u8; 64]> = None;
                    #[cfg(not(feature = "secure"))]
                    let result = match fin_crc {
                        Some(crc) => updater.finalize(crc, pk, sig.as_ref()).await,
                        None => Err(Error::InvalidPacket),
                    };
                    #[cfg(feature = "secure")]
                    let result = updater.finalize(chunk_crc, pk, sig.as_ref()).await;
                    // Any error (global CRC, signature, flash) is reported to the
                    // client via an Error packet instead of the OK.
                    match &result {
                        Ok(()) => {
                            // CRC/signature valid: swap marked, then imminent
                            // restart signal before the final OK.
                            let _ = self
                                .send_ota_status(
                                    crate::protocol::OtaStatus::Verified,
                                    fin_seq.wrapping_add(2),
                                    src,
                                )
                                .await;
                            let _ = self
                                .send_ota_status(
                                    crate::protocol::OtaStatus::Rebooting,
                                    fin_seq.wrapping_add(3),
                                    src,
                                )
                                .await;
                        }
                        Err(_) => {
                            let _ = self
                                .send_ota_status(
                                    crate::protocol::OtaStatus::Invalid,
                                    fin_seq.wrapping_add(2),
                                    src,
                                )
                                .await;
                        }
                    }
                    if let Err(e) = result {
                        out_len = Self::serialize_error(&mut out, e, &mut self.nack_buf);
                    }
                    // The CRC/signature verification can monopolize the loop
                    // for several seconds while the client's keepalives queue
                    // in the socket: refresh the activity so the inactivity
                    // check of the next iterations does not reset the session
                    // (and erase the flash offset) before those keepalives
                    // are read.
                    if self.client == Some(src) {
                        self.last_activity_ms = embassy_time::Instant::now().as_millis() as u32;
                    }
                    fin_ok = result.is_ok();
                }
                // Send the possible warning before the normal response. Both
                // sends are independent: losing the warning must not prevent the
                // Ack nor the fail-open flash.
                #[cfg(all(feature = "ota", feature = "check"))]
                if let Some(n) = warning_len
                    && let Some(sock) = self.socket.as_mut()
                {
                    let _ = embassy_time::with_timeout(
                        embassy_time::Duration::from_millis(RETRANSMIT_MS as u64),
                        sock.send_to(&warning_out[..n], src),
                    )
                    .await;
                }
                // Send the serialized response (after flash write), with timeout
                // to avoid blocking if the driver's emission buffer is full.
                if let Some(n) = out_len
                    && let Some(sock) = self.socket.as_mut()
                {
                    let _ = embassy_time::with_timeout(
                        embassy_time::Duration::from_millis(RETRANSMIT_MS as u64),
                        sock.send_to(&out[..n], src),
                    )
                    .await;
                }
                // FIN accepted: firmware marked valid, yield to drain the final
                // ACK before the hardware reset triggered by the caller.
                #[cfg(feature = "ota")]
                if fin_ok {
                    if let Some(sock) = self.socket.as_mut() {
                        sock.flush().await;
                    }
                    return RunExit::OtaCompleted;
                }
                // Restart authorized by this packet (authenticated
                // challenge-response in `secure` mode, direct authorization
                // in non-secure mode): the `Ok` response was sent above.
                // Wait for the PC's `Ack` so the network stack drains the
                // acknowledgement before the reset — bounded wait: on
                // timeout, restart anyway, the authentication already
                // succeeded. Then exit so the caller resets the SoC
                // (watchdog or system reset).
                if let Some(seq) = self.restart_authorized.take() {
                    if let Some(sock) = self.socket.as_mut() {
                        let _ = sock.flush().await;
                    }
                    let _ = self.wait_restart_ack(seq, src).await;
                    return RunExit::RestartRequested;
                }
            }
            // Drain and send pending defmt logs to the active client, at each
            // loop iteration — even without a received packet, to avoid logs
            // accumulating in the ring during an open log session (including
            // during OTA).
            #[cfg(feature = "udp-log")]
            if self.state.logs
                && let Some(client) = self.client
                && let Some(sock) = self.socket.as_mut()
            {
                // Drain the payload directly into buf[HEADER_SIZE..], then
                // write the header at buf[..HEADER_SIZE]. The buffer is
                // shared with packet reception: the packet borrow ended when
                // the processing block closed above.
                while let Some((seq, len)) =
                    crate::logger::drain_pending_log(&mut buf[crate::protocol::HEADER_SIZE..])
                {
                    let payload =
                        &buf[crate::protocol::HEADER_SIZE..crate::protocol::HEADER_SIZE + len];
                    let crc = crc32fast::hash(payload);
                    let header = crate::protocol::Header {
                        magic: crate::protocol::MAGIC,
                        version: crate::protocol::VERSION,
                        ptype: PacketType::Log,
                        seq,
                        len: len as u16,
                        crc,
                    };
                    let n = crate::protocol::HEADER_SIZE + len;
                    if header
                        .write_to(&mut buf[..crate::protocol::HEADER_SIZE])
                        .is_some()
                    {
                        let _ = embassy_time::with_timeout(
                            embassy_time::Duration::from_millis(RETRANSMIT_MS as u64),
                            sock.send_to(&buf[..n], client),
                        )
                        .await;
                    }
                }
            }
        }
    }

    /// Page / chunk size defined by the protocol.
    pub fn chunk_size() -> u16 {
        crate::protocol::CHUNK_SIZE
    }

    /// Protocol retransmission delay ([`RETRANSMIT_MS`]).
    pub fn retransmit_ms() -> u32 {
        RETRANSMIT_MS
    }

    /// Maximum number of retries.
    pub fn max_retries() -> u8 {
        crate::protocol::MAX_RETRIES
    }

    /// Inactivity threshold before reset ([`IDLE_MS`]).
    pub fn idle_ms() -> u32 {
        IDLE_MS
    }
}

#[cfg(test)]
impl<'a, const PORT: u16> Default for NetBootServer<'a, PORT> {
    fn default() -> Self {
        Self::new_for_test()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    #[cfg(all(feature = "ota", feature = "check"))]
    use std::vec;

    use super::*;
    use embassy_net::{IpAddress, Ipv4Address};

    type Server = NetBootServer<'static, 4242>;

    fn ep(a: u8, p: u16) -> IpEndpoint {
        IpEndpoint {
            addr: IpAddress::Ipv4(Ipv4Address::new(192, 168, 0, a)),
            port: p,
        }
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn session_request_roundtrip() {
        let r = SessionRequest::Logs;
        assert_eq!(
            SessionRequest::from_packet_type(r.to_packet_type()),
            Some(r)
        );
        #[cfg(feature = "ota")]
        {
            let r2 = SessionRequest::OtaUpdate;
            assert_eq!(
                SessionRequest::from_packet_type(r2.to_packet_type()),
                Some(r2)
            );
        }
        assert_eq!(SessionRequest::from_packet_type(PacketType::Data), None);
    }

    #[test]
    fn new_server_is_idle() {
        let s = Server::new_for_test();
        assert_eq!(s.state(), ConnectionState::IDLE);
        assert_eq!(s.client(), None);
        assert_eq!(Server::port(), 4242);
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn logs_session_opens() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &req, 100);
        let ptype = resp.map(|r| r.header.ptype);
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: false,
                logs: true
            }
        );
        assert_eq!(s.client(), Some(ep(1, 5000)));
        assert_eq!(ptype, Some(PacketType::Ack));
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn log_session_limits_receive_wait_for_streaming() {
        let mut s = Server::new_for_test();
        assert_eq!(s.log_receive_timeout_ms(10000), 10000);
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        assert_eq!(s.log_receive_timeout_ms(10000), LOG_POLL_MS);
        assert_eq!(s.log_receive_timeout_ms(50), 50);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn ota_session_ack_is_empty() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(2, 5001), &req, 100);
        let info = resp.map(|r| (r.header.ptype, r.payload.len()));
        #[cfg(feature = "udp-log")]
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: true,
                logs: true
            }
        );
        #[cfg(not(feature = "udp-log"))]
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: true,
                logs: false
            }
        );
        let (ptype, plen) = info.expect("resp");
        assert_eq!(ptype, PacketType::Ack);
        assert_eq!(plen, 0);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn ota_session_ack_marks_a_pending_boot() {
        let mut s = Server::new_for_test();
        s.arm_boot_validation(60_000);
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(2, 5001), &req, 100).expect("ack");
        assert_eq!(resp.header.ptype, PacketType::Ack);
        assert_eq!(resp.payload, &crate::protocol::BOOT_PENDING_MARKER);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn duplicate_session_ota_does_not_reset_active_transfer() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("ota");
        // Simulate the run() loop having consumed the updater reset.
        s.ota_reset_pending = false;
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // Transfer in progress: chunk 0 accepted and flashed.
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &data, 200).expect("data");
        let _ = s.take_pending_chunk();
        // A delayed/duplicate SessionOta must not reset the receiver, request
        // an updater reset (flash offset back to zero), nor disarm the
        // session (with `check`): only the Ack is re-emitted.
        let dup = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &dup, 300).expect("ack");
        assert_eq!(resp.header.ptype, PacketType::Ack);
        assert!(s.state().ota);
        assert!(!s.ota_reset_pending);
        assert_eq!(s.ota_rx.last_accepted(), Some(0));
        assert_eq!(s.ota_rx.expected(), 1);
        #[cfg(feature = "check")]
        assert!(s.ota_armed);
        // The transfer continues at the next expected sequence.
        let data1 = Packet::new(PacketType::Data, 1, &[4, 5, 6]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &data1, 400).expect("data");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert_eq!(resp.header.seq, 1);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn probe_records_announcement_and_nacks_expected() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("ota");
        s.ota_reset_pending = false;
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // Probe announcing a 3-byte chunk for seq 0: NACK carrying the
        // expected seq (0) in both header.seq and payload (discriminant).
        let announced = 3u32.to_le_bytes();
        let probe = Packet::new(PacketType::Probe, 0, &announced).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &probe, 200).expect("nack");
        assert_eq!(resp.header.ptype, PacketType::Error);
        assert_eq!(resp.header.seq, 0);
        assert_eq!(resp.payload, &0u32.to_le_bytes());
        // The probe neither advances the expected seq nor pends a chunk.
        assert_eq!(s.ota_rx.expected(), 0);
        // The announced size is accepted...
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &data, 300).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        let _ = s.take_pending_chunk();
        // ...and the announcement is consumed: the next seq takes any size.
        let data1 = Packet::new(PacketType::Data, 1, &[4, 5]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &data1, 400).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn probe_rejects_stale_size_data() {
        // Regression: a delayed pre-probe emission (obsolete size) must be
        // rejected after the probe announcement, not accepted.
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("ota");
        s.ota_reset_pending = false;
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let announced = 8u32.to_le_bytes();
        let probe = Packet::new(PacketType::Probe, 0, &announced).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &probe, 200).expect("nack");
        // Stale emission at the obsolete size: NACK, nothing accepted.
        let stale = Packet::new(PacketType::Data, 0, &[0xAAu8; 16]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &stale, 300).expect("nack");
        assert_eq!(resp.header.ptype, PacketType::Error);
        assert_eq!(resp.header.seq, 0);
        assert_eq!(resp.payload, &0u32.to_le_bytes());
        assert_eq!(s.ota_rx.expected(), 0);
        // The announced size is still accepted afterwards.
        let fresh = Packet::new(PacketType::Data, 0, &[1u8; 8]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &fresh, 400).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn probe_out_of_order_nacks_expected() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("ota");
        s.ota_reset_pending = false;
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // Probe for a seq above the expected one: NACK carrying expected (0).
        let announced = 8u32.to_le_bytes();
        let probe = Packet::new(PacketType::Probe, 5, &announced).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &probe, 200).expect("nack");
        assert_eq!(resp.header.ptype, PacketType::Error);
        assert_eq!(resp.header.seq, 0);
        assert_eq!(resp.payload, &0u32.to_le_bytes());
    }

    #[cfg(feature = "ota")]
    #[test]
    fn probe_duplicate_reacks_last_ok() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("ota");
        s.ota_reset_pending = false;
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // Chunk 0 accepted and flashed, then a delayed probe for seq 0:
        // the Ok of the last accepted chunk is re-emitted (the PC detects
        // the delayed Ok and advances at the frozen size).
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &data, 200).expect("ok");
        let _ = s.take_pending_chunk();
        let announced = 3u32.to_le_bytes();
        let probe = Packet::new(PacketType::Probe, 0, &announced).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &probe, 300).expect("re-ack");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert_eq!(resp.header.seq, 0);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn probe_ignored_without_ota_session() {
        let mut s = Server::new_for_test();
        let announced = 8u32.to_le_bytes();
        let probe = Packet::new(PacketType::Probe, 0, &announced).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &probe, 100);
        assert!(resp.is_none());
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn other_sender_ignored_when_active() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        let req2 = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(99, 9999), &req2, 200);
        assert!(resp.is_none());
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: false,
                logs: true
            }
        );
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn keepalive_no_response() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        let ka = Packet::new(PacketType::Keepalive, 1, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &ka, 1100);
        assert!(resp.is_none());
    }

    #[cfg(feature = "ota")]
    #[test]
    fn data_packet_acked_only_when_ota_active() {
        let mut s = Server::new_for_test();
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &data, 100);
        assert!(resp.is_none());
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 150);
        let rejected = s.handle_packet(ep(1, 5000), &data, 175).expect("response");
        #[cfg(feature = "check")]
        {
            assert_eq!(rejected.header.ptype, PacketType::Error);
            assert_eq!(rejected.payload, Error::BadState.code().to_le_bytes());
            // Error-code form: header.seq = 0, so the packet cannot satisfy
            // the NACK discriminant payload == header.seq (code >= 1).
            assert_eq!(rejected.header.seq, 0);
        }
        #[cfg(not(feature = "check"))]
        {
            assert_eq!(rejected.header.ptype, PacketType::Ok);
            let _ = s.take_pending_chunk();
        }
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
            let resp = s.handle_packet(ep(1, 5000), &data, 200);
            let r = resp.expect("ack after arming");
            assert_eq!(r.header.ptype, PacketType::Ok);
            assert_eq!(r.header.seq, 0);
        }
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn idle_timeout_detection() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 1000).expect("open");
        assert!(!s.is_idle_timeout(1000));
        assert!(!s.is_idle_timeout(10000));
        assert!(s.is_idle_timeout(11001));
    }

    #[test]
    fn idle_timeout_not_when_idle() {
        let s = Server::new_for_test();
        assert!(!s.is_idle_timeout(999999));
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn reset_clears_state() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        s.reset();
        assert_eq!(s.state(), ConnectionState::IDLE);
        assert_eq!(s.client(), None);
    }

    #[cfg(all(feature = "udp-log", feature = "ota"))]
    #[test]
    fn validate_requires_ota_handshake() {
        let mut s = Server::new_for_test();
        assert!(!s.is_boot_validated());
        let v = Packet::new(PacketType::Validate, 0, &[]).expect("payload within MAX_PAYLOAD");
        // Idle: refused.
        assert!(s.handle_packet(ep(1, 5000), &v, 100).is_none());
        assert!(!s.is_boot_validated());
        // Logs-only session with the window armed: refused. The protocol
        // requires the SessionOta → Ack handshake before Validate; a logs
        // session alone must not confirm the boot (regression test).
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100);
        s.arm_boot_validation(60_000);
        assert!(s.handle_packet(ep(1, 5000), &v, 200).is_none());
        assert!(!s.is_boot_validated());
        // SessionOta handshake, then Validate: accepted.
        let ota = Packet::new(PacketType::SessionOta, 1, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 300)
            .expect("ack handshake");
        let resp = s.handle_packet(ep(1, 5000), &v, 400).expect("ack validate");
        assert_eq!(resp.header.ptype, PacketType::Ack);
        assert_eq!(resp.header.seq, 0);
        assert!(s.is_boot_validated());
        // reset() keeps boot_validated but clears the handshake: a new
        // logs-only connection must not validate either.
        s.reset();
        assert!(s.is_boot_validated());
        s.handle_packet(ep(1, 5000), &req, 500);
        assert!(s.handle_packet(ep(1, 5000), &v, 600).is_none());
    }

    #[cfg(feature = "ota")]
    #[test]
    fn validated_boot_withholds_marker_but_acks_retransmitted_validate() {
        let mut s = Server::new_for_test();
        s.arm_boot_validation(60_000);
        // Handshake while the validation is awaited: the marker is announced.
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(2, 5001), &req, 100).expect("ack");
        assert_eq!(resp.payload, &crate::protocol::BOOT_PENDING_MARKER);
        // First Validate: acknowledged, boot validated, window still open
        // (run() calls mark_booted(); a success keeps the window open).
        let v = Packet::new(PacketType::Validate, 1, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(2, 5001), &v, 200).expect("ack validate");
        assert_eq!(resp.header.ptype, PacketType::Ack);
        assert!(s.is_boot_validated());
        assert!(s.validate_timeout_ms.is_some());
        // Once validated, the handshake ACK no longer announces the marker.
        let resp = s.handle_packet(ep(2, 5001), &req, 300).expect("ack");
        assert_eq!(resp.header.ptype, PacketType::Ack);
        assert!(resp.payload.is_empty());
        // A retransmitted Validate (first ACK lost) is still acknowledged
        // while the window is open.
        let resp = s
            .handle_packet(ep(2, 5001), &v, 400)
            .expect("ack retransmit");
        assert_eq!(resp.header.ptype, PacketType::Ack);
        assert_eq!(resp.header.seq, 1);
    }

    #[test]
    fn check_validate_window_boundaries() {
        let mut s = Server::new_for_test();
        // Disarmed window: nothing to do.
        assert_eq!(s.check_validate_window(), None);
        s.arm_boot_validation(60_000);
        // Window start fixed at the first run() iteration (simulated here).
        s.validate_start_ms = Some(1_000);
        // Window open, including one ms before the deadline.
        s.set_now_ms(30_000);
        assert_eq!(s.check_validate_window(), None);
        s.set_now_ms(60_999);
        assert_eq!(s.check_validate_window(), None);
        assert!(s.validate_timeout_ms.is_some());
        // Exact deadline without validation: rollback exit.
        s.set_now_ms(61_000);
        assert_eq!(s.check_validate_window(), Some(RunExit::BootNotValidated));
        // Elapsed after a successful validation: disarm, no exit.
        let mut s = Server::new_for_test();
        s.arm_boot_validation(60_000);
        s.validate_start_ms = Some(1_000);
        s.boot_validated = true;
        s.set_now_ms(61_000);
        assert_eq!(s.check_validate_window(), None);
        assert_eq!(s.validate_timeout_ms, None);
        assert_eq!(s.validate_start_ms, None);
        // Once disarmed, nothing more to do.
        assert_eq!(s.check_validate_window(), None);
    }

    #[test]
    fn boot_validation_fields_default_to_disarmed() {
        let s = Server::new_for_test();
        assert!(!s.is_boot_validated());
        assert!(!s.ota_handshake_done);
        assert_eq!(s.validate_timeout_ms, None);
        assert_eq!(s.validate_start_ms, None);
    }

    #[test]
    fn config_constants() {
        assert_eq!(Server::chunk_size(), 1024);
        assert_eq!(Server::retransmit_ms(), crate::protocol::RETRANSMIT_MS);
        assert_eq!(Server::max_retries(), crate::protocol::MAX_RETRIES);
        assert_eq!(Server::idle_ms(), crate::protocol::IDLE_MS);
    }

    #[test]
    fn default_works() {
        let s = Server::default();
        assert_eq!(s.state(), ConnectionState::IDLE);
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn duplicate_session_request_from_same_client_is_idempotent() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        let resp = s.handle_packet(ep(1, 5000), &req, 200);
        assert!(resp.is_some());
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: false,
                logs: true
            }
        );
    }

    #[cfg(all(feature = "udp-log", feature = "ota"))]
    #[test]
    fn logs_then_ota_same_client_both_active() {
        let mut s = Server::new_for_test();
        let logs = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &logs, 100).expect("logs");
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: false,
                logs: true
            }
        );
        let ota = Packet::new(PacketType::SessionOta, 1, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &ota, 200);
        assert!(resp.is_some());
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: true,
                logs: true
            }
        );
    }

    #[cfg(all(feature = "udp-log", feature = "ota"))]
    #[test]
    fn ota_then_logs_same_client_both_active() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: true,
                logs: true
            }
        );
        let logs = Packet::new(PacketType::SessionLogs, 1, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &logs, 200);
        assert!(resp.is_some());
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: true,
                logs: true
            }
        );
    }

    #[cfg(all(feature = "udp-log", feature = "ota"))]
    #[test]
    fn fin_closes_ota_but_keeps_logs() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &data, 200).expect("data");
        let _ = s.take_pending_chunk();
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        let fin = Packet::new(PacketType::Fin, 1, &fin_crc).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &fin, 300).expect("fin");
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: false,
                logs: true
            }
        );
        assert_eq!(s.client(), Some(ep(1, 5000)));
    }

    #[cfg(all(feature = "ota", not(feature = "udp-log")))]
    #[test]
    fn fin_without_logs_releases_client() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        let fin = Packet::new(PacketType::Fin, 0, &fin_crc).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &fin, 200).expect("fin");
        // OTA-only mode: the Fin leaves the state idle, so the client must be
        // released — otherwise the disabled idle timeout would let the stale
        // client block any new endpoint indefinitely.
        assert_eq!(s.state(), ConnectionState::IDLE);
        assert_eq!(s.client(), None);
        // A new client (e.g. a new process with another UDP port) is accepted.
        let ota2 = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(2, 6000), &ota2, 300);
        assert!(resp.is_some());
        assert_eq!(s.client(), Some(ep(2, 6000)));
        assert_eq!(
            s.state(),
            ConnectionState {
                ota: true,
                logs: false
            }
        );
    }

    #[cfg(feature = "ota")]
    #[test]
    fn fin_payload_never_becomes_pending_chunk() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // A Data chunk stays pending until consumed by the run loop.
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &data, 200).expect("data");
        assert!(s.take_pending_chunk().is_some());
        // The Fin payload (global CRC) is ordering-checked but must never
        // linger in the pending buffer: no later packet can write it to flash.
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        let fin = Packet::new(PacketType::Fin, 1, &fin_crc).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &fin, 300).expect("fin");
        assert!(s.take_pending_chunk().is_none());
        // The receiver still advanced: the Fin sequence was accepted.
        assert_eq!(s.ota_rx.last_accepted(), Some(1));
        assert_eq!(s.ota_rx.expected(), 2);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn out_of_order_fin_is_nacked_and_not_accepted() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        // Out-of-sequence Fin: NACK, receiver unchanged, session still open.
        let fin = Packet::new(PacketType::Fin, 5, &fin_crc).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &fin, 200).expect("nack");
        assert_eq!(resp.header.ptype, PacketType::Error);
        // NACK form: payload == header.seq (here the expected seq 0) — the
        // discriminant against an error-code packet (header.seq = 0, code >= 1).
        assert_eq!(resp.payload, resp.header.seq.to_le_bytes().as_slice());
        assert_eq!(s.ota_rx.last_accepted(), None);
        assert!(s.state().ota);
        // A Fin carrying the expected sequence is accepted, without pending.
        let fin0 = Packet::new(PacketType::Fin, 0, &fin_crc).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &fin0, 300).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert_eq!(s.ota_rx.last_accepted(), Some(0));
        assert!(s.take_pending_chunk().is_none());
        assert!(!s.state().ota);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn duplicate_data_is_reacknowledged_after_flash_write() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // Chunk 0 accepted, then consumed by the run loop (flash write
        // done, buffer free).
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &data, 200).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert!(s.take_pending_chunk().is_some());
        // Retransmission of chunk 0 (its Ok was lost on the return path):
        // the board re-emits the same Ok instead of a NACK, so the sender
        // can advance instead of retrying until timeout.
        let resp = s.handle_packet(ep(1, 5000), &data, 300).expect("re-ack");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert_eq!(resp.header.seq, 0);
        // The receiver state is untouched by the duplicate.
        assert_eq!(s.ota_rx.expected(), 1);
        assert_eq!(s.ota_rx.last_accepted(), Some(0));
    }

    #[cfg(feature = "ota")]
    #[test]
    fn duplicate_data_still_pending_is_nacked() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &data, 200).expect("ok");
        // Duplicate arriving while the chunk still awaits flash write:
        // NACK with the expected seq — the Ok must never pace the sender
        // ahead of the flash write.
        let resp = s.handle_packet(ep(1, 5000), &data, 300).expect("nack");
        assert_eq!(resp.header.ptype, PacketType::Error);
        // NACK form: payload == header.seq (the expected seq 1).
        assert_eq!(resp.payload, resp.header.seq.to_le_bytes().as_slice());
        assert_eq!(resp.header.seq, 1);
        // The pending chunk is untouched.
        assert_eq!(s.take_pending_chunk(), Some(&[1, 2, 3][..]));
    }

    #[cfg(feature = "ota")]
    #[test]
    fn out_of_order_data_is_nacked() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // Out-of-sequence Data: NACK, receiver unchanged.
        let data = Packet::new(PacketType::Data, 5, &[1, 2, 3]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &data, 200).expect("nack");
        assert_eq!(resp.header.ptype, PacketType::Error);
        assert_eq!(resp.payload, resp.header.seq.to_le_bytes().as_slice());
        assert_eq!(resp.header.seq, 0); // expected seq
        assert_eq!(s.ota_rx.last_accepted(), None);
        assert!(s.take_pending_chunk().is_none());
    }

    #[cfg(feature = "ota")]
    #[test]
    fn retransmitted_fin_after_session_close_is_ignored() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        let fin = Packet::new(PacketType::Fin, 0, &fin_crc).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &fin, 200).expect("fin");
        // The session is closed by the first Fin: a retransmitted Fin is
        // ignored (no response) and cannot re-trigger anything.
        let resp = s.handle_packet(ep(1, 5000), &fin, 300);
        assert!(resp.is_none());
        assert_eq!(s.ota_rx.last_accepted(), Some(0));
        assert!(s.take_pending_chunk().is_none());
    }

    /// Error-code packets must carry `header.seq` = 0 so they can never be
    /// mistaken for a NACK (discriminant `payload == header.seq`), even when
    /// the code numerically equals the seq of the failed packet.
    #[cfg(feature = "ota")]
    #[test]
    fn serialize_error_emits_seq_zero_discriminant() {
        let mut out = [0u8; crate::protocol::RX_BUF];
        let mut buf = [0u8; 4];
        for err in [
            Error::Flash,
            Error::BadCrc,
            Error::BadState,
            Error::SameFirmware,
            Error::InvalidActiveRange,
        ] {
            let n = Server::serialize_error(&mut out, err, &mut buf).expect("serialize");
            let pkt = Packet::read_from(&out[..n]).expect("read back");
            assert_eq!(pkt.header.ptype, PacketType::Error);
            assert_eq!(pkt.header.seq, 0, "error-code form must carry seq 0");
            assert_eq!(pkt.payload, err.code().to_le_bytes().as_slice());
            // The discriminant payload == header.seq must not hold: the code
            // is >= 1 while header.seq is 0.
            assert_ne!(pkt.payload, pkt.header.seq.to_le_bytes().as_slice());
        }
    }

    #[cfg(all(feature = "ota", feature = "check"))]
    fn block_on<F: core::future::Future>(mut future: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let waker = Waker::noop();
        let mut context = Context::from_waker(waker);
        let mut future = unsafe { core::pin::Pin::new_unchecked(&mut future) };
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    #[cfg(all(feature = "ota", feature = "check"))]
    #[test]
    fn active_content_len_handles_erased_tail_and_chunk_boundaries() {
        assert_eq!(block_on(active_content_len(&[])), 0);
        assert_eq!(block_on(active_content_len(&[0xFF; 8])), 0);
        assert_eq!(block_on(active_content_len(&[1, 0xFF, 2, 0xFF])), 3);
        for index in [
            ACTIVE_COMPARE_CHUNK - 1,
            ACTIVE_COMPARE_CHUNK,
            ACTIVE_COMPARE_CHUNK + 1,
        ] {
            let mut active = vec![0xFF; ACTIVE_COMPARE_CHUNK * 2 + 1];
            active[index] = 0x42;
            assert_eq!(block_on(active_content_len(&active)), index + 1);
        }
    }

    #[cfg(all(feature = "ota", feature = "check"))]
    #[test]
    fn active_firmware_match_uses_only_useful_prefix() {
        let candidate = [1u8, 2, 3];
        let crc = crc32fast::hash(&candidate);
        let active = [1u8, 2, 3, 0xFF, 0xFF];
        assert_eq!(block_on(active_firmware_matches(&active, 3, crc)), Ok(true));
        let different = [1u8, 2, 4, 0xFF];
        assert_eq!(
            block_on(active_firmware_matches(&different, 3, crc)),
            Ok(false)
        );
        let longer = [1u8, 2, 3, 4, 0xFF];
        assert_eq!(
            block_on(active_firmware_matches(&longer, 3, crc)),
            Ok(false)
        );
    }

    #[cfg(all(feature = "ota", feature = "check"))]
    #[test]
    fn candidate_verdicts_cover_accept_reject_and_fail_open() {
        let image = [1u8, 2, 3, 0xFF, 0xFF];
        let active: Result<&[u8], Error> = Ok(&image);
        let same = crate::protocol::encode_candidate(3, crc32fast::hash(&image[..3]));
        assert_eq!(
            block_on(evaluate_candidate(&active, &same)),
            CandidateVerdict::Reject(Error::SameFirmware)
        );
        let different = crate::protocol::encode_candidate(3, crc32fast::hash(&[1u8, 2, 4]));
        assert_eq!(
            block_on(evaluate_candidate(&active, &different)),
            CandidateVerdict::Accept
        );
        let invalid = Err(Error::InvalidActiveRange);
        assert_eq!(
            block_on(evaluate_candidate(&invalid, &different)),
            CandidateVerdict::AcceptWithWarning(Error::InvalidActiveRange)
        );
        assert_eq!(
            block_on(evaluate_candidate(&active, &[])),
            CandidateVerdict::Reject(Error::InvalidPacket)
        );
        let zero_len = crate::protocol::encode_candidate(0, 0);
        assert_eq!(
            block_on(evaluate_candidate(&active, &zero_len)),
            CandidateVerdict::Reject(Error::InvalidPacket)
        );
    }

    #[cfg(all(feature = "ota", feature = "check"))]
    #[test]
    fn active_firmware_match_validates_lengths() {
        let active = [0xAAu8; 4];
        let crc = crc32fast::hash(&active);
        assert_eq!(block_on(active_firmware_matches(&active, 4, crc)), Ok(true));
        assert_eq!(
            block_on(active_firmware_matches(&active, 0, 0)),
            Err(Error::InvalidPacket)
        );
        assert_eq!(
            block_on(active_firmware_matches(&active, 3, crc)),
            Ok(false)
        );
        assert_eq!(
            block_on(active_firmware_matches(&active, 5, crc)),
            Ok(false)
        );
    }

    // --- Restart command tests -------------------------------------------

    #[cfg(not(feature = "secure"))]
    #[test]
    fn restart_request_authorizes_immediately_without_secure() {
        // Non-secure mode (trusted network): no key exchange, the restart is
        // authorized directly and the existing behavior is unchanged.
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::RestartRequest, 5, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &req, 100).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert_eq!(resp.header.seq, 5);
        assert_eq!(s.restart_authorized, Some(5));
        assert_eq!(s.client(), Some(ep(1, 5000)));
        // The authorization is consumed by run() (take): a second request
        // re-authorizes idempotently.
        let req2 = Packet::new(PacketType::RestartRequest, 6, &[]).expect("payload within MAX_PAYLOAD");
        let resp2 = s.handle_packet(ep(1, 5000), &req2, 200).expect("ok");
        assert_eq!(resp2.header.ptype, PacketType::Ok);
        assert_eq!(s.restart_authorized, Some(6));
    }

    #[cfg(feature = "secure")]
    fn public_key_of(key_seed: &[u8; 32]) -> [u8; 32] {
        salty::PublicKey::from(&salty::SecretKey::from(key_seed)).to_bytes()
    }

    /// Sign a challenge like the PC tool: Ed25519 signature of the SHA-512
    /// digest of `challenge || command type` (the device identifier is not
    /// bound into the signature).
    ///
    /// The `command_type` parameter identifies the request that triggered
    /// the challenge (e.g. `PacketType::RestartRequest.to_u8()`).
    #[cfg(feature = "secure")]
    fn sign_challenge(
        key_seed: &[u8; 32],
        challenge: &[u8; crate::protocol::SESSION_CHALLENGE_SIZE],
        command_type: u8,
    ) -> [u8; crate::protocol::SESSION_SIGNATURE_SIZE] {
        let keypair = salty::Keypair::from(key_seed);
        let mut buf = [0u8; crate::protocol::SESSION_MESSAGE_MAX];
        let message =
            crate::protocol::encode_session_signature_message(&mut buf, challenge, command_type)
                .expect("message");
        let mut hasher = salty::Sha512::new();
        hasher.update(message);
        let digest = hasher.finalize();
        keypair.sign(&digest).to_bytes()
    }

    /// Server whose compiled public key matches `key_seed`, with the given
    /// boot seed (mandatory constructor parameter of the `secure` feature).
    #[cfg(feature = "secure")]
    fn secure_server(key_seed: &[u8; 32], boot_seed: [u8; 32]) -> Server {
        let pk = public_key_of(key_seed);
        let pk_ref: &'static [u8; 32] = std::boxed::Box::leak(std::boxed::Box::new(pk));
        Server::build(
            None,
            #[cfg(feature = "secure")]
            pk_ref,
            #[cfg(feature = "secure")]
            boot_seed,
            #[cfg(feature = "device-id")]
            &[],
        )
    }

    /// Server with a configured device identifier (`device-id` feature).
    #[cfg(all(feature = "secure", feature = "device-id"))]
    fn secure_device_server(
        key_seed: &[u8; 32],
        boot_seed: [u8; 32],
        device_id: &'static [u8],
    ) -> Server {
        let pk = public_key_of(key_seed);
        let pk_ref: &'static [u8; 32] = std::boxed::Box::leak(std::boxed::Box::new(pk));
        Server::build(None, pk_ref, boot_seed, device_id)
    }

    /// Server with a configured device identifier, without `secure`.
    #[cfg(all(not(feature = "secure"), feature = "device-id"))]
    fn device_server(device_id: &'static [u8]) -> Server {
        Server::build(None, device_id)
    }

    /// Server with the given device id, whatever the secure feature state.
    #[cfg(feature = "device-id")]
    fn device_server_or_secure(device_id: &'static [u8]) -> Server {
        #[cfg(feature = "secure")]
        {
            let mut s = secure_device_server(&[0x07u8; 32], [0x42u8; 32], device_id);
            // These tests verify device-identifier enforcement, not the
            // challenge-response: bypass authentication so a matching
            // identifier is answered with a direct Ack, as in non-secure
            // mode (same convention as new_for_test).
            s.test_bypass_auth = true;
            s
        }
        #[cfg(not(feature = "secure"))]
        {
            device_server(device_id)
        }
    }

    /// Extract the error code of an error-code form response (header.seq = 0).
    #[cfg(any(feature = "secure", feature = "device-id"))]
    fn error_code(resp: &Packet<'_>) -> u32 {
        assert_eq!(resp.header.ptype, PacketType::Error);
        assert_eq!(resp.header.seq, 0);
        let bytes: [u8; 4] = resp.payload.try_into().expect("4-byte code");
        u32::from_le_bytes(bytes)
    }

    #[cfg(feature = "secure")]
    #[test]
    fn restart_challenge_derives_from_boot_seed_and_embassy_clock() {
        let key_seed = [0x07u8; 32];
        let boot_seed = [0x42u8; 32];
        let mut s = secure_server(&key_seed, boot_seed);
        let req = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        // The challenge derives from the seed and the embassy-time monotonic
        // clock value (now_ms), not from an operation counter.
        let resp = s.handle_packet(ep(1, 5000), &req, 100).expect("challenge");
        assert_eq!(resp.header.ptype, PacketType::SessionChallenge);
        assert_eq!(resp.header.seq, 0);
        // Copy the challenge out: the response borrows the server.
        let challenge1: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        let expected = crate::restart::derive_challenge(&boot_seed, 100);
        assert_eq!(challenge1, expected);
        // Immediate retry: refused (silent drop) — a challenge is already
        // pending and the single pending slot must not be overwritten.
        assert!(s.handle_packet(ep(1, 5000), &req, 100 + 999).is_none());
        // Once the pending challenge has expired, the slot is recycled: a
        // new challenge, derived from the new clock value.
        let t2 = 100 + SESSION_CHALLENGE_TIMEOUT_MS + SESSION_CHALLENGE_MIN_INTERVAL_MS;
        let resp2 = s.handle_packet(ep(1, 5000), &req, t2).expect("challenge 2");
        let challenge2: [u8; 32] = resp2.payload.try_into().expect("32-byte challenge");
        let expected2 = crate::restart::derive_challenge(&boot_seed, t2);
        assert_eq!(challenge2, expected2);
        assert_ne!(challenge1, challenge2);
        // A different boot seed gives a different challenge for the same
        // clock value (non-reproducibility across boots).
        let mut s2 = secure_server(&key_seed, [0x43u8; 32]);
        let resp3 = s2.handle_packet(ep(1, 5000), &req, 100).expect("challenge");
        let challenge3: [u8; 32] = resp3.payload.try_into().expect("32-byte challenge");
        assert_ne!(challenge3, challenge1);
    }

    #[cfg(feature = "secure")]
    #[test]
    fn restart_valid_signature_authorizes_restart() {
        let key_seed = [0x07u8; 32];
        let boot_seed = [0x42u8; 32];
        let mut s = secure_server(&key_seed, boot_seed);
        let req = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &req, 100).expect("challenge");
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        assert_eq!(challenge, crate::restart::derive_challenge(&boot_seed, 100));
        // Valid signature (the message binds no device identifier).
        let sig = sign_challenge(
            &key_seed,
            &challenge,
            PacketType::RestartRequest.to_u8(),
        );
        let sig_pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        let resp2 = s.handle_packet(ep(1, 5000), &sig_pkt, 200).expect("ok");
        assert_eq!(resp2.header.ptype, PacketType::Ok);
        assert_eq!(resp2.header.seq, 1);
        assert_eq!(s.restart_authorized, Some(1));
    }

    #[cfg(feature = "secure")]
    #[test]
    fn restart_invalid_signature_rejected_and_challenge_consumed() {
        let key_seed = [0x07u8; 32];
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let req = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &req, 100).expect("challenge");
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        // Signature with the WRONG key.
        let bad_sig = sign_challenge(
            &[0x08u8; 32],
            &challenge,
            PacketType::RestartRequest.to_u8(),
        );
        let sig_pkt = Packet::new(PacketType::SessionSignature, 1, &bad_sig).expect("payload within MAX_PAYLOAD");
        let resp2 = s.handle_packet(ep(1, 5000), &sig_pkt, 200).expect("error");
        assert_eq!(error_code(&resp2), Error::BadSignature.code());
        assert_eq!(s.restart_authorized, None);
        // The challenge was consumed by the failed attempt: replaying the
        // valid signature is refused (anti-replay, single-use challenge).
        let good_sig = sign_challenge(
            &key_seed,
            &challenge,
            PacketType::RestartRequest.to_u8(),
        );
        let sig_pkt2 = Packet::new(PacketType::SessionSignature, 2, &good_sig).expect("payload within MAX_PAYLOAD");
        let resp3 = s.handle_packet(ep(1, 5000), &sig_pkt2, 300).expect("error");
        assert_eq!(error_code(&resp3), Error::BadState.code());
        assert_eq!(s.restart_authorized, None);
    }

    #[cfg(feature = "secure")]
    #[test]
    fn restart_expired_challenge_rejected() {
        let key_seed = [0x07u8; 32];
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let req = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &req, 100).expect("challenge");
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        let sig = sign_challenge(
            &key_seed,
            &challenge,
            PacketType::RestartRequest.to_u8(),
        );
        let sig_pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        // Exactly at the deadline: still valid.
        let at_deadline = 100 + crate::protocol::SESSION_CHALLENGE_TIMEOUT_MS;
        let resp2 = s
            .handle_packet(ep(1, 5000), &sig_pkt, at_deadline)
            .expect("ok");
        assert_eq!(resp2.header.ptype, PacketType::Ok);
        // Simulate run() consuming the authorization before the next phase.
        s.restart_authorized = None;
        // Clear the session-level authentication: the next request must
        // go through challenge-response again (the test verifies challenge
        // expiration, not session-level skip).
        s.authenticated_client = None;
        // New challenge, answered one ms too late: rejected.
        let resp3 = s
            .handle_packet(ep(1, 5000), &req, at_deadline + 1000)
            .expect("challenge 2");
        let challenge2: [u8; 32] = resp3.payload.try_into().expect("32-byte challenge");
        let sig2 = sign_challenge(
            &key_seed,
            &challenge2,
            PacketType::RestartRequest.to_u8(),
        );
        let sig_pkt2 = Packet::new(PacketType::SessionSignature, 1, &sig2).expect("payload within MAX_PAYLOAD");
        let too_late = at_deadline + 1000 + crate::protocol::SESSION_CHALLENGE_TIMEOUT_MS + 1;
        let resp4 = s
            .handle_packet(ep(1, 5000), &sig_pkt2, too_late)
            .expect("error");
        assert_eq!(error_code(&resp4), Error::BadState.code());
        assert_eq!(s.restart_authorized, None);
    }

    #[cfg(feature = "secure")]
    #[test]
    fn restart_signature_without_challenge_or_short_payload_rejected() {
        let key_seed = [0x07u8; 32];
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        // No pending challenge.
        let sig = [0u8; 64];
        let sig_pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &sig_pkt, 100).expect("error");
        assert_eq!(error_code(&resp), Error::BadState.code());
        // Pending challenge but truncated payload.
        let req = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        s.handle_packet(ep(1, 5000), &req, 200).expect("challenge");
        let short = [0u8; 63];
        let short_pkt = Packet::new(PacketType::SessionSignature, 1, &short).expect("payload within MAX_PAYLOAD");
        let resp2 = s
            .handle_packet(ep(1, 5000), &short_pkt, 300)
            .expect("error");
        assert_eq!(error_code(&resp2), Error::InvalidPacket.code());
        assert_eq!(s.restart_authorized, None);
    }

    #[cfg(feature = "secure")]
    #[test]
    fn restart_reset_clears_pending_challenge() {
        let key_seed = [0x07u8; 32];
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let req = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &req, 100).expect("challenge");
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        s.reset();
        // The challenge issued on the previous connection is no longer
        // usable; the anti-replay state (boot seed) is kept.
        let sig = sign_challenge(
            &key_seed,
            &challenge,
            PacketType::RestartRequest.to_u8(),
        );
        let pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        let resp2 = s.handle_packet(ep(1, 5000), &pkt, 200).expect("error");
        assert_eq!(error_code(&resp2), Error::BadState.code());
        assert_eq!(s.restart_authorized, None);
    }

    // --- Device identifier tests (`device-id` feature) --------------------

    #[cfg(feature = "device-id")]
    #[test]
    fn new_device_id_length_is_checked_at_compile_time() {
        // The identifier length is enforced statically by the const generic
        // of `new` (inline const assertion): an empty or oversized array
        // does not compile (E0080), so no runtime test can exercise the
        // refusal — the compiler is the test. This test only documents the
        // accepted boundaries through the array types themselves.
        fn accept<const N: usize>(id: &[u8; N]) -> usize {
            const {
                assert!(
                    N >= 1 && N <= MAX_DEVICE_ID_LEN,
                    "device id must be 1..=MAX_DEVICE_ID_LEN bytes"
                )
            }
            id.len()
        }
        // Boundaries: 1 byte and exactly MAX_DEVICE_ID_LEN compile and run.
        assert_eq!(accept(b"A"), 1);
        assert_eq!(accept(&[0u8; MAX_DEVICE_ID_LEN]), MAX_DEVICE_ID_LEN);
        // accept::<0>(&[]) and accept::<17>(&[0u8; 17]) are compile errors.
    }

    #[cfg(all(feature = "ota", feature = "check"))]
    #[test]
    fn candidate_payload_extraction_boundaries() {
        #[cfg(feature = "device-id")]
        {
            // With `device-id`, the split is unambiguous (known id length).
            let s = device_server_or_secure(b"ABCD");
            // Probe (identifier alone): no candidate.
            assert_eq!(s.candidate_payload(b"ABCD"), &b""[..]);
            // Candidate || identifier: candidate extracted.
            assert_eq!(
                s.candidate_payload(b"12345678ABCD"),
                &b"12345678"[..]
            );
            // Identifier mismatch: empty extraction (handle_packet refuses
            // authoritatively with BadState).
            assert_eq!(s.candidate_payload(b"WXYZ"), &b""[..]);
            assert_eq!(s.candidate_payload(b""), &b""[..]);
        }
        #[cfg(not(feature = "device-id"))]
        {
            // Without the feature, the candidate is the first 8 bytes and a
            // shorter non-empty payload is a probe carrying a short id.
            let s = Server::new_for_test();
            assert_eq!(s.candidate_payload(b""), &b""[..]);
            assert_eq!(s.candidate_payload(b"AB"), &b""[..]);
            assert_eq!(s.candidate_payload(b"1234567"), &b""[..]);
            // Exact candidate (flash with empty id).
            assert_eq!(s.candidate_payload(b"12345678"), &b"12345678"[..]);
            // Candidate || identifier (flash with presented id).
            assert_eq!(
                s.candidate_payload(b"12345678ABCD"),
                &b"12345678"[..]
            );
            // Documented limitation: a probe whose id is 8 bytes or longer
            // is indistinguishable from a candidate (first 8 bytes taken).
            let id16 = [0x55u8; 16];
            assert_eq!(s.candidate_payload(&id16), &id16[..8]);
        }
    }

    #[cfg(all(feature = "secure", feature = "ota", feature = "check"))]
    #[test]
    fn secure_check_arming_requires_candidate_prefix() {
        let key_seed = [0x07u8; 32];
        // Drive one challenge-response on a fresh server and return the
        // arming state after the SessionSignature is verified.
        fn arming_after_handshake(
            key_seed: &[u8; 32],
            mut s: Server,
            payload: &[u8],
        ) -> bool {
            let req = Packet::new(PacketType::SessionOta, 0, payload).expect("payload within MAX_PAYLOAD");
            let resp = s
                .handle_packet(ep(1, 5000), &req, 100)
                .expect("challenge");
            assert_eq!(resp.header.ptype, PacketType::SessionChallenge);
            let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
            let sig = sign_challenge(key_seed, &challenge, SESSION_OTA_COMMAND_TYPE);
            let pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
            let resp = s.handle_packet(ep(1, 5000), &pkt, 200).expect("ack");
            assert_eq!(resp.header.ptype, PacketType::Ack);
            s.ota_armed
        }

        // Flash layout `candidate (8) || id`: the candidate prefix arms Data.
        let mut flash_payload = [0u8; 12];
        flash_payload[..8].copy_from_slice(&crate::protocol::encode_candidate(3, 0x1234));
        flash_payload[8..].copy_from_slice(b"ABCD");

        #[cfg(not(feature = "device-id"))]
        {
            // Without the feature, the stored payload is the whole payload.
            let s = secure_server(&key_seed, [0x42u8; 32]);
            assert!(arming_after_handshake(&key_seed, s, &flash_payload));
            // Short-identifier probe: no candidate prefix, Data stays
            // disarmed (the session still opens).
            let s = secure_server(&key_seed, [0x42u8; 32]);
            assert!(!arming_after_handshake(&key_seed, s, b"AB"));
        }
        #[cfg(feature = "device-id")]
        {
            // With the feature, the stored payload is the stripped candidate.
            let s = secure_device_server(&key_seed, [0x42u8; 32], b"ABCD");
            assert!(arming_after_handshake(&key_seed, s, &flash_payload));
            // Probe (identifier alone): stripped payload empty, not armed.
            let s = secure_device_server(&key_seed, [0x42u8; 32], b"ABCD");
            assert!(!arming_after_handshake(&key_seed, s, b"ABCD"));
        }
    }

    /// Boundaries of the candidate extraction from a stored (already
    /// device-id stripped) payload, mirroring `candidate_payload` on the
    /// raw payload.
    #[cfg(all(feature = "secure", feature = "ota", feature = "check"))]
    #[test]
    fn stored_candidate_payload_extraction_boundaries() {
        #[cfg(feature = "device-id")]
        {
            // The stored payload is already stripped: the whole payload is
            // the candidate portion (empty for a probe).
            assert_eq!(stored_candidate_payload(b""), &b""[..]);
            assert_eq!(stored_candidate_payload(b"12345678"), &b"12345678"[..]);
            // A remainder longer than a candidate is preserved as-is:
            // decode_candidate refuses it (InvalidPacket), like the
            // pre-dispatch path.
            assert_eq!(
                stored_candidate_payload(b"12345678ABCD"),
                &b"12345678ABCD"[..]
            );
        }
        #[cfg(not(feature = "device-id"))]
        {
            // Without the feature, the candidate is the first 8 bytes and a
            // shorter payload is a probe carrying a short identifier.
            assert_eq!(stored_candidate_payload(b""), &b""[..]);
            assert_eq!(stored_candidate_payload(b"AB"), &b""[..]);
            assert_eq!(stored_candidate_payload(b"1234567"), &b""[..]);
            assert_eq!(stored_candidate_payload(b"12345678"), &b"12345678"[..]);
            assert_eq!(
                stored_candidate_payload(b"12345678ABCD"),
                &b"12345678"[..]
            );
        }
    }

    /// With `secure`, the pre-dispatch candidate evaluation is restricted
    /// to authenticated senders; without `secure` it is allowed for any
    /// sender (trusted network).
    #[cfg(all(feature = "ota", feature = "check"))]
    #[test]
    fn candidate_evaluation_requires_authentication_in_secure_mode() {
        #[cfg(feature = "secure")]
        {
            let key_seed = [0x07u8; 32];
            let mut s = secure_server(&key_seed, [0x42u8; 32]);
            // Unauthenticated sender: no pre-dispatch evaluation (the
            // SameFirmware oracle and the full-zone reads/CRC stay out of
            // reach of an unauthenticated client).
            assert!(!s.candidate_evaluation_allowed(ep(1, 5000)));
            // Authenticated sender: evaluation allowed.
            s.authenticated_client = Some(ep(1, 5000));
            assert!(s.candidate_evaluation_allowed(ep(1, 5000)));
            // Any other endpoint stays unevaluated.
            assert!(!s.candidate_evaluation_allowed(ep(2, 5000)));
            // Test bypass (new_for_test convention) allows evaluation
            // without authentication.
            let mut s_bypass = secure_server(&key_seed, [0x42u8; 32]);
            s_bypass.test_bypass_auth = true;
            assert!(s_bypass.candidate_evaluation_allowed(ep(9, 9000)));
        }
        #[cfg(not(feature = "secure"))]
        {
            // Trusted network: evaluation allowed for any sender.
            let s = Server::new_for_test();
            assert!(s.candidate_evaluation_allowed(ep(1, 5000)));
        }
    }

    /// After a verified `SessionSignature`, the stored `SessionOta` payload
    /// is handed off to `run()` for the post-authentication evaluation;
    /// no hand-off happens before authentication, on a bad signature, or
    /// for a non-OTA request.
    #[cfg(all(feature = "secure", feature = "ota", feature = "check"))]
    #[test]
    fn secure_check_hands_stored_payload_to_run_after_signature() {
        let key_seed = [0x07u8; 32];
        // Drive one challenge-response on a fresh server and return the
        // handed-off payload (simulating the consumption by run()).
        fn handshake(
            key_seed: &[u8; 32],
            mut s: Server,
            payload: &[u8],
        ) -> Option<([u8; MAX_AUTH_PAYLOAD], usize)> {
            let req = Packet::new(PacketType::SessionOta, 0, payload).expect("payload within MAX_PAYLOAD");
            // Scope the response so its borrow of the server ends before
            // the hand-off assertion.
            let challenge = {
                let resp = s
                    .handle_packet(ep(1, 5000), &req, 100)
                    .expect("challenge");
                assert_eq!(resp.header.ptype, PacketType::SessionChallenge);
                resp.payload.try_into().expect("32-byte challenge")
            };
            // No hand-off before authentication.
            assert!(s.authenticated_ota_payload.is_none());
            let sig = sign_challenge(key_seed, &challenge, SESSION_OTA_COMMAND_TYPE);
            let pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
            let resp = s.handle_packet(ep(1, 5000), &pkt, 200).expect("ack");
            assert_eq!(resp.header.ptype, PacketType::Ack);
            s.authenticated_ota_payload.take()
        }

        // Flash layout `candidate (8) || id`.
        let mut flash_payload = [0u8; 12];
        flash_payload[..8].copy_from_slice(&crate::protocol::encode_candidate(3, 0x1234));
        flash_payload[8..].copy_from_slice(b"ABCD");

        #[cfg(not(feature = "device-id"))]
        {
            // Without the feature, the stored payload is the whole payload.
            let s = secure_server(&key_seed, [0x42u8; 32]);
            let (buf, n) = handshake(&key_seed, s, &flash_payload).expect("hand-off");
            assert_eq!(&buf[..n], &flash_payload[..]);
            // Short-identifier probe: handed off as-is; the extraction at
            // veto time will be empty (no candidate evaluated).
            let s = secure_server(&key_seed, [0x42u8; 32]);
            let (buf, n) = handshake(&key_seed, s, b"AB").expect("hand-off");
            assert_eq!(&buf[..n], &b"AB"[..]);
        }
        #[cfg(feature = "device-id")]
        {
            // With the feature, the stored payload is the stripped candidate.
            let s = secure_device_server(&key_seed, [0x42u8; 32], b"ABCD");
            let (buf, n) = handshake(&key_seed, s, &flash_payload).expect("hand-off");
            assert_eq!(&buf[..n], &flash_payload[..8]);
            // Probe (identifier alone): stripped payload empty.
            let s = secure_device_server(&key_seed, [0x42u8; 32], b"ABCD");
            let (buf, n) = handshake(&key_seed, s, b"ABCD").expect("hand-off");
            assert_eq!(&buf[..n], &b""[..]);
        }

        // A bad signature refuses without any hand-off.
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let req = Packet::new(PacketType::SessionOta, 0, &flash_payload).expect("payload within MAX_PAYLOAD");
        let resp = s
            .handle_packet(ep(1, 5000), &req, 100)
            .expect("challenge");
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        let bad_sig = sign_challenge(&[0x99u8; 32], &challenge, SESSION_OTA_COMMAND_TYPE);
        let pkt = Packet::new(PacketType::SessionSignature, 1, &bad_sig).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &pkt, 200).expect("error");
        assert_eq!(resp.header.ptype, PacketType::Error);
        assert!(s.authenticated_ota_payload.is_none());
        assert!(s.authenticated_client.is_none());

        // A non-OTA request (restart) never hands off a candidate payload.
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let req = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s
            .handle_packet(ep(1, 5000), &req, 100)
            .expect("challenge");
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        let sig = sign_challenge(&key_seed, &challenge, PacketType::RestartRequest.to_u8());
        let pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &pkt, 200).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert!(s.authenticated_ota_payload.is_none());
    }

    #[cfg(feature = "device-id")]
    #[test]
    fn strip_device_id_boundaries() {
        let s = device_server_or_secure(b"ABCD");
        // Exact match: remainder empty (probe).
        assert_eq!(s.strip_device_id(b"ABCD"), Ok(&b"ABCD"[..0]));
        // Suffix match: candidate prefix preserved.
        assert_eq!(s.strip_device_id(b"12345678ABCD"), Ok(&b"12345678"[..]));
        // Mismatch: refused.
        assert_eq!(s.strip_device_id(b"ABCDX"), Err(Error::BadState));
        assert_eq!(s.strip_device_id(b""), Err(Error::BadState));
        assert_eq!(s.strip_device_id(b"ABC"), Err(Error::BadState));
        // Empty configured identifier: payload unchanged (degenerate
        // configuration, only reachable through the internal `build` used
        // by tests — the public `NetBootServer::new` rejects it at compile
        // time via its const generic length check).
        let s_empty = device_server_or_secure(b"");
        assert_eq!(s_empty.strip_device_id(b"XYZ"), Ok(&b"XYZ"[..]));
        assert_eq!(s_empty.strip_device_id(b""), Ok(&b""[..]));
    }

    #[cfg(feature = "device-id")]
    #[test]
    fn session_requests_require_matching_device_id() {
        let mut s = device_server_or_secure(b"ABCD");
        // SessionLogs requests only exist with the `udp-log` feature.
        #[cfg(feature = "udp-log")]
        {
            // Wrong identifier: refused before any state change.
            let bad_logs = Packet::new(PacketType::SessionLogs, 0, b"WXYZ").expect("payload within MAX_PAYLOAD");
            let resp = s.handle_packet(ep(1, 5000), &bad_logs, 100).expect("error");
            assert_eq!(error_code(&resp), Error::BadState.code());
            assert_eq!(s.state(), ConnectionState::IDLE);
            assert_eq!(s.client(), None);
            // Without identifier: refused too.
            let no_id = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
            let resp = s.handle_packet(ep(1, 5000), &no_id, 110).expect("error");
            assert_eq!(error_code(&resp), Error::BadState.code());
            // Matching identifier: accepted.
            let good_logs = Packet::new(PacketType::SessionLogs, 0, b"ABCD").expect("payload within MAX_PAYLOAD");
            let resp = s.handle_packet(ep(1, 5000), &good_logs, 120).expect("ack");
            assert_eq!(resp.header.ptype, PacketType::Ack);
            assert!(s.state().logs);
        }
        // SessionOta requests only exist with the `ota` feature (without
        // it, they are ignored like any unknown request).
        #[cfg(feature = "ota")]
        {
            // Probe (payload = identifier alone): accepted.
            let ota_probe = Packet::new(PacketType::SessionOta, 1, b"ABCD").expect("payload within MAX_PAYLOAD");
            let resp = s.handle_packet(ep(1, 5000), &ota_probe, 130).expect("ack");
            assert_eq!(resp.header.ptype, PacketType::Ack);
            assert!(s.state().ota);
            // Candidate || identifier: accepted (the candidate part is
            // evaluated in run() after stripping).
            let mut candidate_payload = [0u8; 8 + 4];
            candidate_payload[..8].copy_from_slice(&crate::protocol::encode_candidate(3, 0x1234));
            candidate_payload[8..].copy_from_slice(b"ABCD");
            let ota_candidate = Packet::new(PacketType::SessionOta, 2, &candidate_payload).expect("payload within MAX_PAYLOAD");
            let resp = s
                .handle_packet(ep(1, 5000), &ota_candidate, 140)
                .expect("ack");
            assert_eq!(resp.header.ptype, PacketType::Ack);
            // Wrong identifier: refused.
            let bad_ota = Packet::new(PacketType::SessionOta, 3, b"WXYZ").expect("payload within MAX_PAYLOAD");
            let resp = s.handle_packet(ep(1, 5000), &bad_ota, 150).expect("error");
            assert_eq!(error_code(&resp), Error::BadState.code());
        }
    }

    #[cfg(all(not(feature = "secure"), feature = "device-id"))]
    #[test]
    fn restart_request_requires_matching_device_id_without_secure() {
        let mut s = device_server(b"ABCD");
        // Wrong identifier: refused, no restart authorized.
        let bad = Packet::new(PacketType::RestartRequest, 5, b"WXYZ").expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &bad, 100).expect("error");
        assert_eq!(error_code(&resp), Error::BadState.code());
        assert_eq!(s.restart_authorized, None);
        // Matching identifier: authorized directly (non-secure mode).
        let good = Packet::new(PacketType::RestartRequest, 5, b"ABCD").expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &good, 200).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert_eq!(s.restart_authorized, Some(5));
    }

    #[cfg(all(feature = "secure", feature = "device-id"))]
    #[test]
    fn restart_secure_enforces_device_id_in_request_payload() {
        let key_seed = [0x07u8; 32];
        let mut s = secure_device_server(&key_seed, [0x42u8; 32], b"ABCD");
        // RestartRequest with a wrong identifier: refused before any
        // challenge is issued (the identifier is enforced by the payload
        // check, not by the signature, which binds no identifier).
        let bad = Packet::new(PacketType::RestartRequest, 0, b"WXYZ").expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &bad, 100).expect("error");
        assert_eq!(error_code(&resp), Error::BadState.code());
        assert_eq!(s.restart_authorized, None);
        // Empty identifier: also refused (the feature mandates a present,
        // matching identifier).
        let empty = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &empty, 150).expect("error");
        assert_eq!(error_code(&resp), Error::BadState.code());
        // Matching identifier: challenge issued, then the identifier-free
        // signature is accepted.
        let req = Packet::new(PacketType::RestartRequest, 0, b"ABCD").expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &req, 200).expect("challenge");
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        let sig = sign_challenge(&key_seed, &challenge, PacketType::RestartRequest.to_u8());
        let pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        let resp2 = s.handle_packet(ep(1, 5000), &pkt, 300).expect("ok");
        assert_eq!(resp2.header.ptype, PacketType::Ok);
        assert_eq!(s.restart_authorized, Some(1));
    }

    #[cfg(all(feature = "secure", not(feature = "device-id")))]
    #[test]
    fn restart_secure_without_device_id_accepts_presented_identifier() {
        // Case 2: without the `device-id` feature, a client presenting an
        // identifier in the request payload is not blocked. The payload is
        // ignored and the signature binds no identifier, so the
        // challenge-response succeeds whatever identifier the client
        // presents.
        let key_seed = [0x07u8; 32];
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let req = Packet::new(PacketType::RestartRequest, 0, b"ABCD").expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(ep(1, 5000), &req, 100).expect("challenge");
        assert_eq!(resp.header.ptype, PacketType::SessionChallenge);
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        let sig = sign_challenge(&key_seed, &challenge, PacketType::RestartRequest.to_u8());
        let pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        let resp2 = s.handle_packet(ep(1, 5000), &pkt, 200).expect("ok");
        assert_eq!(resp2.header.ptype, PacketType::Ok);
        assert_eq!(s.restart_authorized, Some(1));
    }

    // SessionLogs only exists with the `udp-log` feature: without it the
    // deferred branch answers None and this test cannot pass.
    #[cfg(all(feature = "secure", feature = "udp-log"))]
    #[test]
    fn session_signature_from_other_endpoint_refused_without_consuming() {
        let key_seed = [0x07u8; 32];
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let a = ep(1, 5000);
        let b = ep(2, 5001);
        // A opens a logs session: challenge issued, bound to A's endpoint.
        let req = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(a, &req, 100).expect("challenge");
        assert_eq!(resp.header.ptype, PacketType::SessionChallenge);
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        // B attempts with an invalid signature: refused, and the pending
        // request is NOT consumed (no denial of service against A).
        let bad_sig = [0xAAu8; 64];
        let bad_pkt = Packet::new(PacketType::SessionSignature, 1, &bad_sig).expect("payload within MAX_PAYLOAD");
        let resp_b = s.handle_packet(b, &bad_pkt, 200).expect("error for B");
        assert_eq!(error_code(&resp_b), Error::BadState.code());
        assert!(s.pending_session_auth.is_some());
        // A's valid signature still succeeds.
        let sig = sign_challenge(&key_seed, &challenge, SESSION_LOGS_COMMAND_TYPE);
        let sig_pkt = Packet::new(PacketType::SessionSignature, 2, &sig).expect("payload within MAX_PAYLOAD");
        let resp_a = s.handle_packet(a, &sig_pkt, 300).expect("ack for A");
        assert_eq!(resp_a.header.ptype, PacketType::Ack);
        assert_eq!(s.authenticated_client, Some(a));
        assert!(s.state.logs);
    }

    #[cfg(feature = "secure")]
    #[test]
    fn session_signature_replay_from_other_endpoint_rejected() {
        let key_seed = [0x07u8; 32];
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let a = ep(1, 5000);
        let b = ep(2, 5001);
        // A opens an OTA session: challenge issued, bound to A's endpoint.
        let req = Packet::new(PacketType::SessionOta, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(a, &req, 100).expect("challenge");
        assert_eq!(resp.header.ptype, PacketType::SessionChallenge);
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        // B replays A's captured valid signature: refused, B does not
        // become the authenticated client and inherits no session.
        let sig = sign_challenge(&key_seed, &challenge, SESSION_OTA_COMMAND_TYPE);
        let sig_pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        let resp_b = s.handle_packet(b, &sig_pkt, 200).expect("error for B");
        assert_eq!(error_code(&resp_b), Error::BadState.code());
        assert_eq!(s.authenticated_client, None);
        assert_eq!(s.client, None);
        assert!(!s.state.ota);
        assert!(s.pending_session_auth.is_some());
        // A authenticates normally with the same signature.
        let resp_a = s.handle_packet(a, &sig_pkt, 300).expect("ack for A");
        assert_eq!(resp_a.header.ptype, PacketType::Ack);
        assert_eq!(s.authenticated_client, Some(a));
        assert_eq!(s.client, Some(a));
        assert!(s.state.ota);
        // B remains locked out.
        assert!(s.handle_packet(b, &req, 400).is_none());
    }

    #[cfg(feature = "secure")]
    #[test]
    fn restart_challenge_pending_does_not_anchor_client() {
        let key_seed = [0x07u8; 32];
        let a = ep(1, 5000);
        let b = ep(2, 5001);
        // A requests a restart: challenge issued, but the client is NOT
        // anchored while the challenge is pending (same convention as the
        // session requests).
        let mut s = secure_server(&key_seed, [0x42u8; 32]);
        let req = Packet::new(PacketType::RestartRequest, 0, &[]).expect("payload within MAX_PAYLOAD");
        let resp = s.handle_packet(a, &req, 100).expect("challenge");
        assert_eq!(resp.header.ptype, PacketType::SessionChallenge);
        assert_eq!(s.client, None);
        // While the challenge is in progress, ANY new privileged request is
        // refused (silent drop): B cannot steal the single pending slot, and
        // even A's own retransmission does not overwrite it.
        let logs = Packet::new(PacketType::SessionLogs, 0, &[]).expect("payload within MAX_PAYLOAD");
        assert!(s.handle_packet(b, &logs, 1200).is_none());
        assert!(s.handle_packet(a, &req, 1300).is_none());
        assert_eq!(s.client, None);
        assert_eq!(s.authenticated_client, None);
        // Once the challenge has expired, the slot is recycled: A
        // re-requests and completes the challenge-response. The restart is
        // authorized and A becomes the active client.
        let t2 = 100 + SESSION_CHALLENGE_TIMEOUT_MS + SESSION_CHALLENGE_MIN_INTERVAL_MS;
        let resp = s.handle_packet(a, &req, t2).expect("challenge 2");
        let challenge: [u8; 32] = resp.payload.try_into().expect("32-byte challenge");
        let sig = sign_challenge(&key_seed, &challenge, PacketType::RestartRequest.to_u8());
        let sig_pkt = Packet::new(PacketType::SessionSignature, 1, &sig).expect("payload within MAX_PAYLOAD");
        let resp_a = s.handle_packet(a, &sig_pkt, t2 + 100).expect("ok for A");
        assert_eq!(resp_a.header.ptype, PacketType::Ok);
        assert_eq!(s.restart_authorized, Some(1));
        assert_eq!(s.client, Some(a));
    }
}
