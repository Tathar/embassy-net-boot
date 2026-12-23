//! Permanent UDP server: listening, single connection, log/OTA dispatch.
//!
//! The [`NetBootServer`] listens permanently on a UDP port. The PC initiates
//! the session by sending a [`SessionRequest`]. Only one client connection is
//! active at a time (packets from other senders are ignored), but log and OTA
//! sessions of the same client are independent and can coexist. After
//! [`IDLE_MS`] without a packet, the connection is reset.

use crate::error::Error;
use crate::protocol::{IDLE_MS, Packet, PacketType, RETRANSMIT_MS, VALIDATE_TIMEOUT_MS};
#[cfg(all(feature = "ota", feature = "check"))]
use crate::protocol::{decode_candidate, firmware_content_len};
#[cfg(feature = "ota")]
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
}

impl<'a, const PORT: u16> NetBootServer<'a, PORT> {
    /// Initialize the server on port `PORT` with the provided socket.
    #[cfg(not(feature = "secure"))]
    pub fn new(socket: UdpSocket<'a>) -> Self {
        Self {
            socket: Some(socket),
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
        }
    }

    /// Initialize the server on port `PORT` with the provided socket and the
    /// hard-compiled Ed25519 public key (mandatory static reference: impossible
    /// to forget to provide it at compile time).
    #[cfg(feature = "secure")]
    pub fn new(socket: UdpSocket<'a>, pub_key: &'a [u8; 32]) -> Self {
        Self {
            socket: Some(socket),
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
            pub_key,
        }
    }

    /// Internal constructor for tests (without a real socket).
    #[cfg(test)]
    fn new_for_test() -> Self {
        Self {
            socket: None,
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
            pub_key: &[0u8; 32],
        }
    }

    /// Update the current time (ms). To be called periodically by the caller
    /// (e.g. from `embassy_time`) before each loop iteration.
    pub fn set_now_ms(&mut self, now_ms: u32) {
        self.now_ms = now_ms;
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

        // Activity update (only for the active client). A Data/Fin packet
        // without an active OTA session does not update activity.
        let is_ota_traffic = matches!(packet.header.ptype, PacketType::Data | PacketType::Fin);
        #[cfg(feature = "ota")]
        let ota_active = self.state.ota;
        #[cfg(not(feature = "ota"))]
        let ota_active = false;
        if !is_ota_traffic || ota_active {
            self.last_activity_ms = now_ms;
        }

        match packet.header.ptype {
            PacketType::SessionLogs | PacketType::SessionOta => {
                let req = SessionRequest::from_packet_type(packet.header.ptype);
                match req {
                    #[cfg(feature = "udp-log")]
                    Some(SessionRequest::Logs) => {
                        // The same client can open logs during OTA (and vice
                        // versa): both sessions are independent.
                        self.client = Some(src);
                        self.state.logs = true;
                        Some(Packet::new(PacketType::Ack, packet.header.seq, &[]))
                    }
                    #[cfg(feature = "ota")]
                    Some(SessionRequest::OtaUpdate) => {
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
                        let ack_payload: &[u8] = if self.validate_timeout_ms.is_some()
                            && !self.boot_validated
                        {
                            &crate::protocol::BOOT_PENDING_MARKER
                        } else {
                            &[]
                        };
                        Some(Packet::new(
                            PacketType::Ack,
                            packet.header.seq,
                            ack_payload,
                        ))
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
                Some(Packet::new(PacketType::Ack, packet.header.seq, &[]))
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
                        return Some(Packet::new(PacketType::Error, 0, &self.nack_buf));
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
                    if received.is_err() {
                        // Rejected packet: emit a NACK with the expected seq.
                        let nack = self.ota_rx.nack(Error::OutOfOrder, &mut self.nack_buf);
                        return Some(nack);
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
                    Some(Packet::new(PacketType::Ok, packet.header.seq, &[]))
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
        let pkt = Packet::new(PacketType::OtaStatus, seq, &code);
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
                let remaining =
                    deadline.saturating_duration_since(embassy_time::Instant::now());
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
                        self.last_activity_ms =
                            embassy_time::Instant::now().as_millis() as u32;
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
        let pkt = Packet::new(PacketType::Error, 0, buf);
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
            if !bound
                && let Some(sock) = self.socket.as_mut()
            {
                let now = embassy_time::Instant::now();
                if now >= bind_retry_deadline {
                    match sock.bind(IpListenEndpoint {
                        addr: None,
                        port: PORT,
                    }) {
                        Ok(()) => bound = true,
                        Err(_) => {
                            bind_retry_deadline = now
                                + embassy_time::Duration::from_millis(BIND_RETRY_MS as u64);
                        }
                    }
                }
                if !bound {
                    let until_retry = bind_retry_deadline
                        .saturating_duration_since(embassy_time::Instant::now());
                    let wait_ms = recv_ms.min(until_retry.as_millis() as u32).max(1);
                    embassy_time::Timer::after(embassy_time::Duration::from_millis(
                        wait_ms as u64,
                    ))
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
                #[cfg(all(feature = "ota", feature = "check"))]
                let sender_accepted = self.client.is_none() || self.client == Some(src);
                #[cfg(all(feature = "ota", feature = "check"))]
                let candidate = if sender_accepted
                    && pkt.header.ptype == PacketType::SessionOta
                    && !pkt.payload.is_empty()
                {
                    Some(evaluate_candidate(&active, pkt.payload).await)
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
                            // does not authorize it with `check`.
                            if candidate.is_some() && serialized.is_some() {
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
                let warning_len = match candidate {
                    Some(CandidateVerdict::AcceptWithWarning(error)) if out_len.is_some() => {
                        Self::serialize_error(&mut warning_out, error, &mut self.nack_buf)
                    }
                    _ => None,
                };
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
                            out_len =
                                Self::serialize_error(&mut out, e, &mut self.nack_buf);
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
                        self.last_activity_ms =
                            embassy_time::Instant::now().as_millis() as u32;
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
                while let Some((seq, len)) = crate::logger::drain_pending_log(
                    &mut buf[crate::protocol::HEADER_SIZE..],
                ) {
                    let payload = &buf[crate::protocol::HEADER_SIZE..crate::protocol::HEADER_SIZE + len];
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
                    if header.write_to(&mut buf[..crate::protocol::HEADER_SIZE]).is_some() {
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
        assert_eq!(SessionRequest::from_packet_type(r.to_packet_type()), Some(r));
        #[cfg(feature = "ota")]
        {
            let r2 = SessionRequest::OtaUpdate;
            assert_eq!(SessionRequest::from_packet_type(r2.to_packet_type()), Some(r2));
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
        let req = Packet::new(PacketType::SessionLogs, 0, &[]);
        let resp = s.handle_packet(ep(1, 5000), &req, 100);
        let ptype = resp.map(|r| r.header.ptype);
        assert_eq!(s.state(), ConnectionState { ota: false, logs: true });
        assert_eq!(s.client(), Some(ep(1, 5000)));
        assert_eq!(ptype, Some(PacketType::Ack));
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn log_session_limits_receive_wait_for_streaming() {
        let mut s = Server::new_for_test();
        assert_eq!(s.log_receive_timeout_ms(10000), 10000);
        let req = Packet::new(PacketType::SessionLogs, 0, &[]);
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        assert_eq!(s.log_receive_timeout_ms(10000), LOG_POLL_MS);
        assert_eq!(s.log_receive_timeout_ms(50), 50);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn ota_session_ack_is_empty() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionOta, 0, &[]);
        let resp = s.handle_packet(ep(2, 5001), &req, 100);
        let info = resp.map(|r| (r.header.ptype, r.payload.len()));
        #[cfg(feature = "udp-log")]
        assert_eq!(s.state(), ConnectionState { ota: true, logs: true });
        #[cfg(not(feature = "udp-log"))]
        assert_eq!(s.state(), ConnectionState { ota: true, logs: false });
        let (ptype, plen) = info.expect("resp");
        assert_eq!(ptype, PacketType::Ack);
        assert_eq!(plen, 0);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn ota_session_ack_marks_a_pending_boot() {
        let mut s = Server::new_for_test();
        s.arm_boot_validation(60_000);
        let req = Packet::new(PacketType::SessionOta, 0, &[]);
        let resp = s.handle_packet(ep(2, 5001), &req, 100).expect("ack");
        assert_eq!(resp.header.ptype, PacketType::Ack);
        assert_eq!(resp.payload, &crate::protocol::BOOT_PENDING_MARKER);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn duplicate_session_ota_does_not_reset_active_transfer() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionOta, 0, &[]);
        s.handle_packet(ep(1, 5000), &req, 100).expect("ota");
        // Simulate the run() loop having consumed the updater reset.
        s.ota_reset_pending = false;
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // Transfer in progress: chunk 0 accepted and flashed.
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]);
        s.handle_packet(ep(1, 5000), &data, 200).expect("data");
        let _ = s.take_pending_chunk();
        // A delayed/duplicate SessionOta must not reset the receiver, request
        // an updater reset (flash offset back to zero), nor disarm the
        // session (with `check`): only the Ack is re-emitted.
        let dup = Packet::new(PacketType::SessionOta, 0, &[]);
        let resp = s.handle_packet(ep(1, 5000), &dup, 300).expect("ack");
        assert_eq!(resp.header.ptype, PacketType::Ack);
        assert!(s.state().ota);
        assert!(!s.ota_reset_pending);
        assert_eq!(s.ota_rx.last_accepted(), Some(0));
        assert_eq!(s.ota_rx.expected(), 1);
        #[cfg(feature = "check")]
        assert!(s.ota_armed);
        // The transfer continues at the next expected sequence.
        let data1 = Packet::new(PacketType::Data, 1, &[4, 5, 6]);
        let resp = s.handle_packet(ep(1, 5000), &data1, 400).expect("data");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert_eq!(resp.header.seq, 1);
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn other_sender_ignored_when_active() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionLogs, 0, &[]);
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        let req2 = Packet::new(PacketType::SessionOta, 0, &[]);
        let resp = s.handle_packet(ep(99, 9999), &req2, 200);
        assert!(resp.is_none());
        assert_eq!(s.state(), ConnectionState { ota: false, logs: true });
    }

    #[cfg(feature = "udp-log")]
    #[test]
    fn keepalive_no_response() {
        let mut s = Server::new_for_test();
        let req = Packet::new(PacketType::SessionLogs, 0, &[]);
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        let ka = Packet::new(PacketType::Keepalive, 1, &[]);
        let resp = s.handle_packet(ep(1, 5000), &ka, 1100);
        assert!(resp.is_none());
    }

    #[cfg(feature = "ota")]
    #[test]
    fn data_packet_acked_only_when_ota_active() {
        let mut s = Server::new_for_test();
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]);
        let resp = s.handle_packet(ep(1, 5000), &data, 100);
        assert!(resp.is_none());
        let req = Packet::new(PacketType::SessionOta, 0, &[]);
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
        let req = Packet::new(PacketType::SessionLogs, 0, &[]);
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
        let req = Packet::new(PacketType::SessionLogs, 0, &[]);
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
        let v = Packet::new(PacketType::Validate, 0, &[]);
        // Idle: refused.
        assert!(s.handle_packet(ep(1, 5000), &v, 100).is_none());
        assert!(!s.is_boot_validated());
        // Logs-only session with the window armed: refused. The protocol
        // requires the SessionOta → Ack handshake before Validate; a logs
        // session alone must not confirm the boot (regression test).
        let req = Packet::new(PacketType::SessionLogs, 0, &[]);
        s.handle_packet(ep(1, 5000), &req, 100);
        s.arm_boot_validation(60_000);
        assert!(s.handle_packet(ep(1, 5000), &v, 200).is_none());
        assert!(!s.is_boot_validated());
        // SessionOta handshake, then Validate: accepted.
        let ota = Packet::new(PacketType::SessionOta, 1, &[]);
        s.handle_packet(ep(1, 5000), &ota, 300).expect("ack handshake");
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
        let req = Packet::new(PacketType::SessionOta, 0, &[]);
        let resp = s.handle_packet(ep(2, 5001), &req, 100).expect("ack");
        assert_eq!(resp.payload, &crate::protocol::BOOT_PENDING_MARKER);
        // First Validate: acknowledged, boot validated, window still open
        // (run() calls mark_booted(); a success keeps the window open).
        let v = Packet::new(PacketType::Validate, 1, &[]);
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
        let resp = s.handle_packet(ep(2, 5001), &v, 400).expect("ack retransmit");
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
        let req = Packet::new(PacketType::SessionLogs, 0, &[]);
        s.handle_packet(ep(1, 5000), &req, 100).expect("open");
        let resp = s.handle_packet(ep(1, 5000), &req, 200);
        assert!(resp.is_some());
        assert_eq!(s.state(), ConnectionState { ota: false, logs: true });
    }

    #[cfg(all(feature = "udp-log", feature = "ota"))]
    #[test]
    fn logs_then_ota_same_client_both_active() {
        let mut s = Server::new_for_test();
        let logs = Packet::new(PacketType::SessionLogs, 0, &[]);
        s.handle_packet(ep(1, 5000), &logs, 100).expect("logs");
        assert_eq!(s.state(), ConnectionState { ota: false, logs: true });
        let ota = Packet::new(PacketType::SessionOta, 1, &[]);
        let resp = s.handle_packet(ep(1, 5000), &ota, 200);
        assert!(resp.is_some());
        assert_eq!(s.state(), ConnectionState { ota: true, logs: true });
    }

    #[cfg(all(feature = "udp-log", feature = "ota"))]
    #[test]
    fn ota_then_logs_same_client_both_active() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]);
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        assert_eq!(s.state(), ConnectionState { ota: true, logs: true });
        let logs = Packet::new(PacketType::SessionLogs, 1, &[]);
        let resp = s.handle_packet(ep(1, 5000), &logs, 200);
        assert!(resp.is_some());
        assert_eq!(s.state(), ConnectionState { ota: true, logs: true });
    }

    #[cfg(all(feature = "udp-log", feature = "ota"))]
    #[test]
    fn fin_closes_ota_but_keeps_logs() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]);
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]);
        s.handle_packet(ep(1, 5000), &data, 200).expect("data");
        let _ = s.take_pending_chunk();
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        let fin = Packet::new(PacketType::Fin, 1, &fin_crc);
        s.handle_packet(ep(1, 5000), &fin, 300).expect("fin");
        assert_eq!(s.state(), ConnectionState { ota: false, logs: true });
        assert_eq!(s.client(), Some(ep(1, 5000)));
    }

    #[cfg(all(feature = "ota", not(feature = "udp-log")))]
    #[test]
    fn fin_without_logs_releases_client() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]);
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        let fin = Packet::new(PacketType::Fin, 0, &fin_crc);
        s.handle_packet(ep(1, 5000), &fin, 200).expect("fin");
        // OTA-only mode: the Fin leaves the state idle, so the client must be
        // released — otherwise the disabled idle timeout would let the stale
        // client block any new endpoint indefinitely.
        assert_eq!(s.state(), ConnectionState::IDLE);
        assert_eq!(s.client(), None);
        // A new client (e.g. a new process with another UDP port) is accepted.
        let ota2 = Packet::new(PacketType::SessionOta, 0, &[]);
        let resp = s.handle_packet(ep(2, 6000), &ota2, 300);
        assert!(resp.is_some());
        assert_eq!(s.client(), Some(ep(2, 6000)));
        assert_eq!(s.state(), ConnectionState { ota: true, logs: false });
    }

    #[cfg(feature = "ota")]
    #[test]
    fn fin_payload_never_becomes_pending_chunk() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]);
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        // A Data chunk stays pending until consumed by the run loop.
        let data = Packet::new(PacketType::Data, 0, &[1, 2, 3]);
        s.handle_packet(ep(1, 5000), &data, 200).expect("data");
        assert!(s.take_pending_chunk().is_some());
        // The Fin payload (global CRC) is ordering-checked but must never
        // linger in the pending buffer: no later packet can write it to flash.
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        let fin = Packet::new(PacketType::Fin, 1, &fin_crc);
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
        let ota = Packet::new(PacketType::SessionOta, 0, &[]);
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        // Out-of-sequence Fin: NACK, receiver unchanged, session still open.
        let fin = Packet::new(PacketType::Fin, 5, &fin_crc);
        let resp = s.handle_packet(ep(1, 5000), &fin, 200).expect("nack");
        assert_eq!(resp.header.ptype, PacketType::Error);
        // NACK form: payload == header.seq (here the expected seq 0) — the
        // discriminant against an error-code packet (header.seq = 0, code >= 1).
        assert_eq!(resp.payload, resp.header.seq.to_le_bytes().as_slice());
        assert_eq!(s.ota_rx.last_accepted(), None);
        assert!(s.state().ota);
        // A Fin carrying the expected sequence is accepted, without pending.
        let fin0 = Packet::new(PacketType::Fin, 0, &fin_crc);
        let resp = s.handle_packet(ep(1, 5000), &fin0, 300).expect("ok");
        assert_eq!(resp.header.ptype, PacketType::Ok);
        assert_eq!(s.ota_rx.last_accepted(), Some(0));
        assert!(s.take_pending_chunk().is_none());
        assert!(!s.state().ota);
    }

    #[cfg(feature = "ota")]
    #[test]
    fn retransmitted_fin_after_session_close_is_ignored() {
        let mut s = Server::new_for_test();
        let ota = Packet::new(PacketType::SessionOta, 0, &[]);
        s.handle_packet(ep(1, 5000), &ota, 100).expect("ota");
        #[cfg(feature = "check")]
        {
            s.ota_armed = true;
        }
        let fin_crc = 0xDEAD_BEEFu32.to_le_bytes();
        let fin = Packet::new(PacketType::Fin, 0, &fin_crc);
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
        for index in [ACTIVE_COMPARE_CHUNK - 1, ACTIVE_COMPARE_CHUNK, ACTIVE_COMPARE_CHUNK + 1] {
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
        assert_eq!(block_on(active_firmware_matches(&different, 3, crc)), Ok(false));
        let longer = [1u8, 2, 3, 4, 0xFF];
        assert_eq!(block_on(active_firmware_matches(&longer, 3, crc)), Ok(false));
    }

    #[cfg(all(feature = "ota", feature = "check"))]
    #[test]
    fn candidate_verdicts_cover_accept_reject_and_fail_open() {
        let image = [1u8, 2, 3, 0xFF, 0xFF];
        let active: Result<&[u8], Error> = Ok(&image);
        let same = crate::protocol::encode_candidate(3, crc32fast::hash(&image[..3]));
        assert_eq!(block_on(evaluate_candidate(&active, &same)), CandidateVerdict::Reject(Error::SameFirmware));
        let different = crate::protocol::encode_candidate(3, crc32fast::hash(&[1u8, 2, 4]));
        assert_eq!(block_on(evaluate_candidate(&active, &different)), CandidateVerdict::Accept);
        let invalid = Err(Error::InvalidActiveRange);
        assert_eq!(block_on(evaluate_candidate(&invalid, &different)), CandidateVerdict::AcceptWithWarning(Error::InvalidActiveRange));
        assert_eq!(block_on(evaluate_candidate(&active, &[])), CandidateVerdict::Reject(Error::InvalidPacket));
        let zero_len = crate::protocol::encode_candidate(0, 0);
        assert_eq!(block_on(evaluate_candidate(&active, &zero_len)), CandidateVerdict::Reject(Error::InvalidPacket));
    }

    #[cfg(all(feature = "ota", feature = "check"))]
    #[test]
    fn active_firmware_match_validates_lengths() {
        let active = [0xAAu8; 4];
        let crc = crc32fast::hash(&active);
        assert_eq!(block_on(active_firmware_matches(&active, 4, crc)), Ok(true));
        assert_eq!(block_on(active_firmware_matches(&active, 0, 0)), Err(Error::InvalidPacket));
        assert_eq!(block_on(active_firmware_matches(&active, 3, crc)), Ok(false));
        assert_eq!(block_on(active_firmware_matches(&active, 5, crc)), Ok(false));
    }
}

