//! High-level PC client for firmware implementing `embassy-net-boot`.
//!
//! A [`BlNetClient`] wraps a [`UdpTransport`] connected to the board and
//! exposes protocol operations: opening log / OTA sessions, reading logs,
//! full flash, post-OTA boot validation.
//!
//! # Example
//! ```no_run
//! use embassy_net_boot_tools::{BlNetClient, FlashOptions};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let target = "192.168.1.50:4242".parse()?;
//! let mut client = BlNetClient::new(target)?;
//! let report = client.flash_file("firmware.bin".as_ref(), &FlashOptions::default())?;
//! println!("{report}");
//! # Ok(())
//! # }
//! ```

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;

use embassy_net_boot::protocol::{OtaStatus, Packet, PacketType, next_seq};

use crate::error::ClientError;
use crate::logs::LogFrame;
use crate::ota::{self, FlashOptions, FlashReport};
use crate::transport::{UdpTransport, packet_or_config_error};

/// Computes the polling wait, or indicates that the read duration has elapsed.
///
/// # Parameters
/// - `deadline`: end deadline, absent for unlimited reading.
/// - `now`: current instant.
///
/// # Return
/// Returns a wait capped at 200 ms, or `None` if the deadline is reached.
fn log_read_wait(deadline: Option<Instant>, now: Instant) -> Option<Duration> {
    let poll_interval = Duration::from_millis(200);
    match deadline {
        Some(deadline) if now >= deadline => None,
        Some(deadline) => Some((deadline - now).min(poll_interval)),
        None => Some(poll_interval),
    }
}

/// PC client for `embassy-net-boot` firmware (UDP, default port 4242).
///
/// The socket remains bound to the same source port for the entire lifetime
/// of the client: this is the port the board will remember as the session
/// destination.
pub struct BlNetClient {
    /// UDP transport connected to the target.
    transport: UdpTransport,
    /// Board address (IP + UDP port).
    target: SocketAddr,
    /// Logs received outside [`Self::read_logs`] (e.g. during a flash).
    pending_logs: VecDeque<LogFrame>,
    /// Sequence counter for keepalives.
    ka_seq: u32,
    /// Handshake Ack wait timeout (default 1 s).
    handshake_timeout: Duration,
    /// Number of handshake attempts (default 5).
    handshake_retries: u8,
    /// Device identifier sent in every session-opening request
    /// (`SessionLogs`, `SessionOta`, `RestartRequest` payloads) when the
    /// firmware is compiled with the `device-id` feature. Empty by default:
    /// requests are then sent without identifier, as before.
    device_id: Vec<u8>,
    /// Ed25519 private key for session-level challenge-response
    /// authentication (`secure` firmware). When the firmware responds to a
    /// session-opening request with a `SessionChallenge`, this key signs
    /// the challenge. `None` (default) is only valid against a non-secure
    /// firmware.
    signing_key: Option<SigningKey>,
}

impl BlNetClient {
    /// Bind to an ephemeral port (`0.0.0.0:0`) and connect to `target`.
    ///
    /// # Errors
    /// - `ClientError::Io` if bind or connect fails.
    pub fn new(target: SocketAddr) -> Result<Self, ClientError> {
        Self::with_local_addr(target, "0.0.0.0:0")
    }

    /// Bind to `local` (e.g. `"0.0.0.0:12345"` for a fixed source port) and
    /// connect to `target`.
    ///
    /// # Errors
    /// - `ClientError::Io` if bind or connect fails.
    pub fn with_local_addr(target: SocketAddr, local: &str) -> Result<Self, ClientError> {
        let transport = UdpTransport::bind(local)?;
        transport.connect(target)?;
        Ok(Self {
            transport,
            target,
            pending_logs: VecDeque::new(),
            ka_seq: 0,
            handshake_timeout: Duration::from_secs(1),
            handshake_retries: 5,
            device_id: Vec::new(),
            signing_key: None,
        })
    }

    /// Board address.
    pub fn target(&self) -> SocketAddr {
        self.target
    }

    /// Local address (source port seen by the board).
    ///
    /// # Errors
    /// - `ClientError::Io`.
    pub fn local_addr(&self) -> Result<SocketAddr, ClientError> {
        Ok(self.transport.local_addr()?)
    }

    /// Raw access to the transport.
    pub fn transport(&self) -> &UdpTransport {
        &self.transport
    }

    /// Set handshake parameters (Ack timeout, number of attempts).
    pub fn set_handshake(&mut self, timeout: Duration, retries: u8) {
        self.handshake_timeout = timeout;
        self.handshake_retries = retries;
    }

    /// Set the device identifier sent in every session-opening request
    /// (`device-id` firmware feature). It must match the identifier provided
    /// to `NetBootServer::new` on the firmware side; a mismatch is refused by
    /// the board with `Error::BadState`. Against a firmware without the
    /// feature, a presented identifier is ignored and accepted (the
    /// challenge signature binds no identifier). Empty (default) sends
    /// requests without identifier.
    ///
    /// # Parameters
    /// - `device_id`: identifier (at most `MAX_DEVICE_ID_LEN` = 16 bytes).
    pub fn set_device_id(&mut self, device_id: Vec<u8>) {
        self.device_id = device_id;
    }

    /// Set the Ed25519 private key used for session-level challenge-response
    /// authentication (`secure` firmware). When the firmware responds to a
    /// session-opening request (`SessionLogs`, `SessionOta`) with a
    /// `SessionChallenge` instead of an `Ack`, this key signs the challenge.
    /// Must correspond to the public key compiled into the firmware.
    ///
    /// # Parameters
    /// - `signing_key`: Ed25519 private key, or `None` to disable
    ///   challenge-response (only valid against a non-secure firmware).
    pub fn set_signing_key(&mut self, signing_key: Option<SigningKey>) {
        self.signing_key = signing_key;
    }

    /// Open a log session (handshake `SessionLogs` → `Ack`).
    ///
    /// # Errors
    /// - `ClientError::Timeout` if the board does not respond.
    pub fn open_logs(&mut self) -> Result<(), ClientError> {
        let Self {
            transport,
            pending_logs,
            device_id,
            signing_key,
            handshake_timeout,
            handshake_retries,
            ..
        } = self;
        ota::handshake(
            transport,
            PacketType::SessionLogs,
            device_id,
            signing_key.as_ref(),
            *handshake_timeout,
            *handshake_retries,
            &mut |frame| pending_logs.push_back(frame.clone()),
        )
    }

    /// Open an OTA session with an empty payload (probe or preparation for
    /// `Validate`). To flash with `check`, use [`Self::flash`], which
    /// presents the candidate before `Data`.
    ///
    /// # Errors
    /// - `ClientError::Timeout` if the board does not respond.
    pub fn open_ota(&mut self) -> Result<(), ClientError> {
        let Self {
            transport,
            pending_logs,
            device_id,
            signing_key,
            handshake_timeout,
            handshake_retries,
            ..
        } = self;
        ota::handshake(
            transport,
            PacketType::SessionOta,
            device_id,
            signing_key.as_ref(),
            *handshake_timeout,
            *handshake_retries,
            &mut |frame| pending_logs.push_back(frame.clone()),
        )
    }

    /// Send a `Keepalive` packet (to be emitted every ~1 s by the PC to
    /// maintain the session; the board resets after `IDLE_MS` = 10 s without
    /// a packet).
    ///
    /// # Errors
    /// - `ClientError::Io`.
    pub fn send_keepalive(&mut self) -> Result<(), ClientError> {
        let ka = packet_or_config_error(Packet::new(PacketType::Keepalive, self.ka_seq, &[]))?;
        self.ka_seq = next_seq(self.ka_seq);
        self.transport.send_packet(&ka)?;
        Ok(())
    }

    /// Receive a log frame within the `timeout` window.
    ///
    /// # Return
    /// - `Ok(Some(frame))` if a `Log` packet was received.
    /// - `Ok(None)` if the timeout expires or a packet of another type arrives.
    ///
    /// # Errors
    /// - `ClientError::Io`.
    pub fn poll_log(&mut self, timeout: Duration) -> Result<Option<LogFrame>, ClientError> {
        Ok(self.transport.recv_packet(timeout)?.and_then(|p| {
            if p.header.ptype == PacketType::Log {
                Some(LogFrame::new(p.header.seq, p.payload))
            } else {
                None
            }
        }))
    }

    /// Read logs from the board for `duration`: open the log session, pump
    /// `Log` packets (call `on_log` for each, including those received
    /// during the handshake) and send a `Keepalive` every `keepalive`.
    /// A zero duration means unlimited reading.
    ///
    /// # Return
    /// - `Ok(n)`: number of log frames received.
    ///
    /// # Errors
    /// - `ClientError::Timeout` if the handshake fails.
    /// - `ClientError::Io`.
    pub fn read_logs(
        &mut self,
        duration: Duration,
        keepalive: Duration,
        on_log: &mut dyn FnMut(&LogFrame),
    ) -> Result<usize, ClientError> {
        // Logs received before the Ack (e.g. reordered UDP packets) are
        // buffered during the handshake, then delivered below.
        let baseline = self.pending_logs.len();
        {
            let Self {
                transport,
                pending_logs,
                device_id,
                signing_key,
                handshake_timeout,
                handshake_retries,
                ..
            } = self;
            ota::handshake(
                transport,
                PacketType::SessionLogs,
                device_id,
                signing_key.as_ref(),
                *handshake_timeout,
                *handshake_retries,
                &mut |frame| pending_logs.push_back(frame.clone()),
            )?;
        }
        let deadline = if duration == Duration::ZERO {
            None
        } else {
            Some(Instant::now() + duration)
        };
        let mut last_ka = Instant::now();
        // Deliver only the frames buffered during the handshake, in arrival
        // order: frames already pending before the call stay queued for
        // take_pending_logs. Popping from the front would deliver the stale
        // frames and leave the handshake logs stuck in the queue.
        let mut count = 0usize;
        while self.pending_logs.len() > baseline {
            let frame = self.pending_logs.remove(baseline).expect("len checked");
            count += 1;
            on_log(&frame);
        }
        loop {
            let now = Instant::now();
            let Some(wait) = log_read_wait(deadline, now) else {
                break;
            };
            // Short read window so the keepalive can be sent even when no
            // log arrives.
            if let Some(frame) = self.poll_log(wait)? {
                count += 1;
                on_log(&frame);
            }
            if last_ka.elapsed() >= keepalive {
                self.send_keepalive()?;
                last_ka = Instant::now();
            }
        }
        Ok(count)
    }

    /// Logs received outside [`Self::read_logs`] (e.g. during a flash) and
    /// not yet consumed.
    pub fn take_pending_logs(&mut self) -> Vec<LogFrame> {
        self.pending_logs.drain(..).collect()
    }

    /// Flash firmware in memory (open OTA session, send chunks + `Fin`).
    /// Logs received during the flash are stored in [`Self::take_pending_logs`].
    ///
    /// # Errors
    /// - See [`ota::flash_firmware_transport`].
    pub fn flash(&mut self, fw: &[u8], opts: &FlashOptions) -> Result<FlashReport, ClientError> {
        // Inject the client's signing key into the options if not already
        // set, so a single `set_signing_key` call covers all operations.
        let mut opts = opts.clone();
        if opts.signing_key.is_none() {
            opts.signing_key = self.signing_key.clone();
        }
        let pending = &mut self.pending_logs;
        let device_id = self.device_id.clone();
        ota::flash_firmware_transport(&self.transport, fw, &opts, &device_id, &mut |frame| {
            pending.push_back(frame.clone());
        })
    }

    /// Flash firmware while reporting progress and logs to the caller.
    ///
    /// # Parameters
    /// - `fw`: complete firmware content.
    /// - `opts`: OTA transfer options.
    /// - `on_log`: callback called for each log received during the flash.
    /// - `on_progress`: callback called with acknowledged bytes and total size.
    /// - `on_status`: callback called for each OTA status received during
    ///   `Fin` processing (reception complete, verification, result,
    ///   imminent swap).
    ///
    /// # Errors
    /// - See [`ota::flash_firmware_transport_with_progress`].
    pub fn flash_with_progress(
        &mut self,
        fw: &[u8],
        opts: &FlashOptions,
        on_log: &mut dyn FnMut(&LogFrame),
        on_progress: &mut dyn FnMut(usize, usize),
        on_status: &mut dyn FnMut(OtaStatus),
    ) -> Result<FlashReport, ClientError> {
        // Inject the client's signing key into the options if not already
        // set, so a single `set_signing_key` call covers all operations.
        let mut opts = opts.clone();
        if opts.signing_key.is_none() {
            opts.signing_key = self.signing_key.clone();
        }
        let device_id = self.device_id.clone();
        ota::flash_firmware_transport_with_progress(
            &self.transport,
            fw,
            &opts,
            &device_id,
            on_log,
            on_progress,
            on_status,
        )
    }

    /// Flash firmware from a file.
    ///
    /// # Errors
    /// - `ClientError::Io` if the file is unreadable.
    /// - See [`Self::flash`].
    pub fn flash_file(
        &mut self,
        path: &Path,
        opts: &FlashOptions,
    ) -> Result<FlashReport, ClientError> {
        let fw = std::fs::read(path).map_err(|e| {
            ClientError::Io(std::io::Error::new(
                e.kind(),
                format!("reading {}: {e}", path.display()),
            ))
        })?;
        self.flash(&fw, opts)
    }

    /// Post-OTA boot validation: reopen an OTA session then send `Validate`
    /// (the board responds `Ack` and confirms the boot; without it within
    /// the deadline, rollback will apply at the next reset).
    ///
    /// # Errors
    /// - `ClientError::Timeout` if no `Ack`.
    pub fn validate_boot(&mut self) -> Result<(), ClientError> {
        let Self {
            transport,
            pending_logs,
            device_id,
            signing_key,
            handshake_timeout,
            handshake_retries,
            ..
        } = self;
        ota::validate_boot_transport(
            transport,
            device_id,
            signing_key.as_ref(),
            *handshake_timeout,
            *handshake_retries,
            &mut |frame| pending_logs.push_back(frame.clone()),
        )
    }

    /// Validate boot only if the board announces a pending swap.
    ///
    /// # Return
    /// - `Ok(true)` after validating a new firmware, or if the firmware
    ///   already validated (first `Validate` ACK lost: the marker is no
    ///   longer announced but `Validate` is still acknowledged while the
    ///   validation window is open).
    /// - `Ok(false)` if the OTA ACK does not announce a pending swap and
    ///   `Validate` is not acknowledged (old image still running).
    ///
    /// # Errors
    /// - `ClientError::Timeout` if the board does not respond or does not
    ///   acknowledge the validation.
    pub fn validate_boot_if_pending(&mut self) -> Result<bool, ClientError> {
        let Self {
            transport,
            pending_logs,
            device_id,
            signing_key,
            handshake_timeout,
            handshake_retries,
            ..
        } = self;
        ota::validate_boot_if_pending_transport(
            transport,
            device_id,
            signing_key.as_ref(),
            *handshake_timeout,
            *handshake_retries,
            &mut |frame| pending_logs.push_back(frame.clone()),
        )
    }

    /// Request a firmware restart (challenge-response authentication with a
    /// `secure` firmware, direct authorization otherwise). Logs received
    /// during the exchange are buffered in [`Self::take_pending_logs`].
    ///
    /// The client's signing key and device identifier are injected into the
    /// options when not already set, so a single `set_signing_key` /
    /// `set_device_id` call covers all operations.
    ///
    /// # Errors
    /// - See [`crate::restart::restart_transport`].
    pub fn restart(
        &mut self,
        opts: &crate::restart::RestartOptions,
    ) -> Result<crate::restart::RestartOutcome, ClientError> {
        // Inject the client's signing key and device id into the options if
        // not already set, so a single `set_signing_key` / `set_device_id`
        // call covers all operations.
        let mut opts = opts.clone();
        if opts.signing_key.is_none() {
            opts.signing_key = self.signing_key.clone();
        }
        if opts.device_id.is_empty() {
            opts.device_id = self.device_id.clone();
        }
        let pending = &mut self.pending_logs;
        crate::restart::restart_transport(&self.transport, &opts, &mut |frame| {
            pending.push_back(frame.clone());
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify bounded waits, reached deadline, and absence of limit.
    #[test]
    fn log_read_wait_supports_finite_and_infinite_durations() {
        let now = Instant::now();
        assert_eq!(log_read_wait(None, now), Some(Duration::from_millis(200)));
        assert_eq!(
            log_read_wait(Some(now + Duration::from_secs(1)), now),
            Some(Duration::from_millis(200))
        );
        assert_eq!(
            log_read_wait(Some(now + Duration::from_millis(50)), now),
            Some(Duration::from_millis(50))
        );
        assert_eq!(log_read_wait(Some(now), now), None);
    }

    #[test]
    fn new_client_bind_ok() {
        let target: SocketAddr = "127.0.0.1:4242".parse().expect("parse");
        let c = BlNetClient::new(target).expect("client");
        assert_eq!(c.target(), target);
        assert!(c.local_addr().expect("local").port() > 0);
    }

    #[test]
    fn new_client_bind_invalid() {
        let target: SocketAddr = "127.0.0.1:4242".parse().expect("parse");
        let r = BlNetClient::with_local_addr(target, "invalid-address");
        assert!(matches!(r, Err(ClientError::Io(_))));
    }

    #[test]
    fn handshake_timeout_without_board() {
        // Port 9 (discard) on loopback: nobody responds -> Timeout.
        let target: SocketAddr = "127.0.0.1:9".parse().expect("parse");
        let mut c = BlNetClient::new(target).expect("client");
        c.set_handshake(Duration::from_millis(50), 2);
        let r = c.open_ota();
        assert!(matches!(r, Err(ClientError::Timeout)));
    }
}
