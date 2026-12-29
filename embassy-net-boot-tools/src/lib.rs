//! # embassy_net_boot_tools — PC tool for `embassy-net-boot` firmware
//!
//! This is the **PC side** of the `embassy-net-boot` ecosystem.
//! For the **firmware side** (OTA server, defmt logger), see the companion
//! crate [`embassy-net-boot`](https://crates.io/crates/embassy-net-boot).
//!
//! `std` library (synchronous, UDP via `std::net::UdpSocket`) for communicating
//! with embedded firmware implementing the `embassy-net-boot` crate:
//!
//! - **flash** firmware OTA ([`BlNetClient::flash`] / [`flash_firmware`]),
//!   with reliable stop-and-wait transport, retransmission, and fallback to
//!   512 bytes. The v1 handshake always carries the useful length and the
//!   CRC-32 of the candidate after truncation of trailing `0xFF`. A board
//!   compiled with `check` refuses a duplicate before `Data`; without `check`,
//!   it ignores this payload. An invalid ACTIVE range produces a non-fatal
//!   warning in [`FlashReport::warning`]. Global CRC-32 (or Ed25519 signature
//!   of the SHA-512 digest in `secure` mode) and post-OTA boot validation
//!   ([`BlNetClient::validate_boot`]);
//! - **read logs** `defmt` sent over UDP ([`BlNetClient::read_logs`] /
//!   [`read_logs`]), with loss detection via sequence numbers
//!   ([`LogTracker`]) and semantic decoding from the firmware ELF
//!   ([`LogDecoder`]);
//! - **restart** the board ([`BlNetClient::restart`] /
//!   [`restart::restart_transport`]): challenge-response authentication
//!   with a `secure` firmware (Ed25519 signature of the SHA-512 digest of
//!   `challenge || command type`, no device identifier bound), direct
//!   authorization otherwise;
//! - **sign** firmware (Ed25519, `secure` mode): [`sign`].
//!
//! The binary frame format is that of the `protocol` module of `embassy-net-boot`
//! (re-exported here), compiled without features on the PC side as intended
//! by the crate.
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

pub mod client;
pub mod config;
pub mod crc32;
pub mod decode;
pub mod error;
pub mod logs;
pub mod ota;
pub mod restart;
pub mod sign;
pub mod transport;

/// `protocol` module of the embedded crate: binary reference for frames
/// (re-exported for advanced users and tests).
pub use embassy_net_boot::protocol;

pub use client::BlNetClient;
pub use config::{TargetConfig, collect_config_files, load_merged_env, resolve_target_config};
pub use decode::LogDecoder;
pub use error::{ClientError, ClientWarning, remote_error_name};
pub use logs::{LogFrame, LogTracker};
pub use ota::{FlashOptions, FlashReport};
pub use restart::{RestartOptions, RestartOutcome};
pub use transport::{OwnedPacket, UdpTransport};

use std::path::Path;
use std::time::Duration;

/// Flash a firmware file to the target described by `cfg` (high-level,
/// synchronous API).
///
/// # Errors
/// - `Err(String)` if the file is unreadable, the target unreachable, or the
///   transfer fails (timeout, remote error…).
pub fn flash_firmware(binary_path: &Path, cfg: &TargetConfig) -> Result<(), String> {
    if !binary_path.exists() {
        return Err(format!("Binary not found: {}", binary_path.display()));
    }
    let fw = std::fs::read(binary_path)
        .map_err(|e| format!("reading {}: {e}", binary_path.display()))?;
    if fw.is_empty() {
        return Err(format!("Empty binary: {}", binary_path.display()));
    }
    let target = cfg.socket_addr().map_err(|e| e.to_string())?;
    println!(
        "Flashing {} ({} bytes) to {}:{}",
        binary_path.display(),
        fw.len(),
        cfg.addr,
        cfg.port
    );
    let mut client = BlNetClient::new(target).map_err(|e| e.to_string())?;
    let report = client
        .flash(&fw, &FlashOptions::default())
        .map_err(|e| e.to_string())?;
    println!("{report}");
    let pending = client.take_pending_logs();
    for f in &pending {
        println!("  log received during flash: {f}");
    }
    Ok(())
}

/// Read logs from the target described by `cfg` for `duration` (0 = unlimited),
/// calling `on_log` for each frame received. Returns the number of frames.
///
/// # Errors
/// - `Err(String)` if the session cannot be opened or on I/O error.
pub fn read_logs(
    cfg: &TargetConfig,
    duration: Duration,
    on_log: &mut dyn FnMut(&LogFrame),
) -> Result<usize, String> {
    let target = cfg.socket_addr().map_err(|e| e.to_string())?;
    let mut client = BlNetClient::new(target).map_err(|e| e.to_string())?;
    client
        .read_logs(duration, Duration::from_secs(1), on_log)
        .map_err(|e| e.to_string())
}
