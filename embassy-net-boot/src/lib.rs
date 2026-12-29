//! `no_std` / `no_alloc` crate for network bootloader + `defmt` logs over UDP.
//!
//! This is the **firmware side** of the `embassy-net-boot` ecosystem.
//! For the **PC side** (flashing, log reading, signing), see the companion
//! crate [`embassy-net-boot-tools`](https://crates.io/crates/embassy-net-boot-tools).
//!
//! The [`protocol`] module is always compiled (normative reference for the
//! binary frame format, reused by the PC tool). Other modules are
//! conditioned by the `ota` and `udp-log` feature flags.
//!
//! # Features
//! - `ota`: firmware update via `embassy-boot`;
//! - `udp-log`: `defmt` logs over UDP;
//! - `secure`: Ed25519 firmware verification, and challenge-response
//!   authentication of the remote restart command (anti-replay by boot seed
//!   provided at construction + embassy-time monotonic clock, RAM only — see
//!   [`restart`]);
//! - `device-id`: device identifier verified in every session-opening
//!   request (`SessionLogs`, `SessionOta`, `RestartRequest` carry it in
//!   their payload; a mismatch is refused with `Error::BadState`), provided
//!   at construction.
//! - `check`: optional comparison of the candidate with the ACTIVE image
//!   before any `Data`. This feature requires `ota` and the linker symbols
//!   `__BL_NET_START` (absolute XIP address) and `__BL_NET_LEN` (length in
//!   bytes) in the firmware's `memory.x`. Without `check`, the candidate
//!   payload of `SessionOta` is ignored and the initial behavior is preserved.
//!
//! See `api.md` for a complete RP2350B example and the fail-open behavior
//! in case of an invalid ACTIVE range.

#![no_std]

#[cfg(all(feature = "check", not(feature = "ota")))]
compile_error!("the `check` feature requires the `ota` feature");

#[cfg(all(feature = "ota", feature = "check"))]
mod active;
pub mod error;
#[cfg(feature = "udp-log")]
pub mod logger;
pub mod protocol;
#[cfg(feature = "secure")]
pub mod restart;
#[cfg(any(feature = "ota", feature = "udp-log"))]
pub mod server;
#[cfg(feature = "ota")]
pub mod transport;
#[cfg(feature = "ota")]
pub mod updater;

#[cfg(any(feature = "ota", feature = "udp-log"))]
pub use server::SessionRequest;

/// Flash-partition configuration type used to create the OTA updater.
#[cfg(feature = "ota")]
pub use embassy_boot::FirmwareUpdaterConfig;
