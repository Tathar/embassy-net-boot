//! Challenge derivation for challenge-response authentication (`secure`
//! feature).
//!
//! Shared by all privileged requests (`SessionLogs`, `SessionOta`,
//! `RestartRequest`): the same challenge mechanism authenticates the client
//! at the session level. Once a client completes a challenge-response, all
//! subsequent requests from its endpoint are processed directly.
//!
//! Anti-replay without any flash write: the state is carried by a boot seed
//! and the embassy-time monotonic clock, both in RAM.
//!
//! - **Boot seed** (`seed_de_boot`): drawn **once** at boot by the
//!   application from the hardware TRNG (or a documented alternative entropy
//!   source) and provided at construction (`NetBootServer::new`, mandatory
//!   parameter of the `secure` feature). The RNG is never solicited per
//!   challenge. A different seed at each boot makes challenges
//!   non-reproducible across boots.
//! - **Monotonic clock**: the **embassy-time monotonic clock**
//!   (`embassy_time::Instant::now()`, fed to the server as `now_ms` by the
//!   `run()` loop) — not an operation counter. The challenge rate limit
//!   guarantees two challenges are derived from distinct clock values, hence
//!   unique within a session.
//! - **Challenge** = `SHA-512(seed_de_boot || now_ms)[..32]`
//!   ([`derive_challenge`]).

use crate::protocol::SESSION_CHALLENGE_SIZE;

/// Derive the restart challenge from the boot seed and the embassy-time
/// monotonic clock.
///
/// The hash is SHA-512 (via `salty`, already used by the `secure` OTA
/// verification): no additional dependency, no RNG solicitation per
/// challenge. Only the first 32 bytes of the digest are transmitted.
///
/// # Parameters
/// - `seed`: boot seed drawn once at boot from the hardware TRNG, provided
///   at construction (`NetBootServer::new`).
/// - `now_ms`: current value of the embassy-time monotonic clock in
///   milliseconds (`embassy_time::Instant::now().as_millis()`, fed by the
///   `run()` loop) — **not** an operation counter. Distinct clock values
///   give distinct challenges (SHA-512 collision resistance); the challenge
///   rate limit guarantees distinct values between two emissions.
///
/// # Return
/// The 32-byte challenge to transmit in the `RestartChallenge` packet.
pub fn derive_challenge(seed: &[u8; 32], now_ms: u32) -> [u8; SESSION_CHALLENGE_SIZE] {
    let mut hasher = salty::Sha512::new();
    // Fixed input layout: seed then clock value (little-endian), so the
    // firmware and any audit tool derive the exact same bytes.
    hasher.update(seed);
    hasher.update(&now_ms.to_le_bytes());
    let digest = hasher.finalize();
    let mut challenge = [0u8; SESSION_CHALLENGE_SIZE];
    // Truncate the digest to the transmitted challenge size.
    if let Some(dst) = challenge.get_mut(..) {
        dst.copy_from_slice(&digest[..SESSION_CHALLENGE_SIZE]);
    }
    challenge
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// Anchor the SHA-512 implementation against a published test vector
    /// (FIPS 180-4, "abc").
    #[test]
    fn sha512_matches_published_vector() {
        let mut hasher = salty::Sha512::new();
        hasher.update(b"abc");
        let digest = hasher.finalize();
        let expected = [
            0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20,
            0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6,
            0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba,
            0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
            0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn derive_challenge_is_deterministic() {
        let seed = [0x42u8; 32];
        assert_eq!(derive_challenge(&seed, 7), derive_challenge(&seed, 7));
    }

    #[test]
    fn derive_challenge_depends_on_clock_and_seed() {
        let seed = [0x42u8; 32];
        // Uniqueness within a session: distinct clock values give distinct
        // challenges.
        assert_ne!(derive_challenge(&seed, 0), derive_challenge(&seed, 1));
        assert_ne!(derive_challenge(&seed, 1), derive_challenge(&seed, 2));
        // Non-reproducibility across boots: a different seed gives a
        // different challenge for the same clock value.
        assert_ne!(
            derive_challenge(&seed, 1),
            derive_challenge(&[0x43u8; 32], 1)
        );
        // Boundary clock values (u32 wraps after ~49 days of uptime; the
        // boot seed changes at each boot anyway).
        assert_ne!(
            derive_challenge(&seed, 0),
            derive_challenge(&seed, u32::MAX)
        );
    }
}
