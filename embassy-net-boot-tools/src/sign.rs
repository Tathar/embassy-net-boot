//! Ed25519 firmware signature (`secure` mode of `embassy-net-boot`).
//!
//! With the `secure` feature, the embedded crate verifies, at the `Fin`
//! packet, an Ed25519 signature (64 bytes) of the SHA-512 digest of the
//! firmware with the public key compiled into the firmware. This module
//! provides key pair generation and PC-side signing, via `ed25519-dalek`.

use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use sha2::{Digest, Sha512};

use embassy_net_boot::protocol::{
    SESSION_CHALLENGE_SIZE, SESSION_MESSAGE_MAX, SESSION_SIGNATURE_SIZE,
    encode_session_signature_message,
};

use crate::error::ClientError;

/// Ed25519 key pair (private + public).
pub struct KeyPair {
    /// Private key (signs the firmware).
    pub signing_key: SigningKey,
    /// Public key (to be compiled into the embedded firmware).
    pub verifying_key: VerifyingKey,
}

/// Generate a new Ed25519 key pair (CSPRNG `OsRng`).
pub fn generate_keypair() -> KeyPair {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    KeyPair {
        signing_key,
        verifying_key,
    }
}

/// Rebuild a private key from its 32 bytes.
///
/// # Errors
/// - `ClientError::Decode` if the size is invalid.
pub fn signing_key_from_bytes(bytes: &[u8]) -> Result<SigningKey, ClientError> {
    // Exact size required: a longer slice must not be truncated.
    let arr: &[u8; 32] = <&[u8; 32]>::try_from(bytes)
        .map_err(|_| ClientError::Decode("private key = 32 bytes required".into()))?;
    Ok(SigningKey::from_bytes(arr))
}

/// Rebuild a private key from its hexadecimal encoding (64 characters).
///
/// # Errors
/// - `ClientError::Decode` if the hex is invalid or of wrong length.
pub fn signing_key_from_hex(hex_str: &str) -> Result<SigningKey, ClientError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| ClientError::Decode(format!("invalid private key hex: {e}")))?;
    signing_key_from_bytes(&bytes)
}

/// Rebuild a public key from its 32 bytes.
///
/// # Errors
/// - `ClientError::Decode` if the key is invalid.
pub fn verifying_key_from_bytes(bytes: &[u8]) -> Result<VerifyingKey, ClientError> {
    // Exact size required: a longer slice must not be truncated.
    let arr: &[u8; 32] = <&[u8; 32]>::try_from(bytes)
        .map_err(|_| ClientError::Decode("public key = 32 bytes required".into()))?;
    VerifyingKey::from_bytes(arr)
        .map_err(|e| ClientError::Decode(format!("invalid public key: {e}")))
}

/// Encode a public key as hexadecimal (64 characters) — to copy into the
/// embedded firmware.
pub fn verifying_key_to_hex(vk: &VerifyingKey) -> String {
    hex::encode(vk.to_bytes())
}

/// Encode a private key as hexadecimal (64 characters) — to keep secret.
pub fn signing_key_to_hex(sk: &SigningKey) -> String {
    hex::encode(sk.to_bytes())
}

/// Sign the SHA-512 digest of the bytes with the private key.
///
/// The returned signature (64 bytes) corresponds to the format verified by
/// `embassy-boot` and can be sent in the secure `Fin` packet.
///
/// # Parameters
/// - `sk`: Ed25519 private key.
/// - `data`: normalized firmware to sign.
///
/// # Return
/// The Ed25519 signature of the SHA-512 digest of `data`.
///
/// # Errors
/// This function does not return an error.
pub fn sign_bytes(sk: &SigningKey, data: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(data);
    let sig: Signature = sk.sign(&digest);
    sig.to_bytes()
}

/// Sign the SHA-512 digest of a complete firmware file (read from disk).
///
/// # Parameters
/// - `sk`: Ed25519 private key.
/// - `path`: path to the firmware file.
///
/// # Return
/// The Ed25519 signature of the SHA-512 digest of the file content.
///
/// # Errors
/// - `ClientError::Io` if the file is unreadable.
pub fn sign_file(sk: &SigningKey, path: &Path) -> Result<[u8; 64], ClientError> {
    let bytes = std::fs::read(path).map_err(|e| {
        ClientError::Io(std::io::Error::new(
            e.kind(),
            format!("reading {}: {e}", path.display()),
        ))
    })?;
    Ok(sign_bytes(sk, &bytes))
}

/// Verify the signature of the SHA-512 digest of the data.
///
/// # Parameters
/// - `vk`: Ed25519 public key.
/// - `data`: normalized firmware whose digest is verified.
/// - `signature`: Ed25519 signature to verify.
///
/// # Return
/// Returns `Ok(())` if the signature is valid for the SHA-512 digest.
///
/// # Errors
/// - `ClientError::Decode` if the signature is invalid.
pub fn verify(vk: &VerifyingKey, data: &[u8], signature: &[u8; 64]) -> Result<(), ClientError> {
    let sig = Signature::from_bytes(signature);
    let digest = Sha512::digest(data);
    vk.verify(&digest, &sig)
        .map_err(|e| ClientError::Decode(format!("invalid signature: {e}")))
}

/// Sign a session challenge (challenge-response for session opening,
/// `secure` mode of the firmware).
///
/// The signed message is the SHA-512 digest of `challenge || command_type`
/// (see [`encode_session_signature_message`]), exactly what the firmware
/// verifies with the public key compiled into the bootloader. The
/// `command_type` identifies the request that triggered the challenge
/// (`SESSION_LOGS_COMMAND_TYPE`, `SESSION_OTA_COMMAND_TYPE`, or the
/// `RestartRequest` packet byte). The device identifier is deliberately
/// NOT bound into the signature: a firmware compiled without the
/// `device-id` feature ignores the identifier carried in request payloads
/// and cannot know its length, so binding it would reject any client
/// presenting an identifier (`BadSignature`). When the feature is enabled,
/// the identifier is enforced by the firmware's payload check before the
/// challenge is emitted.
///
/// # Parameters
/// - `sk`: Ed25519 private key.
/// - `challenge`: 32-byte challenge received in `SessionChallenge`.
/// - `command_type`: command type byte of the original request.
///
/// # Return
/// The 64-byte Ed25519 signature to send in the `SessionSignature` packet.
pub fn sign_session_challenge(
    sk: &SigningKey,
    challenge: &[u8; SESSION_CHALLENGE_SIZE],
    command_type: u8,
) -> [u8; SESSION_SIGNATURE_SIZE] {
    let mut buf = [0u8; SESSION_MESSAGE_MAX];
    // Shared layout with the firmware (protocol module); the buffer is
    // sized by SESSION_MESSAGE_MAX so the encoding cannot fail.
    let message = encode_session_signature_message(&mut buf, challenge, command_type)
        .expect("SESSION_MESSAGE_MAX buffer is always large enough");
    // Same convention as the OTA `Fin` signature: the SHA-512 digest of the
    // message is the Ed25519 signed message.
    sign_bytes(sk, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use embassy_net_boot::protocol::{SESSION_LOGS_COMMAND_TYPE, SESSION_OTA_COMMAND_TYPE};

    #[test]
    fn signatures_match_embassy_sha512_verification() {
        let kp = generate_keypair();
        let inputs: [&[u8]; 3] = [&[], &[0xA5], &[0x5A; 1024]];
        for data in inputs {
            let sig_bytes = sign_bytes(&kp.signing_key, data);
            assert_eq!(sig_bytes.len(), 64);
            let signature = Signature::from_bytes(&sig_bytes);
            let digest = Sha512::digest(data);
            kp.verifying_key
                .verify(&digest, &signature)
                .expect("valid digest signature");
            verify(&kp.verifying_key, data, &sig_bytes).expect("valid signature");
            assert!(verify(&kp.verifying_key, b"other", &sig_bytes).is_err());
        }
    }

    #[test]
    fn hex_roundtrip_keys() {
        let kp = generate_keypair();
        let sk_hex = signing_key_to_hex(&kp.signing_key);
        let vk_hex = verifying_key_to_hex(&kp.verifying_key);
        assert_eq!(sk_hex.len(), 64);
        assert_eq!(vk_hex.len(), 64);
        let sk2 = signing_key_from_hex(&sk_hex).expect("reparse sk");
        assert_eq!(sk2.to_bytes(), kp.signing_key.to_bytes());
        let vk2 = verifying_key_from_bytes(&hex::decode(&vk_hex).expect("hex")).expect("vk");
        assert_eq!(vk2.to_bytes(), kp.verifying_key.to_bytes());
    }

    #[test]
    fn invalid_hex() {
        assert!(signing_key_from_hex("zz").is_err());
        assert!(signing_key_from_hex("abcd").is_err()); // too short
        assert!(signing_key_from_hex(&"ab".repeat(33)).is_err()); // too long
    }

    #[test]
    fn from_bytes_wrong_size() {
        assert!(signing_key_from_bytes(&[0u8; 31]).is_err());
        assert!(signing_key_from_bytes(&[0u8; 33]).is_err());
        assert!(verifying_key_from_bytes(&[]).is_err());
        assert!(verifying_key_from_bytes(&[0u8; 33]).is_err());
        // Any public key is accepted at construction, but verifying a
        // signature with a wrong key fails.
        let kp = generate_keypair();
        let sig = sign_bytes(&kp.signing_key, b"msg");
        let wrong_vk = VerifyingKey::from_bytes(&[0xFFu8; 32]).expect("encoding accepted");
        assert!(verify(&wrong_vk, b"msg", &sig).is_err());
    }

    #[test]
    fn sign_file_nonexistent() {
        let kp = generate_keypair();
        let r = sign_file(&kp.signing_key, Path::new("/nonexistent/path.bin"));
        assert!(matches!(r, Err(ClientError::Io(_))));
    }

    #[test]
    fn sign_file_real() {
        let kp = generate_keypair();
        let dir = std::env::temp_dir().join(format!("dtf-sign-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let f = dir.join("fw.bin");
        std::fs::write(&f, b"firmware content").expect("write");
        let sig = sign_file(&kp.signing_key, &f).expect("sign");
        verify(&kp.verifying_key, b"firmware content", &sig).expect("verify");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_challenge_signature_verifies_like_firmware() {
        // The firmware verifies the SHA-512 digest of
        // `challenge || command_type` as the Ed25519 message: reproduce
        // that here with `verify` (same digest convention). The message
        // binds no device identifier.
        let kp = generate_keypair();
        let challenge = [0xAB; SESSION_CHALLENGE_SIZE];
        for command_type in [0x50u8, SESSION_LOGS_COMMAND_TYPE, SESSION_OTA_COMMAND_TYPE] {
            let sig = sign_session_challenge(&kp.signing_key, &challenge, command_type);
            let mut buf = [0u8; SESSION_MESSAGE_MAX];
            let message =
                encode_session_signature_message(&mut buf, &challenge, command_type).expect("msg");
            assert_eq!(message.len(), SESSION_CHALLENGE_SIZE + 1);
            verify(&kp.verifying_key, message, &sig).expect("valid session signature");
            // A signature for another challenge or command must not verify.
            assert!(verify(&kp.verifying_key, b"other", &sig).is_err());
            let other = encode_session_signature_message(
                &mut buf,
                &challenge,
                command_type.wrapping_add(1),
            )
            .expect("msg");
            assert!(verify(&kp.verifying_key, other, &sig).is_err());
        }
    }
}
