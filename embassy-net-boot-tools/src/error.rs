//! Errors of the `embassy-net-boot-tools` PC tool.
//!
//! All library functions return `Result<T, ClientError>`.

use std::fmt;

/// Error on the PC client side (UDP transport, protocol, remote target).
#[derive(Debug)]
pub enum ClientError {
    /// UDP socket I/O error (bind, connect, unexpected send/recv).
    Io(std::io::Error),
    /// No response received within the allotted time (handshake or retries
    /// exhausted on an unacknowledged packet).
    Timeout,
    /// Data was sent, but no ACK was received for `Fin`.
    FinTimeout,
    /// Empty firmware: nothing to flash (the OTA receiver rejects an empty
    /// payload).
    EmptyFirmware,
    /// The board detected the same active firmware during the handshake: no
    /// `Data` packet was sent and no flash write occurred.
    SameFirmware,
    /// Invalid parameters (chunk size out of bounds, inconsistent options).
    InvalidConfig(String),
    /// `secure` mode requested without an Ed25519 signature provided.
    SignatureMissing,
    /// Error code reported by the board in an `Error` packet (stable codes
    /// 1..=15 defined by `embassy_net_boot::error::Error::code`).
    Remote(u32),
    /// Unexpected response from the board (packet type or sequence number).
    UnexpectedPacket {
        /// What was expected.
        expected: &'static str,
        /// What was received.
        received: String,
    },
    /// Decoding error (defmt frame, ELF, hex, signature).
    Decode(String),
}

/// Non-fatal warning reported by the board during a flash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientWarning {
    /// The symbols describing the ACTIVE image are invalid. The board
    /// nonetheless allows the flash to permit correction of its
    /// configuration.
    InvalidActiveRange,
}

impl fmt::Display for ClientWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientWarning::InvalidActiveRange => write!(
                f,
                "active image range invalid (__BL_NET_START/__BL_NET_LEN); flash allowed without comparison"
            ),
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(e) => write!(f, "UDP I/O error: {e}"),
            ClientError::Timeout => write!(
                f,
                "timeout: no response from the board (target absent, wrong port, or retries exhausted)"
            ),
            ClientError::FinTimeout => {
                write!(f, "timeout: no final acknowledgement of the Fin packet")
            }
            ClientError::EmptyFirmware => write!(f, "empty firmware: nothing to flash"),
            ClientError::SameFirmware => write!(
                f,
                "firmware identical to the active image: flash cancelled before any write"
            ),
            ClientError::InvalidConfig(msg) => write!(f, "invalid configuration: {msg}"),
            ClientError::SignatureMissing => {
                write!(f, "secure mode: Ed25519 signature (64 bytes) missing")
            }
            ClientError::Remote(code) => match remote_error_name(*code) {
                Some(name) => write!(f, "remote error {code} ({name})"),
                None => write!(f, "remote error {code} (unknown code)"),
            },
            ClientError::UnexpectedPacket { expected, received } => {
                write!(
                    f,
                    "unexpected packet: expected {expected}, received {received}"
                )
            }
            ClientError::Decode(msg) => write!(f, "decoding error: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ClientError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        ClientError::Io(e)
    }
}

/// Stable name of a remote error code (codes 1..=15 defined by
/// `embassy_net_boot::error::Error::code`, transmitted as `u32` LE in the payload
/// of an `Error` packet).
///
/// # Parameters
/// - `code`: remote numeric code.
///
/// # Return
/// - `Some(name)` if `code` is a known code (1..=15).
/// - `None` otherwise.
pub fn remote_error_name(code: u32) -> Option<&'static str> {
    Some(match code {
        1 => "BufferFull",
        2 => "Timeout",
        3 => "InvalidPacket",
        4 => "BadCrc",
        5 => "OutOfOrder",
        6 => "Duplicate",
        7 => "Flash",
        8 => "Socket",
        9 => "BadState",
        10 => "FlashNotAligned",
        11 => "FlashOutOfBounds",
        12 => "FlashOther",
        13 => "SameFirmware",
        14 => "InvalidActiveRange",
        15 => "BadSignature",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify the name of all known remote codes.
    #[test]
    fn remote_codes_1_to_15() {
        let names = [
            "BufferFull",
            "Timeout",
            "InvalidPacket",
            "BadCrc",
            "OutOfOrder",
            "Duplicate",
            "Flash",
            "Socket",
            "BadState",
            "FlashNotAligned",
            "FlashOutOfBounds",
            "FlashOther",
            "SameFirmware",
            "InvalidActiveRange",
            "BadSignature",
        ];
        for (i, name) in names.iter().enumerate() {
            assert_eq!(remote_error_name(i as u32 + 1), Some(*name));
        }
    }

    #[test]
    fn codes_out_of_range() {
        assert_eq!(remote_error_name(0), None);
        assert_eq!(remote_error_name(16), None);
        assert_eq!(remote_error_name(u32::MAX), None);
    }

    #[test]
    fn error_display() {
        assert!(ClientError::Timeout.to_string().contains("timeout"));
        assert!(ClientError::FinTimeout.to_string().contains("Fin"));
        assert!(ClientError::EmptyFirmware.to_string().contains("empty"));
        assert!(ClientError::SameFirmware.to_string().contains("identical"));
        assert!(ClientError::Remote(4).to_string().contains("BadCrc"));
        assert!(ClientError::Remote(9).to_string().contains("BadState"));
        assert!(
            ClientError::Remote(10)
                .to_string()
                .contains("FlashNotAligned")
        );
        assert!(
            ClientError::Remote(11)
                .to_string()
                .contains("FlashOutOfBounds")
        );
        assert!(ClientError::Remote(12).to_string().contains("FlashOther"));
        assert!(ClientError::Remote(13).to_string().contains("SameFirmware"));
        assert!(
            ClientError::Remote(14)
                .to_string()
                .contains("InvalidActiveRange")
        );
        assert!(ClientError::Remote(15).to_string().contains("BadSignature"));
        assert!(
            ClientWarning::InvalidActiveRange
                .to_string()
                .contains("flash allowed")
        );
        assert!(ClientError::Remote(99).to_string().contains("unknown"));
        assert!(
            ClientError::InvalidConfig("x".into())
                .to_string()
                .contains('x')
        );
        assert!(
            ClientError::SignatureMissing
                .to_string()
                .contains("signature")
        );
        let e = ClientError::UnexpectedPacket {
            expected: "Ack",
            received: "Data".into(),
        };
        assert!(e.to_string().contains("Ack"));
    }

    #[test]
    fn io_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "test");
        let e: ClientError = io_err.into();
        assert!(matches!(e, ClientError::Io(_)));
        // source() must return the io error.
        assert!(std::error::Error::source(&e).is_some());
    }
}
