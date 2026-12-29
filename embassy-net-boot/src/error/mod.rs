//! Error types of the `embassy-net-boot` crate.
//!
//! All crate functions return `Result<T, Error>`; none panic in production.

/// Possible errors during network exchanges, reliable transport, flash
/// writing, or the logger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Receive window full (ping-pong buffer saturated).
    BufferFull,
    /// Packet not acknowledged after the maximum number of retransmissions.
    Timeout,
    /// Malformed frame (magic, version, or inconsistent length).
    InvalidPacket,
    /// Invalid CRC-32 (OTA packets only, CRC mandatory).
    BadCrc,
    /// Packet received out of sequence (number strictly greater than expected).
    OutOfOrder,
    /// Packet already received (number strictly less than expected).
    Duplicate,
    /// Flash memory write/read error via `embassy-boot`.
    Flash,
    /// I/O error on the UDP socket.
    Socket,
    /// Bootloader state incompatible with a new update (e.g. a previous swap
    /// still awaiting validation).
    BadState,
    /// Address or length parameters not aligned for flash.
    FlashNotAligned,
    /// Requested access outside the flash partition.
    FlashOutOfBounds,
    /// Other NOR error not classified in the previous categories.
    FlashOther,
    /// The candidate firmware has the same size and CRC-32 as the active
    /// image: the update is abandoned before any flash write.
    SameFirmware,
    /// The `__BL_NET_START`/`__BL_NET_LEN` symbols describe an invalid active
    /// range. The warning is non-blocking: the flash can continue to allow
    /// firmware correction.
    InvalidActiveRange,
    /// Ed25519 signature invalid during the restart challenge-response
    /// (`secure` mode): the restart is rejected and the attempt is logged.
    BadSignature,
    /// Chunk size different from the size announced by a fallback `Probe`
    /// packet: a delayed pre-probe emission (obsolete size) is rejected so
    /// it cannot be accepted while the PC has shrunk the chunk (see the
    /// `protocol` module doc "Chunk size fallback probe").
    SizeMismatch,
}

impl Error {
    /// Stable numeric code of the error, intended to be transmitted in the
    /// payload of an `Error` packet (u32 LE) for reporting to the client.
    ///
    /// Codes always start at 1: code 0 is reserved so that an error-code
    /// packet (`header.seq` = 0) can never satisfy the NACK discriminant
    /// `payload == header.seq` (see the `protocol` module doc).
    pub fn code(self) -> u32 {
        match self {
            Error::BufferFull => 1,
            Error::Timeout => 2,
            Error::InvalidPacket => 3,
            Error::BadCrc => 4,
            Error::OutOfOrder => 5,
            Error::Duplicate => 6,
            Error::Flash => 7,
            Error::Socket => 8,
            Error::BadState => 9,
            Error::FlashNotAligned => 10,
            Error::FlashOutOfBounds => 11,
            Error::FlashOther => 12,
            Error::SameFirmware => 13,
            Error::InvalidActiveRange => 14,
            Error::BadSignature => 15,
            Error::SizeMismatch => 16,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify that error variants all remain distinct.
    #[test]
    fn error_variants_are_distinct() {
        let all = [
            Error::BufferFull,
            Error::Timeout,
            Error::InvalidPacket,
            Error::BadCrc,
            Error::OutOfOrder,
            Error::Duplicate,
            Error::Flash,
            Error::Socket,
            Error::BadState,
            Error::FlashNotAligned,
            Error::FlashOutOfBounds,
            Error::FlashOther,
            Error::SameFirmware,
            Error::InvalidActiveRange,
            Error::BadSignature,
            Error::SizeMismatch,
        ];
        // Each variant must be distinct from the others.
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(a, b);
                }
            }
        }
    }

    /// Verify that transmitted codes remain unique and stable.
    #[test]
    fn error_codes_are_stable_and_distinct() {
        let all = [
            Error::BufferFull,
            Error::Timeout,
            Error::InvalidPacket,
            Error::BadCrc,
            Error::OutOfOrder,
            Error::Duplicate,
            Error::Flash,
            Error::Socket,
            Error::BadState,
            Error::FlashNotAligned,
            Error::FlashOutOfBounds,
            Error::FlashOther,
            Error::SameFirmware,
            Error::InvalidActiveRange,
            Error::BadSignature,
            Error::SizeMismatch,
        ];
        let codes = all.map(|error| error.code());
        assert_eq!(codes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        for (i, a) in codes.iter().enumerate() {
            for (j, b) in codes.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(a, b);
                }
            }
        }
    }

    #[test]
    fn error_is_copy() {
        let e = Error::BadCrc;
        let copy = e;
        assert_eq!(e, copy);
    }

    #[test]
    fn error_clone_works() {
        let e = Error::Timeout;
        let c = e.clone();
        assert_eq!(e, c);
    }
}
