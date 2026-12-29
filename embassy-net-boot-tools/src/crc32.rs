//! CRC-32 IEEE (802.3) on the PC side.
//!
//! We directly reuse `crc32fast` — the same crate used by `embassy-net-boot` on
//! the embedded side — to guarantee a bit-for-bit identical CRC (reflected
//! polynomial `0xEDB88320`, init/final xor `0xFFFFFFFF`), notably for the
//! global firmware CRC transmitted in the `Fin` packet and for the truncated
//! fingerprint of the candidate presented in `SessionOta`.

/// Compute the IEEE CRC-32 of `data` (identical to `crc32fast::hash` used
/// by the embedded crate `embassy-net-boot`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Compute the (useful length, CRC-32) pair presented to the OTA handshake.
///
/// Trailing `0xFF` bytes are truncated with
/// [`embassy_net_boot::protocol::firmware_content_len`], then the CRC covers only
/// the useful prefix. It is distinct from the raw CRC carried by `Fin`,
/// which continues to cover all transmitted bytes.
///
/// # Parameters
/// - `data`: raw firmware, possibly followed by `0xFF` padding.
///
/// # Return
/// `Some((size_u32, crc32))`, or `None` if the image contains no useful
/// byte or its useful length exceeds `u32::MAX`.
pub fn candidate_fingerprint(data: &[u8]) -> Option<(u32, u32)> {
    let content_len = embassy_net_boot::protocol::firmware_content_len(data);
    if content_len == 0 {
        return None;
    }
    let firmware_len = u32::try_from(content_len).ok()?;
    let content = data.get(..content_len)?;
    Some((firmware_len, crc32_ieee(content)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use embassy_net_boot::protocol::{Packet, PacketType};

    #[test]
    fn vector_123456789() {
        // Reference CRC-32 IEEE vector: "123456789" -> 0xCBF43926.
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn boundaries() {
        assert_eq!(crc32_ieee(&[]), 0);
        assert_eq!(crc32_ieee(&[0x00]), 0xD202_EF8D);
        assert_eq!(crc32_ieee(&[0xFF]), 0xFF00_0000);
        assert_ne!(crc32_ieee(&[0u8; 64]), crc32_ieee(&[1u8; 64]));
        // Long buffer: deterministic.
        let data = vec![0x5Au8; 10_000];
        assert_eq!(crc32_ieee(&data), crc32_ieee(&data));
    }

    #[test]
    fn candidate_fingerprint_truncates_erased_tail() {
        assert_eq!(candidate_fingerprint(&[]), None);
        assert_eq!(candidate_fingerprint(&[0xFF, 0xFF]), None);

        for (data, expected_len) in [
            (&[0x5A][..], 1),
            (&[0x5A, 0xFF, 0xFF][..], 1),
            (&[0x5A, 0xFF, 0x01, 0xFF][..], 3),
            (&[0x5A, 0x01][..], 2),
        ] {
            let (content_len, crc) = candidate_fingerprint(data).expect("fingerprint");
            assert_eq!(content_len as usize, expected_len);
            assert_eq!(crc, crc32_ieee(&data[..expected_len]));
        }

        // Full UF2 padding does not change the useful fingerprint.
        let mut uf2_padded = vec![0x5Au8; 100];
        let expected = candidate_fingerprint(&uf2_padded);
        uf2_padded.resize(256, 0xFF);
        assert_eq!(candidate_fingerprint(&uf2_padded), expected);
    }

    #[test]
    fn compatible_with_crate_packet() {
        // The CRC of a packet header emitted by embassy_net_boot must be identical
        // to our crc32_ieee on the same payload.
        for payload in [
            &b""[..],
            b"a",
            b"hello world",
            &[0xAAu8; 1024],
            &[0u8; 1023],
        ] {
            let pkt = Packet::new(PacketType::Data, 7, payload).expect("payload within MAX_PAYLOAD");
            assert_eq!(pkt.header.crc, crc32_ieee(payload));
            assert_eq!(pkt.header.len as usize, payload.len());
        }
    }
}
