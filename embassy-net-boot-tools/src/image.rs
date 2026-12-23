//! Detection and normalization of firmware formats accepted by the CLI.

use object::Architecture;
use object::read::elf::{ElfFile32, ProgramHeader};
use object::read::{Object, ObjectSegment};
use std::path::Path;
use std::vec::Vec;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const UF2_MAGIC_START0: u32 = 0x0a32_4655;
const UF2_MAGIC_START1: u32 = 0x9e5d_5157;
const UF2_MAGIC_END: u32 = 0x0ab1_6f30;
const UF2_BLOCK_SIZE: usize = 512;
const UF2_DATA_OFFSET: usize = 32;
const UF2_DATA_LIMIT: usize = 476;
#[cfg(test)]
pub(super) const DEFAULT_MAX_IMAGE_SIZE: usize = 1024 * 1024;
const UF2_FLAG_NOFLASH: u32 = 1;

/// Source format recognized before conversion to OTA bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FirmwareFormat {
    /// Already raw image (`.bin` or unknown extension).
    RawBinary,
    /// 32-bit ELF executable.
    Elf32,
    /// Intel HEX image.
    IntelHex,
    /// UF2 image.
    Uf2,
}

impl FirmwareFormat {
    /// Return the readable name of the source format.
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::RawBinary => "raw binary",
            Self::Elf32 => "32-bit ELF converted to binary",
            Self::IntelHex => "Intel HEX converted to binary",
            Self::Uf2 => "UF2 converted to binary",
        }
    }
}

/// Detect the file format and convert it to an OTA binary image if needed.
///
/// The file extension takes precedence over content sniffing: `.bin` forces
/// the raw format (a raw binary may legitimately start with `:` or the ELF
/// magic), `.hex`/`.ihex` force Intel HEX, `.uf2` forces UF2, and `.elf`
/// forces ELF. Unknown or missing extensions fall back to content sniffing.
///
/// # Parameters
/// - `data`: firmware file content.
/// - `max_size`: maximum size of the normalized image in bytes.
/// - `path`: firmware file path, used for its extension.
///
/// # Return
/// Returns the bytes to flash and the detected source format.
///
/// # Errors
/// Returns an error if the detected format is invalid, unsupported, or if
/// the image exceeds the maximum firmware partition size.
pub(super) fn detect_and_normalize(
    data: &[u8],
    max_size: usize,
    path: &Path,
) -> Result<(Vec<u8>, FirmwareFormat), String> {
    match forced_format(path) {
        Some(FirmwareFormat::RawBinary) => return raw_binary(data, max_size),
        Some(FirmwareFormat::Elf32) => {
            let image = elf32_to_binary(data, max_size)?;
            return Ok((image, FirmwareFormat::Elf32));
        }
        Some(FirmwareFormat::IntelHex) => {
            let image = intel_hex_to_binary(data, max_size)?;
            return Ok((image, FirmwareFormat::IntelHex));
        }
        Some(FirmwareFormat::Uf2) => {
            let image = uf2_to_binary(data, max_size)?;
            return Ok((image, FirmwareFormat::Uf2));
        }
        None => {}
    }
    if data.starts_with(ELF_MAGIC) {
        let image = elf32_to_binary(data, max_size)?;
        return Ok((image, FirmwareFormat::Elf32));
    }
    if is_uf2(data) {
        let image = uf2_to_binary(data, max_size)?;
        return Ok((image, FirmwareFormat::Uf2));
    }
    if looks_like_intel_hex(data) {
        let image = intel_hex_to_binary(data, max_size)?;
        return Ok((image, FirmwareFormat::IntelHex));
    }
    raw_binary(data, max_size)
}

/// Return the format imposed by the file extension, if any is recognized.
///
/// # Parameters
/// - `path`: firmware file path.
///
/// # Return
/// Returns the forced format, or `None` to fall back to content sniffing.
fn forced_format(path: &Path) -> Option<FirmwareFormat> {
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase())
        .as_deref()
    {
        Some("bin") => Some(FirmwareFormat::RawBinary),
        Some("hex" | "ihex" | "ihx") => Some(FirmwareFormat::IntelHex),
        Some("uf2") => Some(FirmwareFormat::Uf2),
        Some("elf") => Some(FirmwareFormat::Elf32),
        _ => None,
    }
}

/// Accept a raw binary image after checking its size.
///
/// # Parameters
/// - `data`: firmware file content.
/// - `max_size`: maximum size of the normalized image in bytes.
///
/// # Return
/// Returns the unchanged bytes and the raw binary format.
///
/// # Errors
/// Returns an error if the image exceeds the maximum firmware partition size.
fn raw_binary(data: &[u8], max_size: usize) -> Result<(Vec<u8>, FirmwareFormat), String> {
    if data.len() > max_size {
        return Err(format!(
            "raw binary too large: {} bytes, maximum {}",
            data.len(),
            max_size
        ));
    }
    Ok((data.to_vec(), FirmwareFormat::RawBinary))
}

/// Convert a 32-bit ELF to a binary image from the physical addresses of segments.
///
/// # Parameters
/// - `data`: complete ELF file content.
/// - `max_size`: maximum size of the normalized image in bytes.
///
/// # Return
/// Returns the binary image starting at the lowest physical address.
///
/// # Errors
/// Returns an error if the ELF is invalid, 64-bit, without loadable
/// segments, if segments overlap, or if the image exceeds the partition.
fn elf32_to_binary(data: &[u8], max_size: usize) -> Result<Vec<u8>, String> {
    if data.get(4).copied() != Some(1) {
        return Err("only 32-bit ELF files can be flashed".into());
    }
    let elf: ElfFile32<'_, object::endian::Endianness> =
        ElfFile32::parse(data).map_err(|error| format!("invalid ELF: {error}"))?;
    if elf.architecture() != Architecture::Arm || !elf.is_little_endian() {
        return Err("ELF must be 32-bit ARM little-endian".into());
    }
    let mut segments = Vec::new();

    // PT_LOAD segments provide the physical load address, notably for data
    // whose execution address is in RAM.
    for segment in elf.segments() {
        let program = segment.elf_program_header();
        let physical_address: u64 = program.p_paddr(elf.endian()).into();
        let address = if physical_address == 0 {
            segment.address()
        } else {
            physical_address
        };
        let bytes = segment
            .data()
            .map_err(|error| format!("invalid ELF segment: {error}"))?;
        if !bytes.is_empty() {
            segments.push((address, bytes.to_vec()));
        }
    }

    addressed_segments_to_binary(&mut segments, "ELF", max_size)
}

/// Convert an Intel HEX image to binary while preserving record addresses.
///
/// # Parameters
/// - `data`: complete Intel HEX text.
/// - `max_size`: maximum size of the normalized image in bytes.
///
/// # Return
/// Returns the binary image starting at the first data address.
///
/// # Errors
/// Returns an error for an invalid line, checksum, address, or end of file,
/// or if the image exceeds the partition.
fn intel_hex_to_binary(data: &[u8], max_size: usize) -> Result<Vec<u8>, String> {
    let text =
        std::str::from_utf8(data).map_err(|error| format!("invalid Intel HEX: {error}"))?;
    let mut base_address = 0u64;
    let mut segments = Vec::new();
    let mut eof_seen = false;

    // Each record is verified before adding its data to avoid flashing a
    // truncated or corrupted image.
    for (line_index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if eof_seen {
            return Err(format!(
                "invalid Intel HEX: data after EOF at line {}",
                line_index + 1
            ));
        }
        let record = line.strip_prefix(':').ok_or_else(|| {
            format!(
                "invalid Intel HEX: ':' missing at line {}",
                line_index + 1
            )
        })?;
        if record.len() % 2 != 0 {
            return Err(format!(
                "invalid Intel HEX: odd number of digits at line {}",
                line_index + 1
            ));
        }
        let mut bytes = Vec::with_capacity(record.len() / 2);
        for pair in record.as_bytes().chunks_exact(2) {
            bytes.push(parse_hex_byte(pair).ok_or_else(|| {
                format!(
                    "invalid Intel HEX: wrong hex digit at line {}",
                    line_index + 1
                )
            })?);
        }
        if bytes.len() < 5 {
            return Err(format!(
                "invalid Intel HEX: record too short at line {}",
                line_index + 1
            ));
        }
        let byte_count = usize::from(
            bytes
                .first()
                .copied()
                .ok_or_else(|| format!("length missing at line {}", line_index + 1))?,
        );
        if bytes.len() != byte_count + 5 {
            return Err(format!(
                "invalid Intel HEX: incorrect length at line {}",
                line_index + 1
            ));
        }
        if bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
            return Err(format!(
                "invalid Intel HEX: incorrect checksum at line {}",
                line_index + 1
            ));
        }

        let address_bytes = bytes
            .get(1..3)
            .and_then(|slice| <[u8; 2]>::try_from(slice).ok())
            .ok_or_else(|| format!("address missing at line {}", line_index + 1))?;
        let address = u64::from(u16::from_be_bytes(address_bytes));
        let record_type = bytes
            .get(3)
            .copied()
            .ok_or_else(|| format!("type missing at line {}", line_index + 1))?;
        let payload = bytes
            .get(4..4 + byte_count)
            .ok_or_else(|| format!("data missing at line {}", line_index + 1))?;

        match record_type {
            0x00 => {
                let absolute_address = base_address
                    .checked_add(address)
                    .ok_or_else(|| "Intel HEX address out of range".to_string())?;
                if !payload.is_empty() {
                    segments.push((absolute_address, payload.to_vec()));
                }
            }
            0x01 if byte_count == 0 && address == 0 => eof_seen = true,
            0x02 if byte_count == 2 && address == 0 => {
                let value = payload
                    .get(..2)
                    .and_then(|slice| <[u8; 2]>::try_from(slice).ok())
                    .ok_or_else(|| "invalid Intel HEX segment address".to_string())?;
                base_address = u64::from(u16::from_be_bytes(value)) << 4;
            }
            0x04 if byte_count == 2 && address == 0 => {
                let value = payload
                    .get(..2)
                    .and_then(|slice| <[u8; 2]>::try_from(slice).ok())
                    .ok_or_else(|| "invalid Intel HEX linear address".to_string())?;
                base_address = u64::from(u16::from_be_bytes(value)) << 16;
            }
            0x03 | 0x05 if byte_count == 4 => {}
            _ => {
                return Err(format!(
                    "invalid Intel HEX record type at line {}",
                    line_index + 1
                ));
            }
        }
    }
    if !eof_seen {
        return Err("invalid Intel HEX: EOF record missing".into());
    }
    addressed_segments_to_binary(&mut segments, "Intel HEX", max_size)
}

/// Convert a UF2 image to binary from the addresses of its flash blocks.
///
/// # Parameters
/// - `data`: complete UF2 file content.
/// - `max_size`: maximum size of the normalized image in bytes.
///
/// # Return
/// Returns the binary image starting at the address of the lowest block.
///
/// # Errors
/// Returns an error if the size, markers, or block numbers are
/// inconsistent, or if the image exceeds the partition.
fn uf2_to_binary(data: &[u8], max_size: usize) -> Result<Vec<u8>, String> {
    if data.is_empty() || !data.len().is_multiple_of(UF2_BLOCK_SIZE) {
        return Err("invalid UF2: size not a multiple of 512 bytes".into());
    }
    let block_count = data.len() / UF2_BLOCK_SIZE;
    let expected_count =
        u32::try_from(block_count).map_err(|_| "invalid UF2: too many blocks".to_string())?;
    let mut seen_blocks = vec![false; block_count];
    let mut segments = Vec::new();

    // All blocks must announce the same count and a distinct number,
    // otherwise the conversion may produce a partial image.
    for (block_index, block) in data.chunks_exact(UF2_BLOCK_SIZE).enumerate() {
        if read_u32_le(block, 0)? != UF2_MAGIC_START0
            || read_u32_le(block, 4)? != UF2_MAGIC_START1
            || read_u32_le(block, 508)? != UF2_MAGIC_END
        {
            return Err(format!(
                "invalid UF2: wrong marker at block {block_index}"
            ));
        }
        let flags = read_u32_le(block, 8)?;
        let address = u64::from(read_u32_le(block, 12)?);
        let payload_len = usize::try_from(read_u32_le(block, 16)?)
            .map_err(|_| format!("invalid UF2: wrong length at block {block_index}"))?;
        let number = usize::try_from(read_u32_le(block, 20)?)
            .map_err(|_| format!("invalid UF2: wrong number at block {block_index}"))?;
        let total = read_u32_le(block, 24)?;
        if total != expected_count || number >= block_count {
            return Err(format!(
                "invalid UF2: inconsistent sequence at block {block_index}"
            ));
        }
        let seen = seen_blocks
            .get_mut(number)
            .ok_or_else(|| format!("invalid UF2: block number {number} out of range"))?;
        if *seen {
            return Err(format!("invalid UF2: block {number} duplicated"));
        }
        *seen = true;
        if payload_len > UF2_DATA_LIMIT {
            return Err(format!(
                "invalid UF2: data too long at block {number}"
            ));
        }
        if flags & UF2_FLAG_NOFLASH == 0 && payload_len != 0 {
            let payload_end = UF2_DATA_OFFSET
                .checked_add(payload_len)
                .ok_or_else(|| "invalid UF2: data length out of range".to_string())?;
            let payload = block
                .get(UF2_DATA_OFFSET..payload_end)
                .ok_or_else(|| format!("invalid UF2: truncated data at block {number}"))?;
            segments.push((address, payload.to_vec()));
        }
    }
    if seen_blocks.iter().any(|seen| !seen) {
        return Err("invalid UF2: one or more blocks missing".into());
    }
    addressed_segments_to_binary(&mut segments, "UF2", max_size)
}

/// Assemble addressed ranges into a contiguous image, with erased bytes in gaps.
///
/// # Parameters
/// - `segments`: `(address, bytes)` ranges from the source format.
/// - `format`: format name used in errors.
/// - `max_size`: maximum size of the contiguous image in bytes.
///
/// # Return
/// Returns the contiguous image starting at the lowest address.
///
/// # Errors
/// Returns an error if no data is present, if ranges overlap, if addresses
/// overflow, or if the image exceeds `max_size`.
fn addressed_segments_to_binary(
    segments: &mut [(u64, Vec<u8>)],
    format: &str,
    max_size: usize,
) -> Result<Vec<u8>, String> {
    segments.sort_by_key(|(address, _)| *address);
    let (base_address, first_data) = segments
        .first()
        .ok_or_else(|| format!("{format} without flash data"))?;
    if first_data.is_empty() {
        return Err(format!("{format} without flash data"));
    }
    let mut end_address = *base_address;
    for (address, bytes) in segments.iter() {
        if bytes.is_empty() {
            continue;
        }
        let byte_count = u64::try_from(bytes.len())
            .map_err(|_| format!("{format}: segment length out of range"))?;
        let segment_end = address
            .checked_add(byte_count)
            .ok_or_else(|| format!("{format}: segment address out of range"))?;
        end_address = end_address.max(segment_end);
    }
    let image_span = end_address
        .checked_sub(*base_address)
        .ok_or_else(|| format!("{format}: reversed address range"))?;
    let image_len =
        usize::try_from(image_span).map_err(|_| format!("{format}: image size out of range"))?;
    if image_len > max_size {
        return Err(format!(
            "{format} too large: {image_len} bytes, maximum {max_size}"
        ));
    }
    let mut image = vec![0xff; image_len];
    let mut previous_end = *base_address;

    // Sorting guarantees that overlap checking is done in a single pass.
    for (address, bytes) in segments.iter() {
        if bytes.is_empty() {
            continue;
        }
        if *address < previous_end {
            return Err(format!("{format}: overlapping flash segments"));
        }
        let relative_address = address
            .checked_sub(*base_address)
            .ok_or_else(|| format!("{format}: reversed address range"))?;
        let offset = usize::try_from(relative_address)
            .map_err(|_| format!("{format}: offset out of range"))?;
        let end = offset
            .checked_add(bytes.len())
            .ok_or_else(|| format!("{format}: segment out of range"))?;
        let destination = image
            .get_mut(offset..end)
            .ok_or_else(|| format!("{format}: segment outside image"))?;
        destination.copy_from_slice(bytes);
        let byte_count = u64::try_from(bytes.len())
            .map_err(|_| format!("{format}: segment length out of range"))?;
        previous_end = address
            .checked_add(byte_count)
            .ok_or_else(|| format!("{format}: segment address out of range"))?;
    }
    Ok(image)
}

/// Determine if the first bytes match the marker of a UF2 block.
///
/// # Parameters
/// - `data`: candidate UF2 content.
///
/// # Return
/// Returns `true` if the first UF2 marker is present.
fn is_uf2(data: &[u8]) -> bool {
    data.get(..4)
        .is_some_and(|magic| magic == UF2_MAGIC_START0.to_le_bytes())
}

/// Determine if the content looks like an Intel HEX file.
///
/// # Parameters
/// - `data`: candidate Intel HEX content.
///
/// # Return
/// Returns `true` if the first non-whitespace character is `':'`.
fn looks_like_intel_hex(data: &[u8]) -> bool {
    data.iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(b':')
}

/// Read a 32-bit little-endian integer from a bounded offset.
///
/// # Parameters
/// - `data`: slice containing the bytes.
/// - `offset`: position of the first byte.
///
/// # Return
/// Returns the decoded integer.
///
/// # Errors
/// Returns an error if four bytes are not available.
fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, String> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| "offset out of range".to_string())?;
    let bytes = data
        .get(offset..end)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .ok_or_else(|| "truncated UF2 data".to_string())?;
    Ok(u32::from_le_bytes(bytes))
}

/// Decode two ASCII hexadecimal digits into a byte.
///
/// # Parameters
/// - `pair`: slice of two hexadecimal digits.
///
/// # Return
/// Returns the decoded byte, or `None` if the digits are invalid.
fn parse_hex_byte(pair: &[u8]) -> Option<u8> {
    let high = pair.first().copied().and_then(hex_digit)?;
    let low = pair.get(1).copied().and_then(hex_digit)?;
    Some((high << 4) | low)
}

/// Convert an ASCII hexadecimal character to a half-byte.
///
/// # Parameters
/// - `byte`: candidate ASCII character.
///
/// # Return
/// Returns its value from 0 to 15, or `None` if the character is invalid.
fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Create a minimal ARM ELF32 with loadable segments to test conversion.
    fn test_elf32() -> Vec<u8> {
        let first = [0x11, 0x22];
        let second = [0x33];
        let data_offset = 52 + 2 * 32;
        let mut elf = vec![0; data_offset + first.len() + second.len()];
        elf.get_mut(0..4)
            .expect("ELF magic")
            .copy_from_slice(ELF_MAGIC);
        elf[4] = 1;
        elf[5] = 1;
        elf[6] = 1;
        elf.get_mut(16..18)
            .expect("ELF type")
            .copy_from_slice(&2u16.to_le_bytes());
        elf.get_mut(18..20)
            .expect("ELF machine")
            .copy_from_slice(&40u16.to_le_bytes());
        elf.get_mut(20..24)
            .expect("ELF version")
            .copy_from_slice(&1u32.to_le_bytes());
        elf.get_mut(24..28)
            .expect("ELF entry")
            .copy_from_slice(&0x1001_0000u32.to_le_bytes());
        elf.get_mut(28..32)
            .expect("ELF phoff")
            .copy_from_slice(&52u32.to_le_bytes());
        elf.get_mut(40..42)
            .expect("ELF ehsize")
            .copy_from_slice(&52u16.to_le_bytes());
        elf.get_mut(42..44)
            .expect("ELF phentsize")
            .copy_from_slice(&32u16.to_le_bytes());
        elf.get_mut(44..46)
            .expect("ELF phnum")
            .copy_from_slice(&2u16.to_le_bytes());

        // The second segment executes from RAM but is loaded from flash p_paddr.
        let first_header = 52;
        let second_header = first_header + 32;
        for (header, offset, virtual_address, physical_address, payload) in [
            (
                first_header,
                data_offset,
                0x1001_0000u32,
                0x1001_0000u32,
                first.as_slice(),
            ),
            (
                second_header,
                data_offset + first.len(),
                0x2000_0000u32,
                0x1001_0004u32,
                second.as_slice(),
            ),
        ] {
            elf.get_mut(header..header + 4)
                .expect("segment type")
                .copy_from_slice(&1u32.to_le_bytes());
            elf.get_mut(header + 4..header + 8)
                .expect("segment offset")
                .copy_from_slice(&(offset as u32).to_le_bytes());
            elf.get_mut(header + 8..header + 12)
                .expect("segment vaddr")
                .copy_from_slice(&virtual_address.to_le_bytes());
            elf.get_mut(header + 12..header + 16)
                .expect("segment paddr")
                .copy_from_slice(&physical_address.to_le_bytes());
            elf.get_mut(header + 16..header + 20)
                .expect("segment filesz")
                .copy_from_slice(&(payload.len() as u32).to_le_bytes());
            elf.get_mut(header + 20..header + 24)
                .expect("segment memsz")
                .copy_from_slice(&(payload.len() as u32).to_le_bytes());
            elf.get_mut(header + 24..header + 28)
                .expect("segment flags")
                .copy_from_slice(&5u32.to_le_bytes());
            elf.get_mut(header + 28..header + 32)
                .expect("segment align")
                .copy_from_slice(&4u32.to_le_bytes());
            let payload_end = offset + payload.len();
            elf.get_mut(offset..payload_end)
                .expect("segment payload")
                .copy_from_slice(payload);
        }
        elf
    }

    /// Detect a format by content sniffing only (no recognized extension).
    fn detect(data: &[u8], max_size: usize) -> Result<(Vec<u8>, FirmwareFormat), String> {
        detect_and_normalize(data, max_size, Path::new("firmware"))
    }

    /// Verify detection and preservation of a raw binary.
    #[test]
    fn raw_binary_is_preserved() {
        let (image, format) =
            detect(&[1, 2, 3], DEFAULT_MAX_IMAGE_SIZE).expect("raw binary");
        assert_eq!(format, FirmwareFormat::RawBinary);
        assert_eq!(format.label(), "raw binary");
        assert_eq!(image, [1, 2, 3]);
    }

    /// Verify size bounds of raw binary images.
    #[test]
    fn raw_binary_size_limit_is_enforced() {
        let maximum = vec![0; 4];
        assert!(detect(&maximum, 4).is_ok());
        let oversized = vec![0; 5];
        assert!(detect(&oversized, 4).is_err());
    }

    /// Verify that a `.bin` starting with `:` is not mistaken for Intel HEX.
    #[test]
    fn bin_extension_forces_raw_despite_leading_colon() {
        let data = b":AA0102FF";
        let (image, format) =
            detect_and_normalize(data, DEFAULT_MAX_IMAGE_SIZE, Path::new("firmware.bin"))
                .expect("raw binary starting with ':'");
        assert_eq!(format, FirmwareFormat::RawBinary);
        assert_eq!(image, data);
    }

    /// Verify that the `.bin` extension takes precedence over the ELF magic.
    #[test]
    fn bin_extension_forces_raw_despite_elf_magic() {
        let (image, format) =
            detect_and_normalize(ELF_MAGIC, DEFAULT_MAX_IMAGE_SIZE, Path::new("firmware.bin"))
                .expect("raw binary starting with ELF magic");
        assert_eq!(format, FirmwareFormat::RawBinary);
        assert_eq!(image, ELF_MAGIC);
    }

    /// Verify that recognized extensions force their format, even when the
    /// content would sniff as something else or nothing at all.
    #[test]
    fn recognized_extensions_force_their_format() {
        let hex = b":03000000010203F7\n:00000001FF\n";
        let (image, format) =
            detect_and_normalize(hex, DEFAULT_MAX_IMAGE_SIZE, Path::new("firmware.hex"))
                .expect("Intel HEX forced by extension");
        assert_eq!(format, FirmwareFormat::IntelHex);
        assert_eq!(image, [1, 2, 3]);

        // A `.hex` file whose content is not Intel HEX must be rejected,
        // not silently flashed as raw binary.
        assert!(
            detect_and_normalize(b"\x7fELF", DEFAULT_MAX_IMAGE_SIZE, Path::new("firmware.hex"))
                .is_err()
        );

        // Extension matching is case-insensitive.
        let (_, format) =
            detect_and_normalize(hex, DEFAULT_MAX_IMAGE_SIZE, Path::new("firmware.HEX"))
                .expect("uppercase extension");
        assert_eq!(format, FirmwareFormat::IntelHex);
    }

    /// Verify ELF32 conversion, gaps, and physical segment addresses.
    #[test]
    fn elf32_uses_load_addresses_and_fills_gaps() {
        let (image, format) =
            detect(&test_elf32(), DEFAULT_MAX_IMAGE_SIZE).expect("ELF conversion");
        assert_eq!(format, FirmwareFormat::Elf32);
        assert_eq!(format.label(), "32-bit ELF converted to binary");
        assert_eq!(image, [0x11, 0x22, 0xff, 0xff, 0x33]);
    }

    /// Verify rejection of a truncated ELF and an ELF64.
    #[test]
    fn malformed_or_unsupported_elf_is_rejected() {
        assert!(detect(ELF_MAGIC, DEFAULT_MAX_IMAGE_SIZE).is_err());
        let mut elf64 = ELF_MAGIC.to_vec();
        elf64.push(2);
        assert!(detect(&elf64, DEFAULT_MAX_IMAGE_SIZE).is_err());

        let mut wrong_architecture = test_elf32();
        wrong_architecture
            .get_mut(18..20)
            .expect("ELF machine")
            .copy_from_slice(&3u16.to_le_bytes());
        assert!(detect(&wrong_architecture, DEFAULT_MAX_IMAGE_SIZE).is_err());
    }

    /// Verify Intel HEX conversion with a separate range and its EOF.
    #[test]
    fn intel_hex_is_decoded_and_preserves_address_gaps() {
        let input = b":03000000010203F7\n:01000400AA51\n:00000001FF\n";
        let (image, format) =
            detect(input, DEFAULT_MAX_IMAGE_SIZE).expect("Intel HEX conversion");
        assert_eq!(format, FirmwareFormat::IntelHex);
        assert_eq!(format.label(), "Intel HEX converted to binary");
        assert_eq!(image, [1, 2, 3, 0xff, 0xaa]);
    }

    /// Verify rejection of an Intel HEX with an incorrect checksum.
    #[test]
    fn intel_hex_bad_checksum_is_rejected() {
        assert!(
            detect(b":01000000AA00\n:00000001FF\n", DEFAULT_MAX_IMAGE_SIZE).is_err()
        );
    }

    /// Verify that Intel HEX linear addresses are converted to image offsets.
    #[test]
    fn intel_hex_extended_linear_address_is_decoded() {
        let input = b":020000041001E9\n:01000000AA55\n:00000001FF\n";
        let (image, _) =
            detect(input, DEFAULT_MAX_IMAGE_SIZE).expect("extended Intel HEX");
        assert_eq!(image, [0xaa]);
    }

    /// Verify conversion of a UF2 block and its markers.
    #[test]
    fn uf2_is_decoded() {
        let mut block = [0; UF2_BLOCK_SIZE];
        block
            .get_mut(0..4)
            .expect("magic 0")
            .copy_from_slice(&UF2_MAGIC_START0.to_le_bytes());
        block
            .get_mut(4..8)
            .expect("magic 1")
            .copy_from_slice(&UF2_MAGIC_START1.to_le_bytes());
        block
            .get_mut(12..16)
            .expect("address")
            .copy_from_slice(&0x1001_0000u32.to_le_bytes());
        block
            .get_mut(16..20)
            .expect("payload length")
            .copy_from_slice(&3u32.to_le_bytes());
        block
            .get_mut(20..24)
            .expect("block number")
            .copy_from_slice(&0u32.to_le_bytes());
        block
            .get_mut(24..28)
            .expect("block count")
            .copy_from_slice(&1u32.to_le_bytes());
        block
            .get_mut(32..35)
            .expect("payload")
            .copy_from_slice(&[1, 2, 3]);
        block
            .get_mut(508..512)
            .expect("end magic")
            .copy_from_slice(&UF2_MAGIC_END.to_le_bytes());

        let (image, format) =
            detect(&block, DEFAULT_MAX_IMAGE_SIZE).expect("UF2 conversion");
        assert_eq!(format, FirmwareFormat::Uf2);
        assert_eq!(format.label(), "UF2 converted to binary");
        assert_eq!(image, [1, 2, 3]);
    }

    /// Verify UF2 data size limit and rejection of an oversized block.
    #[test]
    fn uf2_payload_size_limit_is_enforced() {
        let mut block = [0; UF2_BLOCK_SIZE];
        block
            .get_mut(0..4)
            .expect("magic 0")
            .copy_from_slice(&UF2_MAGIC_START0.to_le_bytes());
        block
            .get_mut(4..8)
            .expect("magic 1")
            .copy_from_slice(&UF2_MAGIC_START1.to_le_bytes());
        block
            .get_mut(16..20)
            .expect("payload length")
            .copy_from_slice(&(UF2_DATA_LIMIT as u32).to_le_bytes());
        block
            .get_mut(20..24)
            .expect("block number")
            .copy_from_slice(&0u32.to_le_bytes());
        block
            .get_mut(24..28)
            .expect("block count")
            .copy_from_slice(&1u32.to_le_bytes());
        block
            .get_mut(508..512)
            .expect("end magic")
            .copy_from_slice(&UF2_MAGIC_END.to_le_bytes());
        assert!(detect(&block, DEFAULT_MAX_IMAGE_SIZE).is_ok());

        block
            .get_mut(16..20)
            .expect("payload length")
            .copy_from_slice(&((UF2_DATA_LIMIT + 1) as u32).to_le_bytes());
        assert!(detect(&block, DEFAULT_MAX_IMAGE_SIZE).is_err());
    }

    /// Verify overlapping segments, maximum size, and address overflow.
    #[test]
    fn addressed_segments_reject_invalid_ranges() {
        let mut overlapping = vec![(0, vec![1, 2]), (1, vec![3])];
        assert!(addressed_segments_to_binary(&mut overlapping, "test", 4).is_err());

        let mut oversized = vec![(0, vec![0; 5])];
        assert!(addressed_segments_to_binary(&mut oversized, "test", 4).is_err());

        let mut overflowing = vec![(u64::MAX, vec![1])];
        assert!(addressed_segments_to_binary(&mut overflowing, "test", 4).is_err());
    }

    /// Verify that the UF2 integer reader respects buffer bounds.
    #[test]
    fn read_u32_le_checks_bounds() {
        assert_eq!(
            read_u32_le(&[1, 2, 3, 4], 0).expect("read u32"),
            0x0403_0201
        );
        assert!(read_u32_le(&[1, 2, 3], 0).is_err());
        assert!(read_u32_le(&[1, 2, 3, 4], usize::MAX).is_err());
    }

    /// Verify hexadecimal digit conversion and rejection of invalid values.
    #[test]
    fn hex_byte_parser_checks_both_digits() {
        assert_eq!(parse_hex_byte(b"0a"), Some(10));
        assert_eq!(parse_hex_byte(b"Ff"), Some(255));
        assert_eq!(parse_hex_byte(b"g0"), None);
        assert_eq!(parse_hex_byte(b"0"), None);
    }
}
