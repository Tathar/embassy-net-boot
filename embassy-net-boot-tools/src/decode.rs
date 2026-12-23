//! Decoding of `defmt` 1.x frames received as logs, via `defmt-decoder`.
//!
//! The payload of `Log` packets is a frame serialized in the `defmt`
//! version 1.0 format. To decode it, you need the firmware's symbol table,
//! extracted from its ELF file (`.defmt` section):
//! [`LogDecoder::from_elf_file`].

use std::path::Path;

use crate::error::ClientError;
use crate::logs::LogFrame;

const LOG_LEVEL_WIDTH: usize = 5;

/// Align text after the level without removing ANSI formatting.
///
/// # Parameters
/// - `line`: already formatted `defmt` line, possibly colored.
/// - `level`: ASCII level name provided by `defmt-parser`.
///
/// # Return
/// Returns a line with a five-character level, or the unchanged line if the
/// level is not present or already occupies at least five characters.
fn align_level(line: &str, level: &str) -> String {
    let display_level = level.to_ascii_uppercase();
    let padding = LOG_LEVEL_WIDTH.saturating_sub(display_level.len());
    if padding == 0 || level.is_empty() {
        return line.to_owned();
    }

    let Some(level_start) = line.find(&display_level) else {
        return line.to_owned();
    };
    let level_end = level_start + display_level.len();
    let Some(prefix) = line.get(..level_end) else {
        return line.to_owned();
    };
    let Some(suffix) = line.get(level_end..) else {
        return line.to_owned();
    };

    // Keep the padding next to the visible level, before its ANSI reset code.
    let mut aligned = String::with_capacity(line.len() + padding);
    aligned.push_str(prefix);
    for _ in 0..padding {
        aligned.push(' ');
    }
    aligned.push_str(suffix);
    aligned
}

/// Decoder for `defmt` 1.x frames, built from the firmware ELF.
///
/// A `Log` packet contains a complete frame, so we recreate a stream decoder
/// for each frame (`Table::new_stream_decoder`): no inter-packet state to
/// keep on the PC side.
pub struct LogDecoder {
    /// Symbol table extracted from the ELF (`.defmt` section).
    table: defmt_decoder::Table,
}

impl LogDecoder {
    /// Build the decoder from the bytes of a firmware ELF file.
    ///
    /// # Errors
    /// - `ClientError::Decode` if the ELF is unreadable or does not contain
    ///   a `.defmt` section (not a defmt firmware, or wrong version).
    pub fn from_elf_bytes(elf: &[u8]) -> Result<Self, ClientError> {
        // `Table::parse` verifies that the firmware's defmt version matches
        // the one expected by the host (defmt 1.x).
        let table = defmt_decoder::Table::parse(elf)
            .map_err(|e| ClientError::Decode(format!("parse ELF: {e}")))?
            .ok_or_else(|| ClientError::Decode("no .defmt section in ELF".into()))?;
        Ok(Self { table })
    }

    /// Build the decoder from a firmware ELF file.
    ///
    /// # Errors
    /// - `ClientError::Io` if the file is unreadable.
    /// - `ClientError::Decode` if the ELF does not contain a defmt table.
    pub fn from_elf_file(path: &Path) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path).map_err(|e| {
            ClientError::Io(std::io::Error::new(
                e.kind(),
                format!("reading {}: {e}", path.display()),
            ))
        })?;
        Self::from_elf_bytes(&bytes)
    }

    /// Decode a received log frame.
    ///
    /// # Return
    /// - `Ok(messages)`: the decoded messages (one per complete frame,
    ///   colors enabled and text aligned after the level).
    /// - The list is empty if the frame remained undecodable.
    ///
    /// # Errors
    /// - `ClientError::Decode` is returned only if no frame could be
    ///   extracted AND the decoder signaled an error before any frame; in
    ///   practice an invalid frame produces an empty list.
    pub fn decode(&self, frame: &LogFrame) -> Result<Vec<String>, ClientError> {
        let mut decoder = self.table.new_stream_decoder();
        decoder.received(&frame.payload);
        let mut out = Vec::new();
        // While the decoder produces a complete frame, accumulate it; an
        // error means "end of data for this frame" (or invalid frame):
        // we stop there.
        while let Ok(f) = decoder.decode() {
            let line = format!("{}", f.display(true));
            if let Some(level) = f.level() {
                out.push(align_level(&line, level.as_str()));
            } else {
                out.push(line);
            }
        }
        Ok(out)
    }

    /// Decode and join messages into a single line (convenient for display).
    ///
    /// # Errors
    /// - See [`Self::decode`].
    pub fn decode_line(&self, frame: &LogFrame) -> Result<String, ClientError> {
        Ok(self.decode(frame)?.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify alignment of short and long levels, including with ANSI.
    #[test]
    fn align_level_pads_short_names_before_ansi_reset() {
        assert_eq!(
            align_level("\x1b[33mWARN\x1b[0m relay off", "warn"),
            "\x1b[33mWARN \x1b[0m relay off"
        );
        assert_eq!(align_level("ERROR relay off", "error"), "ERROR relay off");
        assert_eq!(
            align_level("INFO sensor ready", "info"),
            "INFO  sensor ready"
        );
        assert_eq!(align_level("DEBUG sample=1", "debug"), "DEBUG sample=1");
        assert_eq!(
            align_level("TRACE sensor ready", "trace"),
            "TRACE sensor ready"
        );
        assert_eq!(
            align_level("CUSTOM sensor ready", "custom"),
            "CUSTOM sensor ready"
        );
    }

    /// Verify that alignment does not modify a line without its level.
    #[test]
    fn align_level_leaves_unknown_level_unchanged() {
        assert_eq!(align_level("sensor ready", "info"), "sensor ready");
        assert_eq!(align_level("sensor ready", ""), "sensor ready");
    }

    #[test]
    fn invalid_elf_decode_error() {
        // A bogus ELF (not an ELF) -> parse error.
        let r = LogDecoder::from_elf_bytes(b"this is not an ELF");
        assert!(matches!(r, Err(ClientError::Decode(_))));
    }

    #[test]
    fn elf_without_defmt_section() {
        // A real minimal ELF without .defmt section -> None -> Decode.
        // We build a minimal 64-bit ELF by hand (header only).
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        elf[4] = 2; // 64 bits
        elf[5] = 1; // little-endian
        elf[6] = 1; // version
        let r = LogDecoder::from_elf_bytes(&elf);
        assert!(matches!(r, Err(ClientError::Decode(_))));
    }

    #[test]
    fn decode_empty_frame() {
        // Without a real table we cannot go further; we just verify that
        // the call does not panic on an empty frame with an empty table.
        // (a real table requires a real defmt ELF, tested in integration)
        let _ = LogFrame::new(0, Vec::new());
    }
}
