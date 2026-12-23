//! Log frames received from the firmware (`PacketType::Log`, unacknowledged
//! stream).
//!
//! Each `Log` packet carries a line number (`seq`, incremented for each
//! `defmt` frame even if lost) and a payload = serialized `defmt` 1.0 frame.
//! Semantic decoding is handled by [`crate::decode::LogDecoder`]; this module
//! provides the raw frame and display helpers.

use std::fmt;

/// A received log frame: line number + raw defmt payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFrame {
    /// Log line number (allows loss detection: seq gaps).
    pub seq: u32,
    /// Serialized `defmt` 1.0 frame (raw, not decoded).
    pub payload: Vec<u8>,
}

impl LogFrame {
    /// Build a log frame.
    pub fn new(seq: u32, payload: Vec<u8>) -> Self {
        Self { seq, payload }
    }

    /// Payload size in bytes.
    pub fn len(&self) -> usize {
        self.payload.len()
    }

    /// `true` if the payload is empty.
    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }

    /// Hexadecimal representation of the payload (bytes separated by spaces).
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(self.payload.len() * 3);
        for (i, b) in self.payload.iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Extract runs of printable ASCII characters of length at least
    /// `min_len` (useful for finding string literals in an undecoded defmt
    /// frame).
    ///
    /// # Return
    /// - The printable runs found, in order.
    pub fn printable_runs(&self, min_len: usize) -> Vec<String> {
        let mut runs = Vec::new();
        let mut current = String::new();
        for &b in &self.payload {
            if (0x20..=0x7E).contains(&b) {
                current.push(b as char);
            } else {
                if current.len() >= min_len {
                    runs.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
            }
        }
        if current.len() >= min_len {
            runs.push(current);
        }
        runs
    }

    /// Readable format: `seq=12 len=34 | hex… | ascii…`.
    pub fn lossy(&self) -> String {
        let ascii: String = self
            .payload
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        format!(
            "seq={} len={} | {} | {}",
            self.seq,
            self.len(),
            self.to_hex(),
            ascii
        )
    }
}

impl fmt::Display for LogFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.lossy())
    }
}

/// Detect gaps in log numbering (lost packets, not retransmitted by the
/// protocol).
#[derive(Debug, Clone, Default)]
pub struct LogTracker {
    /// Last seq seen.
    last: Option<u32>,
}

impl LogTracker {
    /// New tracker.
    pub fn new() -> Self {
        Self { last: None }
    }

    /// Record a received frame.
    ///
    /// # Return
    /// - The list of missing `seq` between the previous frame and this one
    ///   (empty if no gap, including at the `u32::MAX` → 0 wrap).
    ///
    /// A frame whose `seq` is **behind** the last recorded one (late or
    /// reordered UDP packet) is ignored: it reports no loss and does not move
    /// `last` back. The ahead/behind comparison uses serial-number arithmetic
    /// (RFC 1982): `seq` is ahead if `seq - last` (mod 2³²) fits in 31 bits.
    pub fn push(&mut self, seq: u32) -> Vec<u32> {
        let mut missing = Vec::new();
        if let Some(last) = self.last {
            // Duplicate (same seq): no gap to report.
            if seq == last {
                return missing;
            }
            // Serial-number arithmetic: a delta with the high bit set means
            // `seq` is behind `last` (late/reordered packet, or an ambiguous
            // half-range jump): ignore it instead of enumerating ~2³² phantom
            // missing numbers.
            let delta = seq.wrapping_sub(last);
            if delta > i32::MAX as u32 {
                return missing;
            }
            // Forward gap: list the missing seqs, bounded to a million.
            let mut s = last.wrapping_add(1);
            while s != seq && missing.len() < 1_000_000 {
                missing.push(s);
                s = s.wrapping_add(1);
            }
        }
        self.last = Some(seq);
        missing
    }

    /// Last recorded seq (`None` if no frame).
    pub fn last(&self) -> Option<u32> {
        self.last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_frame_basics() {
        let f = LogFrame::new(3, b"hello".to_vec());
        assert_eq!(f.seq, 3);
        assert_eq!(f.len(), 5);
        assert!(!f.is_empty());
        assert_eq!(f.to_hex(), "68 65 6c 6c 6f");
        let empty = LogFrame::new(4, Vec::new());
        assert!(empty.is_empty());
        assert_eq!(empty.to_hex(), "");
    }

    #[test]
    fn printable_runs_extracts_strings() {
        // Simulate a defmt frame containing the literal "temp=21.5C" drowned
        // in binary.
        let mut payload = vec![0x00, 0xFF, 0x10];
        payload.extend_from_slice(b"temp=21.5C");
        payload.extend_from_slice(&[0x00, 0x01]);
        let f = LogFrame::new(0, payload);
        let runs = f.printable_runs(4);
        assert_eq!(runs, vec!["temp=21.5C".to_string()]);
        // min_len too large: nothing.
        assert!(f.printable_runs(20).is_empty());
        // min_len = 1: each isolated character counts.
        let f2 = LogFrame::new(0, vec![b'a', 0x00, b'b']);
        assert_eq!(f2.printable_runs(1), vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn lossy_displays_hex_and_ascii() {
        let f = LogFrame::new(12, vec![0x41, 0x00, 0x42]);
        let s = f.lossy();
        assert!(s.contains("seq=12"));
        assert!(s.contains("len=3"));
        assert!(s.contains("41 00 42"));
        assert!(s.contains("A.B"));
        assert!(format!("{f}").contains("seq=12"));
    }

    #[test]
    fn tracker_no_gap() {
        let mut t = LogTracker::new();
        assert_eq!(t.last(), None);
        assert!(t.push(0).is_empty());
        assert!(t.push(1).is_empty());
        assert!(t.push(2).is_empty());
        assert_eq!(t.last(), Some(2));
    }

    #[test]
    fn tracker_detects_gap() {
        let mut t = LogTracker::new();
        t.push(0);
        t.push(1);
        assert_eq!(t.push(3), vec![2]);
        // Duplicate: no gap.
        assert!(t.push(3).is_empty());
        // Multiple gap.
        assert_eq!(t.push(6), vec![4, 5]);
    }

    #[test]
    fn tracker_wrap_u32_max() {
        let mut t = LogTracker::new();
        t.push(u32::MAX);
        // The u32::MAX -> 0 wrap must not be seen as a gap.
        assert!(t.push(0).is_empty());
        assert!(t.push(2).contains(&1));
    }

    #[test]
    fn tracker_ignores_late_reordered_packet() {
        // UDP reordering: seq 3 arrives after seq 5. The late packet must not
        // produce ~4 billions of phantom missing numbers nor move `last` back.
        let mut t = LogTracker::new();
        for seq in 0..=5 {
            assert!(t.push(seq).is_empty());
        }
        assert!(t.push(3).is_empty());
        assert_eq!(t.last(), Some(5));
        // The stream resumes normally after the late packet.
        assert!(t.push(6).is_empty());
        assert_eq!(t.push(8), vec![7]);
        assert_eq!(t.last(), Some(8));
    }

    #[test]
    fn tracker_ignores_ambiguous_half_range_jump() {
        // A jump of exactly 2³¹ is ambiguous in serial-number arithmetic:
        // treated as "behind" and ignored rather than enumerated.
        let mut t = LogTracker::new();
        t.push(0);
        assert!(t.push(0x8000_0000).is_empty());
        assert_eq!(t.last(), Some(0));
        // A jump just below the half-range remains a (bounded) forward gap.
        let mut t2 = LogTracker::new();
        t2.push(0);
        assert_eq!(t2.push(0x7FFF_FFFF).len(), 1_000_000);
    }
}
