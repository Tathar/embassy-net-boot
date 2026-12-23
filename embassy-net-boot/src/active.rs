//! Access to the ACTIVE image described by the `__BL_NET_START` and
//! `__BL_NET_LEN` symbols.
//!
//! This module is reserved for targets where flash is memory-mapped in XIP.
//! The symbols must describe a readable range, disjoint from the DFU and
//! STATE partitions, and remain valid for the entire lifetime of the server.

use crate::error::Error;

#[cfg(target_os = "none")]
unsafe extern "C" {
    static __BL_NET_START: u8;
    static __BL_NET_LEN: u8;
}

/// Validate a `(start, len)` range without memory access.
///
/// # Parameters
/// - `start`: absolute address of the first byte of the image.
/// - `len`: image length in bytes.
///
/// # Return
/// The validated length, usable to build a slice.
///
/// # Errors
/// Returns [`Error::InvalidActiveRange`] if the address is null, if the length
/// is zero or too large, or if `start + len` overflows.
#[cfg(any(target_os = "none", test))]
pub(crate) fn checked_len(start: usize, len: usize) -> Result<usize, Error> {
    // A slice cannot start at a null address and its size must fit in an
    // isize, as required by from_raw_parts.
    if start == 0 || len == 0 || len > isize::MAX as usize {
        return Err(Error::InvalidActiveRange);
    }
    let end = start.checked_add(len).ok_or(Error::InvalidActiveRange)?;
    if end <= start {
        return Err(Error::InvalidActiveRange);
    }
    Ok(len)
}

/// Return the ACTIVE image described by the firmware symbols.
///
/// # Return
/// The XIP slice of the image, or an invalid range error.
///
/// # Errors
/// Returns [`Error::InvalidActiveRange`] if the symbols are absent on the host
/// target or describe an invalid range. The caller treats this error as a
/// non-blocking warning and allows the flash.
#[cfg(target_os = "none")]
pub(crate) fn from_linker() -> Result<&'static [u8], Error> {
    // Linker symbols are absolute values: their address carries the value,
    // the content at this address must absolutely not be read.
    let start = core::ptr::addr_of!(__BL_NET_START) as usize;
    let len = core::ptr::addr_of!(__BL_NET_LEN) as usize;
    let len = checked_len(start, len)?;
    // SAFETY: the `check` feature contract requires that both symbols
    // delimit a readable and immutable XIP zone for the entire session.
    // checked_len rules out null, overflows, and impossible sizes.
    Ok(unsafe { core::slice::from_raw_parts(start as *const u8, len) })
}

/// On a host target, the firmware symbols do not exist. The fail-open path is
/// preserved to allow protocol tests without linking a fake ACTIVE image.
#[cfg(not(target_os = "none"))]
pub(crate) fn from_linker() -> Result<&'static [u8], Error> {
    Err(Error::InvalidActiveRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_len_accepts_a_nonempty_range() {
        assert_eq!(checked_len(0x1000, 1), Ok(1));
        assert_eq!(checked_len(0x1000, 0x1000), Ok(0x1000));
    }

    #[test]
    fn checked_len_rejects_invalid_boundaries() {
        assert_eq!(checked_len(0, 1), Err(Error::InvalidActiveRange));
        assert_eq!(checked_len(0x1000, 0), Err(Error::InvalidActiveRange));
        assert_eq!(checked_len(usize::MAX, 1), Err(Error::InvalidActiveRange));
        assert_eq!(
            checked_len(0x1000, isize::MAX as usize + 1),
            Err(Error::InvalidActiveRange)
        );
    }
}
