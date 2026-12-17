//! Zero-allocation hexadecimal formatting and decoding helpers.

use core::fmt;

use crate::ct::zeroize;
use crate::error::{Error, Result};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Formats `bytes` as lowercase (`upper == false`) or uppercase (`upper == true`)
/// hexadecimal into `f` without heap allocation.
pub fn fmt_hex(bytes: &[u8], upper: bool, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let table = if upper { HEX_UPPER } else { HEX_LOWER };
    let mut buf = [0u8; 2];
    for &byte in bytes {
        buf[0] = table[(byte >> 4) as usize];
        buf[1] = table[(byte & 0x0f) as usize];
        // SAFETY: `buf` contains exclusively ASCII hex digits.
        let s = unsafe { core::str::from_utf8_unchecked(&buf) };
        f.write_str(s)?;
    }
    Ok(())
}

/// Formats `bytes` as lowercase hexadecimal into `f` without heap allocation.
#[inline]
pub fn fmt_hex_lower(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt_hex(bytes, false, f)
}

/// Formats `bytes` as uppercase hexadecimal into `f` without heap allocation.
#[inline]
pub fn fmt_hex_upper(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt_hex(bytes, true, f)
}

#[inline]
fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes an exact-length (`2 * N`-character) hexadecimal string into `[u8; N]`.
///
/// When `wipe_on_err` is `true`, any partially decoded secret bytes are securely
/// wiped via [`crate::zeroize`] before returning [`Error::InvalidHex`].
pub fn decode_hex<const N: usize>(s: &str, wipe_on_err: bool) -> Result<[u8; N]> {
    let raw = s.as_bytes();
    if raw.len() != N * 2 {
        return Err(Error::InvalidHex);
    }
    let mut out = [0u8; N];
    for (i, chunk) in raw.chunks_exact(2).enumerate() {
        let (Some(hi), Some(lo)) = (decode_nibble(chunk[0]), decode_nibble(chunk[1])) else {
            if wipe_on_err {
                zeroize(&mut out);
            }
            return Err(Error::InvalidHex);
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[inline]
pub(crate) fn decode_hex_56(s: &str) -> Result<[u8; 56]> {
    decode_hex::<56>(s, true)
}
