use core::fmt;

use crate::ct::zeroize;
use crate::error::{Error, Result};

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub(crate) fn fmt_hex(bytes: &[u8], upper: bool, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

#[inline]
fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex_56(s: &str) -> Result<[u8; 56]> {
    let raw = s.as_bytes();
    if raw.len() != 112 {
        return Err(Error::InvalidHex);
    }
    let mut out = [0u8; 56];
    let mut i = 0;
    while i < 56 {
        let Some(hi) = decode_nibble(raw[2 * i]) else {
            zeroize(&mut out);
            return Err(Error::InvalidHex);
        };
        let Some(lo) = decode_nibble(raw[2 * i + 1]) else {
            zeroize(&mut out);
            return Err(Error::InvalidHex);
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(out)
}
