use core::ffi::c_void;
use core::ptr;
use decaf448_ffi as ffi;

/// Securely overwrites all bytes in `buf` with zeros using a compiler-barriered
/// wipe (`decaf448_zeroize`) resistant to dead-store elimination.
#[inline]
pub(crate) fn zeroize(buf: &mut [u8]) {
    if !buf.is_empty() {
        // SAFETY: `buf.as_mut_ptr()` is valid for `buf.len()` writable bytes.
        unsafe {
            ffi::decaf448_zeroize(buf.as_mut_ptr().cast::<c_void>(), buf.len());
        }
    }
}

/// Compares two 56-byte arrays in constant time without short-circuit branching.
#[inline]
pub(crate) fn ct_eq_56(a: &[u8; 56], b: &[u8; 56]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < 56 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    // SAFETY: `diff` is a valid initialized local `u8`; volatile read prevents
    // the optimizer from turning the loop into a short-circuit comparison.
    let barrier = unsafe { ptr::read_volatile(&raw const diff) };
    barrier == 0
}

/// Checks whether a 56-byte array is all zeros in constant time.
#[inline]
pub(crate) fn ct_is_zero_56(a: &[u8; 56]) -> bool {
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < 56 {
        acc |= a[i];
        i += 1;
    }
    // SAFETY: `acc` is a valid initialized local `u8`.
    let barrier = unsafe { ptr::read_volatile(&raw const acc) };
    barrier == 0
}
