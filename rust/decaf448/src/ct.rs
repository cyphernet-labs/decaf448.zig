use core::ffi::c_void;
use core::hint::black_box;
use core::ptr;
use decaf448_ffi as ffi;

/// Securely overwrites all bytes in `buf` with zeros using a compiler-barriered
/// wipe (`decaf448_zeroize`) resistant to dead-store elimination.
#[inline]
pub fn zeroize(buf: &mut [u8]) {
    if !buf.is_empty() {
        // SAFETY: `buf.as_mut_ptr()` is valid for `buf.len()` writable bytes.
        unsafe {
            ffi::decaf448_zeroize(buf.as_mut_ptr().cast::<c_void>(), buf.len());
        }
    }
}

/// Compares two byte slices in constant time with respect to their contents
/// when their lengths match.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff = black_box(diff | (x ^ y));
    }
    // SAFETY: `diff` is a valid initialized local `u8`; volatile read prevents
    // the optimizer from turning the loop into a short-circuit comparison.
    let barrier = unsafe { ptr::read_volatile(&raw const diff) };
    barrier == 0
}

/// Checks whether a byte slice is all zeros in constant time.
#[inline]
pub fn ct_is_zero(buf: &[u8]) -> bool {
    let mut acc: u8 = 0;
    for &b in buf {
        acc = black_box(acc | b);
    }
    // SAFETY: `acc` is a valid initialized local `u8`.
    let barrier = unsafe { ptr::read_volatile(&raw const acc) };
    barrier == 0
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

/// Stack-staged C ABI secret key wrapper that unconditionally wipes its buffer on [`Drop`].
///
/// Useful for downstream FFI crates (`x448decaf`, `schnorr448`) that pass a
/// `*const decaf448_seckey_t` into C functions without leaving unzeroized stack copies.
pub struct StackSeckey(ffi::decaf448_seckey_t);

impl StackSeckey {
    /// Creates a zero-initialized stack slot so secret bytes can be copied
    /// directly into place without an intermediate move copy.
    #[inline]
    pub const fn zeroed() -> Self {
        Self(ffi::decaf448_seckey_t {
            bytes: [0u8; ffi::DECAF448_SCALAR_LEN],
        })
    }

    /// Copies 56 secret key bytes directly into this stack slot.
    #[inline]
    pub fn copy_from_bytes(&mut self, bytes: &[u8; ffi::DECAF448_SCALAR_LEN]) {
        self.0.bytes.copy_from_slice(bytes);
    }

    /// Returns a C ABI pointer to the staged `decaf448_seckey_t`.
    #[inline]
    pub const fn as_ptr(&self) -> *const ffi::decaf448_seckey_t {
        &self.0
    }
}

impl Drop for StackSeckey {
    #[inline]
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}
