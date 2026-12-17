use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};
use core::str::FromStr;

use decaf448_ffi as ffi;

use crate::ct::{ct_eq_56, ct_is_zero_56, zeroize};
use crate::error::{Error, Result};
use crate::hex::{decode_hex_56, fmt_hex};

/// Canonical element of the Decaf448 scalar field $\mathbb{Z}_\ell$ (`[0, l - 1]`).
///
/// Stored as a validated 56-byte canonical little-endian representation and
/// automatically wiped from memory on [`Drop`] (or explicitly via [`Scalar::zeroize`]).
#[repr(transparent)]
#[derive(Clone)]
pub struct Scalar(pub(crate) ffi::decaf448_scalar_t);

impl Drop for Scalar {
    #[inline]
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}

impl Scalar {
    /// Canonical encoded byte length of a [`Scalar`] (`56`).
    pub const LEN: usize = ffi::DECAF448_SCALAR_LEN;

    /// Byte length for uniform wide scalar reduction (`112`, RFC 9496 §5.4).
    pub const WIDE_LEN: usize = ffi::DECAF448_WIDE_SCALAR_LEN;

    /// Additive identity `0 mod l`.
    pub const ZERO: Self = Self(ffi::decaf448_scalar_t { bytes: [0u8; 56] });

    /// Multiplicative identity `1 mod l`.
    pub const ONE: Self = {
        let mut bytes = [0u8; 56];
        bytes[0] = 1;
        Self(ffi::decaf448_scalar_t { bytes })
    };

    /// Constructs a [`Scalar`] from a raw [`ffi::decaf448_scalar_t`] without re-validating.
    ///
    /// # Safety
    ///
    /// `raw.bytes` must encode a canonical scalar strictly in `[0, l - 1]`.
    #[inline]
    pub const unsafe fn from_ffi_unchecked(raw: ffi::decaf448_scalar_t) -> Self {
        Self(raw)
    }

    /// Borrows the underlying [`ffi::decaf448_scalar_t`] FFI representation.
    #[inline]
    pub const fn as_ffi(&self) -> &ffi::decaf448_scalar_t {
        &self.0
    }

    /// Returns the additive identity `0 mod l`.
    #[inline]
    pub const fn zero() -> Self {
        Self::ZERO
    }

    /// Returns the multiplicative identity `1 mod l`.
    #[inline]
    pub const fn one() -> Self {
        Self::ONE
    }

    /// Validates that `bytes` is a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`.
    ///
    /// Returns [`Error::InvalidScalar`] if `bytes >= l`.
    pub fn validate(bytes: &[u8; Self::LEN]) -> Result<()> {
        let mut raw = ffi::decaf448_scalar_t { bytes: *bytes };
        // SAFETY: `raw` is a valid initialized `decaf448_scalar_t`.
        let rc = unsafe { ffi::decaf448_scalar_validate(&raw) };
        zeroize(&mut raw.bytes);
        if rc == ffi::DECAF448_OK {
            Ok(())
        } else {
            Err(Error::InvalidScalar)
        }
    }

    /// Validates that `slice` is 56 bytes long and encodes a canonical scalar in `[0, l - 1]`.
    pub fn validate_slice(slice: &[u8]) -> Result<()> {
        let bytes: &[u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        Self::validate(bytes)
    }

    /// Decodes a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`.
    ///
    /// Returns [`Error::InvalidScalar`] if `bytes >= l`.
    pub fn from_bytes(mut bytes: [u8; Self::LEN]) -> Result<Self> {
        let mut raw = ffi::decaf448_scalar_t { bytes };
        zeroize(&mut bytes);
        // SAFETY: `raw` is a valid initialized `decaf448_scalar_t`.
        let rc = unsafe { ffi::decaf448_scalar_validate(&raw) };
        if rc == ffi::DECAF448_OK {
            Ok(Self(raw))
        } else {
            zeroize(&mut raw.bytes);
            Err(Error::InvalidScalar)
        }
    }

    /// Decodes a canonical scalar from a 56-byte slice.
    ///
    /// Returns [`Error::InvalidLength`] if `slice.len() != 56`, or
    /// [`Error::InvalidScalar`] if the value is `>= l`.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let mut bytes: [u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        let res = Self::from_bytes(bytes);
        zeroize(&mut bytes);
        res
    }

    /// Reduces a 112-byte little-endian integer modulo `l` in constant time
    /// (RFC 9496 §5.4 wide scalar derivation).
    pub fn from_bytes_wide(wide: &[u8; Self::WIDE_LEN]) -> Self {
        let mut raw_wide = ffi::decaf448_wide_scalar_t { bytes: *wide };
        let mut out = ffi::decaf448_scalar_t::default();
        // SAFETY: both `out` and `raw_wide` are valid non-null pointers.
        let rc = unsafe { ffi::decaf448_scalar_reduce_wide(&mut out, &raw_wide) };
        zeroize(&mut raw_wide.bytes);
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Reduces a 112-byte slice modulo `l` in constant time.
    ///
    /// Returns [`Error::InvalidLength`] if `slice.len() != 112`.
    pub fn from_slice_wide(slice: &[u8]) -> Result<Self> {
        let wide: &[u8; Self::WIDE_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::WIDE_LEN,
            actual: slice.len(),
        })?;
        Ok(Self::from_bytes_wide(wide))
    }

    /// Borrows the canonical 56-byte little-endian representation of this scalar.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0.bytes
    }

    /// Returns a copy of the canonical 56-byte little-endian representation.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.bytes
    }

    /// Returns `true` if `self == 0` in constant time.
    #[inline]
    pub fn is_zero(&self) -> bool {
        ct_is_zero_56(&self.0.bytes)
    }

    /// Explicitly overwrites this scalar with `0` in memory.
    #[inline]
    pub fn zeroize(&mut self) {
        zeroize(&mut self.0.bytes);
    }

    /// Computes `(self + rhs) mod l` in constant time.
    #[allow(clippy::should_implement_trait)]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_scalar_t::default();
        // SAFETY: `self` and `rhs` are guaranteed canonical; pointers are valid.
        let rc = unsafe { ffi::decaf448_scalar_add(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `(self - rhs) mod l` in constant time.
    #[allow(clippy::should_implement_trait)]
    pub fn sub(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_scalar_t::default();
        // SAFETY: `self` and `rhs` are guaranteed canonical; pointers are valid.
        let rc = unsafe { ffi::decaf448_scalar_sub(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `(self * rhs) mod l` in constant time.
    #[allow(clippy::should_implement_trait)]
    pub fn mul(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_scalar_t::default();
        // SAFETY: `self` and `rhs` are guaranteed canonical; pointers are valid.
        let rc = unsafe { ffi::decaf448_scalar_mul(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `(-self) mod l` in constant time.
    #[allow(clippy::should_implement_trait)]
    pub fn neg(&self) -> Self {
        let mut out = ffi::decaf448_scalar_t::default();
        // SAFETY: `self` is guaranteed canonical; pointers are valid.
        let rc = unsafe { ffi::decaf448_scalar_neg(&mut out, &self.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }
}

impl Default for Scalar {
    #[inline]
    fn default() -> Self {
        Self::ZERO
    }
}

impl PartialEq for Scalar {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_56(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for Scalar {}

impl fmt::Debug for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scalar(")?;
        fmt_hex(&self.0.bytes, false, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::LowerHex for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::UpperHex for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, true, f)
    }
}

impl FromStr for Scalar {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut bytes = decode_hex_56(s)?;
        let res = Self::from_bytes(bytes);
        zeroize(&mut bytes);
        res
    }
}

impl From<u8> for Scalar {
    #[inline]
    fn from(value: u8) -> Self {
        let mut bytes = [0u8; Self::LEN];
        bytes[0] = value;
        Self(ffi::decaf448_scalar_t { bytes })
    }
}

impl From<u16> for Scalar {
    #[inline]
    fn from(value: u16) -> Self {
        let mut bytes = [0u8; Self::LEN];
        bytes[..2].copy_from_slice(&value.to_le_bytes());
        Self(ffi::decaf448_scalar_t { bytes })
    }
}

impl From<u32> for Scalar {
    #[inline]
    fn from(value: u32) -> Self {
        let mut bytes = [0u8; Self::LEN];
        bytes[..4].copy_from_slice(&value.to_le_bytes());
        Self(ffi::decaf448_scalar_t { bytes })
    }
}

impl From<u64> for Scalar {
    #[inline]
    fn from(value: u64) -> Self {
        let mut bytes = [0u8; Self::LEN];
        bytes[..8].copy_from_slice(&value.to_le_bytes());
        Self(ffi::decaf448_scalar_t { bytes })
    }
}

impl From<u128> for Scalar {
    #[inline]
    fn from(value: u128) -> Self {
        let mut bytes = [0u8; Self::LEN];
        bytes[..16].copy_from_slice(&value.to_le_bytes());
        Self(ffi::decaf448_scalar_t { bytes })
    }
}

impl TryFrom<[u8; Scalar::LEN]> for Scalar {
    type Error = Error;

    #[inline]
    fn try_from(bytes: [u8; Scalar::LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8; Scalar::LEN]> for Scalar {
    type Error = Error;

    #[inline]
    fn try_from(bytes: &[u8; Scalar::LEN]) -> Result<Self> {
        let mut copy = *bytes;
        let res = Self::from_bytes(copy);
        zeroize(&mut copy);
        res
    }
}

impl TryFrom<&[u8]> for Scalar {
    type Error = Error;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl AsRef<[u8]> for Scalar {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; Scalar::LEN]> for Scalar {
    #[inline]
    fn as_ref(&self) -> &[u8; Scalar::LEN] {
        &self.0.bytes
    }
}

impl Add<&Scalar> for &Scalar {
    type Output = Scalar;

    #[inline]
    fn add(self, rhs: &Scalar) -> Scalar {
        Scalar::add(self, rhs)
    }
}

impl Add<Scalar> for &Scalar {
    type Output = Scalar;

    #[inline]
    fn add(self, rhs: Scalar) -> Scalar {
        Scalar::add(self, &rhs)
    }
}

impl Add<&Scalar> for Scalar {
    type Output = Scalar;

    #[inline]
    fn add(self, rhs: &Scalar) -> Scalar {
        Scalar::add(&self, rhs)
    }
}

impl Add<Scalar> for Scalar {
    type Output = Scalar;

    #[inline]
    fn add(self, rhs: Scalar) -> Scalar {
        Scalar::add(&self, &rhs)
    }
}

impl AddAssign<&Scalar> for Scalar {
    #[inline]
    fn add_assign(&mut self, rhs: &Scalar) {
        *self = Scalar::add(self, rhs);
    }
}

impl AddAssign<Scalar> for Scalar {
    #[inline]
    fn add_assign(&mut self, rhs: Scalar) {
        *self = Scalar::add(self, &rhs);
    }
}

impl Sub<&Scalar> for &Scalar {
    type Output = Scalar;

    #[inline]
    fn sub(self, rhs: &Scalar) -> Scalar {
        Scalar::sub(self, rhs)
    }
}

impl Sub<Scalar> for &Scalar {
    type Output = Scalar;

    #[inline]
    fn sub(self, rhs: Scalar) -> Scalar {
        Scalar::sub(self, &rhs)
    }
}

impl Sub<&Scalar> for Scalar {
    type Output = Scalar;

    #[inline]
    fn sub(self, rhs: &Scalar) -> Scalar {
        Scalar::sub(&self, rhs)
    }
}

impl Sub<Scalar> for Scalar {
    type Output = Scalar;

    #[inline]
    fn sub(self, rhs: Scalar) -> Scalar {
        Scalar::sub(&self, &rhs)
    }
}

impl SubAssign<&Scalar> for Scalar {
    #[inline]
    fn sub_assign(&mut self, rhs: &Scalar) {
        *self = Scalar::sub(self, rhs);
    }
}

impl SubAssign<Scalar> for Scalar {
    #[inline]
    fn sub_assign(&mut self, rhs: Scalar) {
        *self = Scalar::sub(self, &rhs);
    }
}

impl Mul<&Scalar> for &Scalar {
    type Output = Scalar;

    #[inline]
    fn mul(self, rhs: &Scalar) -> Scalar {
        Scalar::mul(self, rhs)
    }
}

impl Mul<Scalar> for &Scalar {
    type Output = Scalar;

    #[inline]
    fn mul(self, rhs: Scalar) -> Scalar {
        Scalar::mul(self, &rhs)
    }
}

impl Mul<&Scalar> for Scalar {
    type Output = Scalar;

    #[inline]
    fn mul(self, rhs: &Scalar) -> Scalar {
        Scalar::mul(&self, rhs)
    }
}

impl Mul<Scalar> for Scalar {
    type Output = Scalar;

    #[inline]
    fn mul(self, rhs: Scalar) -> Scalar {
        Scalar::mul(&self, &rhs)
    }
}

impl MulAssign<&Scalar> for Scalar {
    #[inline]
    fn mul_assign(&mut self, rhs: &Scalar) {
        *self = Scalar::mul(self, rhs);
    }
}

impl MulAssign<Scalar> for Scalar {
    #[inline]
    fn mul_assign(&mut self, rhs: Scalar) {
        *self = Scalar::mul(self, &rhs);
    }
}

impl Neg for &Scalar {
    type Output = Scalar;

    #[inline]
    fn neg(self) -> Scalar {
        Scalar::neg(self)
    }
}

impl Neg for Scalar {
    type Output = Scalar;

    #[inline]
    fn neg(self) -> Scalar {
        Scalar::neg(&self)
    }
}
