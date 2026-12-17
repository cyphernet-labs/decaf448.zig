use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};
use core::str::FromStr;

use decaf448_ffi as ffi;

use crate::ct::ct_is_zero_56;
use crate::error::{Error, Result};
use crate::hex::{decode_hex_56, fmt_hex};
use crate::scalar::Scalar;

/// Canonical RFC 9496 **Decaf448** prime-order elliptic curve group element.
///
/// Wraps a validated 56-byte canonical RFC 9496 Section 5.3 encoding. Internal
/// curve coordinates remain encapsulated inside `libdecaf448` per RFC 9496 §6.
#[repr(transparent)]
#[derive(Copy, Clone)]
pub struct Element(pub(crate) ffi::decaf448_element_t);

impl Element {
    /// Canonical encoded byte length of an [`Element`] (`56`).
    pub const LEN: usize = ffi::DECAF448_ELEMENT_LEN;

    /// Group identity element (all-zero 56-byte encoding).
    pub const IDENTITY: Self = Self(ffi::decaf448_element_t { bytes: [0u8; 56] });

    /// Canonical RFC 9496 Section 5 Decaf448 generator `G` (`0x66` × 28 ++ `0x33` × 28).
    pub const GENERATOR: Self = {
        let mut bytes = [0u8; 56];
        let mut i = 0;
        while i < 28 {
            bytes[i] = 0x66;
            bytes[28 + i] = 0x33;
            i += 1;
        }
        Self(ffi::decaf448_element_t { bytes })
    };

    /// Returns the group identity element.
    #[inline]
    pub const fn identity() -> Self {
        Self::IDENTITY
    }

    /// Returns the canonical RFC 9496 Decaf448 generator `G`.
    #[inline]
    pub const fn generator() -> Self {
        Self::GENERATOR
    }

    /// Constructs an [`Element`] from a raw [`ffi::decaf448_element_t`] without re-validating.
    ///
    /// # Safety
    ///
    /// `raw.bytes` must be a canonical 56-byte RFC 9496 Section 5.3.1 Decaf448 encoding.
    #[inline]
    pub const unsafe fn from_ffi_unchecked(raw: ffi::decaf448_element_t) -> Self {
        Self(raw)
    }

    /// Borrows the underlying [`ffi::decaf448_element_t`] FFI representation.
    #[inline]
    pub const fn as_ffi(&self) -> &ffi::decaf448_element_t {
        &self.0
    }

    /// Validates that `bytes` is a canonical 56-byte RFC 9496 Section 5.3.1 encoding.
    ///
    /// Rejects non-canonical field elements (`>= p`), negative field elements
    /// (`LSB == 1`), and non-square encodings with [`Error::InvalidElement`].
    pub fn validate(bytes: &[u8; Self::LEN]) -> Result<()> {
        let raw = ffi::decaf448_element_t { bytes: *bytes };
        // SAFETY: `raw` is a valid initialized `decaf448_element_t`.
        let rc = unsafe { ffi::decaf448_element_validate(&raw) };
        if rc == ffi::DECAF448_OK {
            Ok(())
        } else {
            Err(Error::InvalidElement)
        }
    }

    /// Validates that `slice` is 56 bytes long and a canonical RFC 9496 encoding.
    pub fn validate_slice(slice: &[u8]) -> Result<()> {
        let bytes: &[u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        Self::validate(bytes)
    }

    /// Decodes and validates a canonical 56-byte RFC 9496 Section 5.3.1 encoding.
    ///
    /// Rejects non-canonical field elements (`>= p`), negative field elements
    /// (`LSB == 1`), and non-square encodings with [`Error::InvalidElement`].
    pub fn decode(bytes: [u8; Self::LEN]) -> Result<Self> {
        Self::validate(&bytes)?;
        Ok(Self(ffi::decaf448_element_t { bytes }))
    }

    /// Alias for [`Element::decode`].
    #[inline]
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Result<Self> {
        Self::decode(bytes)
    }

    /// Decodes and validates a canonical element from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        Self::decode(bytes)
    }

    /// Returns the canonical 56-byte RFC 9496 encoding of this element.
    #[inline]
    pub const fn encode(&self) -> [u8; Self::LEN] {
        self.0.bytes
    }

    /// Alias for [`Element::encode`].
    #[inline]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.bytes
    }

    /// Borrows the canonical 56-byte RFC 9496 encoding of this element.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0.bytes
    }

    /// Returns `true` if this element is the group identity in constant time.
    #[inline]
    pub fn is_identity(&self) -> bool {
        ct_is_zero_56(&self.0.bytes)
    }

    /// Computes `self + rhs` in the Decaf448 group.
    #[allow(clippy::should_implement_trait)]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_element_t::default();
        // SAFETY: `self` and `rhs` hold validated canonical encodings.
        let rc = unsafe { ffi::decaf448_element_add(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `self - rhs` in the Decaf448 group.
    #[allow(clippy::should_implement_trait)]
    pub fn sub(&self, rhs: &Self) -> Self {
        let mut out = ffi::decaf448_element_t::default();
        // SAFETY: `self` and `rhs` hold validated canonical encodings.
        let rc = unsafe { ffi::decaf448_element_sub(&mut out, &self.0, &rhs.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `2 * self` in the Decaf448 group.
    #[inline]
    pub fn double(&self) -> Self {
        self.add(self)
    }

    /// Computes `-self` in the Decaf448 group.
    #[allow(clippy::should_implement_trait)]
    pub fn neg(&self) -> Self {
        let mut out = ffi::decaf448_element_t::default();
        // SAFETY: `self` holds a validated canonical encoding.
        let rc = unsafe { ffi::decaf448_element_neg(&mut out, &self.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `scalar * self` in constant time with respect to `scalar`.
    pub fn scalar_mul(&self, scalar: &Scalar) -> Self {
        let mut out = ffi::decaf448_element_t::default();
        // SAFETY: `self` and `scalar` hold validated canonical encodings.
        let rc = unsafe { ffi::decaf448_element_scalarmul(&mut out, &self.0, scalar.as_ffi()) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }

    /// Computes `scalar * G` (base-point scalar multiplication) in constant time
    /// with respect to `scalar`.
    pub fn scalar_mul_base(scalar: &Scalar) -> Self {
        let mut out = ffi::decaf448_element_t::default();
        // SAFETY: `scalar` holds a validated canonical encoding.
        let rc = unsafe { ffi::decaf448_element_scalarmul_base(&mut out, scalar.as_ffi()) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        Self(out)
    }
}

impl Default for Element {
    #[inline]
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl PartialEq for Element {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: both `self` and `other` hold validated canonical encodings;
        // `decaf448_element_equal` compares them in constant time per RFC 9496 §5.3.3.
        let rc = unsafe { ffi::decaf448_element_equal(&self.0, &other.0) };
        rc == ffi::DECAF448_OK
    }
}

impl Eq for Element {}

impl PartialOrd for Element {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Element {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.bytes.cmp(&other.0.bytes)
    }
}

impl Hash for Element {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.bytes.hash(state);
    }
}

impl fmt::Debug for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Element(")?;
        fmt_hex(&self.0.bytes, false, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::LowerHex for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::UpperHex for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, true, f)
    }
}

impl FromStr for Element {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex_56(s)?;
        Self::decode(bytes)
    }
}

impl TryFrom<[u8; Element::LEN]> for Element {
    type Error = Error;

    #[inline]
    fn try_from(bytes: [u8; Element::LEN]) -> Result<Self> {
        Self::decode(bytes)
    }
}

impl TryFrom<&[u8; Element::LEN]> for Element {
    type Error = Error;

    #[inline]
    fn try_from(bytes: &[u8; Element::LEN]) -> Result<Self> {
        Self::decode(*bytes)
    }
}

impl TryFrom<&[u8]> for Element {
    type Error = Error;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl From<Element> for [u8; Element::LEN] {
    #[inline]
    fn from(elem: Element) -> Self {
        elem.0.bytes
    }
}

impl AsRef<[u8]> for Element {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; Element::LEN]> for Element {
    #[inline]
    fn as_ref(&self) -> &[u8; Element::LEN] {
        &self.0.bytes
    }
}

impl Add<&Element> for &Element {
    type Output = Element;

    #[inline]
    fn add(self, rhs: &Element) -> Element {
        Element::add(self, rhs)
    }
}

impl Add<Element> for &Element {
    type Output = Element;

    #[inline]
    fn add(self, rhs: Element) -> Element {
        Element::add(self, &rhs)
    }
}

impl Add<&Element> for Element {
    type Output = Element;

    #[inline]
    fn add(self, rhs: &Element) -> Element {
        Element::add(&self, rhs)
    }
}

impl Add<Element> for Element {
    type Output = Element;

    #[inline]
    fn add(self, rhs: Element) -> Element {
        Element::add(&self, &rhs)
    }
}

impl AddAssign<&Element> for Element {
    #[inline]
    fn add_assign(&mut self, rhs: &Element) {
        *self = Element::add(self, rhs);
    }
}

impl AddAssign<Element> for Element {
    #[inline]
    fn add_assign(&mut self, rhs: Element) {
        *self = Element::add(self, &rhs);
    }
}

impl Sub<&Element> for &Element {
    type Output = Element;

    #[inline]
    fn sub(self, rhs: &Element) -> Element {
        Element::sub(self, rhs)
    }
}

impl Sub<Element> for &Element {
    type Output = Element;

    #[inline]
    fn sub(self, rhs: Element) -> Element {
        Element::sub(self, &rhs)
    }
}

impl Sub<&Element> for Element {
    type Output = Element;

    #[inline]
    fn sub(self, rhs: &Element) -> Element {
        Element::sub(&self, rhs)
    }
}

impl Sub<Element> for Element {
    type Output = Element;

    #[inline]
    fn sub(self, rhs: Element) -> Element {
        Element::sub(&self, &rhs)
    }
}

impl SubAssign<&Element> for Element {
    #[inline]
    fn sub_assign(&mut self, rhs: &Element) {
        *self = Element::sub(self, rhs);
    }
}

impl SubAssign<Element> for Element {
    #[inline]
    fn sub_assign(&mut self, rhs: Element) {
        *self = Element::sub(self, &rhs);
    }
}

impl Neg for &Element {
    type Output = Element;

    #[inline]
    fn neg(self) -> Element {
        Element::neg(self)
    }
}

impl Neg for Element {
    type Output = Element;

    #[inline]
    fn neg(self) -> Element {
        Element::neg(&self)
    }
}

impl Mul<&Scalar> for &Element {
    type Output = Element;

    #[inline]
    fn mul(self, rhs: &Scalar) -> Element {
        self.scalar_mul(rhs)
    }
}

impl Mul<Scalar> for &Element {
    type Output = Element;

    #[inline]
    fn mul(self, rhs: Scalar) -> Element {
        self.scalar_mul(&rhs)
    }
}

impl Mul<&Scalar> for Element {
    type Output = Element;

    #[inline]
    fn mul(self, rhs: &Scalar) -> Element {
        self.scalar_mul(rhs)
    }
}

impl Mul<Scalar> for Element {
    type Output = Element;

    #[inline]
    fn mul(self, rhs: Scalar) -> Element {
        self.scalar_mul(&rhs)
    }
}

impl MulAssign<&Scalar> for Element {
    #[inline]
    fn mul_assign(&mut self, rhs: &Scalar) {
        *self = self.scalar_mul(rhs);
    }
}

impl MulAssign<Scalar> for Element {
    #[inline]
    fn mul_assign(&mut self, rhs: Scalar) {
        *self = self.scalar_mul(&rhs);
    }
}

impl Mul<&Element> for &Scalar {
    type Output = Element;

    #[inline]
    fn mul(self, rhs: &Element) -> Element {
        rhs.scalar_mul(self)
    }
}

impl Mul<Element> for &Scalar {
    type Output = Element;

    #[inline]
    fn mul(self, rhs: Element) -> Element {
        rhs.scalar_mul(self)
    }
}

impl Mul<&Element> for Scalar {
    type Output = Element;

    #[inline]
    fn mul(self, rhs: &Element) -> Element {
        rhs.scalar_mul(&self)
    }
}

impl Mul<Element> for Scalar {
    type Output = Element;

    #[inline]
    fn mul(self, rhs: Element) -> Element {
        rhs.scalar_mul(&self)
    }
}
