use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::str::FromStr;

use decaf448_ffi as ffi;

use crate::ct::{ct_eq_56, ct_is_zero_56, zeroize};
use crate::element::Element;
use crate::error::{Error, Result};
use crate::hex::{decode_hex_56, fmt_hex};
use crate::scalar::Scalar;

/// Canonical encoded Decaf448 secret key length in bytes (`56`).
pub const SECRET_KEY_LEN: usize = SecretKey::LEN;

/// Canonical encoded Decaf448 public key length in bytes (`56`).
pub const PUBLIC_KEY_LEN: usize = PublicKey::LEN;

/// Canonical encoded Decaf448 additive tweak length in bytes (`56`).
pub const TWEAK_LEN: usize = Tweak::LEN;

/// Canonical 56-byte Decaf448 private key scalar strictly in `[1, l - 1]`.
///
/// Automatically wiped from memory on [`Drop`] (or explicitly via
/// [`SecretKey::zeroize`]), and redacts its contents in [`fmt::Debug`].
#[repr(transparent)]
#[derive(Clone)]
pub struct SecretKey(ffi::decaf448_seckey_t);

impl Drop for SecretKey {
    #[inline]
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}

impl SecretKey {
    /// Canonical encoded byte length of a [`SecretKey`] (`56`).
    pub const LEN: usize = ffi::DECAF448_SCALAR_LEN;

    /// Byte length for uniform wide secret key derivation (`112`, RFC 9496 §5.4).
    pub const WIDE_LEN: usize = ffi::DECAF448_WIDE_SCALAR_LEN;

    /// Constructs a [`SecretKey`] from a raw [`ffi::decaf448_seckey_t`] without re-validating.
    ///
    /// # Safety
    ///
    /// `raw.bytes` must encode a canonical non-zero scalar strictly in `[1, l - 1]`.
    #[inline]
    pub const unsafe fn from_ffi_unchecked(raw: ffi::decaf448_seckey_t) -> Self {
        Self(raw)
    }

    /// Borrows the underlying [`ffi::decaf448_seckey_t`] FFI representation.
    #[inline]
    pub const fn as_ffi(&self) -> &ffi::decaf448_seckey_t {
        &self.0
    }

    /// Validates that `bytes` is a canonical non-zero secret key in `[1, l - 1]`.
    ///
    /// Returns [`Error::InvalidSecretKey`] if `bytes == 0` or `bytes >= l`.
    pub fn validate(bytes: &[u8; Self::LEN]) -> Result<()> {
        let mut raw = ffi::decaf448_seckey_t { bytes: *bytes };
        // SAFETY: `raw` is a valid initialized `decaf448_seckey_t`.
        let rc = unsafe { ffi::decaf448_seckey_validate(&raw) };
        zeroize(&mut raw.bytes);
        if rc == ffi::DECAF448_OK {
            Ok(())
        } else {
            Err(Error::InvalidSecretKey)
        }
    }

    /// Validates that `slice` is 56 bytes long and encodes a canonical non-zero secret key.
    pub fn validate_slice(slice: &[u8]) -> Result<()> {
        let bytes: &[u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        Self::validate(bytes)
    }

    /// Validates and constructs a [`SecretKey`] from 56 canonical little-endian bytes.
    ///
    /// Returns [`Error::InvalidSecretKey`] if `bytes == 0` or `bytes >= l`.
    pub fn from_bytes(mut bytes: [u8; Self::LEN]) -> Result<Self> {
        let mut raw = ffi::decaf448_seckey_t { bytes };
        zeroize(&mut bytes);
        // SAFETY: `raw` is a valid initialized `decaf448_seckey_t`.
        let rc = unsafe { ffi::decaf448_seckey_validate(&raw) };
        if rc == ffi::DECAF448_OK {
            Ok(Self(raw))
        } else {
            zeroize(&mut raw.bytes);
            Err(Error::InvalidSecretKey)
        }
    }

    /// Validates and constructs a [`SecretKey`] from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let mut bytes: [u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        let res = Self::from_bytes(bytes);
        zeroize(&mut bytes);
        res
    }

    /// Reduces 112 uniform bytes modulo `l` (RFC 9496 §5.4) into a [`SecretKey`].
    ///
    /// Returns [`Error::InvalidSecretKey`] only in the negligible (`< 2^-445`) case
    /// that the reduced scalar equals zero.
    pub fn from_bytes_wide(wide: &[u8; Self::WIDE_LEN]) -> Result<Self> {
        let scalar = Scalar::from_bytes_wide(wide);
        Self::from_scalar(&scalar)
    }

    /// Reduces a 112-byte slice modulo `l` into a [`SecretKey`].
    pub fn from_slice_wide(slice: &[u8]) -> Result<Self> {
        let wide: &[u8; Self::WIDE_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::WIDE_LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes_wide(wide)
    }

    /// Converts a non-zero [`Scalar`] into a [`SecretKey`].
    ///
    /// Returns [`Error::InvalidSecretKey`] if `scalar.is_zero()`.
    pub fn from_scalar(scalar: &Scalar) -> Result<Self> {
        if scalar.is_zero() {
            return Err(Error::InvalidSecretKey);
        }
        Ok(Self(ffi::decaf448_seckey_t {
            bytes: *scalar.as_bytes(),
        }))
    }

    /// Returns this secret key as a canonical [`Scalar`].
    #[inline]
    pub fn to_scalar(&self) -> Scalar {
        // SAFETY: `self` is guaranteed canonical in `[1, l - 1]`, which is a subset of `[0, l - 1]`.
        unsafe {
            Scalar::from_ffi_unchecked(ffi::decaf448_scalar_t {
                bytes: self.0.bytes,
            })
        }
    }

    /// Derives the canonical [`PublicKey`] `P = sk * G` in constant time.
    pub fn public_key(&self) -> PublicKey {
        let mut out = ffi::decaf448_pubkey_t::default();
        // SAFETY: `self` is guaranteed to be a valid secret key in `[1, l - 1]`.
        let rc = unsafe { ffi::decaf448_pubkey_from_seckey(&mut out, &self.0) };
        debug_assert_eq!(rc, ffi::DECAF448_OK);
        PublicKey(out)
    }

    /// Bundles a clone of this secret key with its precomputed [`PublicKey`].
    #[inline]
    pub fn key_pair(&self) -> KeyPair {
        KeyPair::from_secret_key(self.clone())
    }

    /// Alias for [`SecretKey::key_pair`] matching `schnorr448` conventions.
    #[inline]
    pub fn keypair(&self) -> KeyPair {
        self.key_pair()
    }

    /// Computes the additively tweaked secret key `(self + tweak) mod l` in constant time.
    ///
    /// Preserves homomorphism with [`PublicKey::tweak_add`]:
    /// `sk.tweak_add(t)?.public_key() == sk.public_key().tweak_add(t)?`.
    ///
    /// Returns [`Error::InvalidSecretKey`] if `(self + tweak) mod l == 0` (tweak cancellation).
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        let mut out = ffi::decaf448_seckey_t::default();
        // SAFETY: `self` and `tweak` are valid; `out` is a valid writable struct.
        let rc = unsafe { ffi::decaf448_seckey_tweak_add(&mut out, &self.0, &tweak.0) };
        match rc {
            ffi::DECAF448_OK => Ok(Self(out)),
            ffi::DECAF448_ERR_INVALID_TWEAK => {
                zeroize(&mut out.bytes);
                Err(Error::InvalidTweak)
            }
            _ => {
                zeroize(&mut out.bytes);
                Err(Error::InvalidSecretKey)
            }
        }
    }

    /// Borrows the canonical 56-byte little-endian representation of this secret key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0.bytes
    }

    /// Returns a copy of the canonical 56-byte little-endian representation.
    ///
    /// Callers are responsible for wiping the returned byte array when no longer needed.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.bytes
    }

    /// Consumes and immediately wipes this secret key's bytes in memory.
    #[inline]
    pub fn zeroize(mut self) {
        zeroize(&mut self.0.bytes);
    }
}

impl PartialEq for SecretKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_56(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl fmt::LowerHex for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::UpperHex for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, true, f)
    }
}

impl FromStr for SecretKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut bytes = decode_hex_56(s)?;
        let res = Self::from_bytes(bytes);
        zeroize(&mut bytes);
        res
    }
}

impl TryFrom<[u8; SecretKey::LEN]> for SecretKey {
    type Error = Error;

    #[inline]
    fn try_from(bytes: [u8; SecretKey::LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8; SecretKey::LEN]> for SecretKey {
    type Error = Error;

    #[inline]
    fn try_from(bytes: &[u8; SecretKey::LEN]) -> Result<Self> {
        let mut copy = *bytes;
        let res = Self::from_bytes(copy);
        zeroize(&mut copy);
        res
    }
}

impl TryFrom<&[u8]> for SecretKey {
    type Error = Error;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl TryFrom<Scalar> for SecretKey {
    type Error = Error;

    #[inline]
    fn try_from(scalar: Scalar) -> Result<Self> {
        Self::from_scalar(&scalar)
    }
}

impl TryFrom<&Scalar> for SecretKey {
    type Error = Error;

    #[inline]
    fn try_from(scalar: &Scalar) -> Result<Self> {
        Self::from_scalar(scalar)
    }
}

/// Canonical 56-byte RFC 9496 Decaf448 public key (`P = sk * G != I`).
#[repr(transparent)]
#[derive(Copy, Clone)]
pub struct PublicKey(ffi::decaf448_pubkey_t);

impl PublicKey {
    /// Canonical encoded byte length of a [`PublicKey`] (`56`).
    pub const LEN: usize = ffi::DECAF448_PUBKEY_LEN;

    /// Constructs a [`PublicKey`] from a raw [`ffi::decaf448_pubkey_t`] without re-validating.
    ///
    /// # Safety
    ///
    /// `raw.bytes` must be a canonical non-identity RFC 9496 Decaf448 public key encoding.
    #[inline]
    pub const unsafe fn from_ffi_unchecked(raw: ffi::decaf448_pubkey_t) -> Self {
        Self(raw)
    }

    /// Borrows the underlying [`ffi::decaf448_pubkey_t`] FFI representation.
    #[inline]
    pub const fn as_ffi(&self) -> &ffi::decaf448_pubkey_t {
        &self.0
    }

    /// Validates that `bytes` is a canonical non-identity RFC 9496 Decaf448 public key.
    ///
    /// Rejects invalid Decaf448 encodings and the all-zero identity element with
    /// [`Error::InvalidPublicKey`].
    pub fn validate(bytes: &[u8; Self::LEN]) -> Result<()> {
        let raw = ffi::decaf448_pubkey_t { bytes: *bytes };
        // SAFETY: `raw` is a valid initialized `decaf448_pubkey_t`.
        let rc = unsafe { ffi::decaf448_pubkey_validate(&raw) };
        if rc == ffi::DECAF448_OK {
            Ok(())
        } else {
            Err(Error::InvalidPublicKey)
        }
    }

    /// Validates that `slice` is 56 bytes long and a canonical non-identity public key.
    pub fn validate_slice(slice: &[u8]) -> Result<()> {
        let bytes: &[u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        Self::validate(bytes)
    }

    /// Validates and constructs a [`PublicKey`] from 56 canonical RFC 9496 bytes.
    ///
    /// Rejects invalid Decaf448 encodings and the all-zero identity element with
    /// [`Error::InvalidPublicKey`].
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Result<Self> {
        Self::validate(&bytes)?;
        Ok(Self(ffi::decaf448_pubkey_t { bytes }))
    }

    /// Validates and constructs a [`PublicKey`] from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        Self::from_bytes(bytes)
    }

    /// Derives the canonical [`PublicKey`] from a [`SecretKey`].
    #[inline]
    pub fn from_secret_key(sk: &SecretKey) -> Self {
        sk.public_key()
    }

    /// Converts a non-identity [`Element`] into a [`PublicKey`].
    ///
    /// Returns [`Error::InvalidPublicKey`] if `elem.is_identity()`.
    pub fn from_element(elem: Element) -> Result<Self> {
        if elem.is_identity() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self(ffi::decaf448_pubkey_t {
            bytes: elem.encode(),
        }))
    }

    /// Alias for [`PublicKey::from_element`].
    #[inline]
    pub fn try_from_element(elem: Element) -> Result<Self> {
        Self::from_element(elem)
    }

    /// Returns this public key as a Decaf448 group [`Element`].
    #[inline]
    pub const fn to_element(&self) -> Element {
        Element(ffi::decaf448_element_t {
            bytes: self.0.bytes,
        })
    }

    /// Computes the additively tweaked public key `self + tweak * G`.
    ///
    /// Preserves homomorphism with [`SecretKey::tweak_add`]:
    /// `sk.tweak_add(t)?.public_key() == sk.public_key().tweak_add(t)?`.
    ///
    /// Returns [`Error::InvalidPublicKey`] if the tweaked key cancels to the identity element.
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        let mut out = ffi::decaf448_pubkey_t::default();
        // SAFETY: `self` and `tweak` hold validated canonical values.
        let rc = unsafe { ffi::decaf448_pubkey_tweak_add(&mut out, &self.0, &tweak.0) };
        match rc {
            ffi::DECAF448_OK => Ok(Self(out)),
            ffi::DECAF448_ERR_INVALID_TWEAK => Err(Error::InvalidTweak),
            _ => Err(Error::InvalidPublicKey),
        }
    }

    /// Borrows the canonical 56-byte RFC 9496 encoding of this public key.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0.bytes
    }

    /// Returns the canonical 56-byte RFC 9496 encoding of this public key.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.bytes
    }
}

impl PartialEq for PublicKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_56(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for PublicKey {}

impl PartialOrd for PublicKey {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PublicKey {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.bytes.cmp(&other.0.bytes)
    }
}

impl Hash for PublicKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.bytes.hash(state);
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(")?;
        fmt_hex(&self.0.bytes, false, f)?;
        f.write_str(")")
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::LowerHex for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::UpperHex for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, true, f)
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes = decode_hex_56(s)?;
        Self::from_bytes(bytes)
    }
}

impl From<&SecretKey> for PublicKey {
    #[inline]
    fn from(sk: &SecretKey) -> Self {
        sk.public_key()
    }
}

impl From<SecretKey> for PublicKey {
    #[inline]
    fn from(sk: SecretKey) -> Self {
        sk.public_key()
    }
}

impl From<PublicKey> for Element {
    #[inline]
    fn from(pk: PublicKey) -> Self {
        pk.to_element()
    }
}

impl From<PublicKey> for [u8; PublicKey::LEN] {
    #[inline]
    fn from(pk: PublicKey) -> Self {
        pk.0.bytes
    }
}

impl TryFrom<Element> for PublicKey {
    type Error = Error;

    #[inline]
    fn try_from(elem: Element) -> Result<Self> {
        Self::from_element(elem)
    }
}

impl TryFrom<[u8; PublicKey::LEN]> for PublicKey {
    type Error = Error;

    #[inline]
    fn try_from(bytes: [u8; PublicKey::LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8; PublicKey::LEN]> for PublicKey {
    type Error = Error;

    #[inline]
    fn try_from(bytes: &[u8; PublicKey::LEN]) -> Result<Self> {
        Self::from_bytes(*bytes)
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = Error;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

impl AsRef<[u8]> for PublicKey {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0.bytes
    }
}

impl AsRef<[u8; PublicKey::LEN]> for PublicKey {
    #[inline]
    fn as_ref(&self) -> &[u8; PublicKey::LEN] {
        &self.0.bytes
    }
}

/// Canonical 56-byte additive key tweak scalar in `[0, l - 1]`.
///
/// Zero is a valid canonical tweak (representing the identity tweak).
/// Automatically wiped from memory on [`Drop`] (or explicitly via [`Tweak::zeroize`]),
/// and redacts its contents in [`fmt::Debug`].
#[repr(transparent)]
#[derive(Clone)]
pub struct Tweak(ffi::decaf448_tweak_t);

impl Drop for Tweak {
    #[inline]
    fn drop(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}

impl Tweak {
    /// Canonical encoded byte length of a [`Tweak`] (`56`).
    pub const LEN: usize = ffi::DECAF448_SCALAR_LEN;

    /// Byte length for uniform wide tweak derivation (`112`, RFC 9496 §5.4).
    pub const WIDE_LEN: usize = ffi::DECAF448_WIDE_SCALAR_LEN;

    /// Identity tweak `0 mod l`.
    pub const ZERO: Self = Self(ffi::decaf448_tweak_t { bytes: [0u8; 56] });

    /// Returns the identity tweak `0 mod l`.
    #[inline]
    pub const fn zero() -> Self {
        Self::ZERO
    }

    /// Constructs a [`Tweak`] from a raw [`ffi::decaf448_tweak_t`] without re-validating.
    ///
    /// # Safety
    ///
    /// `raw.bytes` must encode a canonical tweak scalar strictly in `[0, l - 1]`.
    #[inline]
    pub const unsafe fn from_ffi_unchecked(raw: ffi::decaf448_tweak_t) -> Self {
        Self(raw)
    }

    /// Borrows the underlying [`ffi::decaf448_tweak_t`] FFI representation.
    #[inline]
    pub const fn as_ffi(&self) -> &ffi::decaf448_tweak_t {
        &self.0
    }

    /// Validates that `bytes` is a canonical tweak scalar in `[0, l - 1]`.
    ///
    /// Returns [`Error::InvalidTweak`] if `bytes >= l`.
    pub fn validate(bytes: &[u8; Self::LEN]) -> Result<()> {
        Scalar::validate(bytes).map_err(|_| Error::InvalidTweak)
    }

    /// Validates that `slice` is 56 bytes long and encodes a canonical tweak in `[0, l - 1]`.
    pub fn validate_slice(slice: &[u8]) -> Result<()> {
        let bytes: &[u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        Self::validate(bytes)
    }

    /// Validates and constructs a [`Tweak`] from 56 canonical little-endian bytes.
    ///
    /// Returns [`Error::InvalidTweak`] if `bytes >= l`.
    pub fn from_bytes(mut bytes: [u8; Self::LEN]) -> Result<Self> {
        let mut raw_scalar = ffi::decaf448_scalar_t { bytes };
        zeroize(&mut bytes);
        // SAFETY: `raw_scalar` is a valid initialized `decaf448_scalar_t`.
        let rc = unsafe { ffi::decaf448_scalar_validate(&raw_scalar) };
        if rc == ffi::DECAF448_OK {
            let out = Self(ffi::decaf448_tweak_t {
                bytes: raw_scalar.bytes,
            });
            zeroize(&mut raw_scalar.bytes);
            Ok(out)
        } else {
            zeroize(&mut raw_scalar.bytes);
            Err(Error::InvalidTweak)
        }
    }

    /// Validates and constructs a [`Tweak`] from a 56-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let mut bytes: [u8; Self::LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::LEN,
            actual: slice.len(),
        })?;
        let res = Self::from_bytes(bytes);
        zeroize(&mut bytes);
        res
    }

    /// Reduces 112 uniform bytes modulo `l` (RFC 9496 §5.4) into a canonical [`Tweak`].
    pub fn from_bytes_wide(wide: &[u8; Self::WIDE_LEN]) -> Self {
        let scalar = Scalar::from_bytes_wide(wide);
        Self::from_scalar(&scalar)
    }

    /// Reduces a 112-byte slice modulo `l` into a canonical [`Tweak`].
    pub fn from_slice_wide(slice: &[u8]) -> Result<Self> {
        let wide: &[u8; Self::WIDE_LEN] = slice.try_into().map_err(|_| Error::InvalidLength {
            expected: Self::WIDE_LEN,
            actual: slice.len(),
        })?;
        Ok(Self::from_bytes_wide(wide))
    }

    /// Constructs a [`Tweak`] from a canonical [`Scalar`].
    #[inline]
    pub fn from_scalar(scalar: &Scalar) -> Self {
        Self(ffi::decaf448_tweak_t {
            bytes: *scalar.as_bytes(),
        })
    }

    /// Converts this tweak into a [`Scalar`].
    #[inline]
    pub fn to_scalar(&self) -> Scalar {
        // SAFETY: `self` is guaranteed canonical in `[0, l - 1]`.
        unsafe {
            Scalar::from_ffi_unchecked(ffi::decaf448_scalar_t {
                bytes: self.0.bytes,
            })
        }
    }

    /// Returns `true` if `self == 0` in constant time.
    #[inline]
    pub fn is_zero(&self) -> bool {
        ct_is_zero_56(&self.0.bytes)
    }

    /// Borrows the canonical 56-byte little-endian representation of this tweak.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0.bytes
    }

    /// Returns a copy of the canonical 56-byte little-endian representation.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.bytes
    }

    /// Explicitly overwrites this tweak with zeros in memory.
    #[inline]
    pub fn zeroize(&mut self) {
        zeroize(&mut self.0.bytes);
    }
}

impl Default for Tweak {
    #[inline]
    fn default() -> Self {
        Self::ZERO
    }
}

impl PartialEq for Tweak {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_56(&self.0.bytes, &other.0.bytes)
    }
}

impl Eq for Tweak {}

impl fmt::Debug for Tweak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tweak([REDACTED])")
    }
}

impl fmt::LowerHex for Tweak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, false, f)
    }
}

impl fmt::UpperHex for Tweak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0.bytes, true, f)
    }
}

impl FromStr for Tweak {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut bytes = decode_hex_56(s)?;
        let res = Self::from_bytes(bytes);
        zeroize(&mut bytes);
        res
    }
}

impl From<&Scalar> for Tweak {
    #[inline]
    fn from(scalar: &Scalar) -> Self {
        Self::from_scalar(scalar)
    }
}

impl From<Scalar> for Tweak {
    #[inline]
    fn from(scalar: Scalar) -> Self {
        Self::from_scalar(&scalar)
    }
}

impl TryFrom<[u8; Tweak::LEN]> for Tweak {
    type Error = Error;

    #[inline]
    fn try_from(bytes: [u8; Tweak::LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8; Tweak::LEN]> for Tweak {
    type Error = Error;

    #[inline]
    fn try_from(bytes: &[u8; Tweak::LEN]) -> Result<Self> {
        let mut copy = *bytes;
        let res = Self::from_bytes(copy);
        zeroize(&mut copy);
        res
    }
}

impl TryFrom<&[u8]> for Tweak {
    type Error = Error;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

/// Validated Decaf448 key pair bundling a [`SecretKey`] with its immutably
/// derived [`PublicKey`] (`pk = sk * G`).
///
/// Both fields are private and exposed only through immutable accessors so
/// `public_key` cannot fall out of sync with `secret_key`. Secret key material
/// is automatically wiped on [`Drop`] (or explicitly via [`KeyPair::zeroize`]),
/// compared in constant time, and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct KeyPair {
    sk: SecretKey,
    pk: PublicKey,
}

/// Naming alias matching `schnorr448`'s `Keypair`.
pub type Keypair = KeyPair;

impl KeyPair {
    /// Constructs a [`KeyPair`] from a validated [`SecretKey`], deriving
    /// `pk = sk * G` in constant time.
    #[inline]
    #[must_use]
    pub fn from_secret_key(secret: SecretKey) -> Self {
        let pk = secret.public_key();
        Self { sk: secret, pk }
    }

    /// Validates 56 canonical little-endian secret key bytes in `[1, l - 1]`
    /// and derives the paired [`PublicKey`].
    pub fn from_bytes(mut bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        let res = SecretKey::from_bytes(bytes);
        zeroize(&mut bytes);
        Ok(Self::from_secret_key(res?))
    }

    /// Alias for [`KeyPair::from_bytes`] matching `x448decaf` conventions.
    #[inline]
    pub fn from_secret_key_bytes(bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }

    /// Validates a 56-byte secret key slice and derives the paired [`PublicKey`].
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_slice(slice)?))
    }

    /// Alias for [`KeyPair::from_slice`] matching `x448decaf` conventions.
    #[inline]
    pub fn from_secret_key_slice(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }

    /// Reduces 112 uniform seed bytes modulo `l` (RFC 9496 §5.4) into a
    /// [`SecretKey`] and derives its paired [`PublicKey`].
    pub fn from_bytes_wide(wide: &[u8; SecretKey::WIDE_LEN]) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_bytes_wide(wide)?))
    }

    /// Reduces a 112-byte uniform seed slice modulo `l` into a [`KeyPair`].
    pub fn from_slice_wide(slice: &[u8]) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_slice_wide(slice)?))
    }

    /// Borrows the validated [`SecretKey`].
    #[inline]
    #[must_use]
    pub const fn secret_key(&self) -> &SecretKey {
        &self.sk
    }

    /// Borrows the immutably derived [`PublicKey`].
    #[inline]
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Consumes this [`KeyPair`] and returns `(SecretKey, PublicKey)` without copying `SecretKey`.
    #[inline]
    #[must_use]
    pub fn into_parts(self) -> (SecretKey, PublicKey) {
        (self.sk, self.pk)
    }

    /// Returns a new additively tweaked key pair `(sk + tweak mod l, pk + tweak * G)`.
    pub fn tweak_add(&self, tweak: &Tweak) -> Result<Self> {
        let new_sk = self.sk.tweak_add(tweak)?;
        let new_pk = self.pk.tweak_add(tweak)?;
        Ok(Self {
            sk: new_sk,
            pk: new_pk,
        })
    }

    /// Consumes and immediately wipes the secret key bytes in memory.
    #[inline]
    pub fn zeroize(self) {
        self.sk.zeroize();
    }
}

impl PartialEq for KeyPair {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        let sk_eq = self.sk == other.sk;
        let pk_eq = self.pk == other.pk;
        sk_eq & pk_eq
    }
}

impl Eq for KeyPair {}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("secret_key", &self.sk)
            .field("public_key", &self.pk)
            .finish()
    }
}

impl From<SecretKey> for KeyPair {
    #[inline]
    fn from(secret: SecretKey) -> Self {
        Self::from_secret_key(secret)
    }
}

impl From<&SecretKey> for KeyPair {
    #[inline]
    fn from(secret: &SecretKey) -> Self {
        Self::from_secret_key(secret.clone())
    }
}

impl FromStr for KeyPair {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Ok(Self::from_secret_key(SecretKey::from_str(s)?))
    }
}

impl TryFrom<[u8; SECRET_KEY_LEN]> for KeyPair {
    type Error = Error;

    #[inline]
    fn try_from(bytes: [u8; SECRET_KEY_LEN]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8; SECRET_KEY_LEN]> for KeyPair {
    type Error = Error;

    #[inline]
    fn try_from(bytes: &[u8; SECRET_KEY_LEN]) -> Result<Self> {
        let mut copy = *bytes;
        let res = Self::from_bytes(copy);
        zeroize(&mut copy);
        res
    }
}

impl TryFrom<&[u8]> for KeyPair {
    type Error = Error;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self> {
        Self::from_slice(slice)
    }
}

/// Branchlessly orders two [`PublicKey`] values in ascending unsigned
/// byte-lexicographical order (`(lo, hi)` with `lo <= hi`, `bytes[0]` most significant).
#[must_use]
pub fn order_public_keys(a: &PublicKey, b: &PublicKey) -> (PublicKey, PublicKey) {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut gt: u32 = 0;
    let mut eq: u32 = 1;
    let mut idx = 0;
    while idx < PUBLIC_KEY_LEN {
        let ai = ab[idx] as u32;
        let bi = bb[idx] as u32;
        let a_gt_b = bi.wrapping_sub(ai) >> 31;
        let a_lt_b = ai.wrapping_sub(bi) >> 31;
        let byte_neq = a_gt_b | a_lt_b;
        gt |= eq & a_gt_b;
        eq &= 1 ^ byte_neq;
        idx += 1;
    }
    let swap = 0u32.wrapping_sub(gt);
    // SAFETY: `swap` is a valid initialized local `u32`; volatile read prevents branchy select.
    let mask = (unsafe { core::ptr::read_volatile(&raw const swap) }) as u8;
    let mut lo = [0u8; PUBLIC_KEY_LEN];
    let mut hi = [0u8; PUBLIC_KEY_LEN];
    let mut i = 0;
    while i < PUBLIC_KEY_LEN {
        let diff = (ab[i] ^ bb[i]) & mask;
        lo[i] = ab[i] ^ diff;
        hi[i] = bb[i] ^ diff;
        i += 1;
    }
    (
        PublicKey(ffi::decaf448_pubkey_t { bytes: lo }),
        PublicKey(ffi::decaf448_pubkey_t { bytes: hi }),
    )
}

/// Sorts `pubkeys` in-place in ascending unsigned byte-lexicographical order
/// with zero heap allocation (compatible with BIP-0327 `KeySort`).
#[inline]
pub fn sort_public_keys(pubkeys: &mut [PublicKey]) {
    pubkeys.sort_unstable();
}
