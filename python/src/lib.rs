#![forbid(unsafe_code)]

use core::str::FromStr;
use std::borrow::Cow;

use decaf448 as core_decaf;
use pyo3::create_exception;
use pyo3::exceptions::{PyOverflowError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt, PyType};

create_exception!(
    decaf448,
    Decaf448Error,
    PyValueError,
    "Base exception for Decaf448 validation, encoding, and domain errors."
);
create_exception!(
    decaf448,
    InvalidScalarError,
    Decaf448Error,
    "Raised when a Decaf448 scalar is non-canonical (>= l), negative, or has an invalid length."
);
create_exception!(
    decaf448,
    InvalidElementError,
    Decaf448Error,
    "Raised when a Decaf448 group element encoding fails RFC 9496 Section 5.3.1 validation."
);
create_exception!(
    decaf448,
    InvalidSecretKeyError,
    Decaf448Error,
    "Raised when a Decaf448 secret key is zero, non-canonical (>= l), wrong length, or cancels under tweaking."
);
create_exception!(
    decaf448,
    InvalidPublicKeyError,
    Decaf448Error,
    "Raised when a Decaf448 public key is invalid, equals the identity element, or cancels under tweaking."
);
create_exception!(
    decaf448,
    InvalidTweakError,
    Decaf448Error,
    "Raised when a Decaf448 additive tweak scalar is non-canonical (>= l) or has an invalid length."
);

fn map_error(err: core_decaf::Error) -> PyErr {
    let msg = err.to_string();
    match err {
        core_decaf::Error::InvalidScalar => InvalidScalarError::new_err(msg),
        core_decaf::Error::InvalidElement => InvalidElementError::new_err(msg),
        core_decaf::Error::InvalidSecretKey => InvalidSecretKeyError::new_err(msg),
        core_decaf::Error::InvalidPublicKey => InvalidPublicKeyError::new_err(msg),
        core_decaf::Error::InvalidTweak => InvalidTweakError::new_err(msg),
        core_decaf::Error::InvalidLength { .. } | core_decaf::Error::InvalidHex => {
            Decaf448Error::new_err(msg)
        }
    }
}

fn map_domain_error<F>(err: core_decaf::Error, make_domain_err: F) -> PyErr
where
    F: FnOnce(String) -> PyErr,
{
    match err {
        core_decaf::Error::InvalidLength { .. } | core_decaf::Error::InvalidHex => {
            make_domain_err(err.to_string())
        }
        other => map_error(other),
    }
}

fn extract_tweak(obj: &Bound<'_, PyAny>) -> PyResult<core_decaf::Tweak> {
    if let Ok(tw) = obj.extract::<PyRef<'_, Tweak>>() {
        return Ok(tw.0.clone());
    }
    if let Ok(raw) = obj.extract::<Cow<'_, [u8]>>() {
        return core_decaf::Tweak::from_slice(&raw)
            .map_err(|e| map_domain_error(e, InvalidTweakError::new_err));
    }
    Err(PyTypeError::new_err(
        "tweak must be a decaf448.Tweak or 56-byte bytes-like object",
    ))
}

fn extract_secret_key(obj: &Bound<'_, PyAny>) -> PyResult<core_decaf::SecretKey> {
    if let Ok(sk) = obj.extract::<PyRef<'_, SecretKey>>() {
        return Ok(sk.inner()?.clone());
    }
    if obj.is_instance_of::<PublicKey>() {
        return Err(PyTypeError::new_err(
            "expected decaf448.SecretKey or 56-byte bytes-like object, got decaf448.PublicKey",
        ));
    }
    if let Ok(raw) = obj.extract::<Cow<'_, [u8]>>() {
        return core_decaf::SecretKey::from_slice(&raw)
            .map_err(|e| map_domain_error(e, InvalidSecretKeyError::new_err));
    }
    Err(PyTypeError::new_err(
        "secret key must be a decaf448.SecretKey or 56-byte bytes-like object",
    ))
}

/// Canonical element of the Decaf448 scalar field Z_l (`[0, l - 1]`).
#[pyclass(module = "decaf448", eq)]
#[derive(Clone, PartialEq, Eq)]
pub struct Scalar(core_decaf::Scalar);

#[pymethods]
impl Scalar {
    #[classattr]
    const LEN: usize = core_decaf::Scalar::LEN;

    #[classattr]
    const WIDE_LEN: usize = core_decaf::Scalar::WIDE_LEN;

    #[new]
    fn new(data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_impl(data)
    }

    /// Returns the additive identity scalar `0 mod l`.
    #[classmethod]
    fn zero(_cls: &Bound<'_, PyType>) -> Self {
        Self(core_decaf::Scalar::ZERO)
    }

    /// Returns the multiplicative identity scalar `1 mod l`.
    #[classmethod]
    fn one(_cls: &Bound<'_, PyType>) -> Self {
        Self(core_decaf::Scalar::ONE)
    }

    /// Validates that `data` is a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`.
    #[classmethod]
    fn validate(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<()> {
        core_decaf::Scalar::validate_slice(data)
            .map_err(|e| map_domain_error(e, InvalidScalarError::new_err))
    }

    /// Parses a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`.
    #[classmethod]
    fn from_bytes(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_impl(data)
    }

    /// Reduces a 112-byte little-endian integer modulo `l` in constant time
    /// (RFC 9496 Section 5.4 wide scalar reduction).
    #[classmethod]
    fn from_bytes_wide(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        core_decaf::Scalar::from_slice_wide(data)
            .map(Self)
            .map_err(|e| map_domain_error(e, InvalidScalarError::new_err))
    }

    /// Alias for `Scalar.from_bytes_wide`.
    #[classmethod]
    fn from_wide_bytes(cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_wide(cls, data)
    }

    /// Parses a canonical scalar from a 112-character hexadecimal string.
    #[classmethod]
    fn from_hex(_cls: &Bound<'_, PyType>, hex_str: &str) -> PyResult<Self> {
        core_decaf::Scalar::from_str(hex_str)
            .map(Self)
            .map_err(|e| InvalidScalarError::new_err(e.to_string()))
    }

    /// Constructs a canonical scalar from a Python integer strictly in `[0, l - 1]`.
    #[classmethod]
    fn from_int(_cls: &Bound<'_, PyType>, value: &Bound<'_, PyInt>) -> PyResult<Self> {
        if value.lt(0i32)? {
            return Err(InvalidScalarError::new_err(
                "scalar integer must be non-negative",
            ));
        }
        let py_bytes = value
            .call_method1("to_bytes", (core_decaf::Scalar::LEN, "little"))
            .map_err(|err| {
                if err.is_instance_of::<PyOverflowError>(value.py()) {
                    InvalidScalarError::new_err("scalar integer exceeds canonical range (>= l)")
                } else {
                    err
                }
            })?;
        let raw: &[u8] = py_bytes.extract()?;
        Self::from_bytes_impl(raw)
    }

    /// Encodes this scalar as 56 canonical little-endian bytes.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.as_bytes())
    }

    /// Encodes this scalar as a 112-character lowercase hexadecimal string.
    fn to_hex(&self) -> String {
        self.0.to_string()
    }

    /// Converts this scalar to a non-negative Python `int` in `[0, l - 1]`.
    fn to_int<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let bytes = PyBytes::new(py, self.0.as_bytes());
        py.get_type::<PyInt>()
            .call_method1("from_bytes", (bytes, "little"))
    }

    /// Returns `True` if this scalar equals `0` in constant time.
    fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    /// Explicitly overwrites this scalar with `0` in memory.
    fn zeroize(&mut self) {
        self.0.zeroize();
    }

    /// Returns an independent copy of this scalar.
    fn clone(&self) -> Self {
        <Self as Clone>::clone(self)
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _exc_type: &Bound<'_, PyAny>,
        _exc_val: &Bound<'_, PyAny>,
        _exc_tb: &Bound<'_, PyAny>,
    ) {
        self.zeroize();
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.to_bytes(py)
    }

    fn __int__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.to_int(py)
    }

    fn __bool__(&self) -> bool {
        !self.0.is_zero()
    }

    fn __len__(&self) -> usize {
        core_decaf::Scalar::LEN
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }

    fn __repr__(&self) -> String {
        format!("Scalar.from_hex(\"{}\")", self.0)
    }

    fn __add__(&self, rhs: &Self) -> Self {
        Self(&self.0 + &rhs.0)
    }

    fn __sub__(&self, rhs: &Self) -> Self {
        Self(&self.0 - &rhs.0)
    }

    fn __neg__(&self) -> Self {
        Self(-&self.0)
    }

    fn __mul__<'py>(&self, py: Python<'py>, rhs: &Bound<'py, PyAny>) -> PyResult<Py<PyAny>> {
        if let Ok(other_scalar) = rhs.extract::<PyRef<'_, Scalar>>() {
            let prod = Self(&self.0 * &other_scalar.0);
            return Ok(Py::new(py, prod)?.into_any());
        }
        if let Ok(elem) = rhs.extract::<PyRef<'_, Element>>() {
            let point = Element(&self.0 * elem.0);
            return Ok(Py::new(py, point)?.into_any());
        }
        Ok(py.NotImplemented())
    }
}

impl Scalar {
    fn from_bytes_impl(data: &[u8]) -> PyResult<Self> {
        core_decaf::Scalar::from_slice(data)
            .map(Self)
            .map_err(|e| map_domain_error(e, InvalidScalarError::new_err))
    }
}

/// Canonical RFC 9496 Decaf448 prime-order elliptic curve group element.
#[pyclass(module = "decaf448", frozen, eq, ord, hash)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Element(core_decaf::Element);

#[pymethods]
impl Element {
    #[classattr]
    const LEN: usize = core_decaf::Element::LEN;

    #[new]
    fn new(data: &[u8]) -> PyResult<Self> {
        Self::decode_impl(data)
    }

    /// Returns the Decaf448 group identity element (56 zero bytes).
    #[classmethod]
    fn identity(_cls: &Bound<'_, PyType>) -> Self {
        Self(core_decaf::Element::IDENTITY)
    }

    /// Returns the canonical RFC 9496 Decaf448 generator `G`.
    #[classmethod]
    fn generator(_cls: &Bound<'_, PyType>) -> Self {
        Self(core_decaf::Element::GENERATOR)
    }

    /// Validates that `data` is a canonical 56-byte RFC 9496 Section 5.3.1 encoding.
    #[classmethod]
    fn validate(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<()> {
        core_decaf::Element::validate_slice(data)
            .map_err(|e| map_domain_error(e, InvalidElementError::new_err))
    }

    /// Decodes and validates a canonical 56-byte RFC 9496 Section 5.3.1 encoding.
    #[classmethod]
    fn decode(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        Self::decode_impl(data)
    }

    /// Alias for `Element.decode`.
    #[classmethod]
    fn from_bytes(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        Self::decode_impl(data)
    }

    /// Decodes a canonical element from a 112-character hexadecimal string.
    #[classmethod]
    fn from_hex(_cls: &Bound<'_, PyType>, hex_str: &str) -> PyResult<Self> {
        core_decaf::Element::from_str(hex_str)
            .map(Self)
            .map_err(|e| InvalidElementError::new_err(e.to_string()))
    }

    /// Computes `scalar * G` (base-point scalar multiplication) in constant time.
    #[classmethod]
    fn scalar_mul_base(_cls: &Bound<'_, PyType>, scalar: &Scalar) -> Self {
        Self(core_decaf::Element::scalar_mul_base(&scalar.0))
    }

    /// Returns the canonical 56-byte RFC 9496 encoding of this element.
    fn encode<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.as_bytes())
    }

    /// Alias for `Element.encode`.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.encode(py)
    }

    /// Returns the canonical 112-character lowercase hexadecimal encoding.
    fn to_hex(&self) -> String {
        self.0.to_string()
    }

    /// Returns `True` if this element is the group identity in constant time.
    fn is_identity(&self) -> bool {
        self.0.is_identity()
    }

    /// Computes `2 * self` in the Decaf448 group.
    fn double(&self) -> Self {
        Self(self.0.double())
    }

    /// Computes `scalar * self` in constant time with respect to `scalar`.
    fn scalar_mul(&self, scalar: &Scalar) -> Self {
        Self(self.0.scalar_mul(&scalar.0))
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.encode(py)
    }

    fn __bool__(&self) -> bool {
        !self.0.is_identity()
    }

    fn __len__(&self) -> usize {
        core_decaf::Element::LEN
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }

    fn __repr__(&self) -> String {
        format!("Element.from_hex(\"{}\")", self.0)
    }

    fn __add__(&self, rhs: &Self) -> Self {
        Self(self.0 + rhs.0)
    }

    fn __sub__(&self, rhs: &Self) -> Self {
        Self(self.0 - rhs.0)
    }

    fn __neg__(&self) -> Self {
        Self(-self.0)
    }

    fn __mul__<'py>(&self, py: Python<'py>, rhs: &Bound<'py, PyAny>) -> PyResult<Py<PyAny>> {
        if let Ok(scalar) = rhs.extract::<PyRef<'_, Scalar>>() {
            let point = Self(self.0 * &scalar.0);
            return Ok(Py::new(py, point)?.into_any());
        }
        Ok(py.NotImplemented())
    }

    fn __rmul__<'py>(&self, py: Python<'py>, lhs: &Bound<'py, PyAny>) -> PyResult<Py<PyAny>> {
        if let Ok(scalar) = lhs.extract::<PyRef<'_, Scalar>>() {
            let point = Self(&scalar.0 * self.0);
            return Ok(Py::new(py, point)?.into_any());
        }
        Ok(py.NotImplemented())
    }
}

impl Element {
    fn decode_impl(data: &[u8]) -> PyResult<Self> {
        core_decaf::Element::from_slice(data)
            .map(Self)
            .map_err(|e| map_domain_error(e, InvalidElementError::new_err))
    }
}

/// Canonical 56-byte Decaf448 private key scalar strictly in `[1, l - 1]`.
///
/// Automatically zeroized in memory when dropped or explicitly via `SecretKey.zeroize()`.
#[pyclass(module = "decaf448", eq)]
#[derive(Clone)]
pub struct SecretKey(Option<core_decaf::SecretKey>);

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

#[pymethods]
impl SecretKey {
    #[classattr]
    const LEN: usize = core_decaf::SecretKey::LEN;

    #[classattr]
    const WIDE_LEN: usize = core_decaf::SecretKey::WIDE_LEN;

    #[new]
    fn new(data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_impl(data)
    }

    /// Validates that `data` is a canonical non-zero 56-byte secret key in `[1, l - 1]`.
    #[classmethod]
    fn validate(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<()> {
        core_decaf::SecretKey::validate_slice(data)
            .map_err(|e| map_domain_error(e, InvalidSecretKeyError::new_err))
    }

    /// Validates and constructs a `SecretKey` from 56 canonical little-endian bytes.
    #[classmethod]
    fn from_bytes(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_impl(data)
    }

    /// Reduces 112 uniform bytes modulo `l` (RFC 9496 §5.4) into a `SecretKey`.
    #[classmethod]
    fn from_bytes_wide(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        core_decaf::SecretKey::from_slice_wide(data)
            .map(|sk| Self(Some(sk)))
            .map_err(|e| map_domain_error(e, InvalidSecretKeyError::new_err))
    }

    /// Parses a `SecretKey` from a 112-character hexadecimal string.
    #[classmethod]
    fn from_hex(_cls: &Bound<'_, PyType>, hex_str: &str) -> PyResult<Self> {
        core_decaf::SecretKey::from_str(hex_str)
            .map(|sk| Self(Some(sk)))
            .map_err(|e| InvalidSecretKeyError::new_err(e.to_string()))
    }

    /// Converts a non-zero `Scalar` into a `SecretKey`.
    #[classmethod]
    fn from_scalar(_cls: &Bound<'_, PyType>, scalar: &Scalar) -> PyResult<Self> {
        core_decaf::SecretKey::from_scalar(&scalar.0)
            .map(|sk| Self(Some(sk)))
            .map_err(map_error)
    }

    /// Derives the canonical `PublicKey` (`P = sk * G`) in constant time.
    fn public_key(&self) -> PyResult<PublicKey> {
        Ok(PublicKey(self.inner()?.public_key()))
    }

    /// Bundles a copy of this secret key with its precomputed `PublicKey`.
    fn key_pair(&self) -> PyResult<KeyPair> {
        Ok(KeyPair(Some(self.inner()?.key_pair())))
    }

    /// Alias for `SecretKey.key_pair`.
    fn keypair(&self) -> PyResult<KeyPair> {
        self.key_pair()
    }

    /// Computes the additively tweaked secret key `(self + tweak) mod l`.
    fn tweak_add(&self, tweak: &Bound<'_, PyAny>) -> PyResult<Self> {
        let sk = self.inner()?;
        let tw = extract_tweak(tweak)?;
        sk.tweak_add(&tw).map(|out| Self(Some(out))).map_err(map_error)
    }

    /// Converts this secret key into a `Scalar`.
    fn to_scalar(&self) -> PyResult<Scalar> {
        Ok(Scalar(self.inner()?.to_scalar()))
    }

    /// Returns the canonical 56-byte little-endian encoding of this secret key.
    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, self.inner()?.as_bytes()))
    }

    /// Returns the 112-character lowercase hexadecimal encoding of this secret key.
    fn to_hex(&self) -> PyResult<String> {
        Ok(format!("{:x}", self.inner()?))
    }

    /// Explicitly wipes this secret key's bytes in memory.
    ///
    /// Subsequent operations on the zeroized `SecretKey` raise `InvalidSecretKeyError`.
    fn zeroize(&mut self) {
        if self.0.is_some() {
            let placeholder = core_decaf::SecretKey::from_scalar(&core_decaf::Scalar::ONE)
                .expect("Scalar::ONE is a valid SecretKey");
            self.0 = Some(placeholder);
            self.0 = None;
        }
    }

    /// Returns an independent copy of this secret key.
    fn clone(&self) -> PyResult<Self> {
        Ok(Self(Some(self.inner()?.clone())))
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _exc_type: &Bound<'_, PyAny>,
        _exc_val: &Bound<'_, PyAny>,
        _exc_tb: &Bound<'_, PyAny>,
    ) {
        self.zeroize();
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        self.to_bytes(py)
    }

    fn __len__(&self) -> usize {
        core_decaf::SecretKey::LEN
    }

    fn __repr__(&self) -> &'static str {
        if self.0.is_some() {
            "SecretKey([REDACTED])"
        } else {
            "SecretKey([ZEROIZED])"
        }
    }
}

impl SecretKey {
    fn inner(&self) -> PyResult<&core_decaf::SecretKey> {
        self.0
            .as_ref()
            .ok_or_else(|| InvalidSecretKeyError::new_err("secret key has been zeroized"))
    }

    fn from_bytes_impl(data: &[u8]) -> PyResult<Self> {
        core_decaf::SecretKey::from_slice(data)
            .map(|sk| Self(Some(sk)))
            .map_err(|e| map_domain_error(e, InvalidSecretKeyError::new_err))
    }
}

/// Canonical 56-byte RFC 9496 Decaf448 public key (`P = sk * G != I`).
#[pyclass(module = "decaf448", frozen, eq, ord, hash)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(core_decaf::PublicKey);

#[pymethods]
impl PublicKey {
    #[classattr]
    const LEN: usize = core_decaf::PublicKey::LEN;

    #[new]
    fn new(data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_impl(data)
    }

    /// Validates that `data` is a canonical non-identity 56-byte RFC 9496 Decaf448 public key.
    #[classmethod]
    fn validate(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<()> {
        core_decaf::PublicKey::validate_slice(data)
            .map_err(|e| map_domain_error(e, InvalidPublicKeyError::new_err))
    }

    /// Validates and constructs a `PublicKey` from 56 canonical RFC 9496 bytes.
    #[classmethod]
    fn from_bytes(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_impl(data)
    }

    /// Parses a `PublicKey` from a 112-character hexadecimal string.
    #[classmethod]
    fn from_hex(_cls: &Bound<'_, PyType>, hex_str: &str) -> PyResult<Self> {
        core_decaf::PublicKey::from_str(hex_str)
            .map(Self)
            .map_err(|e| InvalidPublicKeyError::new_err(e.to_string()))
    }

    /// Derives the canonical `PublicKey` from a `SecretKey`.
    #[classmethod]
    fn from_secret_key(_cls: &Bound<'_, PyType>, sk: &SecretKey) -> PyResult<Self> {
        sk.public_key()
    }

    /// Converts a non-identity `Element` into a `PublicKey`.
    #[classmethod]
    fn from_element(_cls: &Bound<'_, PyType>, elem: &Element) -> PyResult<Self> {
        core_decaf::PublicKey::from_element(elem.0)
            .map(Self)
            .map_err(map_error)
    }

    /// Alias for `PublicKey.from_element`.
    #[classmethod]
    fn try_from_element(cls: &Bound<'_, PyType>, elem: &Element) -> PyResult<Self> {
        Self::from_element(cls, elem)
    }

    /// Returns this public key as a Decaf448 group `Element`.
    fn to_element(&self) -> Element {
        Element(self.0.to_element())
    }

    /// Computes the additively tweaked public key `self + tweak * G`.
    fn tweak_add(&self, tweak: &Bound<'_, PyAny>) -> PyResult<Self> {
        let tw = extract_tweak(tweak)?;
        self.0.tweak_add(&tw).map(Self).map_err(map_error)
    }

    /// Returns the canonical 56-byte RFC 9496 encoding of this public key.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.as_bytes())
    }

    /// Returns the canonical 112-character lowercase hexadecimal encoding.
    fn to_hex(&self) -> String {
        self.0.to_string()
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.to_bytes(py)
    }

    fn __len__(&self) -> usize {
        core_decaf::PublicKey::LEN
    }

    fn __str__(&self) -> String {
        self.0.to_string()
    }

    fn __repr__(&self) -> String {
        format!("PublicKey.from_hex(\"{}\")", self.0)
    }
}

impl PublicKey {
    fn from_bytes_impl(data: &[u8]) -> PyResult<Self> {
        core_decaf::PublicKey::from_slice(data)
            .map(Self)
            .map_err(|e| map_domain_error(e, InvalidPublicKeyError::new_err))
    }
}

/// Canonical 56-byte additive tweak scalar in `[0, l - 1]`.
///
/// Automatically zeroized in memory when dropped or explicitly via `Tweak.zeroize()`.
#[pyclass(module = "decaf448", eq)]
#[derive(Clone, PartialEq, Eq)]
pub struct Tweak(core_decaf::Tweak);

#[pymethods]
impl Tweak {
    #[classattr]
    const LEN: usize = core_decaf::Tweak::LEN;

    #[classattr]
    const WIDE_LEN: usize = core_decaf::Tweak::WIDE_LEN;

    #[new]
    fn new(data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_impl(data)
    }

    /// Returns the identity tweak `0 mod l`.
    #[classmethod]
    fn zero(_cls: &Bound<'_, PyType>) -> Self {
        Self(core_decaf::Tweak::ZERO)
    }

    /// Validates that `data` is a canonical 56-byte tweak scalar in `[0, l - 1]`.
    #[classmethod]
    fn validate(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<()> {
        core_decaf::Tweak::validate_slice(data)
            .map_err(|e| map_domain_error(e, InvalidTweakError::new_err))
    }

    /// Validates and constructs a `Tweak` from 56 canonical little-endian bytes.
    #[classmethod]
    fn from_bytes(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_impl(data)
    }

    /// Reduces 112 uniform bytes modulo `l` (RFC 9496 §5.4) into a canonical `Tweak`.
    #[classmethod]
    fn from_bytes_wide(_cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        core_decaf::Tweak::from_slice_wide(data)
            .map(Self)
            .map_err(|e| map_domain_error(e, InvalidTweakError::new_err))
    }

    /// Alias for `Tweak.from_bytes_wide`.
    #[classmethod]
    fn from_wide_bytes(cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Self> {
        Self::from_bytes_wide(cls, data)
    }

    /// Parses a `Tweak` from a 112-character hexadecimal string.
    #[classmethod]
    fn from_hex(_cls: &Bound<'_, PyType>, hex_str: &str) -> PyResult<Self> {
        core_decaf::Tweak::from_str(hex_str)
            .map(Self)
            .map_err(|e| InvalidTweakError::new_err(e.to_string()))
    }

    /// Constructs a `Tweak` from a `Scalar`.
    #[classmethod]
    fn from_scalar(_cls: &Bound<'_, PyType>, scalar: &Scalar) -> Self {
        Self(core_decaf::Tweak::from_scalar(&scalar.0))
    }

    /// Converts this tweak into a `Scalar`.
    fn to_scalar(&self) -> Scalar {
        Scalar(self.0.to_scalar())
    }

    /// Returns `True` if this tweak equals `0` in constant time.
    fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    /// Returns the canonical 56-byte little-endian encoding of this tweak.
    fn to_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.as_bytes())
    }

    /// Returns the 112-character lowercase hexadecimal encoding of this tweak.
    fn to_hex(&self) -> String {
        format!("{:x}", self.0)
    }

    /// Explicitly overwrites this tweak with zeros in memory.
    fn zeroize(&mut self) {
        self.0.zeroize();
    }

    /// Returns an independent copy of this tweak.
    fn clone(&self) -> Self {
        <Self as Clone>::clone(self)
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _exc_type: &Bound<'_, PyAny>,
        _exc_val: &Bound<'_, PyAny>,
        _exc_tb: &Bound<'_, PyAny>,
    ) {
        self.zeroize();
    }

    fn __bytes__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        self.to_bytes(py)
    }

    fn __bool__(&self) -> bool {
        !self.0.is_zero()
    }

    fn __len__(&self) -> usize {
        core_decaf::Tweak::LEN
    }

    fn __repr__(&self) -> &'static str {
        "Tweak([REDACTED])"
    }
}

impl Tweak {
    fn from_bytes_impl(data: &[u8]) -> PyResult<Self> {
        core_decaf::Tweak::from_slice(data)
            .map(Self)
            .map_err(|e| map_domain_error(e, InvalidTweakError::new_err))
    }
}

/// Validated Decaf448 key pair bundling a `SecretKey` and its derived `PublicKey`.
///
/// Automatically zeroized in memory when dropped or explicitly via `KeyPair.zeroize()`.
#[pyclass(module = "decaf448", eq)]
#[derive(Clone)]
pub struct KeyPair(Option<core_decaf::KeyPair>);

impl PartialEq for KeyPair {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

#[pymethods]
impl KeyPair {
    /// Constructs a `KeyPair` from a `SecretKey` or 56 canonical secret key bytes.
    #[classmethod]
    fn from_secret_key(_cls: &Bound<'_, PyType>, sk: &Bound<'_, PyAny>) -> PyResult<Self> {
        let secret = extract_secret_key(sk)?;
        Ok(Self(Some(core_decaf::KeyPair::from_secret_key(secret))))
    }

    /// Validates 56 secret key bytes and derives the paired `PublicKey`.
    #[classmethod]
    fn from_bytes(_cls: &Bound<'_, PyType>, data: Cow<'_, [u8]>) -> PyResult<Self> {
        core_decaf::KeyPair::from_slice(&data)
            .map(|kp| Self(Some(kp)))
            .map_err(|e| map_domain_error(e, InvalidSecretKeyError::new_err))
    }

    /// Alias for `KeyPair.from_bytes`.
    #[classmethod]
    fn from_slice(cls: &Bound<'_, PyType>, data: Cow<'_, [u8]>) -> PyResult<Self> {
        Self::from_bytes(cls, data)
    }

    /// Reduces 112 uniform bytes modulo `l` (RFC 9496 §5.4) into a `KeyPair`.
    #[classmethod]
    fn from_bytes_wide(_cls: &Bound<'_, PyType>, data: Cow<'_, [u8]>) -> PyResult<Self> {
        core_decaf::KeyPair::from_slice_wide(&data)
            .map(|kp| Self(Some(kp)))
            .map_err(|e| map_domain_error(e, InvalidSecretKeyError::new_err))
    }

    /// Alias for `KeyPair.from_bytes_wide`.
    #[classmethod]
    fn from_wide_bytes(cls: &Bound<'_, PyType>, data: Cow<'_, [u8]>) -> PyResult<Self> {
        Self::from_bytes_wide(cls, data)
    }

    /// Parses a 112-character hex secret key and derives the paired `PublicKey`.
    #[classmethod]
    fn from_hex(_cls: &Bound<'_, PyType>, hex_str: &str) -> PyResult<Self> {
        core_decaf::KeyPair::from_str(hex_str)
            .map(|kp| Self(Some(kp)))
            .map_err(|e| InvalidSecretKeyError::new_err(e.to_string()))
    }

    /// Returns a copy of this key pair's `SecretKey`.
    fn secret_key(&self) -> PyResult<SecretKey> {
        Ok(SecretKey(Some(self.inner()?.secret_key().clone())))
    }

    /// Returns this key pair's derived `PublicKey`.
    fn public_key(&self) -> PyResult<PublicKey> {
        Ok(PublicKey(*self.inner()?.public_key()))
    }

    /// Returns a new additively tweaked `KeyPair`: `(sk + tweak mod l, pk + tweak * G)`.
    fn tweak_add(&self, tweak: &Bound<'_, PyAny>) -> PyResult<Self> {
        let kp = self.inner()?;
        let tw = extract_tweak(tweak)?;
        kp.tweak_add(&tw)
            .map(|out| Self(Some(out)))
            .map_err(map_error)
    }

    /// Returns an independent copy of this key pair.
    fn clone(&self) -> PyResult<Self> {
        Ok(Self(Some(self.inner()?.clone())))
    }

    /// Explicitly wipes this key pair's secret material in memory.
    fn zeroize(&mut self) {
        if self.0.is_some() {
            let placeholder_sk = core_decaf::SecretKey::from_scalar(&core_decaf::Scalar::ONE)
                .expect("Scalar::ONE is a valid SecretKey");
            let placeholder = core_decaf::KeyPair::from_secret_key(placeholder_sk);
            self.0 = Some(placeholder);
            self.0 = None;
        }
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __exit__(
        &mut self,
        _exc_type: &Bound<'_, PyAny>,
        _exc_val: &Bound<'_, PyAny>,
        _exc_tb: &Bound<'_, PyAny>,
    ) {
        self.zeroize();
    }

    fn __repr__(&self) -> &'static str {
        if self.0.is_some() {
            "KeyPair([REDACTED])"
        } else {
            "KeyPair([ZEROIZED])"
        }
    }
}

impl KeyPair {
    fn inner(&self) -> PyResult<&core_decaf::KeyPair> {
        self.0
            .as_ref()
            .ok_or_else(|| InvalidSecretKeyError::new_err("key pair has been zeroized"))
    }
}

/// Compares two byte sequences in constant time when their lengths match.
#[pyfunction]
fn ct_eq(a: Cow<'_, [u8]>, b: Cow<'_, [u8]>) -> bool {
    core_decaf::ct_eq(&a, &b)
}

/// Checks whether all bytes in `data` are zero in constant time.
#[pyfunction]
fn ct_is_zero(data: Cow<'_, [u8]>) -> bool {
    core_decaf::ct_is_zero(&data)
}

/// Branchlessly orders two `PublicKey` objects in ascending lexicographical byte order.
#[pyfunction]
fn order_public_keys(a: &PublicKey, b: &PublicKey) -> (PublicKey, PublicKey) {
    let (lo, hi) = core_decaf::order_public_keys(&a.0, &b.0);
    (PublicKey(lo), PublicKey(hi))
}

/// Returns a new list of `PublicKey` objects sorted in ascending lexicographical byte order.
#[pyfunction]
fn sort_public_keys(pubkeys: &Bound<'_, PyAny>) -> PyResult<Vec<PublicKey>> {
    let mut raw: Vec<core_decaf::PublicKey> = Vec::new();
    for item in pubkeys.try_iter()? {
        let obj = item?;
        if let Ok(pk) = obj.extract::<PyRef<'_, PublicKey>>() {
            raw.push(pk.0);
        } else {
            return Err(PyTypeError::new_err(
                "sort_public_keys elements must be decaf448.PublicKey instances",
            ));
        }
    }
    core_decaf::sort_public_keys(&mut raw);
    Ok(raw.into_iter().map(PublicKey).collect())
}

#[pymodule]
fn _decaf448(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();

    m.add("SCALAR_LEN", core_decaf::SCALAR_LEN)?;
    m.add("WIDE_SCALAR_LEN", core_decaf::WIDE_SCALAR_LEN)?;
    m.add("ELEMENT_LEN", core_decaf::ELEMENT_LEN)?;
    m.add("SECRET_KEY_LEN", core_decaf::SECRET_KEY_LEN)?;
    m.add("PUBLIC_KEY_LEN", core_decaf::PUBLIC_KEY_LEN)?;
    m.add("TWEAK_LEN", core_decaf::TWEAK_LEN)?;

    m.add("Decaf448Error", py.get_type::<Decaf448Error>())?;
    m.add("InvalidScalarError", py.get_type::<InvalidScalarError>())?;
    m.add("InvalidElementError", py.get_type::<InvalidElementError>())?;
    m.add(
        "InvalidSecretKeyError",
        py.get_type::<InvalidSecretKeyError>(),
    )?;
    m.add(
        "InvalidPublicKeyError",
        py.get_type::<InvalidPublicKeyError>(),
    )?;
    m.add("InvalidTweakError", py.get_type::<InvalidTweakError>())?;

    m.add_class::<Scalar>()?;
    m.add_class::<Element>()?;
    m.add_class::<SecretKey>()?;
    m.add_class::<PublicKey>()?;
    m.add_class::<Tweak>()?;
    m.add_class::<KeyPair>()?;

    m.add_function(wrap_pyfunction!(ct_eq, m)?)?;
    m.add_function(wrap_pyfunction!(ct_is_zero, m)?)?;
    m.add_function(wrap_pyfunction!(order_public_keys, m)?)?;
    m.add_function(wrap_pyfunction!(sort_public_keys, m)?)?;

    Ok(())
}
