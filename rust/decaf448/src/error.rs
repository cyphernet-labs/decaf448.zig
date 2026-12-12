use core::fmt;

/// Result alias for `decaf448` operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by `decaf448` scalar, group element, key, tweak, and parsing operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    /// Scalar encoding is not canonical (`>= l`).
    InvalidScalar,
    /// Group element is not a valid canonical RFC 9496 Section 5.3.1 encoding.
    InvalidElement,
    /// Secret key is zero, non-canonical (`>= l`), or cancelled to zero under tweaking.
    InvalidSecretKey,
    /// Public key is not a valid encoding, is the identity element, or cancelled to identity under tweaking.
    InvalidPublicKey,
    /// Additive tweak encoding is not a canonical scalar (`>= l`).
    InvalidTweak,
    /// Input byte slice had an unexpected length.
    InvalidLength {
        /// Expected byte length.
        expected: usize,
        /// Actual provided byte length.
        actual: usize,
    },
    /// Hexadecimal string had invalid length or non-hexadecimal characters.
    InvalidHex,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScalar => f.write_str("non-canonical Decaf448 scalar encoding (>= l)"),
            Self::InvalidElement => {
                f.write_str("invalid canonical RFC 9496 Decaf448 element encoding")
            }
            Self::InvalidSecretKey => {
                f.write_str("invalid Decaf448 secret key (zero, >= l, or tweak cancellation)")
            }
            Self::InvalidPublicKey => f.write_str(
                "invalid Decaf448 public key (invalid encoding, identity, or tweak cancellation)",
            ),
            Self::InvalidTweak => f.write_str("non-canonical Decaf448 tweak scalar (>= l)"),
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid byte length: expected {expected} bytes, got {actual}"
                )
            }
            Self::InvalidHex => f.write_str("invalid hexadecimal string"),
        }
    }
}

impl core::error::Error for Error {}
