"""RFC 9496 Decaf448 prime-order elliptic curve group, scalar arithmetic, key derivation, and additive tweaking."""

from ._decaf448 import (
    Decaf448Error,
    Element,
    InvalidElementError,
    InvalidPublicKeyError,
    InvalidScalarError,
    InvalidSecretKeyError,
    InvalidTweakError,
    PublicKey,
    Scalar,
    SecretKey,
    Tweak,
)

__version__ = "0.1.0"

__all__ = [
    "Decaf448Error",
    "Element",
    "InvalidElementError",
    "InvalidPublicKeyError",
    "InvalidScalarError",
    "InvalidSecretKeyError",
    "InvalidTweakError",
    "PublicKey",
    "Scalar",
    "SecretKey",
    "Tweak",
    "__version__",
]
