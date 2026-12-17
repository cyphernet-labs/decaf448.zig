"""RFC 9496 Decaf448 prime-order elliptic curve group, scalar arithmetic, key derivation, and additive tweaking."""

from ._decaf448 import (
    ELEMENT_LEN,
    PUBLIC_KEY_LEN,
    SCALAR_LEN,
    SECRET_KEY_LEN,
    TWEAK_LEN,
    WIDE_SCALAR_LEN,
    Decaf448Error,
    Element,
    InvalidElementError,
    InvalidPublicKeyError,
    InvalidScalarError,
    InvalidSecretKeyError,
    InvalidTweakError,
    KeyPair,
    PublicKey,
    Scalar,
    SecretKey,
    Tweak,
    ct_eq,
    ct_is_zero,
    order_public_keys,
    sort_public_keys,
)

Keypair = KeyPair

__version__ = "0.2.0"


def zeroize(buf: bytearray | memoryview) -> None:
    """Overwrite a mutable byte buffer (``bytearray`` or writable ``memoryview``) with zeros in place."""
    if isinstance(buf, bytearray):
        if len(buf) > 0:
            mv = memoryview(buf)
            mv[:] = b"\x00" * len(mv)
        return
    if isinstance(buf, memoryview):
        if buf.readonly:
            raise TypeError("zeroize requires a writable buffer")
        raw = buf.cast("B")
        if len(raw) > 0:
            raw[:] = b"\x00" * len(raw)
        return
    raise TypeError(f"zeroize expected bytearray or writable memoryview, got {type(buf).__name__}")


__all__ = [
    "ELEMENT_LEN",
    "PUBLIC_KEY_LEN",
    "SCALAR_LEN",
    "SECRET_KEY_LEN",
    "TWEAK_LEN",
    "WIDE_SCALAR_LEN",
    "Decaf448Error",
    "Element",
    "InvalidElementError",
    "InvalidPublicKeyError",
    "InvalidScalarError",
    "InvalidSecretKeyError",
    "InvalidTweakError",
    "KeyPair",
    "Keypair",
    "PublicKey",
    "Scalar",
    "SecretKey",
    "Tweak",
    "__version__",
    "ct_eq",
    "ct_is_zero",
    "order_public_keys",
    "sort_public_keys",
    "zeroize",
]
