# `decaf448` for Python

Python bindings for the RFC 9496 **Decaf448** prime-order elliptic curve group, scalar arithmetic, key derivation, and homomorphic additive key tweaking.

Built with [PyO3](https://pyo3.rs) and [Maturin](https://www.maturin.rs) on top of the constant-time `decaf448` Rust crate and freestanding Zig `libdecaf448` core, shipping full PEP 561 `.pyi` type annotations.

## Quick Example

```python
import os
from decaf448 import SecretKey, Tweak

# Derive a secret key and canonical 56-byte public key from 112 uniform bytes (RFC 9496 §5.4)
sk = SecretKey.from_bytes_wide(os.urandom(112))
pk = sk.public_key()

# Homomorphic additive key tweaking: pubkey(sk + t) == pubkey(sk) + t * G
tweak = Tweak.from_bytes_wide(os.urandom(112))
child_sk = sk.tweak_add(tweak)
child_pk = pk.tweak_add(tweak)
assert child_sk.public_key() == child_pk

# Explicitly wipe secrets in memory when done
tweak.zeroize()
child_sk.zeroize()
sk.zeroize()
```

## Building & Testing

Requires Python `3.9+`, Rust `1.85+`, Zig `0.17.1`, and `uv` / `maturin`:

```sh
cd python
uv run --with maturin maturin develop --uv
uv run python -m unittest discover -s tests -v
```
