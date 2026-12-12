# Decaf448 Rust Workspace (`decaf448-ffi` & `decaf448`)

Rust bindings and idiomatic `no_std`-compatible types for the auditable, freestanding Zig `libdecaf448` implementation ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)).

## Crates

| Crate | Purpose |
| --- | --- |
| `decaf448-ffi` | Low-level `#![no_std]` C ABI bindings matching `include/decaf448.h` (`build.rs` compiles `src/c_api.zig` via `zig build-lib`, or links a prebuilt `libdecaf448.a` via `DECAF448_LIB_DIR`). |
| `decaf448` | High-level `#![no_std]`-compatible Rust API (`Scalar`, `Element`, `SecretKey`, `PublicKey`, `Tweak`, `Error`), arithmetic operator traits, automatic secret zeroization on `Drop`, and redacted `Debug` formatting. |

## Usage

```rust
use decaf448::{Element, Scalar, SecretKey, Tweak};

let mut seed = [0u8; 112];
seed[0] = 7;

let sk = SecretKey::from_bytes_wide(&seed)?;
let pk = sk.public_key();

let tweak = Tweak::from_bytes_wide(&[0x42; 112]);
let child_sk = sk.tweak_add(&tweak)?;
let child_pk = pk.tweak_add(&tweak)?;
assert_eq!(child_sk.public_key(), child_pk);

// Group and scalar arithmetic
let s = Scalar::from(15u64);
let p = Element::GENERATOR * &s;
assert_eq!(p, Element::scalar_mul_base(&s));
# Ok::<(), decaf448::Error>(())
```

## Building & Testing

Requires Rust `1.85+` and Zig `0.17.1` (unless `DECAF448_LIB_DIR` points to a prebuilt `libdecaf448.a`):

```sh
cd rust
cargo test --workspace
cargo check -p decaf448 --no-default-features
```
