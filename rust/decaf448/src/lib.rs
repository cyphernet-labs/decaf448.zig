//! High-level, `no_std`-compatible Rust bindings for the RFC 9496 **Decaf448**
//! prime-order elliptic curve group, scalar arithmetic, key derivation, and
//! homomorphic additive key tweaking.
//!
//! Backed by the auditable, freestanding, constant-time Zig implementation in
//! `libdecaf448` via [`decaf448_ffi`].
//!
//! # Security Properties
//!
//! - **Constant-time secret arithmetic**: Scalar operations, scalar multiplication,
//!   key derivation, and additive key tweaking run in constant time with zero
//!   secret-dependent branches or table lookups.
//! - **Automatic memory wiping**: [`Scalar`], [`SecretKey`], and [`Tweak`] wipe
//!   their internal buffers on [`Drop`] (and expose explicit `zeroize` methods),
//!   and [`SecretKey`] / [`Tweak`] redact their contents in [`core::fmt::Debug`].
//! - **Zero heap allocation & `#![no_std]`**: Works in bare-metal and embedded
//!   targets without `alloc` or `std`.
//!
//! # Example
//!
//! ```
//! use decaf448::{SecretKey, Tweak};
//!
//! let mut seed = [0u8; 112];
//! seed[0] = 42;
//! let sk = SecretKey::from_bytes_wide(&seed).unwrap();
//! let pk = sk.public_key();
//!
//! let tweak = Tweak::from_bytes_wide(&[7u8; 112]);
//! let child_sk = sk.tweak_add(&tweak).unwrap();
//! let child_pk = pk.tweak_add(&tweak).unwrap();
//! assert_eq!(child_sk.public_key(), child_pk);
//! ```

#![no_std]
#![deny(missing_docs, unsafe_op_in_unsafe_fn)]

#[cfg(feature = "std")]
extern crate std;

pub use decaf448_ffi as ffi;

mod ct;
mod element;
mod error;
pub mod hex;
mod keys;
mod scalar;

/// Canonical encoded Decaf448 scalar length in bytes (`56`).
pub const SCALAR_LEN: usize = Scalar::LEN;

/// Wide scalar input length in bytes (`112`).
pub const WIDE_SCALAR_LEN: usize = Scalar::WIDE_LEN;

/// Canonical encoded RFC 9496 Decaf448 group element length in bytes (`56`).
pub const ELEMENT_LEN: usize = Element::LEN;

pub use crate::ct::{StackSeckey, ct_eq, ct_is_zero, zeroize};
pub use crate::element::Element;
pub use crate::error::{Error, Result};
pub use crate::keys::{
    KeyPair, Keypair, PUBLIC_KEY_LEN, PublicKey, SECRET_KEY_LEN, SecretKey, TWEAK_LEN, Tweak,
    order_public_keys, sort_public_keys,
};
pub use crate::scalar::Scalar;

// Compile-time layout assertions guaranteeing `#[repr(transparent)]` ABI equivalence.
const _: () = {
    use core::mem::{align_of, size_of};
    assert!(size_of::<Scalar>() == size_of::<ffi::decaf448_scalar_t>());
    assert!(align_of::<Scalar>() == align_of::<ffi::decaf448_scalar_t>());
    assert!(size_of::<Element>() == size_of::<ffi::decaf448_element_t>());
    assert!(align_of::<Element>() == align_of::<ffi::decaf448_element_t>());
    assert!(size_of::<SecretKey>() == size_of::<ffi::decaf448_seckey_t>());
    assert!(align_of::<SecretKey>() == align_of::<ffi::decaf448_seckey_t>());
    assert!(size_of::<PublicKey>() == size_of::<ffi::decaf448_pubkey_t>());
    assert!(align_of::<PublicKey>() == align_of::<ffi::decaf448_pubkey_t>());
    assert!(size_of::<Tweak>() == size_of::<ffi::decaf448_tweak_t>());
    assert!(align_of::<Tweak>() == align_of::<ffi::decaf448_tweak_t>());
};
