//! Low-level `no_std` FFI bindings to the freestanding `libdecaf448` C ABI
//! (`include/decaf448.h` / `src/c_api.zig`) implementing the RFC 9496
//! **Decaf448** prime-order elliptic curve group.
//!
//! For a safe, idiomatic Rust API with operator traits and automatic secret
//! zeroization on drop, use the high-level `decaf448` crate instead.

#![no_std]
#![allow(non_camel_case_types)]
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::{c_int, c_void};

/// Canonical encoded scalar byte length (`56`).
pub const DECAF448_SCALAR_LEN: usize = 56;

/// Wide unreduced scalar byte length for RFC 9496 §5.4 uniform reduction (`112`).
pub const DECAF448_WIDE_SCALAR_LEN: usize = 112;

/// Canonical encoded RFC 9496 Decaf448 group element byte length (`56`).
pub const DECAF448_ELEMENT_LEN: usize = 56;

/// Canonical encoded Decaf448 public key byte length (`56`).
pub const DECAF448_PUBKEY_LEN: usize = 56;

/// Status and error code type returned by `libdecaf448` C API functions.
pub type decaf448_status_t = c_int;

/// Operation succeeded (or valid elements are equal).
pub const DECAF448_OK: decaf448_status_t = 0;

/// A required pointer argument was `NULL`.
pub const DECAF448_ERR_NULL_PTR: decaf448_status_t = -1;

/// Scalar is not canonical (`>= l`).
pub const DECAF448_ERR_INVALID_SCALAR: decaf448_status_t = -2;

/// Element is not a valid RFC 9496 Section 5.3.1 Decaf448 encoding.
pub const DECAF448_ERR_INVALID_ELEMENT: decaf448_status_t = -3;

/// Secret/public key is invalid, zero, or equals the identity element.
pub const DECAF448_ERR_INVALID_KEY: decaf448_status_t = -4;

/// Tweak is not a canonical scalar (`>= l`).
pub const DECAF448_ERR_INVALID_TWEAK: decaf448_status_t = -5;

/// Valid elements are not equal.
pub const DECAF448_ERR_NOT_EQUAL: decaf448_status_t = -6;

/// Canonical 56-byte little-endian scalar in `[0, l - 1]`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct decaf448_scalar_t {
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

impl Default for decaf448_scalar_t {
    #[inline]
    fn default() -> Self {
        Self {
            bytes: [0u8; DECAF448_SCALAR_LEN],
        }
    }
}

/// Unreduced 112-byte little-endian wide scalar (RFC 9496 §5.4 width).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct decaf448_wide_scalar_t {
    pub bytes: [u8; DECAF448_WIDE_SCALAR_LEN],
}

impl Default for decaf448_wide_scalar_t {
    #[inline]
    fn default() -> Self {
        Self {
            bytes: [0u8; DECAF448_WIDE_SCALAR_LEN],
        }
    }
}

/// Canonical 56-byte RFC 9496 Decaf448 group element encoding.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct decaf448_element_t {
    pub bytes: [u8; DECAF448_ELEMENT_LEN],
}

impl Default for decaf448_element_t {
    #[inline]
    fn default() -> Self {
        Self {
            bytes: [0u8; DECAF448_ELEMENT_LEN],
        }
    }
}

/// Canonical 56-byte non-zero secret key scalar in `[1, l - 1]`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct decaf448_seckey_t {
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

impl Default for decaf448_seckey_t {
    #[inline]
    fn default() -> Self {
        Self {
            bytes: [0u8; DECAF448_SCALAR_LEN],
        }
    }
}

/// Canonical 56-byte non-identity Decaf448 public key encoding.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct decaf448_pubkey_t {
    pub bytes: [u8; DECAF448_PUBKEY_LEN],
}

impl Default for decaf448_pubkey_t {
    #[inline]
    fn default() -> Self {
        Self {
            bytes: [0u8; DECAF448_PUBKEY_LEN],
        }
    }
}

/// Canonical 56-byte additive tweak scalar in `[0, l - 1]`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct decaf448_tweak_t {
    pub bytes: [u8; DECAF448_SCALAR_LEN],
}

impl Default for decaf448_tweak_t {
    #[inline]
    fn default() -> Self {
        Self {
            bytes: [0u8; DECAF448_SCALAR_LEN],
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<decaf448_scalar_t>() == 56);
    assert!(core::mem::align_of::<decaf448_scalar_t>() == 1);
    assert!(core::mem::size_of::<decaf448_wide_scalar_t>() == 112);
    assert!(core::mem::align_of::<decaf448_wide_scalar_t>() == 1);
    assert!(core::mem::size_of::<decaf448_element_t>() == 56);
    assert!(core::mem::align_of::<decaf448_element_t>() == 1);
    assert!(core::mem::size_of::<decaf448_seckey_t>() == 56);
    assert!(core::mem::align_of::<decaf448_seckey_t>() == 1);
    assert!(core::mem::size_of::<decaf448_pubkey_t>() == 56);
    assert!(core::mem::align_of::<decaf448_pubkey_t>() == 1);
    assert!(core::mem::size_of::<decaf448_tweak_t>() == 56);
    assert!(core::mem::align_of::<decaf448_tweak_t>() == 1);
};

unsafe extern "C" {
    pub fn decaf448_scalar_validate(s: *const decaf448_scalar_t) -> c_int;

    pub fn decaf448_scalar_reduce_wide(
        out: *mut decaf448_scalar_t,
        wide: *const decaf448_wide_scalar_t,
    ) -> c_int;

    pub fn decaf448_scalar_add(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    pub fn decaf448_scalar_sub(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    pub fn decaf448_scalar_mul(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
        b: *const decaf448_scalar_t,
    ) -> c_int;

    pub fn decaf448_scalar_neg(
        out: *mut decaf448_scalar_t,
        a: *const decaf448_scalar_t,
    ) -> c_int;

    pub fn decaf448_element_identity(out: *mut decaf448_element_t) -> c_int;

    pub fn decaf448_element_generator(out: *mut decaf448_element_t) -> c_int;

    pub fn decaf448_element_validate(elem: *const decaf448_element_t) -> c_int;

    pub fn decaf448_element_equal(
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    pub fn decaf448_element_add(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    pub fn decaf448_element_sub(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
        b: *const decaf448_element_t,
    ) -> c_int;

    pub fn decaf448_element_neg(
        out: *mut decaf448_element_t,
        a: *const decaf448_element_t,
    ) -> c_int;

    pub fn decaf448_element_scalarmul(
        out: *mut decaf448_element_t,
        point: *const decaf448_element_t,
        scalar: *const decaf448_scalar_t,
    ) -> c_int;

    pub fn decaf448_element_scalarmul_base(
        out: *mut decaf448_element_t,
        scalar: *const decaf448_scalar_t,
    ) -> c_int;

    pub fn decaf448_seckey_validate(sk: *const decaf448_seckey_t) -> c_int;

    pub fn decaf448_pubkey_validate(pk: *const decaf448_pubkey_t) -> c_int;

    pub fn decaf448_pubkey_from_seckey(
        out_pk: *mut decaf448_pubkey_t,
        sk: *const decaf448_seckey_t,
    ) -> c_int;

    pub fn decaf448_seckey_tweak_add(
        out_sk: *mut decaf448_seckey_t,
        sk: *const decaf448_seckey_t,
        tweak: *const decaf448_tweak_t,
    ) -> c_int;

    pub fn decaf448_pubkey_tweak_add(
        out_pk: *mut decaf448_pubkey_t,
        pk: *const decaf448_pubkey_t,
        tweak: *const decaf448_tweak_t,
    ) -> c_int;

    pub fn decaf448_zeroize(ptr: *mut c_void, len: usize);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    #[test]
    fn ffi_null_pointer_guards() {
        let s = decaf448_scalar_t::default();
        let mut s_out = decaf448_scalar_t::default();
        let w = decaf448_wide_scalar_t::default();
        let e = decaf448_element_t::default();
        let mut e_out = decaf448_element_t::default();
        let sk = decaf448_seckey_t {
            bytes: {
                let mut b = [0u8; 56];
                b[0] = 1;
                b
            },
        };
        let mut sk_out = decaf448_seckey_t::default();
        let pk = decaf448_pubkey_t::default();
        let mut pk_out = decaf448_pubkey_t::default();
        let tw = decaf448_tweak_t::default();

        unsafe {
            assert_eq!(decaf448_scalar_validate(ptr::null()), DECAF448_ERR_NULL_PTR);
            assert_eq!(
                decaf448_scalar_reduce_wide(ptr::null_mut(), &w),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_scalar_reduce_wide(&mut s_out, ptr::null()),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_scalar_add(ptr::null_mut(), &s, &s),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_scalar_sub(ptr::null_mut(), &s, &s),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_scalar_mul(ptr::null_mut(), &s, &s),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_scalar_neg(ptr::null_mut(), &s),
                DECAF448_ERR_NULL_PTR
            );

            assert_eq!(
                decaf448_element_identity(ptr::null_mut()),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_element_generator(ptr::null_mut()),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_element_validate(ptr::null()),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_element_equal(ptr::null(), &e),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_element_add(ptr::null_mut(), &e, &e),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_element_sub(ptr::null_mut(), &e, &e),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_element_neg(ptr::null_mut(), &e),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_element_scalarmul(ptr::null_mut(), &e, &s),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_element_scalarmul_base(ptr::null_mut(), &s),
                DECAF448_ERR_NULL_PTR
            );

            assert_eq!(decaf448_seckey_validate(ptr::null()), DECAF448_ERR_NULL_PTR);
            assert_eq!(decaf448_pubkey_validate(ptr::null()), DECAF448_ERR_NULL_PTR);
            assert_eq!(
                decaf448_pubkey_from_seckey(ptr::null_mut(), &sk),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_pubkey_from_seckey(&mut pk_out, ptr::null()),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_seckey_tweak_add(ptr::null_mut(), &sk, &tw),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_seckey_tweak_add(&mut sk_out, ptr::null(), &tw),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_pubkey_tweak_add(ptr::null_mut(), &pk, &tw),
                DECAF448_ERR_NULL_PTR
            );
            assert_eq!(
                decaf448_pubkey_tweak_add(&mut pk_out, ptr::null(), &tw),
                DECAF448_ERR_NULL_PTR
            );
            let _ = &mut e_out;

            decaf448_zeroize(ptr::null_mut(), 0);
            decaf448_zeroize(ptr::null_mut(), 56);
        }
    }

    #[test]
    fn ffi_generator_key_and_zeroize_roundtrip() {
        let mut id = decaf448_element_t::default();
        let mut generator = decaf448_element_t::default();
        unsafe {
            assert_eq!(decaf448_element_identity(&mut id), DECAF448_OK);
            assert_eq!(decaf448_element_generator(&mut generator), DECAF448_OK);
            assert_eq!(id.bytes, [0u8; 56]);
            assert_eq!(&generator.bytes[..28], &[0x66u8; 28]);
            assert_eq!(&generator.bytes[28..], &[0x33u8; 28]);
            assert_eq!(decaf448_element_equal(&generator, &generator), DECAF448_OK);
            assert_eq!(
                decaf448_element_equal(&id, &generator),
                DECAF448_ERR_NOT_EQUAL
            );

            let mut sk = decaf448_seckey_t::default();
            sk.bytes[0] = 1;
            let mut pk = decaf448_pubkey_t::default();
            assert_eq!(decaf448_pubkey_from_seckey(&mut pk, &sk), DECAF448_OK);
            assert_eq!(pk.bytes, generator.bytes);

            decaf448_zeroize((&raw mut sk).cast::<c_void>(), core::mem::size_of_val(&sk));
            assert_eq!(sk.bytes, [0u8; 56]);
        }
    }
}
