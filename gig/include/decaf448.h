/*
 * Decaf448 (RFC 9496) prime-order elliptic curve group C API.
 *
 * Freestanding C99/C11 header requiring only <stddef.h> and <stdint.h>.
 * Exported by the memory-safe Gig implementation (`gig/src/c_api.gig`) with no
 * libc dependency and zero dynamic memory allocation.
 *
 * Canonical Encodings (RFC 9496 Section 5):
 * - Field prime: p = 2^448 - 2^224 - 1.
 * - Group order: l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885.
 * - Scalars and tweaks: 56-byte little-endian unsigned integers strictly in
 *   [0, l - 1]. Non-canonical values (>= l) are rejected.
 * - Wide scalars: 112-byte little-endian unsigned integers reduced modulo l
 *   (RFC 9496 Section 5.4 width for uniform scalar derivation).
 * - Group elements: 56-byte canonical Decaf448 encodings per RFC 9496
 *   Section 5.3 (little-endian field element s in [0, p - 1], even/non-negative
 *   with LSB == 0, passing the Section 5.3.1 decoding check). Non-canonical
 *   (>= p), negative (LSB == 1), and non-square inputs are rejected. The
 *   all-zero 56-byte encoding represents the identity element.
 * - Secret keys: 56-byte canonical scalars strictly in [1, l - 1] (zero and
 *   values >= l are rejected).
 * - Public keys: 56-byte canonical Decaf448 encodings of non-identity group
 *   elements P = x * G (invalid encodings and the identity element are
 *   rejected).
 *
 * General API Guarantees:
 * - Return values: All int-returning functions return DECAF448_OK (0) on
 *   success, or a negative decaf448_status_t error code on failure.
 * - Null safety: Passing NULL for any pointer argument to any int-returning
 *   function fails with DECAF448_ERR_NULL_PTR.
 * - In-place aliasing: All functions stage results internally before writing
 *   to output structs, so aliasing an output pointer with any input pointer
 *   (e.g., out == a, out == b, out == point, out_sk == sk, out_pk == pk) is
 *   always safe and produces identical results to non-aliased buffers.
 * - Constant-time execution: All scalar arithmetic, group equality, scalar
 *   multiplication, key derivation, and key tweaking operations run in
 *   constant time with respect to secret scalar, key, and tweak values (no
 *   secret-dependent branches or secret-indexed table lookups). Internal
 *   secret temporaries are securely wiped before returning on both success
 *   and error paths.
 */

#ifndef DECAF448_H
#define DECAF448_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Canonical encoded byte lengths. */
#define DECAF448_SCALAR_LEN      56u
#define DECAF448_WIDE_SCALAR_LEN 112u
#define DECAF448_ELEMENT_LEN     56u
#define DECAF448_PUBKEY_LEN      56u

/* Status and error codes returned by Decaf448 C API functions. */
typedef enum {
    DECAF448_OK                  =  0, /* Operation succeeded (or elements equal). */
    DECAF448_ERR_NULL_PTR        = -1, /* A required pointer argument was NULL. */
    DECAF448_ERR_INVALID_SCALAR  = -2, /* Scalar is not canonical (>= l). */
    DECAF448_ERR_INVALID_ELEMENT = -3, /* Element is not a valid RFC 9496 encoding. */
    DECAF448_ERR_INVALID_KEY     = -4, /* Secret/public key is invalid, zero, or identity. */
    DECAF448_ERR_INVALID_TWEAK   = -5, /* Tweak is not a canonical scalar (>= l). */
    DECAF448_ERR_NOT_EQUAL       = -6  /* Valid elements are not equal. */
} decaf448_status_t;

/* Typed fixed-length byte wrappers preventing accidental type confusion. */
typedef struct { uint8_t bytes[56];  } decaf448_scalar_t;
typedef struct { uint8_t bytes[112]; } decaf448_wide_scalar_t;
typedef struct { uint8_t bytes[56];  } decaf448_element_t;
typedef struct { uint8_t bytes[56];  } decaf448_seckey_t;
typedef struct { uint8_t bytes[56];  } decaf448_pubkey_t;
typedef struct { uint8_t bytes[56];  } decaf448_tweak_t;

/* ========================================================================= */
/* Scalar arithmetic mod l                                                   */
/* ========================================================================= */

/*
 * Validate that s is a canonical little-endian scalar in [0, l - 1].
 * Constant-time with respect to s.
 *
 * Returns DECAF448_OK if canonical, DECAF448_ERR_NULL_PTR if s is NULL,
 * or DECAF448_ERR_INVALID_SCALAR if s >= l.
 */
int decaf448_scalar_validate(const decaf448_scalar_t *s);

/*
 * Reduce a 112-byte little-endian unsigned integer modulo l into a canonical
 * 56-byte scalar (RFC 9496 Section 5.4 wide reduction).
 * Constant-time with respect to wide; safe if out aliases wide.
 *
 * Returns DECAF448_OK on success, or DECAF448_ERR_NULL_PTR if out or wide
 * is NULL.
 */
int decaf448_scalar_reduce_wide(
    decaf448_scalar_t *out,
    const decaf448_wide_scalar_t *wide
);

/*
 * Compute out = (a + b) mod l for canonical scalars a and b.
 * Constant-time with respect to a and b; safe for in-place aliasing
 * (out == a and/or out == b).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_SCALAR if a or b is >= l.
 */
int decaf448_scalar_add(
    decaf448_scalar_t *out,
    const decaf448_scalar_t *a,
    const decaf448_scalar_t *b
);

/*
 * Compute out = (a - b) mod l for canonical scalars a and b.
 * Constant-time with respect to a and b; safe for in-place aliasing
 * (out == a and/or out == b).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_SCALAR if a or b is >= l.
 */
int decaf448_scalar_sub(
    decaf448_scalar_t *out,
    const decaf448_scalar_t *a,
    const decaf448_scalar_t *b
);

/*
 * Compute out = (a * b) mod l for canonical scalars a and b.
 * Constant-time with respect to a and b; safe for in-place aliasing
 * (out == a and/or out == b).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_SCALAR if a or b is >= l.
 */
int decaf448_scalar_mul(
    decaf448_scalar_t *out,
    const decaf448_scalar_t *a,
    const decaf448_scalar_t *b
);

/*
 * Compute out = (-a) mod l for a canonical scalar a.
 * Constant-time with respect to a; safe for in-place aliasing (out == a).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_SCALAR if a >= l.
 */
int decaf448_scalar_neg(
    decaf448_scalar_t *out,
    const decaf448_scalar_t *a
);

/* ========================================================================= */
/* Decaf448 prime-order group operations (canonical 56-byte encodings)       */
/* ========================================================================= */

/*
 * Write the canonical 56-byte encoding of the group identity element (all
 * zero bytes) to out.
 *
 * Returns DECAF448_OK on success, or DECAF448_ERR_NULL_PTR if out is NULL.
 */
int decaf448_element_identity(decaf448_element_t *out);

/*
 * Write the canonical 56-byte encoding of the RFC 9496 Section 5 Decaf448
 * generator G to out.
 *
 * Returns DECAF448_OK on success, or DECAF448_ERR_NULL_PTR if out is NULL.
 */
int decaf448_element_generator(decaf448_element_t *out);

/*
 * Validate that elem is a canonical RFC 9496 Section 5.3.1 Decaf448 group
 * element encoding (including the identity element).
 *
 * Returns DECAF448_OK if valid, DECAF448_ERR_NULL_PTR if elem is NULL, or
 * DECAF448_ERR_INVALID_ELEMENT if decoding fails (non-canonical >= p,
 * negative LSB == 1, or non-square).
 */
int decaf448_element_validate(const decaf448_element_t *elem);

/*
 * Validate and compare two canonical Decaf448 group elements a and b in
 * constant time (RFC 9496 Section 5.3.3).
 *
 * Returns DECAF448_OK if both are valid and equal, DECAF448_ERR_NOT_EQUAL if
 * both are valid and unequal, DECAF448_ERR_NULL_PTR if a or b is NULL, or
 * DECAF448_ERR_INVALID_ELEMENT if either input is not a valid encoding.
 */
int decaf448_element_equal(
    const decaf448_element_t *a,
    const decaf448_element_t *b
);

/*
 * Compute out = a + b in the Decaf448 group and write its canonical encoding.
 * Safe for in-place aliasing (out == a and/or out == b).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_ELEMENT if a or b is invalid.
 */
int decaf448_element_add(
    decaf448_element_t *out,
    const decaf448_element_t *a,
    const decaf448_element_t *b
);

/*
 * Compute out = a - b in the Decaf448 group and write its canonical encoding.
 * Safe for in-place aliasing (out == a and/or out == b).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_ELEMENT if a or b is invalid.
 */
int decaf448_element_sub(
    decaf448_element_t *out,
    const decaf448_element_t *a,
    const decaf448_element_t *b
);

/*
 * Compute out = -a in the Decaf448 group and write its canonical encoding.
 * Safe for in-place aliasing (out == a).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_ELEMENT if a is invalid.
 */
int decaf448_element_neg(
    decaf448_element_t *out,
    const decaf448_element_t *a
);

/*
 * Compute out = scalar * point in the Decaf448 group and write its canonical
 * encoding. Constant-time with respect to scalar; safe for in-place aliasing
 * (out == point).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, DECAF448_ERR_INVALID_ELEMENT if point is invalid, or
 * DECAF448_ERR_INVALID_SCALAR if scalar >= l.
 */
int decaf448_element_scalarmul(
    decaf448_element_t *out,
    const decaf448_element_t *point,
    const decaf448_scalar_t *scalar
);

/*
 * Compute out = scalar * G (scalar multiplication of the RFC 9496 generator)
 * and write its canonical encoding. Constant-time with respect to scalar.
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_SCALAR if scalar >= l.
 */
int decaf448_element_scalarmul_base(
    decaf448_element_t *out,
    const decaf448_scalar_t *scalar
);

/* ========================================================================= */
/* Private / public keys & additive tweaking                                 */
/* ========================================================================= */

/*
 * Validate that sk is a canonical non-zero secret key scalar in [1, l - 1].
 * Constant-time with respect to sk.
 *
 * Returns DECAF448_OK if valid, DECAF448_ERR_NULL_PTR if sk is NULL, or
 * DECAF448_ERR_INVALID_KEY if sk is zero or >= l.
 */
int decaf448_seckey_validate(const decaf448_seckey_t *sk);

/*
 * Validate that pk is a canonical, non-identity Decaf448 public key.
 *
 * Returns DECAF448_OK if valid, DECAF448_ERR_NULL_PTR if pk is NULL, or
 * DECAF448_ERR_INVALID_KEY if pk is not a valid RFC 9496 encoding or equals
 * the identity element.
 */
int decaf448_pubkey_validate(const decaf448_pubkey_t *pk);

/*
 * Derive the canonical public key out_pk = sk * G from secret key sk.
 * Constant-time with respect to sk.
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, or DECAF448_ERR_INVALID_KEY if sk is zero or >= l.
 */
int decaf448_pubkey_from_seckey(
    decaf448_pubkey_t *out_pk,
    const decaf448_seckey_t *sk
);

/*
 * Compute the additively tweaked secret key out_sk = (sk + tweak) mod l.
 * Constant-time with respect to sk and tweak; safe for in-place aliasing
 * (out_sk == sk).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, DECAF448_ERR_INVALID_KEY if sk is invalid (0 or >= l) or if the
 * tweaked result cancels to 0, or DECAF448_ERR_INVALID_TWEAK if tweak >= l.
 */
int decaf448_seckey_tweak_add(
    decaf448_seckey_t *out_sk,
    const decaf448_seckey_t *sk,
    const decaf448_tweak_t *tweak
);

/*
 * Compute the additively tweaked public key out_pk = pk + tweak * G,
 * preserving homomorphism with decaf448_seckey_tweak_add:
 * pubkey(sk + tweak) == pubkey(sk) + tweak * G.
 * Constant-time with respect to tweak; safe for in-place aliasing
 * (out_pk == pk).
 *
 * Returns DECAF448_OK on success, DECAF448_ERR_NULL_PTR if any pointer is
 * NULL, DECAF448_ERR_INVALID_KEY if pk is invalid/identity or if the tweaked
 * result cancels to the identity element, or DECAF448_ERR_INVALID_TWEAK if
 * tweak >= l.
 */
int decaf448_pubkey_tweak_add(
    decaf448_pubkey_t *out_pk,
    const decaf448_pubkey_t *pk,
    const decaf448_tweak_t *tweak
);

/* ========================================================================= */
/* Constant-time memory wiping                                               */
/* ========================================================================= */

/*
 * Overwrite len bytes starting at ptr with zeros in a manner resistant to
 * compiler dead-store elimination. Safe to call with ptr == NULL or len == 0
 * (both are no-ops).
 */
void decaf448_zeroize(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* DECAF448_H */
