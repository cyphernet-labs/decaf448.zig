//! Native Zig implementation of the RFC 9496 **Decaf448** prime-order elliptic
//! curve group, scalar field arithmetic, key derivation, and homomorphic
//! additive key tweaking.
//!
//! Design properties:
//! - Pure, hash-agnostic RFC 9496 mathematics (no libc, no heap allocator,
//!   freestanding embedded compatible).
//! - Unified 32-bit limb arithmetic (`u32 * u32 -> u64` only, zero `u128`),
//!   table-free constant-time scalar multiplication, and mandatory stack
//!   zeroization for secret intermediates.
//! - Pure Zig module entry point with zero C `export fn` symbols so downstream
//!   Zig packages can import `decaf448` without symbol collisions against
//!   `libdecaf448.a`.

const std = @import("std");
const keys = @import("keys.zig");

/// Canonical element of the scalar field Z_l (`[0, l - 1]`) modulo the
/// Decaf448 prime group order `l` (RFC 9496 §5 and §5.4).
pub const Scalar = @import("scalar.zig").Scalar;

/// Opaque RFC 9496 Decaf448 prime-order group element.
/// Internal Edwards448 coordinates are encapsulated per RFC 9496 §6.
pub const Element = @import("decaf448.zig").Element;

/// Error set returned by Decaf448 scalar, group element, key, and tweak operations.
pub const Error = keys.Error;

/// Canonical 56-byte little-endian private key encoding a scalar in `[1, l - 1]`.
pub const SecretKey = keys.SecretKey;

/// Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity element.
pub const PublicKey = keys.PublicKey;

/// Canonical 56-byte little-endian additive tweak encoding a scalar in `[0, l - 1]`.
pub const Tweak = keys.Tweak;

/// Validated Decaf448 key pair caching `public_key = derivePublicKey(secret_key)`.
pub const KeyPair = keys.KeyPair;

/// Naming alias matching `schnorr448`'s `Keypair`.
pub const Keypair = keys.Keypair;

/// Lexicographically ordered pair of Decaf448 public keys (`lo <= hi`).
pub const OrderedPublicKeys = keys.OrderedPublicKeys;

/// Validates that `sk` is a canonical non-zero secret key in `[1, l - 1]`.
pub const validateSecretKey = keys.validateSecretKey;

/// Validates that `pk` is a canonical non-identity Decaf448 public key.
pub const validatePublicKey = keys.validatePublicKey;

/// Derives the canonical 56-byte public key `P = x * G` from a secret key `sk`.
pub const derivePublicKey = keys.derivePublicKey;

/// Computes the additively tweaked secret key `(sk + tweak) mod l`.
pub const tweakAddSecret = keys.tweakAddSecret;

/// Computes the additively tweaked public key `P + tweak * G`.
pub const tweakAddPublic = keys.tweakAddPublic;

/// Passes a 32-bit value through a `*const volatile u32` load barrier.
pub const ctBarrierU32 = keys.ctBarrierU32;

/// Converts `cond` (`0` or `1`) into an opaque `0x0000_0000` or `0xFFFF_FFFF` 32-bit mask.
pub const ctMaskU32 = keys.ctMaskU32;

/// Converts `cond` (`0` or `1`) into an opaque `0x00` or `0xFF` byte mask.
pub const ctMaskU8 = keys.ctMaskU8;

/// Checks whether a 56-byte buffer is all zeros in constant time.
pub const ctIsZero56 = keys.ctIsZero56;

/// Constant-time 56-byte all-zero check returning `1` iff `a.* == [0; 56]`, `0` otherwise.
pub const ctIsZero56Bit = keys.ctIsZero56Bit;

/// Compares two 56-byte buffers in constant time without short-circuit branching.
pub const ctEql56 = keys.ctEql56;

/// Constant-time 56-byte equality returning `1` iff `a.* == b.*`, `0` otherwise.
pub const ctEql56Bit = keys.ctEql56Bit;

/// Constant-time unsigned lexicographical `<` check over 56-byte arrays (`1` iff `a.* < b.*`).
pub const ctLessThan56 = keys.ctLessThan56;

/// Constant-time 56-byte selection (`b.*` when `cond == 1`, `a.*` when `0`).
pub const ctSelect56 = keys.ctSelect56;

/// Constant-time in-place conditional swap of two 56-byte buffers when `swap == 1`.
pub const ctCondSwap56 = keys.ctCondSwap56;

/// Branchlessly orders two 56-byte public keys in ascending lexicographical order.
pub const orderPublicKeys = keys.orderPublicKeys;

/// Sorts a slice of public keys in-place in ascending lexicographical byte order in constant time.
pub const sortPublicKeys = keys.sortPublicKeys;

/// Securely wipes a word-aligned fixed-size byte buffer using native word-width volatile stores.
pub const wipeAligned = keys.wipeAligned;

/// Securely wipes all stack bytes of an opaque Decaf448 `Element`.
pub const zeroizeElement = keys.zeroizeElement;

/// Securely wipes all bytes in `buf` using volatile writes so the compiler
/// cannot optimize away cleanup of sensitive key material.
pub fn zeroize(buf: []u8) void {
    if (!@inComptime()) {
        std.crypto.secureZero(u8, buf);
    }
}

// ============================================================================
// Module Test Wiring & End-to-End Integration Tests
// ============================================================================

test {
    std.testing.refAllDecls(@This());
    std.testing.refAllDecls(@import("field.zig"));
    std.testing.refAllDecls(@import("scalar.zig"));
    std.testing.refAllDecls(@import("decaf448.zig"));
    std.testing.refAllDecls(@import("keys.zig"));
}

const testing = std.testing;

test "zeroize wipes secret buffers and handles empty slices" {
    var small: [1]u8 = .{0xAA};
    zeroize(&small);
    try testing.expectEqual(@as(u8, 0), small[0]);

    var sk_buf: SecretKey = @splat(0x5A);
    zeroize(&sk_buf);
    for (sk_buf) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }

    var wide_buf: [112]u8 = undefined;
    for (0..wide_buf.len) |i| {
        wide_buf[i] = @truncate(i * 13 + 7);
    }
    zeroize(&wide_buf);
    for (wide_buf) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }

    // Empty slice is a safe no-op.
    zeroize(sk_buf[0..0]);
}

test "end-to-end multi-step additive tweaking chain and group composition" {
    // Derive a secret key from 112-byte uniform material via Scalar.fromBytesWide.
    var wide_seed: [112]u8 = undefined;
    for (0..wide_seed.len) |i| {
        wide_seed[i] = @truncate(i * 43 + 19);
    }
    var x = Scalar.fromBytesWide(wide_seed);
    defer x.zeroize();
    try testing.expect(!x.isZero());

    var sk: SecretKey = x.toBytes();
    defer zeroize(&sk);
    try validateSecretKey(sk);

    // Construct two canonical tweaks via wide reduction.
    var wide_t1: [112]u8 = undefined;
    var wide_t2: [112]u8 = undefined;
    for (0..112) |i| {
        wide_t1[i] = @truncate(i * 29 + 101);
        wide_t2[i] = @truncate(i * 61 + 233);
    }
    var t1_scalar = Scalar.fromBytesWide(wide_t1);
    defer t1_scalar.zeroize();
    var t2_scalar = Scalar.fromBytesWide(wide_t2);
    defer t2_scalar.zeroize();

    const t1: Tweak = t1_scalar.toBytes();
    const t2: Tweak = t2_scalar.toBytes();

    // Multi-step secret tweaking: sk -> sk + t1 -> sk + t1 + t2.
    var sk1 = try tweakAddSecret(sk, t1);
    defer zeroize(&sk1);
    var sk2 = try tweakAddSecret(sk1, t2);
    defer zeroize(&sk2);

    // Multi-step public tweaking: pk -> pk + t1*G -> (pk + t1*G) + t2*G.
    const pk0 = try derivePublicKey(sk);
    try validatePublicKey(pk0);
    const pk1 = try tweakAddPublic(pk0, t1);
    const pk2 = try tweakAddPublic(pk1, t2);
    try validatePublicKey(pk2);

    // Commutativity of public tweaking: ((pk + t1*G) + t2*G) == ((pk + t2*G) + t1*G).
    const pk2_swapped = try tweakAddPublic(try tweakAddPublic(pk0, t2), t1);
    try testing.expectEqual(pk2, pk2_swapped);

    // Single combined tweak (t1 + t2) mod l must match two-step tweaking.
    const t_combined = t1_scalar.add(t2_scalar);
    const sk2_combined = try tweakAddSecret(sk, t_combined.toBytes());
    const pk2_combined = try tweakAddPublic(pk0, t_combined.toBytes());
    try testing.expectEqual(sk2, sk2_combined);
    try testing.expectEqual(pk2, pk2_combined);
    try testing.expectEqual(try derivePublicKey(sk2), pk2);

    // Cross-check directly with Scalar and Element primitives:
    // (x + t1 + t2) * G == ((x * G) + t1 * G) + t2 * G.
    const x_plus_t = x.add(t1_scalar).add(t2_scalar);
    const elem_direct = Element.scalarMulBase(x_plus_t);
    const elem_chain = (try Element.decode(pk0))
        .add(Element.scalarMulBase(t1_scalar))
        .add(Element.scalarMulBase(t2_scalar));
    try testing.expect(elem_direct.eql(elem_chain));
    try testing.expectEqual(pk2, elem_direct.encode());
    try testing.expectEqual(pk2, elem_chain.encode());

    // Scalar multiplication associativity with public key element:
    // t2 * (x * G) == (t2 * x) * G.
    const pk0_elem = try Element.decode(pk0);
    const prod_elem_a = pk0_elem.scalarMul(t2_scalar);
    const prod_elem_b = Element.scalarMulBase(t2_scalar.mul(x));
    try testing.expect(prod_elem_a.eql(prod_elem_b));

    // Generator and identity boundary consistency.
    try testing.expectEqual(Element.generator.encode(), try derivePublicKey(Scalar.one.toBytes()));
    try testing.expect(Element.identity.isIdentity());
    try testing.expectError(error.InvalidPublicKey, validatePublicKey(Element.identity.encode()));
}

test "end-to-end constant-time taint check with timing_safe classify/declassify" {
    const ts = std.crypto.timing_safe;

    var wide_seed: [112]u8 = undefined;
    var t1_bytes: Tweak = undefined;
    var t2_bytes: Tweak = undefined;
    for (0..112) |i| {
        wide_seed[i] = @truncate(i * 59 + 11);
    }
    for (0..55) |i| {
        t1_bytes[i] = @truncate(i * 19 + 3);
        t2_bytes[i] = @truncate(i * 89 + 47);
    }
    t1_bytes[55] = 0x1e;
    t2_bytes[55] = 0x2c;

    // Reference public result before classifying secrets.
    const ref_sk = Scalar.fromBytesWide(wide_seed).toBytes();
    const ref_sk2 = try tweakAddSecret(try tweakAddSecret(ref_sk, t1_bytes), t2_bytes);
    const ref_pk2 = try derivePublicKey(ref_sk2);

    // Classify secret seed and tweaks.
    ts.classify(&wide_seed);
    ts.classify(&t1_bytes);
    ts.classify(&t2_bytes);

    var secret_scalar = Scalar.fromBytesWide(wide_seed);
    defer secret_scalar.zeroize();
    var sk = secret_scalar.toBytes();
    defer zeroize(&sk);

    var sk1 = try tweakAddSecret(sk, t1_bytes);
    defer zeroize(&sk1);
    var sk2 = try tweakAddSecret(sk1, t2_bytes);
    defer zeroize(&sk2);

    var pk0 = try derivePublicKey(sk);
    var pk2_from_sk = try derivePublicKey(sk2);
    var pk2_from_pk = try tweakAddPublic(try tweakAddPublic(pk0, t1_bytes), t2_bytes);

    // Declassify outputs and inputs prior to assertions.
    ts.declassify(&sk2);
    ts.declassify(&pk0);
    ts.declassify(&pk2_from_sk);
    ts.declassify(&pk2_from_pk);
    ts.declassify(&wide_seed);
    ts.declassify(&t1_bytes);
    ts.declassify(&t2_bytes);

    try testing.expectEqual(ref_sk2, sk2);
    try testing.expectEqual(ref_pk2, pk2_from_sk);
    try testing.expectEqual(ref_pk2, pk2_from_pk);
}
