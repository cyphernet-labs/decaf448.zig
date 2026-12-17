//! Freestanding C ABI layer for the native Zig RFC 9496 Decaf448 library.
//!
//! Exports all 21 functions declared in `include/decaf448.h` for `libdecaf448.a`
//! with zero libc dependency, zero dynamic memory allocation, and zero `u128`.
//!
//! Safety & side-channel invariants:
//! - Every pointer parameter in every status-returning function is nullable and
//!   checked; passing `null` returns `DECAF448_ERR_NULL_PTR` without mutating
//!   any output buffer.
//! - All outputs are staged in local stack variables before writing `out.*`, so
//!   in-place pointer aliasing (`out == a`, `out == b`, `out == point`,
//!   `out_sk == sk`, `out_pk == pk`, `out` overlapping `wide`) is always safe
//!   and outputs remain untouched on error.
//! - Every secret stack temporary (`Scalar` and secret output staging buffers)
//!   is securely wiped via `defer` on both success and error paths.

const std = @import("std");
const root = @import("root.zig");
const Scalar = root.Scalar;
const Element = root.Element;

// ============================================================================
// Status Codes (matching `decaf448_status_t` in `include/decaf448.h`)
// ============================================================================

/// Operation succeeded (or valid elements are equal).
pub const DECAF448_OK: c_int = 0;

/// A required pointer argument was NULL.
pub const DECAF448_ERR_NULL_PTR: c_int = -1;

/// Scalar is not canonical (`>= l`).
pub const DECAF448_ERR_INVALID_SCALAR: c_int = -2;

/// Element is not a valid RFC 9496 Section 5.3.1 Decaf448 encoding.
pub const DECAF448_ERR_INVALID_ELEMENT: c_int = -3;

/// Secret/public key is invalid, zero, or the group identity element.
pub const DECAF448_ERR_INVALID_KEY: c_int = -4;

/// Tweak is not a canonical scalar (`>= l`).
pub const DECAF448_ERR_INVALID_TWEAK: c_int = -5;

/// Both group elements are valid canonical encodings, but not equal.
pub const DECAF448_ERR_NOT_EQUAL: c_int = -6;

// ============================================================================
// C ABI Wrapper Structs (matching `include/decaf448.h` verbatim)
// ============================================================================

/// Canonical 56-byte little-endian scalar in `[0, l - 1]` (`decaf448_scalar_t`).
pub const Decaf448Scalar = extern struct { bytes: [56]u8 };

/// Unreduced 112-byte little-endian wide scalar (`decaf448_wide_scalar_t`).
pub const Decaf448WideScalar = extern struct { bytes: [112]u8 };

/// Canonical 56-byte RFC 9496 Decaf448 group element (`decaf448_element_t`).
pub const Decaf448Element = extern struct { bytes: [56]u8 };

/// Canonical 56-byte non-zero secret key scalar in `[1, l - 1]` (`decaf448_seckey_t`).
pub const Decaf448Seckey = extern struct { bytes: [56]u8 };

/// Canonical 56-byte non-identity public key encoding (`decaf448_pubkey_t`).
pub const Decaf448Pubkey = extern struct { bytes: [56]u8 };

/// Canonical 56-byte additive tweak scalar in `[0, l - 1]` (`decaf448_tweak_t`).
pub const Decaf448Tweak = extern struct { bytes: [56]u8 };

comptime {
    if (@sizeOf(Decaf448Scalar) != 56 or @offsetOf(Decaf448Scalar, "bytes") != 0)
        @compileError("Decaf448Scalar ABI layout mismatch");
    if (@sizeOf(Decaf448WideScalar) != 112 or @offsetOf(Decaf448WideScalar, "bytes") != 0)
        @compileError("Decaf448WideScalar ABI layout mismatch");
    if (@sizeOf(Decaf448Element) != 56 or @offsetOf(Decaf448Element, "bytes") != 0)
        @compileError("Decaf448Element ABI layout mismatch");
    if (@sizeOf(Decaf448Seckey) != 56 or @offsetOf(Decaf448Seckey, "bytes") != 0)
        @compileError("Decaf448Seckey ABI layout mismatch");
    if (@sizeOf(Decaf448Pubkey) != 56 or @offsetOf(Decaf448Pubkey, "bytes") != 0)
        @compileError("Decaf448Pubkey ABI layout mismatch");
    if (@sizeOf(Decaf448Tweak) != 56 or @offsetOf(Decaf448Tweak, "bytes") != 0)
        @compileError("Decaf448Tweak ABI layout mismatch");
}

// Precomputed canonical encodings derived directly from `Element` at comptime
// so `decaf448_element_identity` and `decaf448_element_generator` avoid runtime
// field inversions while staying guaranteed identical to `Element.encode()`.
const IDENTITY_BYTES: [56]u8 = blk: {
    @setEvalBranchQuota(1_000_000);
    break :blk Element.identity.encode();
};

const GENERATOR_BYTES: [56]u8 = blk: {
    @setEvalBranchQuota(1_000_000);
    break :blk Element.generator.encode();
};

/// Maps a native Zig `root.Error` onto its `decaf448_status_t` C error code.
fn statusFromError(err: root.Error) c_int {
    return switch (err) {
        error.InvalidScalar => DECAF448_ERR_INVALID_SCALAR,
        error.InvalidElement => DECAF448_ERR_INVALID_ELEMENT,
        error.InvalidSecretKey, error.InvalidPublicKey => DECAF448_ERR_INVALID_KEY,
        error.InvalidTweak => DECAF448_ERR_INVALID_TWEAK,
    };
}

/// Wipes a word-aligned 56-byte staging buffer using native word-width volatile stores.
inline fn wipeStaged56(buf: *align(@alignOf(usize)) [56]u8) void {
    root.wipeAligned(56, buf);
}

// ============================================================================
// Scalar Arithmetic mod l
// ============================================================================

/// Validates that `s` is a canonical little-endian scalar in `[0, l - 1]`.
pub export fn decaf448_scalar_validate(s: ?*const Decaf448Scalar) callconv(.c) c_int {
    const s_ptr = s orelse return DECAF448_ERR_NULL_PTR;

    var scalar = Scalar.fromBytesCanonical(s_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer scalar.zeroize();

    return DECAF448_OK;
}

/// Reduces a 112-byte little-endian unsigned integer modulo `l` into `out`
/// (RFC 9496 Section 5.4 wide reduction). Safe when `out` aliases `wide`.
pub export fn decaf448_scalar_reduce_wide(
    out: ?*Decaf448Scalar,
    wide: ?*const Decaf448WideScalar,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const wide_ptr = wide orelse return DECAF448_ERR_NULL_PTR;

    var reduced = Scalar.fromBytesWide(wide_ptr.bytes);
    defer reduced.zeroize();

    var staged: [56]u8 align(@alignOf(usize)) = reduced.toBytes();
    defer wipeStaged56(&staged);

    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes `out = (a + b) mod l` for canonical scalars `a` and `b`.
/// Safe for in-place aliasing (`out == a` and/or `out == b`).
pub export fn decaf448_scalar_add(
    out: ?*Decaf448Scalar,
    a: ?*const Decaf448Scalar,
    b: ?*const Decaf448Scalar,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const a_ptr = a orelse return DECAF448_ERR_NULL_PTR;
    const b_ptr = b orelse return DECAF448_ERR_NULL_PTR;

    var sa = Scalar.fromBytesCanonical(a_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer sa.zeroize();
    var sb = Scalar.fromBytesCanonical(b_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer sb.zeroize();

    var res = sa.add(sb);
    defer res.zeroize();
    var staged: [56]u8 align(@alignOf(usize)) = res.toBytes();
    defer wipeStaged56(&staged);

    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes `out = (a - b) mod l` for canonical scalars `a` and `b`.
/// Safe for in-place aliasing (`out == a` and/or `out == b`).
pub export fn decaf448_scalar_sub(
    out: ?*Decaf448Scalar,
    a: ?*const Decaf448Scalar,
    b: ?*const Decaf448Scalar,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const a_ptr = a orelse return DECAF448_ERR_NULL_PTR;
    const b_ptr = b orelse return DECAF448_ERR_NULL_PTR;

    var sa = Scalar.fromBytesCanonical(a_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer sa.zeroize();
    var sb = Scalar.fromBytesCanonical(b_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer sb.zeroize();

    var res = sa.sub(sb);
    defer res.zeroize();
    var staged: [56]u8 align(@alignOf(usize)) = res.toBytes();
    defer wipeStaged56(&staged);

    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes `out = (a * b) mod l` for canonical scalars `a` and `b`.
/// Safe for in-place aliasing (`out == a` and/or `out == b`).
pub export fn decaf448_scalar_mul(
    out: ?*Decaf448Scalar,
    a: ?*const Decaf448Scalar,
    b: ?*const Decaf448Scalar,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const a_ptr = a orelse return DECAF448_ERR_NULL_PTR;
    const b_ptr = b orelse return DECAF448_ERR_NULL_PTR;

    var sa = Scalar.fromBytesCanonical(a_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer sa.zeroize();
    var sb = Scalar.fromBytesCanonical(b_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer sb.zeroize();

    var res = sa.mul(sb);
    defer res.zeroize();
    var staged: [56]u8 align(@alignOf(usize)) = res.toBytes();
    defer wipeStaged56(&staged);

    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes `out = (-a) mod l` for a canonical scalar `a`.
/// Safe for in-place aliasing (`out == a`).
pub export fn decaf448_scalar_neg(
    out: ?*Decaf448Scalar,
    a: ?*const Decaf448Scalar,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const a_ptr = a orelse return DECAF448_ERR_NULL_PTR;

    var sa = Scalar.fromBytesCanonical(a_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer sa.zeroize();

    var res = sa.neg();
    defer res.zeroize();
    var staged: [56]u8 align(@alignOf(usize)) = res.toBytes();
    defer wipeStaged56(&staged);

    out_ptr.bytes = staged;
    return DECAF448_OK;
}

// ============================================================================
// Decaf448 Prime-Order Group Operations (Canonical 56-Byte Encodings)
// ============================================================================

/// Writes the canonical 56-byte encoding of the group identity element to `out`.
pub export fn decaf448_element_identity(out: ?*Decaf448Element) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    out_ptr.bytes = IDENTITY_BYTES;
    return DECAF448_OK;
}

/// Writes the canonical 56-byte encoding of the RFC 9496 generator `G` to `out`.
pub export fn decaf448_element_generator(out: ?*Decaf448Element) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    out_ptr.bytes = GENERATOR_BYTES;
    return DECAF448_OK;
}

/// Validates that `elem` is a canonical RFC 9496 Section 5.3.1 encoding
/// (including the all-zero identity element).
pub export fn decaf448_element_validate(elem: ?*const Decaf448Element) callconv(.c) c_int {
    const elem_ptr = elem orelse return DECAF448_ERR_NULL_PTR;
    _ = Element.decode(elem_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;
    return DECAF448_OK;
}

/// Validates and compares two canonical Decaf448 group elements in constant time.
///
/// Decodes both `a` and `b` first (returning `DECAF448_ERR_INVALID_ELEMENT` if
/// either is invalid), then returns `DECAF448_OK` if equal or
/// `DECAF448_ERR_NOT_EQUAL` otherwise.
pub export fn decaf448_element_equal(
    a: ?*const Decaf448Element,
    b: ?*const Decaf448Element,
) callconv(.c) c_int {
    const a_ptr = a orelse return DECAF448_ERR_NULL_PTR;
    const b_ptr = b orelse return DECAF448_ERR_NULL_PTR;

    const ea = Element.decode(a_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;
    const eb = Element.decode(b_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;

    return if (ea.eql(eb)) DECAF448_OK else DECAF448_ERR_NOT_EQUAL;
}

/// Computes `out = a + b` in the Decaf448 group and writes its canonical encoding.
/// Safe for in-place aliasing (`out == a` and/or `out == b`).
pub export fn decaf448_element_add(
    out: ?*Decaf448Element,
    a: ?*const Decaf448Element,
    b: ?*const Decaf448Element,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const a_ptr = a orelse return DECAF448_ERR_NULL_PTR;
    const b_ptr = b orelse return DECAF448_ERR_NULL_PTR;

    const ea = Element.decode(a_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;
    const eb = Element.decode(b_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;

    const staged: [56]u8 = ea.add(eb).encode();
    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes `out = a - b` in the Decaf448 group and writes its canonical encoding.
/// Safe for in-place aliasing (`out == a` and/or `out == b`).
pub export fn decaf448_element_sub(
    out: ?*Decaf448Element,
    a: ?*const Decaf448Element,
    b: ?*const Decaf448Element,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const a_ptr = a orelse return DECAF448_ERR_NULL_PTR;
    const b_ptr = b orelse return DECAF448_ERR_NULL_PTR;

    const ea = Element.decode(a_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;
    const eb = Element.decode(b_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;

    const staged: [56]u8 = ea.sub(eb).encode();
    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes `out = -a` in the Decaf448 group and writes its canonical encoding.
/// Safe for in-place aliasing (`out == a`).
pub export fn decaf448_element_neg(
    out: ?*Decaf448Element,
    a: ?*const Decaf448Element,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const a_ptr = a orelse return DECAF448_ERR_NULL_PTR;

    const ea = Element.decode(a_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;

    const staged: [56]u8 = ea.neg().encode();
    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes `out = scalar * point` in constant time with respect to `scalar`.
/// Safe for in-place aliasing (`out == point`).
pub export fn decaf448_element_scalarmul(
    out: ?*Decaf448Element,
    point: ?*const Decaf448Element,
    scalar: ?*const Decaf448Scalar,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const point_ptr = point orelse return DECAF448_ERR_NULL_PTR;
    const scalar_ptr = scalar orelse return DECAF448_ERR_NULL_PTR;

    var ep = Element.decode(point_ptr.bytes) catch return DECAF448_ERR_INVALID_ELEMENT;
    defer ep.zeroize();
    var s = Scalar.fromBytesCanonical(scalar_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer s.zeroize();

    var prod = ep.scalarMul(s);
    defer prod.zeroize();
    var staged: [56]u8 align(@alignOf(usize)) = prod.encode();
    defer wipeStaged56(&staged);

    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes `out = scalar * G` in constant time with respect to `scalar`.
pub export fn decaf448_element_scalarmul_base(
    out: ?*Decaf448Element,
    scalar: ?*const Decaf448Scalar,
) callconv(.c) c_int {
    const out_ptr = out orelse return DECAF448_ERR_NULL_PTR;
    const scalar_ptr = scalar orelse return DECAF448_ERR_NULL_PTR;

    var s = Scalar.fromBytesCanonical(scalar_ptr.bytes) catch return DECAF448_ERR_INVALID_SCALAR;
    defer s.zeroize();

    var prod = Element.scalarMulBase(s);
    defer prod.zeroize();
    var staged: [56]u8 align(@alignOf(usize)) = prod.encode();
    defer wipeStaged56(&staged);

    out_ptr.bytes = staged;
    return DECAF448_OK;
}

// ============================================================================
// Private / Public Keys & Homomorphic Additive Tweaking
// ============================================================================

/// Validates that `sk` is a canonical non-zero secret key scalar in `[1, l - 1]`.
pub export fn decaf448_seckey_validate(sk: ?*const Decaf448Seckey) callconv(.c) c_int {
    const sk_ptr = sk orelse return DECAF448_ERR_NULL_PTR;
    root.validateSecretKey(sk_ptr.bytes) catch |err| return statusFromError(err);
    return DECAF448_OK;
}

/// Validates that `pk` is a canonical, non-identity Decaf448 public key.
pub export fn decaf448_pubkey_validate(pk: ?*const Decaf448Pubkey) callconv(.c) c_int {
    const pk_ptr = pk orelse return DECAF448_ERR_NULL_PTR;
    root.validatePublicKey(pk_ptr.bytes) catch |err| return statusFromError(err);
    return DECAF448_OK;
}

/// Derives the canonical public key `out_pk = sk * G` from secret key `sk`.
pub export fn decaf448_pubkey_from_seckey(
    out_pk: ?*Decaf448Pubkey,
    sk: ?*const Decaf448Seckey,
) callconv(.c) c_int {
    const out_ptr = out_pk orelse return DECAF448_ERR_NULL_PTR;
    const sk_ptr = sk orelse return DECAF448_ERR_NULL_PTR;

    const staged: [56]u8 = root.derivePublicKey(sk_ptr.bytes) catch |err| {
        return statusFromError(err);
    };
    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes the additively tweaked secret key `out_sk = (sk + tweak) mod l`.
/// Safe for in-place aliasing (`out_sk == sk`).
pub export fn decaf448_seckey_tweak_add(
    out_sk: ?*Decaf448Seckey,
    sk: ?*const Decaf448Seckey,
    tweak: ?*const Decaf448Tweak,
) callconv(.c) c_int {
    const out_ptr = out_sk orelse return DECAF448_ERR_NULL_PTR;
    const sk_ptr = sk orelse return DECAF448_ERR_NULL_PTR;
    const tweak_ptr = tweak orelse return DECAF448_ERR_NULL_PTR;

    var staged: [56]u8 align(@alignOf(usize)) = root.tweakAddSecret(sk_ptr.bytes, tweak_ptr.bytes) catch |err| {
        return statusFromError(err);
    };
    defer wipeStaged56(&staged);

    out_ptr.bytes = staged;
    return DECAF448_OK;
}

/// Computes the additively tweaked public key `out_pk = pk + tweak * G`.
/// Safe for in-place aliasing (`out_pk == pk`).
pub export fn decaf448_pubkey_tweak_add(
    out_pk: ?*Decaf448Pubkey,
    pk: ?*const Decaf448Pubkey,
    tweak: ?*const Decaf448Tweak,
) callconv(.c) c_int {
    const out_ptr = out_pk orelse return DECAF448_ERR_NULL_PTR;
    const pk_ptr = pk orelse return DECAF448_ERR_NULL_PTR;
    const tweak_ptr = tweak orelse return DECAF448_ERR_NULL_PTR;

    const staged: [56]u8 = root.tweakAddPublic(pk_ptr.bytes, tweak_ptr.bytes) catch |err| {
        return statusFromError(err);
    };
    out_ptr.bytes = staged;
    return DECAF448_OK;
}

// ============================================================================
// Constant-Time Memory Wiping
// ============================================================================

/// Overwrites `len` bytes starting at `ptr` with zeros via `secureZero`.
/// Safe no-op when `ptr == null` or `len == 0`.
pub export fn decaf448_zeroize(ptr: ?*anyopaque, len: usize) callconv(.c) void {
    const raw = ptr orelse return;
    if (len == 0) return;
    const bytes: [*]u8 = @ptrCast(raw);
    std.crypto.secureZero(u8, bytes[0..len]);
}

// ============================================================================
// C ABI Parity & Integration Tests
// ============================================================================
// NOTE: `@import("c_header")` is supplied exclusively to the `c_api_tests`
// module in `build.zig` and MUST only appear inside `test` blocks so that
// production builds (`libdecaf448.a` and `check-embedded`) remain pure Zig.

const testing = std.testing;

fn hex56(comptime hex: []const u8) [56]u8 {
    comptime {
        @setEvalBranchQuota(10_000);
        var out: [56]u8 = undefined;
        var out_idx: usize = 0;
        var hi_nibble: ?u4 = null;
        for (hex) |ch| {
            if (ch == ' ' or ch == '\n' or ch == '\r' or ch == '\t') continue;
            const nibble: u4 = switch (ch) {
                '0'...'9' => @intCast(ch - '0'),
                'a'...'f' => @intCast(ch - 'a' + 10),
                'A'...'F' => @intCast(ch - 'A' + 10),
                else => @compileError("invalid hex character"),
            };
            if (hi_nibble) |hi| {
                if (out_idx >= 56) @compileError("hex string exceeds 56 bytes");
                out[out_idx] = (@as(u8, hi) << 4) | @as(u8, nibble);
                out_idx += 1;
                hi_nibble = null;
            } else {
                hi_nibble = nibble;
            }
        }
        if (hi_nibble != null or out_idx != 56) {
            @compileError("hex string must decode to exactly 56 bytes");
        }
        return out;
    }
}

fn bytesFromU8(v: u8) [56]u8 {
    var out: [56]u8 = @splat(0);
    out[0] = v;
    return out;
}

fn deterministicScalarBytes(mul_step: usize, add_bias: usize, msb: u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..55) |i| {
        out[i] = @truncate(i * mul_step + add_bias);
    }
    out[55] = msb;
    return out;
}

// Boundary scalar constants (little-endian 56 bytes).
const scalar_zero: [56]u8 = @splat(0);
const scalar_l_minus_1 = hex56(
    "f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l = hex56(
    "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const scalar_l_plus_1 = hex56(
    "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
const all_ff: [56]u8 = @splat(0xFF);

// Goldilocks prime p = 2^448 - 2^224 - 1 (non-canonical field encoding).
const field_p = hex56(
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" ++
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);

// RFC 9496 Appendix B.1 reference vectors.
const vec_b1 = hex56(
    "66666666 66666666 66666666 66666666 66666666 66666666 66666666" ++
        "33333333 33333333 33333333 33333333 33333333 33333333 33333333",
);
const vec_b2 = hex56(
    "c898eb4f 87f97c56 4c6fd61f c7e49689 314a1f81 8ec85eeb 3bd5514a" ++
        "c816d387 78f69ef3 47a89fca 817e66de fdedce17 8c7cc709 b2116e75",
);
const vec_b15 = hex56(
    "841981c3 bfeec3f6 0cfeca75 d9d8dc17 f46cf010 6f2422b5 9aec580a" ++
        "58f34227 2e3a5e57 5a055ddb 051390c5 4c24c6ec b1e0aceb 075f6056",
);

// RFC 9496 Appendix B.2 invalid encodings covering all 3 rejection classes.
const vec_invalid_encodings = [_][56]u8{
    // Non-canonical field encodings (>= p).
    hex56(
        "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hex56(
        "86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    field_p,
    all_ff,
    // Negative field elements (LSB == 1).
    hex56(
        "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f" ++
            "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
    ),
    hex56(
        "455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6" ++
            "cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93",
    ),
    // Non-square x^2.
    hex56(
        "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f" ++
            "d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
    ),
    hex56(
        "8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4" ++
            "40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1",
    ),
};

test "C header parity: macros, status enum values, and struct layouts" {
    const c = @import("c_header");

    // Comptime checks verifying exact ABI parity between `include/decaf448.h` and `c_api.zig`.
    comptime {
        std.debug.assert(c.DECAF448_SCALAR_LEN == 56);
        std.debug.assert(c.DECAF448_WIDE_SCALAR_LEN == 112);
        std.debug.assert(c.DECAF448_ELEMENT_LEN == 56);
        std.debug.assert(c.DECAF448_PUBKEY_LEN == 56);

        std.debug.assert(@as(c_int, c.DECAF448_OK) == DECAF448_OK);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_NULL_PTR) == DECAF448_ERR_NULL_PTR);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_INVALID_SCALAR) == DECAF448_ERR_INVALID_SCALAR);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_INVALID_ELEMENT) == DECAF448_ERR_INVALID_ELEMENT);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_INVALID_KEY) == DECAF448_ERR_INVALID_KEY);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_INVALID_TWEAK) == DECAF448_ERR_INVALID_TWEAK);
        std.debug.assert(@as(c_int, c.DECAF448_ERR_NOT_EQUAL) == DECAF448_ERR_NOT_EQUAL);

        std.debug.assert(@sizeOf(c.decaf448_scalar_t) == @sizeOf(Decaf448Scalar));
        std.debug.assert(@offsetOf(c.decaf448_scalar_t, "bytes") == @offsetOf(Decaf448Scalar, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_wide_scalar_t) == @sizeOf(Decaf448WideScalar));
        std.debug.assert(@offsetOf(c.decaf448_wide_scalar_t, "bytes") == @offsetOf(Decaf448WideScalar, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_element_t) == @sizeOf(Decaf448Element));
        std.debug.assert(@offsetOf(c.decaf448_element_t, "bytes") == @offsetOf(Decaf448Element, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_seckey_t) == @sizeOf(Decaf448Seckey));
        std.debug.assert(@offsetOf(c.decaf448_seckey_t, "bytes") == @offsetOf(Decaf448Seckey, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_pubkey_t) == @sizeOf(Decaf448Pubkey));
        std.debug.assert(@offsetOf(c.decaf448_pubkey_t, "bytes") == @offsetOf(Decaf448Pubkey, "bytes"));
        std.debug.assert(@sizeOf(c.decaf448_tweak_t) == @sizeOf(Decaf448Tweak));
        std.debug.assert(@offsetOf(c.decaf448_tweak_t, "bytes") == @offsetOf(Decaf448Tweak, "bytes"));
    }

    // Runtime assertions mirroring all comptime parity checks.
    try testing.expectEqual(@as(usize, 56), c.DECAF448_SCALAR_LEN);
    try testing.expectEqual(@as(usize, 112), c.DECAF448_WIDE_SCALAR_LEN);
    try testing.expectEqual(@as(usize, 56), c.DECAF448_ELEMENT_LEN);
    try testing.expectEqual(@as(usize, 56), c.DECAF448_PUBKEY_LEN);

    try testing.expectEqual(DECAF448_OK, @as(c_int, c.DECAF448_OK));
    try testing.expectEqual(DECAF448_ERR_NULL_PTR, @as(c_int, c.DECAF448_ERR_NULL_PTR));
    try testing.expectEqual(DECAF448_ERR_INVALID_SCALAR, @as(c_int, c.DECAF448_ERR_INVALID_SCALAR));
    try testing.expectEqual(DECAF448_ERR_INVALID_ELEMENT, @as(c_int, c.DECAF448_ERR_INVALID_ELEMENT));
    try testing.expectEqual(DECAF448_ERR_INVALID_KEY, @as(c_int, c.DECAF448_ERR_INVALID_KEY));
    try testing.expectEqual(DECAF448_ERR_INVALID_TWEAK, @as(c_int, c.DECAF448_ERR_INVALID_TWEAK));
    try testing.expectEqual(DECAF448_ERR_NOT_EQUAL, @as(c_int, c.DECAF448_ERR_NOT_EQUAL));

    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_scalar_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_scalar_t, "bytes"));
    try testing.expectEqual(@as(usize, 112), @sizeOf(c.decaf448_wide_scalar_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_wide_scalar_t, "bytes"));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_element_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_element_t, "bytes"));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_seckey_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_seckey_t, "bytes"));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_pubkey_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_pubkey_t, "bytes"));
    try testing.expectEqual(@as(usize, 56), @sizeOf(c.decaf448_tweak_t));
    try testing.expectEqual(@as(usize, 0), @offsetOf(c.decaf448_tweak_t, "bytes"));
}

test "C API scalar workflow: validate, reduce_wide, add, sub, mul, neg" {
    const c = @import("c_header");

    const s_zero: c.decaf448_scalar_t = .{ .bytes = scalar_zero };
    const s_one: c.decaf448_scalar_t = .{ .bytes = bytesFromU8(1) };
    const s_two: c.decaf448_scalar_t = .{ .bytes = bytesFromU8(2) };
    const s_lm1: c.decaf448_scalar_t = .{ .bytes = scalar_l_minus_1 };
    const s_l: c.decaf448_scalar_t = .{ .bytes = scalar_l };
    const s_lp1: c.decaf448_scalar_t = .{ .bytes = scalar_l_plus_1 };
    const s_ff: c.decaf448_scalar_t = .{ .bytes = all_ff };

    // Validate canonical boundaries and reject non-canonical scalars.
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_validate(&s_zero));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_validate(&s_one));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_validate(&s_lm1));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_validate(&s_l));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_validate(&s_lp1));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_validate(&s_ff));

    // Wide reduction (112 bytes) cross-checked against Zig `Scalar.fromBytesWide`.
    var wide: c.decaf448_wide_scalar_t = undefined;
    for (0..112) |i| {
        wide.bytes[i] = @truncate(i * 73 + 29);
    }
    var reduced: c.decaf448_scalar_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_reduce_wide(&reduced, &wide));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_validate(&reduced));
    try testing.expectEqual(Scalar.fromBytesWide(wide.bytes).toBytes(), reduced.bytes);

    // Wide reduction of all-0xFF matches Zig `Scalar.fromBytesWide`.
    const wide_ff: c.decaf448_wide_scalar_t = .{ .bytes = @splat(0xFF) };
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_reduce_wide(&reduced, &wide_ff));
    try testing.expectEqual(Scalar.fromBytesWide(wide_ff.bytes).toBytes(), reduced.bytes);

    // Arithmetic wrap-around boundary checks.
    var out: c.decaf448_scalar_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_add(&out, &s_lm1, &s_one));
    try testing.expectEqual(scalar_zero, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_add(&out, &s_lm1, &s_two));
    try testing.expectEqual(s_one.bytes, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_sub(&out, &s_zero, &s_one));
    try testing.expectEqual(scalar_l_minus_1, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_mul(&out, &s_lm1, &s_lm1));
    try testing.expectEqual(s_one.bytes, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_neg(&out, &s_zero));
    try testing.expectEqual(scalar_zero, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_neg(&out, &s_one));
    try testing.expectEqual(scalar_l_minus_1, out.bytes);

    // Non-trivial operands cross-checked against Zig `Scalar`.
    const a_bytes = deterministicScalarBytes(37, 13, 0x2a);
    const b_bytes = deterministicScalarBytes(71, 97, 0x3b);
    const a_c: c.decaf448_scalar_t = .{ .bytes = a_bytes };
    const b_c: c.decaf448_scalar_t = .{ .bytes = b_bytes };
    const a_z = try Scalar.fromBytesCanonical(a_bytes);
    const b_z = try Scalar.fromBytesCanonical(b_bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_add(&out, &a_c, &b_c));
    try testing.expectEqual(a_z.add(b_z).toBytes(), out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_sub(&out, &a_c, &b_c));
    try testing.expectEqual(a_z.sub(b_z).toBytes(), out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_mul(&out, &a_c, &b_c));
    try testing.expectEqual(a_z.mul(b_z).toBytes(), out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_neg(&out, &a_c));
    try testing.expectEqual(a_z.neg().toBytes(), out.bytes);

    // Invalid inputs return DECAF448_ERR_INVALID_SCALAR and leave `out` untouched.
    const sentinel: [56]u8 = @splat(0xA5);
    out.bytes = sentinel;
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_add(&out, &s_l, &s_one));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_add(&out, &s_one, &s_ff));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_sub(&out, &s_l, &s_one));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_sub(&out, &s_one, &s_l));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_mul(&out, &s_l, &s_one));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_mul(&out, &s_one, &s_l));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_scalar_neg(&out, &s_l));
    try testing.expectEqual(sentinel, out.bytes);
}

test "C API element workflow: identity, generator, validate, equal, add, sub, neg, scalarmul" {
    const c = @import("c_header");

    var id: c.decaf448_element_t = undefined;
    var gen: c.decaf448_element_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_identity(&id));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_generator(&gen));
    try testing.expectEqual(@as([56]u8, @splat(0)), id.bytes);
    try testing.expectEqual(vec_b1, gen.bytes);

    // Validate accepts identity and valid encodings, rejects Appendix B.2 invalid encodings.
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_validate(&id));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_validate(&gen));
    const b2_elem: c.decaf448_element_t = .{ .bytes = vec_b2 };
    const b15_elem: c.decaf448_element_t = .{ .bytes = vec_b15 };
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_validate(&b2_elem));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_validate(&b15_elem));

    for (vec_invalid_encodings) |bad_bytes| {
        const bad_elem: c.decaf448_element_t = .{ .bytes = bad_bytes };
        try testing.expectEqual(c.DECAF448_ERR_INVALID_ELEMENT, c.decaf448_element_validate(&bad_elem));
    }

    // Group equality: OK, NOT_EQUAL, and INVALID_ELEMENT (even when pointers alias).
    const bad_elem: c.decaf448_element_t = .{ .bytes = vec_invalid_encodings[0] };
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_equal(&id, &id));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_equal(&gen, &gen));
    try testing.expectEqual(c.DECAF448_ERR_NOT_EQUAL, c.decaf448_element_equal(&id, &gen));
    try testing.expectEqual(c.DECAF448_ERR_NOT_EQUAL, c.decaf448_element_equal(&gen, &b2_elem));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_ELEMENT, c.decaf448_element_equal(&bad_elem, &gen));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_ELEMENT, c.decaf448_element_equal(&gen, &bad_elem));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_ELEMENT, c.decaf448_element_equal(&bad_elem, &bad_elem));

    // Group add, sub, neg.
    var out: c.decaf448_element_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_add(&out, &gen, &gen));
    try testing.expectEqual(vec_b2, out.bytes);
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_equal(&out, &b2_elem));

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_sub(&out, &b2_elem, &gen));
    try testing.expectEqual(vec_b1, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_sub(&out, &gen, &gen));
    try testing.expectEqual(id.bytes, out.bytes);

    var neg_g: c.decaf448_element_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_neg(&neg_g, &gen));
    try testing.expectEqual(Element.generator.neg().encode(), neg_g.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_add(&out, &gen, &neg_g));
    try testing.expectEqual(id.bytes, out.bytes);

    // Scalar multiplication: RFC 9496 B[0], B[1], B[2], B[15] and scalarmul(G, s) == scalarmul_base(s).
    const s0: c.decaf448_scalar_t = .{ .bytes = scalar_zero };
    const s2: c.decaf448_scalar_t = .{ .bytes = bytesFromU8(2) };
    const s7: c.decaf448_scalar_t = .{ .bytes = bytesFromU8(7) };
    const s15: c.decaf448_scalar_t = .{ .bytes = bytesFromU8(15) };
    const s_lm1: c.decaf448_scalar_t = .{ .bytes = scalar_l_minus_1 };
    const s_full: c.decaf448_scalar_t = .{ .bytes = deterministicScalarBytes(43, 19, 0x2f) };

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul_base(&out, &s0));
    try testing.expectEqual(id.bytes, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul_base(&out, &s2));
    try testing.expectEqual(vec_b2, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul_base(&out, &s15));
    try testing.expectEqual(vec_b15, out.bytes);

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul_base(&out, &s_lm1));
    try testing.expectEqual(neg_g.bytes, out.bytes);

    // Verify 7 * B[2] + G == B[15].
    var b14_elem: c.decaf448_element_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul(&b14_elem, &b2_elem, &s7));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_add(&out, &b14_elem, &gen));
    try testing.expectEqual(vec_b15, out.bytes);

    // Verify scalarmul(G, s_full) == scalarmul_base(s_full) == Zig Element.scalarMulBase.
    var mul_gen: c.decaf448_element_t = undefined;
    var mul_base: c.decaf448_element_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul(&mul_gen, &gen, &s_full));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul_base(&mul_base, &s_full));
    try testing.expectEqual(mul_base.bytes, mul_gen.bytes);
    try testing.expectEqual(
        Element.scalarMulBase(try Scalar.fromBytesCanonical(s_full.bytes)).encode(),
        mul_base.bytes,
    );

    // Error handling leaves `out` untouched.
    const sentinel: [56]u8 = @splat(0x5C);
    const bad_scalar: c.decaf448_scalar_t = .{ .bytes = scalar_l };
    out.bytes = sentinel;
    try testing.expectEqual(c.DECAF448_ERR_INVALID_ELEMENT, c.decaf448_element_add(&out, &bad_elem, &gen));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_ELEMENT, c.decaf448_element_sub(&out, &gen, &bad_elem));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_ELEMENT, c.decaf448_element_neg(&out, &bad_elem));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_ELEMENT, c.decaf448_element_scalarmul(&out, &bad_elem, &s2));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_element_scalarmul(&out, &gen, &bad_scalar));
    try testing.expectEqual(sentinel, out.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_SCALAR, c.decaf448_element_scalarmul_base(&out, &bad_scalar));
    try testing.expectEqual(sentinel, out.bytes);
}

test "C API key & additive tweaking workflow with homomorphism and cancellation" {
    const c = @import("c_header");

    const sk_zero: c.decaf448_seckey_t = .{ .bytes = scalar_zero };
    const sk_one: c.decaf448_seckey_t = .{ .bytes = bytesFromU8(1) };
    const sk_lm1: c.decaf448_seckey_t = .{ .bytes = scalar_l_minus_1 };
    const sk_l: c.decaf448_seckey_t = .{ .bytes = scalar_l };
    const sk_ff: c.decaf448_seckey_t = .{ .bytes = all_ff };
    const sk_valid: c.decaf448_seckey_t = .{ .bytes = deterministicScalarBytes(37, 13, 0x2a) };

    // Secret key validation: accepts [1, l - 1], rejects 0 and >= l.
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_validate(&sk_one));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_validate(&sk_lm1));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_validate(&sk_valid));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_seckey_validate(&sk_zero));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_seckey_validate(&sk_l));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_seckey_validate(&sk_ff));

    // Public key derivation & validation cross-checked with Zig API.
    var pk: c.decaf448_pubkey_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_from_seckey(&pk, &sk_one));
    try testing.expectEqual(vec_b1, pk.bytes);
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_validate(&pk));

    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_from_seckey(&pk, &sk_valid));
    try testing.expectEqual(try root.derivePublicKey(sk_valid.bytes), pk.bytes);
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_validate(&pk));

    // Public key validation rejects identity and RFC 9496 B.2 invalid encodings.
    const pk_identity: c.decaf448_pubkey_t = .{ .bytes = @splat(0) };
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_pubkey_validate(&pk_identity));
    for (vec_invalid_encodings) |bad_bytes| {
        const bad_pk: c.decaf448_pubkey_t = .{ .bytes = bad_bytes };
        try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_pubkey_validate(&bad_pk));
    }

    // Invalid secret key rejected by pubkey_from_seckey without modifying output.
    const sentinel: [56]u8 = @splat(0x7E);
    var pk_err: c.decaf448_pubkey_t = .{ .bytes = sentinel };
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_pubkey_from_seckey(&pk_err, &sk_zero));
    try testing.expectEqual(sentinel, pk_err.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_pubkey_from_seckey(&pk_err, &sk_l));
    try testing.expectEqual(sentinel, pk_err.bytes);

    // Homomorphic additive tweaking: pubkey(sk + t) == pubkey(sk) + t * G.
    const tweak_zero: c.decaf448_tweak_t = .{ .bytes = scalar_zero };
    const tweak_val: c.decaf448_tweak_t = .{ .bytes = deterministicScalarBytes(67, 103, 0x31) };
    var sk_tweaked: c.decaf448_seckey_t = undefined;
    var pk_tweaked: c.decaf448_pubkey_t = undefined;
    var pk_from_tweaked_sk: c.decaf448_pubkey_t = undefined;

    // Zero tweak is a valid canonical identity operation.
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_tweak_add(&sk_tweaked, &sk_valid, &tweak_zero));
    try testing.expectEqual(sk_valid.bytes, sk_tweaked.bytes);
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_tweak_add(&pk_tweaked, &pk, &tweak_zero));
    try testing.expectEqual(pk.bytes, pk_tweaked.bytes);

    // Non-trivial tweak matches Zig API and preserves homomorphism.
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_tweak_add(&sk_tweaked, &sk_valid, &tweak_val));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_tweak_add(&pk_tweaked, &pk, &tweak_val));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_from_seckey(&pk_from_tweaked_sk, &sk_tweaked));
    try testing.expectEqual(pk_from_tweaked_sk.bytes, pk_tweaked.bytes);
    try testing.expectEqual(try root.tweakAddSecret(sk_valid.bytes, tweak_val.bytes), sk_tweaked.bytes);
    try testing.expectEqual(try root.tweakAddPublic(pk.bytes, tweak_val.bytes), pk_tweaked.bytes);

    // Wrap-around modulo l: ((l - 1) + 2) mod l == 1 -> generator B[1].
    const tweak_two: c.decaf448_tweak_t = .{ .bytes = bytesFromU8(2) };
    var pk_lm1: c.decaf448_pubkey_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_from_seckey(&pk_lm1, &sk_lm1));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_tweak_add(&sk_tweaked, &sk_lm1, &tweak_two));
    try testing.expectEqual(sk_one.bytes, sk_tweaked.bytes);
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_tweak_add(&pk_tweaked, &pk_lm1, &tweak_two));
    try testing.expectEqual(vec_b1, pk_tweaked.bytes);

    // Tweak cancellation (tweak == l - sk) returns DECAF448_ERR_INVALID_KEY and preserves output.
    const x_scalar = try Scalar.fromBytesCanonical(sk_valid.bytes);
    const cancel_tweak: c.decaf448_tweak_t = .{ .bytes = x_scalar.neg().toBytes() };
    var sk_err: c.decaf448_seckey_t = .{ .bytes = sentinel };
    pk_err.bytes = sentinel;
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_seckey_tweak_add(&sk_err, &sk_valid, &cancel_tweak));
    try testing.expectEqual(sentinel, sk_err.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_pubkey_tweak_add(&pk_err, &pk, &cancel_tweak));
    try testing.expectEqual(sentinel, pk_err.bytes);

    // Invalid tweak (>= l) returns DECAF448_ERR_INVALID_TWEAK and preserves output.
    const bad_tweak_l: c.decaf448_tweak_t = .{ .bytes = scalar_l };
    const bad_tweak_ff: c.decaf448_tweak_t = .{ .bytes = all_ff };
    try testing.expectEqual(c.DECAF448_ERR_INVALID_TWEAK, c.decaf448_seckey_tweak_add(&sk_err, &sk_valid, &bad_tweak_l));
    try testing.expectEqual(sentinel, sk_err.bytes);
    try testing.expectEqual(c.DECAF448_ERR_INVALID_TWEAK, c.decaf448_pubkey_tweak_add(&pk_err, &pk, &bad_tweak_ff));
    try testing.expectEqual(sentinel, pk_err.bytes);

    // Invalid input keys rejected on tweak_add.
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_seckey_tweak_add(&sk_err, &sk_zero, &tweak_val));
    try testing.expectEqual(c.DECAF448_ERR_INVALID_KEY, c.decaf448_pubkey_tweak_add(&pk_err, &pk_identity, &tweak_val));
}

test "C API null-pointer guards across all 20 status-returning functions" {
    const c = @import("c_header");

    var s_out: c.decaf448_scalar_t = .{ .bytes = bytesFromU8(1) };
    const s_in: c.decaf448_scalar_t = .{ .bytes = bytesFromU8(2) };
    const w_in: c.decaf448_wide_scalar_t = .{ .bytes = @splat(0x11) };
    var e_out: c.decaf448_element_t = .{ .bytes = vec_b1 };
    const e_in: c.decaf448_element_t = .{ .bytes = vec_b2 };
    var sk_out: c.decaf448_seckey_t = .{ .bytes = bytesFromU8(3) };
    const sk_in: c.decaf448_seckey_t = .{ .bytes = bytesFromU8(4) };
    var pk_out: c.decaf448_pubkey_t = .{ .bytes = vec_b1 };
    const pk_in: c.decaf448_pubkey_t = .{ .bytes = vec_b2 };
    const tw_in: c.decaf448_tweak_t = .{ .bytes = bytesFromU8(5) };

    // 1. decaf448_scalar_validate
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_validate(null));

    // 2. decaf448_scalar_reduce_wide
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_reduce_wide(null, &w_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_reduce_wide(&s_out, null));

    // 3. decaf448_scalar_add
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_add(null, &s_in, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_add(&s_out, null, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_add(&s_out, &s_in, null));

    // 4. decaf448_scalar_sub
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_sub(null, &s_in, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_sub(&s_out, null, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_sub(&s_out, &s_in, null));

    // 5. decaf448_scalar_mul
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_mul(null, &s_in, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_mul(&s_out, null, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_mul(&s_out, &s_in, null));

    // 6. decaf448_scalar_neg
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_neg(null, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_scalar_neg(&s_out, null));

    // 7. decaf448_element_identity
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_identity(null));

    // 8. decaf448_element_generator
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_generator(null));

    // 9. decaf448_element_validate
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_validate(null));

    // 10. decaf448_element_equal
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_equal(null, &e_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_equal(&e_in, null));

    // 11. decaf448_element_add
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_add(null, &e_in, &e_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_add(&e_out, null, &e_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_add(&e_out, &e_in, null));

    // 12. decaf448_element_sub
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_sub(null, &e_in, &e_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_sub(&e_out, null, &e_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_sub(&e_out, &e_in, null));

    // 13. decaf448_element_neg
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_neg(null, &e_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_neg(&e_out, null));

    // 14. decaf448_element_scalarmul
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_scalarmul(null, &e_in, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_scalarmul(&e_out, null, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_scalarmul(&e_out, &e_in, null));

    // 15. decaf448_element_scalarmul_base
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_scalarmul_base(null, &s_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_element_scalarmul_base(&e_out, null));

    // 16. decaf448_seckey_validate
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_seckey_validate(null));

    // 17. decaf448_pubkey_validate
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_pubkey_validate(null));

    // 18. decaf448_pubkey_from_seckey
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_pubkey_from_seckey(null, &sk_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_pubkey_from_seckey(&pk_out, null));

    // 19. decaf448_seckey_tweak_add
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_seckey_tweak_add(null, &sk_in, &tw_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_seckey_tweak_add(&sk_out, null, &tw_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_seckey_tweak_add(&sk_out, &sk_in, null));

    // 20. decaf448_pubkey_tweak_add
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_pubkey_tweak_add(null, &pk_in, &tw_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_pubkey_tweak_add(&pk_out, null, &tw_in));
    try testing.expectEqual(c.DECAF448_ERR_NULL_PTR, c.decaf448_pubkey_tweak_add(&pk_out, &pk_in, null));
}

test "C API in-place pointer aliasing matches non-aliased outputs byte-for-byte" {
    const c = @import("c_header");

    const sa_init: c.decaf448_scalar_t = .{ .bytes = deterministicScalarBytes(29, 7, 0x25) };
    const sb_init: c.decaf448_scalar_t = .{ .bytes = deterministicScalarBytes(53, 41, 0x3a) };

    // Non-aliased scalar reference results.
    var ref_add: c.decaf448_scalar_t = undefined;
    var ref_add_aa: c.decaf448_scalar_t = undefined;
    var ref_sub: c.decaf448_scalar_t = undefined;
    var ref_sub_aa: c.decaf448_scalar_t = undefined;
    var ref_mul: c.decaf448_scalar_t = undefined;
    var ref_mul_aa: c.decaf448_scalar_t = undefined;
    var ref_neg: c.decaf448_scalar_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_add(&ref_add, &sa_init, &sb_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_add(&ref_add_aa, &sa_init, &sa_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_sub(&ref_sub, &sa_init, &sb_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_sub(&ref_sub_aa, &sa_init, &sa_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_mul(&ref_mul, &sa_init, &sb_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_mul(&ref_mul_aa, &sa_init, &sa_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_neg(&ref_neg, &sa_init));

    // Scalar aliasing: out == a, out == b, out == a == b.
    var s_buf = sa_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_add(&s_buf, &s_buf, &sb_init));
    try testing.expectEqual(ref_add.bytes, s_buf.bytes);

    s_buf = sb_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_add(&s_buf, &sa_init, &s_buf));
    try testing.expectEqual(ref_add.bytes, s_buf.bytes);

    s_buf = sa_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_add(&s_buf, &s_buf, &s_buf));
    try testing.expectEqual(ref_add_aa.bytes, s_buf.bytes);

    s_buf = sa_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_sub(&s_buf, &s_buf, &sb_init));
    try testing.expectEqual(ref_sub.bytes, s_buf.bytes);

    s_buf = sb_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_sub(&s_buf, &sa_init, &s_buf));
    try testing.expectEqual(ref_sub.bytes, s_buf.bytes);

    s_buf = sa_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_sub(&s_buf, &s_buf, &s_buf));
    try testing.expectEqual(ref_sub_aa.bytes, s_buf.bytes);

    s_buf = sa_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_mul(&s_buf, &s_buf, &sb_init));
    try testing.expectEqual(ref_mul.bytes, s_buf.bytes);

    s_buf = sb_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_mul(&s_buf, &sa_init, &s_buf));
    try testing.expectEqual(ref_mul.bytes, s_buf.bytes);

    s_buf = sa_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_mul(&s_buf, &s_buf, &s_buf));
    try testing.expectEqual(ref_mul_aa.bytes, s_buf.bytes);

    s_buf = sa_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_neg(&s_buf, &s_buf));
    try testing.expectEqual(ref_neg.bytes, s_buf.bytes);

    // Wide scalar reduction aliasing: `out` overlapping start and end of `wide`.
    var wide_buf: c.decaf448_wide_scalar_t = undefined;
    for (0..112) |i| {
        wide_buf.bytes[i] = @truncate(i * 47 + 13);
    }
    var ref_wide: c.decaf448_scalar_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_reduce_wide(&ref_wide, &wide_buf));

    var wide_alias = wide_buf;
    const wide_head: *c.decaf448_scalar_t = @ptrCast(&wide_alias.bytes[0]);
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_reduce_wide(wide_head, &wide_alias));
    try testing.expectEqual(ref_wide.bytes, wide_head.bytes);

    wide_alias = wide_buf;
    const wide_tail: *c.decaf448_scalar_t = @ptrCast(&wide_alias.bytes[56]);
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_reduce_wide(wide_tail, &wide_alias));
    try testing.expectEqual(ref_wide.bytes, wide_tail.bytes);

    // Element aliasing: out == a, out == b, out == a == b, out == point.
    const ea_init: c.decaf448_element_t = .{ .bytes = vec_b2 };
    const eb_init: c.decaf448_element_t = .{ .bytes = vec_b15 };

    var ref_eadd: c.decaf448_element_t = undefined;
    var ref_eadd_aa: c.decaf448_element_t = undefined;
    var ref_esub: c.decaf448_element_t = undefined;
    var ref_esub_aa: c.decaf448_element_t = undefined;
    var ref_eneg: c.decaf448_element_t = undefined;
    var ref_emul: c.decaf448_element_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_add(&ref_eadd, &ea_init, &eb_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_add(&ref_eadd_aa, &ea_init, &ea_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_sub(&ref_esub, &ea_init, &eb_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_sub(&ref_esub_aa, &ea_init, &ea_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_neg(&ref_eneg, &ea_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul(&ref_emul, &ea_init, &sa_init));

    var e_buf = ea_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_add(&e_buf, &e_buf, &eb_init));
    try testing.expectEqual(ref_eadd.bytes, e_buf.bytes);

    e_buf = eb_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_add(&e_buf, &ea_init, &e_buf));
    try testing.expectEqual(ref_eadd.bytes, e_buf.bytes);

    e_buf = ea_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_add(&e_buf, &e_buf, &e_buf));
    try testing.expectEqual(ref_eadd_aa.bytes, e_buf.bytes);

    e_buf = ea_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_sub(&e_buf, &e_buf, &eb_init));
    try testing.expectEqual(ref_esub.bytes, e_buf.bytes);

    e_buf = eb_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_sub(&e_buf, &ea_init, &e_buf));
    try testing.expectEqual(ref_esub.bytes, e_buf.bytes);

    e_buf = ea_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_sub(&e_buf, &e_buf, &e_buf));
    try testing.expectEqual(ref_esub_aa.bytes, e_buf.bytes);

    e_buf = ea_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_neg(&e_buf, &e_buf));
    try testing.expectEqual(ref_eneg.bytes, e_buf.bytes);

    e_buf = ea_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_element_scalarmul(&e_buf, &e_buf, &sa_init));
    try testing.expectEqual(ref_emul.bytes, e_buf.bytes);

    // Key tweak aliasing: out_sk == sk and out_pk == pk.
    const sk_init: c.decaf448_seckey_t = .{ .bytes = sa_init.bytes };
    const tw_init: c.decaf448_tweak_t = .{ .bytes = sb_init.bytes };
    var pk_init: c.decaf448_pubkey_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_from_seckey(&pk_init, &sk_init));

    var ref_sk_tw: c.decaf448_seckey_t = undefined;
    var ref_pk_tw: c.decaf448_pubkey_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_tweak_add(&ref_sk_tw, &sk_init, &tw_init));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_tweak_add(&ref_pk_tw, &pk_init, &tw_init));

    var sk_buf = sk_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_tweak_add(&sk_buf, &sk_buf, &tw_init));
    try testing.expectEqual(ref_sk_tw.bytes, sk_buf.bytes);

    var pk_buf = pk_init;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_tweak_add(&pk_buf, &pk_buf, &tw_init));
    try testing.expectEqual(ref_pk_tw.bytes, pk_buf.bytes);
}

test "C API decaf448_zeroize wipes exact range and handles null/zero length safely" {
    const c = @import("c_header");

    // Null pointer and zero-length calls must be safe no-ops.
    c.decaf448_zeroize(null, 0);
    c.decaf448_zeroize(null, 64);

    var buf: [64]u8 = @splat(0xCC);
    c.decaf448_zeroize(&buf, 0);
    for (buf) |byte| {
        try testing.expectEqual(@as(u8, 0xCC), byte);
    }

    // Wiping an interior slice clears only those bytes and preserves surrounding canaries.
    c.decaf448_zeroize(&buf[4], 56);
    for (buf[0..4]) |byte| {
        try testing.expectEqual(@as(u8, 0xCC), byte);
    }
    for (buf[4..60]) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
    for (buf[60..64]) |byte| {
        try testing.expectEqual(@as(u8, 0xCC), byte);
    }

    // Wiping an entire struct buffer zeroes every byte.
    var sk: c.decaf448_seckey_t = .{ .bytes = @splat(0x5A) };
    c.decaf448_zeroize(&sk, @sizeOf(c.decaf448_seckey_t));
    for (sk.bytes) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

test "C API constant-time taint check with timing_safe classify/declassify" {
    const c = @import("c_header");
    const ts = std.crypto.timing_safe;

    var wide: c.decaf448_wide_scalar_t = undefined;
    for (0..112) |i| {
        wide.bytes[i] = @truncate(i * 59 + 11);
    }
    var tweak: c.decaf448_tweak_t = .{ .bytes = deterministicScalarBytes(67, 103, 0x19) };

    // Reference public outputs before classifying secrets.
    var ref_s: c.decaf448_scalar_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_scalar_reduce_wide(&ref_s, &wide));
    const ref_sk: c.decaf448_seckey_t = .{ .bytes = ref_s.bytes };
    var ref_sk_tw: c.decaf448_seckey_t = undefined;
    var ref_pk_tw: c.decaf448_pubkey_t = undefined;
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_seckey_tweak_add(&ref_sk_tw, &ref_sk, &tweak));
    try testing.expectEqual(c.DECAF448_OK, c.decaf448_pubkey_from_seckey(&ref_pk_tw, &ref_sk_tw));

    // Classify secret inputs.
    ts.classify(&wide.bytes);
    ts.classify(&tweak.bytes);

    var s: c.decaf448_scalar_t = undefined;
    const rc_red = c.decaf448_scalar_reduce_wide(&s, &wide);
    var sk: c.decaf448_seckey_t = .{ .bytes = s.bytes };
    defer c.decaf448_zeroize(&sk, @sizeOf(c.decaf448_seckey_t));

    var pk: c.decaf448_pubkey_t = undefined;
    const rc_pk = c.decaf448_pubkey_from_seckey(&pk, &sk);

    var sk_tw: c.decaf448_seckey_t = undefined;
    defer c.decaf448_zeroize(&sk_tw, @sizeOf(c.decaf448_seckey_t));
    const rc_sk_tw = c.decaf448_seckey_tweak_add(&sk_tw, &sk, &tweak);

    var pk_tw: c.decaf448_pubkey_t = undefined;
    const rc_pk_tw = c.decaf448_pubkey_tweak_add(&pk_tw, &pk, &tweak);

    // Declassify outputs and inputs prior to assertions.
    ts.declassify(&wide.bytes);
    ts.declassify(&tweak.bytes);
    ts.declassify(&s.bytes);
    ts.declassify(&sk.bytes);
    ts.declassify(&sk_tw.bytes);
    ts.declassify(&pk.bytes);
    ts.declassify(&pk_tw.bytes);

    try testing.expectEqual(c.DECAF448_OK, rc_red);
    try testing.expectEqual(c.DECAF448_OK, rc_pk);
    try testing.expectEqual(c.DECAF448_OK, rc_sk_tw);
    try testing.expectEqual(c.DECAF448_OK, rc_pk_tw);
    try testing.expectEqual(ref_sk_tw.bytes, sk_tw.bytes);
    try testing.expectEqual(ref_pk_tw.bytes, pk_tw.bytes);
}
