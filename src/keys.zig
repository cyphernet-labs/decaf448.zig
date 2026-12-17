//! Decaf448 private keys, public keys, and homomorphic additive key tweaking
//! built on RFC 9496 Decaf448 group and scalar primitives.
//!
//! Key & tweak invariants:
//! - `SecretKey`: canonical 56-byte little-endian scalar strictly in `[1, l - 1]`.
//!   Zero and values `>= l` are rejected with `error.InvalidSecretKey`.
//! - `PublicKey`: canonical 56-byte RFC 9496 Decaf448 encoding of a non-identity
//!   group element `P = x * G != I`. Non-canonical encodings and the identity
//!   element (`00..00`) are rejected with `error.InvalidPublicKey`.
//! - `Tweak`: canonical 56-byte little-endian scalar in `[0, l - 1]`. Zero is a
//!   valid canonical tweak (identity operation); values `>= l` are rejected with
//!   `error.InvalidTweak`.
//! - Additive homomorphism: for every valid secret key `sk` and tweak `t` such
//!   that `(sk + t) mod l != 0`,
//!   `derivePublicKey(tweakAddSecret(sk, t)) == tweakAddPublic(derivePublicKey(sk), t)`.
//! - Security: pure freestanding Zig (no libc, no allocator), constant-time
//!   secret scalar operations, and mandatory `defer` zeroization of every secret
//!   `Scalar` temporary on both success and error exit paths.

const std = @import("std");
const field = @import("field.zig");
const Scalar = @import("scalar.zig").Scalar;
const Element = @import("decaf448.zig").Element;

/// Passes a 32-bit value through a `*const volatile u32` load barrier so LLVM
/// cannot track boolean/value ranges or lower bitwise selection into branches.
pub const ctBarrierU32 = field.ctBarrierU32;

/// Converts `cond` (`0` or `1`) into an opaque `0x0000_0000` or `0xFFFF_FFFF`
/// 32-bit mask via double `ctBarrierU32` barriers.
pub const ctMaskU32 = field.ctMask;

/// Converts `cond` (`0` or `1`) into an opaque `0x00` or `0xFF` byte mask.
/// Routing both `cond` and the negated mask through `ctBarrierU32` prevents
/// LLVM from recognizing `{0x00, 0xFF}` as a select over branch/address paths.
pub inline fn ctMaskU8(cond: u1) u8 {
    if (@inComptime()) return 0 -% @as(u8, cond);
    const c: u32 = ctBarrierU32(cond);
    return @truncate(ctBarrierU32(0 -% c));
}

/// Securely wipes a word-aligned byte buffer using native word-width volatile stores.
pub inline fn wipeAligned(comptime len: usize, buf: *align(@alignOf(usize)) [len]u8) void {
    comptime {
        if (len % @sizeOf(usize) != 0) @compileError("wipeAligned length must be a multiple of usize");
    }
    if (@inComptime()) return;
    std.crypto.secureZero(usize, std.mem.bytesAsSlice(usize, buf));
}

/// Error set shared across Decaf448 scalar, group, key, and tweak operations.
pub const Error = error{
    InvalidScalar,
    InvalidElement,
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidTweak,
};

/// Canonical 56-byte little-endian private key encoding a scalar in `[1, l - 1]`.
pub const SecretKey = [56]u8;

/// Canonical 56-byte RFC 9496 Decaf448 public key encoding a non-identity element.
pub const PublicKey = [56]u8;

/// Canonical 56-byte little-endian additive tweak encoding a scalar in `[0, l - 1]`.
pub const Tweak = [56]u8;

/// Validates that `sk` is a canonical little-endian scalar strictly in `[1, l - 1]`.
///
/// Returns `error.InvalidSecretKey` if `sk == 0` or `sk >= l`.
/// Wipes the temporary `Scalar` on all exit paths.
pub fn validateSecretKey(sk: SecretKey) Error!void {
    var x = Scalar.fromBytesCanonical(sk) catch return error.InvalidSecretKey;
    defer x.zeroize();
    if (x.isZero()) return error.InvalidSecretKey;
}

/// Validates that `pk` is a canonical RFC 9496 Decaf448 encoding of a
/// non-identity group element.
///
/// Returns `error.InvalidPublicKey` if `pk` fails canonical decoding or encodes
/// the identity element.
pub fn validatePublicKey(pk: PublicKey) Error!void {
    var elem = Element.decode(pk) catch return error.InvalidPublicKey;
    defer elem.zeroize();
    if (elem.isIdentity()) return error.InvalidPublicKey;
}

/// Derives the canonical 56-byte Decaf448 public key `P = x * G` from a
/// canonical non-zero secret key `sk`.
///
/// Returns `error.InvalidSecretKey` if `sk == 0` or `sk >= l`.
/// Uses constant-time base-point scalar multiplication and wipes the parsed
/// secret scalar and intermediate curve point via `defer` on all exit paths.
pub fn derivePublicKey(sk: SecretKey) Error!PublicKey {
    var x = Scalar.fromBytesCanonical(sk) catch return error.InvalidSecretKey;
    defer x.zeroize();
    if (x.isZero()) return error.InvalidSecretKey;

    var pk_elem = Element.scalarMulBase(x);
    defer pk_elem.zeroize();
    return pk_elem.encode();
}

/// Computes the additively tweaked secret key `(sk + tweak) mod l`.
///
/// - Returns `error.InvalidSecretKey` if `sk == 0`, `sk >= l`, or if
///   `(sk + tweak) mod l == 0` (tweak cancellation).
/// - Returns `error.InvalidTweak` if `tweak >= l` (`tweak == 0` is a valid
///   canonical tweak and returns `sk` unchanged).
/// - Wipes all intermediate secret scalars (`x`, `t`, `out`) on both success
///   and error paths.
pub fn tweakAddSecret(sk: SecretKey, tweak: Tweak) Error!SecretKey {
    var x = Scalar.fromBytesCanonical(sk) catch return error.InvalidSecretKey;
    defer x.zeroize();
    if (x.isZero()) return error.InvalidSecretKey;

    var t = Scalar.fromBytesCanonical(tweak) catch return error.InvalidTweak;
    defer t.zeroize();

    var out = x.add(t);
    defer out.zeroize();
    if (out.isZero()) return error.InvalidSecretKey;

    return out.toBytes();
}

/// Computes the additively tweaked public key `P + tweak * G`.
///
/// Satisfies the additive homomorphism:
/// `derivePublicKey(tweakAddSecret(sk, t)) == tweakAddPublic(derivePublicKey(sk), t)`.
///
/// - Returns `error.InvalidPublicKey` if `pk` fails canonical Decaf448 decoding,
///   encodes the identity element, or if `P + tweak * G` equals the identity
///   element (tweak cancellation).
/// - Returns `error.InvalidTweak` if `tweak >= l` (`tweak == 0` is a valid
///   canonical tweak and returns `pk` unchanged).
/// - Wipes the parsed tweak scalar `t` on both success and error paths.
pub fn tweakAddPublic(pk: PublicKey, tweak: Tweak) Error!PublicKey {
    var p = Element.decode(pk) catch return error.InvalidPublicKey;
    defer p.zeroize();
    if (p.isIdentity()) return error.InvalidPublicKey;

    var t = Scalar.fromBytesCanonical(tweak) catch return error.InvalidTweak;
    defer t.zeroize();

    var t_elem = Element.scalarMulBase(t);
    defer t_elem.zeroize();

    var p_out = p.add(t_elem);
    defer p_out.zeroize();
    if (p_out.isIdentity()) return error.InvalidPublicKey;

    return p_out.encode();
}

/// Canonical lexicographically ordered pair of Decaf448 public keys (`lo <= hi`).
pub const OrderedPublicKeys = struct {
    lo: PublicKey,
    hi: PublicKey,
};

/// Validates and pairs a Decaf448 `SecretKey` with its derived `PublicKey`.
///
/// Shared key-pair abstraction usable across ECDH (`x448decaf`), Schnorr,
/// BIP-32, and MuSig2* (`schnorr448`) protocols.
pub const KeyPair = struct {
    secret_key: SecretKey,
    public_key: PublicKey,

    /// Validates `sk` (`1 <= sk < l`) and derives `public_key = sk * G`,
    /// wiping both the secret scalar and intermediate curve point via `defer`.
    pub fn fromSecretKey(sk: SecretKey) Error!KeyPair {
        var x = Scalar.fromBytesCanonical(sk) catch return error.InvalidSecretKey;
        defer x.zeroize();
        if (x.isZero()) return error.InvalidSecretKey;

        var pk_elem = Element.scalarMulBase(x);
        defer pk_elem.zeroize();

        return .{
            .secret_key = sk,
            .public_key = pk_elem.encode(),
        };
    }

    /// Reduces a 112-byte little-endian seed modulo `l` (RFC 9496 §5.4) into a
    /// validated `KeyPair`. Returns `error.InvalidSecretKey` if the reduced
    /// scalar is zero.
    pub fn fromSeedWide(wide_seed: [112]u8) Error!KeyPair {
        var s = Scalar.fromBytesWide(wide_seed);
        defer s.zeroize();
        if (s.isZero()) return error.InvalidSecretKey;

        var pk_elem = Element.scalarMulBase(s);
        defer pk_elem.zeroize();

        return .{
            .secret_key = s.toBytes(),
            .public_key = pk_elem.encode(),
        };
    }

    /// Alias for `fromSeedWide` matching `Scalar.fromBytesWide`.
    pub const fromBytesWide = fromSeedWide;

    /// Validates `self.secret_key` in `[1, l - 1]` and verifies in constant time
    /// that `self.public_key == derivePublicKey(self.secret_key)`.
    pub fn validate(self: *const KeyPair) Error!void {
        var x = Scalar.fromBytesCanonical(self.secret_key) catch return error.InvalidSecretKey;
        defer x.zeroize();
        if (x.isZero()) return error.InvalidSecretKey;

        var pk_elem = Element.scalarMulBase(x);
        defer pk_elem.zeroize();

        var expected_pk: PublicKey align(@alignOf(usize)) = pk_elem.encode();
        defer wipeAligned(56, &expected_pk);
        if (ctEql56Bit(&expected_pk, &self.public_key) == 0) return error.InvalidPublicKey;
    }

    /// Additively tweaks both `secret_key` and `public_key` by `tweak` in a
    /// single constant-time pass, wiping all secret scalar and point temporaries.
    ///
    /// Returns `error.InvalidSecretKey` if `secret_key` is invalid or
    /// `(secret_key + tweak) mod l == 0`, and `error.InvalidTweak` if `tweak >= l`.
    pub fn tweakAdd(self: *const KeyPair, tweak: Tweak) Error!KeyPair {
        var x = Scalar.fromBytesCanonical(self.secret_key) catch return error.InvalidSecretKey;
        defer x.zeroize();
        if (x.isZero()) return error.InvalidSecretKey;

        var t = Scalar.fromBytesCanonical(tweak) catch return error.InvalidTweak;
        defer t.zeroize();

        var out = x.add(t);
        defer out.zeroize();
        if (out.isZero()) return error.InvalidSecretKey;

        var pk_elem = Element.scalarMulBase(out);
        defer pk_elem.zeroize();

        return .{
            .secret_key = out.toBytes(),
            .public_key = pk_elem.encode(),
        };
    }

    /// Constant-time equality over both `secret_key` and `public_key` with
    /// zero short-circuit branches on either field.
    pub fn eql(self: KeyPair, other: KeyPair) bool {
        const sk_eq: u32 = ctEql56Bit(&self.secret_key, &other.secret_key);
        const pk_eq: u32 = ctEql56Bit(&self.public_key, &other.public_key);
        return @bitCast(@as(u1, @truncate(ctBarrierU32(sk_eq & pk_eq))));
    }

    /// Constant-time selection: returns `b` when `cond == 1`, `a` when `0`.
    pub inline fn ctSelect(a: KeyPair, b: KeyPair, cond: u1) KeyPair {
        const mask = ctMaskU32(cond);
        var sk_out: SecretKey = undefined;
        var pk_out: PublicKey = undefined;
        inline for (0..14) |i| {
            const sa = std.mem.readInt(u32, a.secret_key[i * 4 ..][0..4], .little);
            const sb = std.mem.readInt(u32, b.secret_key[i * 4 ..][0..4], .little);
            std.mem.writeInt(u32, sk_out[i * 4 ..][0..4], sa ^ ((sa ^ sb) & mask), .little);

            const pa = std.mem.readInt(u32, a.public_key[i * 4 ..][0..4], .little);
            const pb = std.mem.readInt(u32, b.public_key[i * 4 ..][0..4], .little);
            std.mem.writeInt(u32, pk_out[i * 4 ..][0..4], pa ^ ((pa ^ pb) & mask), .little);
        }
        return .{ .secret_key = sk_out, .public_key = pk_out };
    }

    /// Constant-time in-place conditional swap of two key pairs when `swap == 1`.
    pub inline fn ctCondSwap(a: *KeyPair, b: *KeyPair, swap: u1) void {
        const mask = ctMaskU32(swap);
        inline for (0..14) |i| {
            const sa = std.mem.readInt(u32, a.secret_key[i * 4 ..][0..4], .little);
            const sb = std.mem.readInt(u32, b.secret_key[i * 4 ..][0..4], .little);
            const s_diff = (sa ^ sb) & mask;
            std.mem.writeInt(u32, a.secret_key[i * 4 ..][0..4], sa ^ s_diff, .little);
            std.mem.writeInt(u32, b.secret_key[i * 4 ..][0..4], sb ^ s_diff, .little);

            const pa = std.mem.readInt(u32, a.public_key[i * 4 ..][0..4], .little);
            const pb = std.mem.readInt(u32, b.public_key[i * 4 ..][0..4], .little);
            const p_diff = (pa ^ pb) & mask;
            std.mem.writeInt(u32, a.public_key[i * 4 ..][0..4], pa ^ p_diff, .little);
            std.mem.writeInt(u32, b.public_key[i * 4 ..][0..4], pb ^ p_diff, .little);
        }
    }

    /// Securely wipes all bytes of this `KeyPair` (`secret_key` and `public_key`)
    /// in place using volatile writes.
    pub fn zeroize(self: *KeyPair) void {
        if (!@inComptime()) {
            std.crypto.secureZero(u8, std.mem.asBytes(self));
        }
    }
};

comptime {
    std.debug.assert(@sizeOf(KeyPair) == @sizeOf(SecretKey) + @sizeOf(PublicKey));
}

/// Naming alias matching `schnorr448`'s `Keypair`.
pub const Keypair = KeyPair;

/// Constant-time 56-byte all-zero check returning `1` iff `a.* == [0; 56]`, `0` otherwise.
pub inline fn ctIsZero56Bit(a: *const [56]u8) u1 {
    var acc: u32 = 0;
    inline for (0..14) |i| {
        acc |= std.mem.readInt(u32, a[i * 4 ..][0..4], .little);
    }
    const non_zero: u32 = (acc | (0 -% acc)) >> 31;
    return @truncate(ctBarrierU32(non_zero ^ 1));
}

/// Checks whether a 56-byte buffer is all zeros in constant time.
pub inline fn ctIsZero56(a: [56]u8) bool {
    return @bitCast(ctIsZero56Bit(&a));
}

/// Constant-time 56-byte equality returning `1` iff `a.* == b.*`, `0` otherwise.
pub inline fn ctEql56Bit(a: *const [56]u8, b: *const [56]u8) u1 {
    var diff: u32 = 0;
    inline for (0..14) |i| {
        const wa = std.mem.readInt(u32, a[i * 4 ..][0..4], .little);
        const wb = std.mem.readInt(u32, b[i * 4 ..][0..4], .little);
        diff |= wa ^ wb;
    }
    const non_zero: u32 = (diff | (0 -% diff)) >> 31;
    return @truncate(ctBarrierU32(non_zero ^ 1));
}

/// Compares two 56-byte buffers in constant time without short-circuit branching.
pub inline fn ctEql56(a: [56]u8, b: [56]u8) bool {
    return @bitCast(ctEql56Bit(&a, &b));
}

/// Constant-time unsigned lexicographical (`big-endian` byte order) `<` check
/// over 56-byte arrays: returns `1` iff `a.* < b.*`, `0` otherwise.
pub inline fn ctLessThan56(a: *const [56]u8, b: *const [56]u8) u1 {
    var borrow: u64 = 0;
    comptime var i: usize = 14;
    inline while (i > 0) {
        i -= 1;
        const wa: u64 = std.mem.readInt(u32, a[i * 4 ..][0..4], .big);
        const wb: u64 = std.mem.readInt(u32, b[i * 4 ..][0..4], .big);
        const diff: u64 = wa -% wb -% borrow;
        borrow = (diff >> 63) & 1;
    }
    return @truncate(ctBarrierU32(@truncate(borrow)));
}

/// Constant-time 56-byte selection: returns `b.*` when `cond == 1`, `a.*` when `0`.
pub inline fn ctSelect56(a: *const [56]u8, b: *const [56]u8, cond: u1) [56]u8 {
    const mask = ctMaskU32(cond);
    var out: [56]u8 = undefined;
    inline for (0..14) |i| {
        const wa = std.mem.readInt(u32, a[i * 4 ..][0..4], .little);
        const wb = std.mem.readInt(u32, b[i * 4 ..][0..4], .little);
        std.mem.writeInt(u32, out[i * 4 ..][0..4], wa ^ ((wa ^ wb) & mask), .little);
    }
    return out;
}

/// Constant-time in-place conditional swap of two 56-byte buffers when `swap == 1`.
pub inline fn ctCondSwap56(a: *[56]u8, b: *[56]u8, swap: u1) void {
    const mask = ctMaskU32(swap);
    inline for (0..14) |i| {
        const wa = std.mem.readInt(u32, a[i * 4 ..][0..4], .little);
        const wb = std.mem.readInt(u32, b[i * 4 ..][0..4], .little);
        const diff = (wa ^ wb) & mask;
        std.mem.writeInt(u32, a[i * 4 ..][0..4], wa ^ diff, .little);
        std.mem.writeInt(u32, b[i * 4 ..][0..4], wb ^ diff, .little);
    }
}

/// Branchlessly orders two 56-byte public keys in ascending unsigned
/// byte-lexicographical order (`lo <= hi`, `a[0]` most significant).
///
/// Uses `ctLessThan56` across 14 big-endian `u32` words and double-barriered
/// `ctMaskU32` selection so neither branches nor memory addresses depend on
/// the public-key bytes (matching `x448decaf` and BIP-0327 `KeySort`).
pub fn orderPublicKeys(a: PublicKey, b: PublicKey) OrderedPublicKeys {
    const mask = ctMaskU32(ctLessThan56(&b, &a));
    var lo: PublicKey = undefined;
    var hi: PublicKey = undefined;
    inline for (0..14) |j| {
        const aw = std.mem.readInt(u32, a[j * 4 ..][0..4], .little);
        const bw = std.mem.readInt(u32, b[j * 4 ..][0..4], .little);
        const diff = (aw ^ bw) & mask;
        std.mem.writeInt(u32, lo[j * 4 ..][0..4], aw ^ diff, .little);
        std.mem.writeInt(u32, hi[j * 4 ..][0..4], bw ^ diff, .little);
    }
    return .{ .lo = lo, .hi = hi };
}

/// Sorts `pubkeys` in-place in ascending unsigned byte-lexicographical order
/// (compatible with BIP-0327 `KeySort`) in constant time using Batcher's
/// non-recursive odd-even merge sort.
///
/// Zero heap allocation, zero recursion; loop bounds and memory addresses
/// depend strictly on `pubkeys.len`, never on public-key bytes.
pub fn sortPublicKeys(pubkeys: []PublicKey) void {
    const n = pubkeys.len;
    if (n < 2) return;

    // Knuth TAOCP Vol. 3, §5.2.2 Algorithm M (Batcher's odd-even merge sort).
    const top_bit: usize = @as(usize, 1) << @intCast(@bitSizeOf(usize) - 1 - @clz(n - 1));
    var p: usize = top_bit;
    while (p > 0) : (p >>= 1) {
        var q: usize = top_bit;
        var r: usize = 0;
        var d: usize = p;
        while (true) {
            for (0..n - d) |i| {
                if ((i & p) == r) {
                    const swap = ctLessThan56(&pubkeys[i + d], &pubkeys[i]);
                    ctCondSwap56(&pubkeys[i], &pubkeys[i + d], swap);
                }
            }
            if (q == p) break;
            d = q - p;
            q >>= 1;
            r = p;
        }
    }
}

/// Securely wipes all internal coordinate limbs of an opaque Decaf448 `Element`.
pub inline fn zeroizeElement(elem: *Element) void {
    elem.zeroize();
}

// ============================================================================
// Unit Tests
// ============================================================================

const testing = std.testing;

/// Compile-time decoder for 56-byte hex test vectors (ignoring ASCII whitespace).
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

/// Encodes a small `u8` integer as a 56-byte little-endian scalar/key/tweak.
fn bytesFromU8(v: u8) [56]u8 {
    var out: [56]u8 = @splat(0);
    out[0] = v;
    return out;
}

/// Builds a deterministic canonical 446-bit scalar byte string (`msb <= 0x3f`,
/// strictly `< l` whenever bytes `28..54` are not all `0xFF`).
fn deterministicScalarBytes(mul_step: usize, add_bias: usize, msb: u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..55) |i| {
        out[i] = @truncate(i * mul_step + add_bias);
    }
    out[55] = msb;
    return out;
}

// Boundary scalar constants (little-endian 56 bytes):
// l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885
const scalar_zero: [56]u8 = @splat(0);
const scalar_l_minus_2 = hex56(
    "f14458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
);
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
const scalar_pow446 = hex56(
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000" ++
        "00000000 00000000 00000000 00000000 00000000 00000000 00000040",
);
const all_ff: [56]u8 = @splat(0xFF);

// Goldilocks prime p = 2^448 - 2^224 - 1 and p + 1 (non-canonical field encodings).
const field_p = hex56(
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff" ++
        "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);
const field_p_plus_1 = hex56(
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000" ++
        "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
);

// RFC 9496 Appendix B.1: Multiples 0..15 of the canonical Decaf448 generator.
const rfc9496_generator_multiples = [16][56]u8{
    // B[0] (identity)
    hex56(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000" ++
            "00000000 00000000 00000000 00000000 00000000 00000000 00000000",
    ),
    // B[1] (canonical generator)
    hex56(
        "66666666 66666666 66666666 66666666 66666666 66666666 66666666" ++
            "33333333 33333333 33333333 33333333 33333333 33333333 33333333",
    ),
    // B[2]
    hex56(
        "c898eb4f 87f97c56 4c6fd61f c7e49689 314a1f81 8ec85eeb 3bd5514a" ++
            "c816d387 78f69ef3 47a89fca 817e66de fdedce17 8c7cc709 b2116e75",
    ),
    // B[3]
    hex56(
        "a0c09bf2 ba7208fd a0f4bfe3 d0f5b29a 54301230 6d43831b 5adc6fe7" ++
            "f8596fa3 08763db1 5468323b 11cf6e4a eb8c18fe 44678f44 545a69bc",
    ),
    // B[4]
    hex56(
        "b46f1836 aa287c0a 5a5653f0 ec5ef9e9 03f436e2 1c1570c2 9ad9e5f5" ++
            "96da97ee af17150a e30bcb31 74d04bc2 d712c8c7 789d7cb4 fda138f4",
    ),
    // B[5]
    hex56(
        "1c5bbecf 4741dfaa e79db72d face00ea aac502c2 060934b6 eaaeca6a" ++
            "20bd3da9 e0be8777 f7d02033 d1b15884 232281a4 1fc7f80e ed04af5e",
    ),
    // B[6]
    hex56(
        "86ff0182 d40f7f9e db786251 5821bd67 bfd6165a 3c44de95 d7df79b8" ++
            "779ccf64 60e3c68b 70c16aaa 280f2d7b 3f22d745 b97a8990 6cfc476c",
    ),
    // B[7]
    hex56(
        "502bcb68 42eb06f0 e49032ba e87c554c 031d6d4d 2d7694ef bf9c468d" ++
            "48220c50 f8ca2884 3364d70c ee92d6fe 246e6144 8f9db980 8b3b2408",
    ),
    // B[8]
    hex56(
        "0c9810f1 e2ebd389 caa78937 4d780079 74ef4d17 227316f4 0e578b33" ++
            "6827da3f 6b482a47 94eb6a39 75b971b5 e1388f52 e91ea2f1 bcb0f912",
    ),
    // B[9]
    hex56(
        "20d41d85 a18d5657 a2964032 1563bbd0 4c2ffbd0 a37a7ba4 3a4f7d26" ++
            "3ce26faf 4e1f74f9 f4b590c6 9229ae57 1fe37fa6 39b5b8eb 48bd9a55",
    ),
    // B[10]
    hex56(
        "e6b4b8f4 08c7010d 0601e7ed a0c309a1 a42720d6 d06b5759 fdc4e1ef" ++
            "e22d076d 6c44d42f 508d67be 462914d2 8b8edce3 2e709430 5164af17",
    ),
    // B[11]
    hex56(
        "be88bbb8 6c59c13d 8e9d09ab 98105f69 c2d1dd13 4dbcd3b0 863658f5" ++
            "3159db64 c0e139d1 80f3c89b 8296d0ae 324419c0 6fa87fc7 daaf34c1",
    ),
    // B[12]
    hex56(
        "a456f936 9769e8f0 8902124a 0314c7a0 6537a06e 32411f4f 93415950" ++
            "a17badfa 7442b621 7434a3a0 5ef45be5 f10bd7b2 ef8ea00c 431edec5",
    ),
    // B[13]
    hex56(
        "186e452c 4466aa43 83b4c002 10d52e79 22dbf977 1e8b47e2 29a9b7b7" ++
            "3c8d10fd 7ef0b6e4 1530f91f 24a3ed9a b71fa38b 98b2fe47 46d51d68",
    ),
    // B[14]
    hex56(
        "4ae7fdca e9453f19 5a8ead5c be1a7b96 99673b52 c40ab279 27464887" ++
            "be53237f 7f3a21b9 38d40d0e c9e15b1d 5130b13f fed81373 a53e2b43",
    ),
    // B[15]
    hex56(
        "841981c3 bfeec3f6 0cfeca75 d9d8dc17 f46cf010 6f2422b5 9aec580a" ++
            "58f34227 2e3a5e57 5a055ddb 051390c5 4c24c6ec b1e0aceb 075f6056",
    ),
};

// RFC 9496 Appendix B.2: Invalid decaf448 encodings (all 21 vectors).
const rfc9496_invalid_encodings = [_][56]u8{
    // Non-canonical field encodings.
    hex56(
        "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hex56(
        "86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hex56(
        "866d54bd 4c4ff41a 55d4eefd beca73cb d653c7bd 3135b383 708ec0bd" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hex56(
        "4a380ccd ab9c8636 4a89e77a 464d64f9 157538cf dfa686ad c0d5ece4" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hex56(
        "f22d9d4c 945dd44d 11e0b1d3 d3d358d9 59b4844d 83b08c44 e659d79f" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hex56(
        "8cdffc68 1aa99e9c 818c8ef4 c3808b58 e86acdef 1ab68c84 77af185b" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    hex56(
        "0e1c12ac 7b5920ef fbd044e8 97c57634 e2d05b5c 27f8fa3d f8a086a1" ++
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    ),
    // Negative field elements.
    hex56(
        "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f" ++
            "d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
    ),
    hex56(
        "455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6" ++
            "cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93",
    ),
    hex56(
        "810b1d8e 8bf3a9c0 23294bbf d3d905a9 7531709b dc0f4239 0feedd70" ++
            "10f77e98 686d400c 9c86ed25 0ceecd9d e0a18888 ffecda0f 4ea1c60d",
    ),
    hex56(
        "d3af9cc4 1be0e5de 83c0c627 3bedcb93 51970110 044a9a41 c7b9b226" ++
            "7cdb9d7b f4dc9c2f db8bed32 87818460 4f1d9944 305a8df4 274ce301",
    ),
    hex56(
        "9312bcab 09009e43 30ff89c4 bc1e9e00 0d863efc 3c863d3b 6c507a40" ++
            "fd2cdefd e1bf0892 b4b5ed97 80b91ed1 398fb4a7 344c605a a5efda74",
    ),
    hex56(
        "53d11bce 9e62a29d 63ed82ae 93761bdd 76e38c21 e2822d6e bee5eb1c" ++
            "5b8a03ea f9df749e 2490eda9 d8ac27d1 f71150de 93668074 d18d1c3a",
    ),
    hex56(
        "697c1aed 3cd88585 15d4be8a c158b229 fe184d79 cb2b06e4 9210a6f3" ++
            "a7cd537b cd9bd390 d96c4ab6 a4406da5 d9364072 6285370c fa95df80",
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
    hex56(
        "982c0ec7 f43d9f97 c0a74b36 db0abd9c a6bfb981 23a90782 787242c8" ++
            "a523cdc7 6df14a91 0d544711 27e7662a 1059201f 902940cd 39d57af5",
    ),
    hex56(
        "baa9ab82 d07ca282 b968a911 a6c3728d 74bf2fe2 58901925 787f03ee" ++
            "4be7e3cb 6684fd1b cfe5071a 9a974ad2 49a4aaa8 ca812642 16c68574",
    ),
    hex56(
        "2ed9ffe2 ded67a37 2b181ac5 24996402 c4297062 9db03f5e 8636cbaf" ++
            "6074b523 d154a7a8 c4472c4c 353ab88c d6fec7da 7780834c c5bd5242",
    ),
    hex56(
        "f063769e 4241e76d 815800e4 933a3a14 4327a30e c40758ad 3723a788" ++
            "388399f7 b3f5d45b 6351eb8e ddefda7d 5bff4ee9 20d338a8 b89d8b63",
    ),
    hex56(
        "5a0104f1 f55d152c eb68bc13 81824998 91d90ee8 f09b4003 8ccc1e07" ++
            "cb621fd4 62f781d0 45732a4f 0bda73f0 b2acf943 55424ff0 388d4b9c",
    ),
};

test "validateSecretKey accepts canonical non-zero keys and rejects boundaries" {
    // Valid secret keys: 1, 2, l - 2, l - 1, and typical 446-bit keys.
    try validateSecretKey(bytesFromU8(1));
    try validateSecretKey(bytesFromU8(2));
    try validateSecretKey(scalar_l_minus_2);
    try validateSecretKey(scalar_l_minus_1);
    try validateSecretKey(deterministicScalarBytes(37, 13, 0x2a));
    try validateSecretKey(deterministicScalarBytes(53, 91, 0x3f));

    // Verify our hardcoded l - 1 matches Scalar.zero.sub(Scalar.one).
    try testing.expectEqual(Scalar.zero.sub(Scalar.one).toBytes(), scalar_l_minus_1);

    // Invalid secret keys: 0, l, l + 1, 2^446, 2^448 - 1.
    try testing.expectError(error.InvalidSecretKey, validateSecretKey(scalar_zero));
    try testing.expectError(error.InvalidSecretKey, validateSecretKey(scalar_l));
    try testing.expectError(error.InvalidSecretKey, validateSecretKey(scalar_l_plus_1));
    try testing.expectError(error.InvalidSecretKey, validateSecretKey(scalar_pow446));
    try testing.expectError(error.InvalidSecretKey, validateSecretKey(all_ff));
}

test "validatePublicKey accepts valid encodings and rejects identity and invalid encodings" {
    // Accepts canonical generator B[1] and non-identity multiples B[2]..B[15].
    for (1..16) |k| {
        try validatePublicKey(rfc9496_generator_multiples[k]);
    }

    // Accepts public keys derived from typical and boundary secret keys.
    try validatePublicKey(try derivePublicKey(scalar_l_minus_1));
    try validatePublicKey(try derivePublicKey(deterministicScalarBytes(41, 17, 0x25)));

    // Rejects identity (00..00).
    try testing.expectError(error.InvalidPublicKey, validatePublicKey(rfc9496_generator_multiples[0]));

    // Rejects boundary non-canonical field encodings (p, p + 1, 2^448 - 1).
    try testing.expectError(error.InvalidPublicKey, validatePublicKey(field_p));
    try testing.expectError(error.InvalidPublicKey, validatePublicKey(field_p_plus_1));
    try testing.expectError(error.InvalidPublicKey, validatePublicKey(all_ff));

    // Rejects all 21 RFC 9496 Appendix B.2 invalid encodings
    // (non-canonical field elements, negative field elements, non-square x^2).
    for (rfc9496_invalid_encodings) |invalid_pk| {
        try testing.expectError(error.InvalidPublicKey, validatePublicKey(invalid_pk));
    }
}

test "derivePublicKey matches RFC 9496 Appendix B.1 generator multiples" {
    // derivePublicKey(1) == generator (6666...3333...),
    // derivePublicKey(2) == B[2] (c898eb4f...b2116e75), and all B[1]..B[15].
    for (1..16) |k| {
        const sk = bytesFromU8(@intCast(k));
        const pk = try derivePublicKey(sk);
        try testing.expectEqual(rfc9496_generator_multiples[k], pk);
    }

    // (l - 1) * G == -G.
    const pk_lm1 = try derivePublicKey(scalar_l_minus_1);
    try testing.expectEqual(Element.generator.neg().encode(), pk_lm1);

    // Rejects invalid secret keys.
    try testing.expectError(error.InvalidSecretKey, derivePublicKey(scalar_zero));
    try testing.expectError(error.InvalidSecretKey, derivePublicKey(scalar_l));
    try testing.expectError(error.InvalidSecretKey, derivePublicKey(scalar_l_plus_1));
    try testing.expectError(error.InvalidSecretKey, derivePublicKey(all_ff));
}

test "homomorphic additive tweaking across boundary and wrap-around cases" {
    const sk_typical_a = deterministicScalarBytes(37, 13, 0x2a);
    const sk_typical_b = deterministicScalarBytes(71, 7, 0x3e);
    const tweak_large_a = deterministicScalarBytes(53, 91, 0x31);
    const tweak_large_b = deterministicScalarBytes(97, 211, 0x3f);

    const test_keys = [_]SecretKey{
        bytesFromU8(1),
        bytesFromU8(2),
        scalar_l_minus_1,
        sk_typical_a,
        sk_typical_b,
    };

    const test_tweaks = [_]Tweak{
        scalar_zero,
        bytesFromU8(1),
        bytesFromU8(2),
        scalar_l_minus_1,
        tweak_large_a,
        tweak_large_b,
    };

    for (test_keys) |sk| {
        const pk = try derivePublicKey(sk);
        const x = try Scalar.fromBytesCanonical(sk);

        // Zero tweak is a valid canonical identity operation.
        try testing.expectEqual(sk, try tweakAddSecret(sk, scalar_zero));
        try testing.expectEqual(pk, try tweakAddPublic(pk, scalar_zero));

        for (test_tweaks) |tweak| {
            const t = try Scalar.fromBytesCanonical(tweak);
            if (x.add(t).isZero()) {
                // Exact cancellation pairs are verified separately below.
                try testing.expectError(error.InvalidSecretKey, tweakAddSecret(sk, tweak));
                try testing.expectError(error.InvalidPublicKey, tweakAddPublic(pk, tweak));
                continue;
            }

            const tweaked_sk = try tweakAddSecret(sk, tweak);
            const tweaked_pk = try tweakAddPublic(pk, tweak);
            try validateSecretKey(tweaked_sk);
            try validatePublicKey(tweaked_pk);
            try testing.expectEqual(try derivePublicKey(tweaked_sk), tweaked_pk);
        }
    }

    // Explicit RFC 9496 vector checks and wrap-around modulo l:
    // (1 + 1) * G == B[2], (2 + 13) * G == B[15], ((l - 1) + 2) mod l == 1 -> B[1].
    try testing.expectEqual(rfc9496_generator_multiples[2], try tweakAddPublic(rfc9496_generator_multiples[1], bytesFromU8(1)));
    try testing.expectEqual(rfc9496_generator_multiples[15], try tweakAddPublic(rfc9496_generator_multiples[2], bytesFromU8(13)));
    const wrapped_sk = try tweakAddSecret(scalar_l_minus_1, bytesFromU8(2));
    try testing.expectEqual(bytesFromU8(1), wrapped_sk);
    const wrapped_pk = try tweakAddPublic(try derivePublicKey(scalar_l_minus_1), bytesFromU8(2));
    try testing.expectEqual(rfc9496_generator_multiples[1], wrapped_pk);
}

test "tweak cancellation returns InvalidSecretKey and InvalidPublicKey" {
    const test_keys = [_]SecretKey{
        bytesFromU8(1),
        bytesFromU8(2),
        scalar_l_minus_1,
        deterministicScalarBytes(37, 13, 0x2a),
        deterministicScalarBytes(83, 19, 0x3b),
    };

    for (test_keys) |sk| {
        const pk = try derivePublicKey(sk);
        const x = try Scalar.fromBytesCanonical(sk);
        const cancel_tweak: Tweak = x.neg().toBytes(); // l - sk

        try testing.expectError(error.InvalidSecretKey, tweakAddSecret(sk, cancel_tweak));
        try testing.expectError(error.InvalidPublicKey, tweakAddPublic(pk, cancel_tweak));
    }
}

test "invalid tweaks and invalid keys return exact errors" {
    const valid_sk = deterministicScalarBytes(29, 5, 0x21);
    const valid_pk = try derivePublicKey(valid_sk);

    // Invalid tweaks (>= l) must fail with error.InvalidTweak on both functions.
    const invalid_tweaks = [_]Tweak{
        scalar_l,
        scalar_l_plus_1,
        scalar_pow446,
        all_ff,
    };
    for (invalid_tweaks) |bad_tweak| {
        try testing.expectError(error.InvalidTweak, tweakAddSecret(valid_sk, bad_tweak));
        try testing.expectError(error.InvalidTweak, tweakAddPublic(valid_pk, bad_tweak));
    }

    // Invalid secret keys must fail with error.InvalidSecretKey on tweakAddSecret.
    const invalid_sks = [_]SecretKey{
        scalar_zero,
        scalar_l,
        scalar_l_plus_1,
        all_ff,
    };
    for (invalid_sks) |bad_sk| {
        try testing.expectError(error.InvalidSecretKey, tweakAddSecret(bad_sk, scalar_zero));
        try testing.expectError(error.InvalidSecretKey, tweakAddSecret(bad_sk, bytesFromU8(1)));
    }

    // Invalid public keys (identity and RFC 9496 B.2 samples) must fail with error.InvalidPublicKey.
    try testing.expectError(error.InvalidPublicKey, tweakAddPublic(rfc9496_generator_multiples[0], scalar_zero));
    try testing.expectError(error.InvalidPublicKey, tweakAddPublic(rfc9496_generator_multiples[0], bytesFromU8(1)));
    try testing.expectError(error.InvalidPublicKey, tweakAddPublic(rfc9496_invalid_encodings[0], bytesFromU8(1)));
    try testing.expectError(error.InvalidPublicKey, tweakAddPublic(rfc9496_invalid_encodings[7], bytesFromU8(1)));
    try testing.expectError(error.InvalidPublicKey, tweakAddPublic(rfc9496_invalid_encodings[14], bytesFromU8(1)));
}

test "constant-time taint check with timing_safe classify/declassify" {
    const ts = std.crypto.timing_safe;

    var sk: SecretKey = deterministicScalarBytes(41, 17, 0x25);
    var tweak: Tweak = deterministicScalarBytes(67, 103, 0x19);

    const expected_pk = try derivePublicKey(sk);
    const expected_tweaked_sk = try tweakAddSecret(sk, tweak);
    const expected_tweaked_pk = try tweakAddPublic(expected_pk, tweak);

    // Mark secret key and tweak as classified (undefined under Valgrind memcheck).
    ts.classify(&sk);
    ts.classify(&tweak);

    var pk = try derivePublicKey(sk);
    var tweaked_sk = try tweakAddSecret(sk, tweak);
    var tweaked_pk = try tweakAddPublic(expected_pk, tweak);

    // Declassify outputs and inputs before performing public assertions.
    ts.declassify(&pk);
    ts.declassify(&tweaked_sk);
    ts.declassify(&tweaked_pk);
    ts.declassify(&sk);
    ts.declassify(&tweak);

    try testing.expectEqual(expected_pk, pk);
    try testing.expectEqual(expected_tweaked_sk, tweaked_sk);
    try testing.expectEqual(expected_tweaked_pk, tweaked_pk);
    try testing.expectEqual(try derivePublicKey(tweaked_sk), tweaked_pk);
}

test "KeyPair construction, tweaking, ordering, sorting, and zeroize" {
    var seed_a: [112]u8 = undefined;
    var seed_b: [112]u8 = undefined;
    for (0..112) |i| {
        seed_a[i] = @truncate(i * 53 + 17);
        seed_b[i] = @truncate(i * 97 + 41);
    }

    var kp_a = try KeyPair.fromSeedWide(seed_a);
    defer kp_a.zeroize();
    var kp_b = try Keypair.fromBytesWide(seed_b);
    defer kp_b.zeroize();

    try kp_a.validate();
    try kp_b.validate();
    try testing.expectEqual(try derivePublicKey(kp_a.secret_key), kp_a.public_key);
    try testing.expect(kp_a.eql(try KeyPair.fromSecretKey(kp_a.secret_key)));
    try testing.expect(!kp_a.eql(kp_b));

    // Reject near-tampered cached public key and mismatching fields in eql.
    var tampered = kp_a;
    defer tampered.zeroize();
    tampered.public_key[55] ^= 0x02;
    try testing.expectError(error.InvalidPublicKey, tampered.validate());
    try testing.expect(!kp_a.eql(tampered));

    var same_pk_diff_sk = kp_a;
    defer same_pk_diff_sk.zeroize();
    same_pk_diff_sk.secret_key = kp_b.secret_key;
    try testing.expect(!kp_a.eql(same_pk_diff_sk));

    // Constant-time KeyPair selection and conditional swap.
    try testing.expect(KeyPair.ctSelect(kp_a, kp_b, 0).eql(kp_a));
    try testing.expect(KeyPair.ctSelect(kp_a, kp_b, 1).eql(kp_b));
    var swap_kp1 = kp_a;
    defer swap_kp1.zeroize();
    var swap_kp2 = kp_b;
    defer swap_kp2.zeroize();
    KeyPair.ctCondSwap(&swap_kp1, &swap_kp2, 0);
    try testing.expect(swap_kp1.eql(kp_a) and swap_kp2.eql(kp_b));
    KeyPair.ctCondSwap(&swap_kp1, &swap_kp2, 1);
    try testing.expect(swap_kp1.eql(kp_b) and swap_kp2.eql(kp_a));

    // Reject zero wide seed and invalid secret keys.
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSeedWide(@splat(0)));
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(scalar_zero));
    try testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(scalar_l));

    // Tweaking preserves public key homomorphism and rejects cancellation.
    const tweak = deterministicScalarBytes(23, 11, 0x1F);
    var kp_tweaked = try kp_a.tweakAdd(tweak);
    defer kp_tweaked.zeroize();
    try testing.expectEqual(try tweakAddPublic(kp_a.public_key, tweak), kp_tweaked.public_key);

    const x = try Scalar.fromBytesCanonical(kp_a.secret_key);
    try testing.expectError(error.InvalidSecretKey, kp_a.tweakAdd(x.neg().toBytes()));

    // Branchless orderPublicKeys matches sortPublicKeys and std.mem.order.
    const ord_ab = orderPublicKeys(kp_a.public_key, kp_b.public_key);
    const ord_ba = orderPublicKeys(kp_b.public_key, kp_a.public_key);
    try testing.expectEqual(ord_ab.lo, ord_ba.lo);
    try testing.expectEqual(ord_ab.hi, ord_ba.hi);
    try testing.expect(std.mem.order(u8, &ord_ab.lo, &ord_ab.hi) != .gt);

    var list = [_]PublicKey{
        rfc9496_generator_multiples[3],
        rfc9496_generator_multiples[1],
        rfc9496_generator_multiples[2],
    };
    sortPublicKeys(&list);
    try testing.expect(std.mem.order(u8, &list[0], &list[1]) != .gt);
    try testing.expect(std.mem.order(u8, &list[1], &list[2]) != .gt);

    // Zeroize wipes secret_key and public_key, and zeroizeElement wipes Element bytes.
    kp_tweaked.zeroize();
    try testing.expectEqual(scalar_zero, kp_tweaked.secret_key);
    try testing.expectEqual(scalar_zero, kp_tweaked.public_key);
    var elem = Element.generator;
    zeroizeElement(&elem);
    for (std.mem.asBytes(&elem)) |b| {
        try testing.expectEqual(@as(u8, 0), b);
    }
}

test "constant-time 56-byte equality, zero check, lexicographical order, select, and swap" {
    try testing.expect(ctIsZero56(@splat(0)));
    try testing.expect(!ctIsZero56(@splat(0x55)));

    var a: [56]u8 = @splat(0x55);
    var b: [56]u8 = @splat(0x55);
    try testing.expect(ctEql56(a, b));
    try testing.expectEqual(@as(u1, 1), ctEql56Bit(&a, &b));
    try testing.expectEqual(@as(u1, 0), ctLessThan56(&a, &b));
    try testing.expectEqual(@as(u1, 0), ctLessThan56(&b, &a));

    // Check every byte position and single-bit boundary (including 0x00 vs 0xFF).
    for (0..56) |pos| {
        var nz: [56]u8 = @splat(0);
        for (0..8) |bit| {
            nz[pos] = @as(u8, 1) << @intCast(bit);
            try testing.expect(!ctIsZero56(nz));
        }

        a = @splat(0x80);
        b = @splat(0x80);
        a[pos] = 0x7f;
        b[pos] = 0x80;
        if (pos + 1 < 56) {
            a[55] = 0xff;
            b[55] = 0x00;
        }
        try testing.expect(!ctEql56(a, b));
        try testing.expectEqual(@as(u1, 1), ctLessThan56(&a, &b));
        try testing.expectEqual(@as(u1, 0), ctLessThan56(&b, &a));

        const ord_ab = orderPublicKeys(a, b);
        const ord_ba = orderPublicKeys(b, a);
        try testing.expectEqual(a, ord_ab.lo);
        try testing.expectEqual(b, ord_ab.hi);
        try testing.expectEqual(a, ord_ba.lo);
        try testing.expectEqual(b, ord_ba.hi);

        try testing.expectEqualSlices(u8, &a, &ctSelect56(&a, &b, 0));
        try testing.expectEqualSlices(u8, &b, &ctSelect56(&a, &b, 1));

        var x = a;
        var y = b;
        ctCondSwap56(&x, &y, 0);
        try testing.expectEqualSlices(u8, &a, &x);
        try testing.expectEqualSlices(u8, &b, &y);
        ctCondSwap56(&x, &y, 1);
        try testing.expectEqualSlices(u8, &b, &x);
        try testing.expectEqualSlices(u8, &a, &y);
    }

    // Borrow propagation across every 32-bit word boundary in ctLessThan56 / orderPublicKeys.
    for (0..13) |w| {
        a = @splat(0x55);
        b = @splat(0x55);
        std.mem.writeInt(u32, a[w * 4 ..][0..4], 0x7FFF_FFFF, .big);
        std.mem.writeInt(u32, b[w * 4 ..][0..4], 0x8000_0000, .big);
        std.mem.writeInt(u32, a[(w + 1) * 4 ..][0..4], 0xFFFF_FFFF, .big);
        std.mem.writeInt(u32, b[(w + 1) * 4 ..][0..4], 0x0000_0000, .big);

        try testing.expectEqual(@as(u1, 1), ctLessThan56(&a, &b));
        try testing.expectEqual(@as(u1, 0), ctLessThan56(&b, &a));
        const ab = orderPublicKeys(a, b);
        const ba = orderPublicKeys(b, a);
        try testing.expectEqual(a, ab.lo);
        try testing.expectEqual(b, ab.hi);
        try testing.expectEqual(a, ba.lo);
        try testing.expectEqual(b, ba.hi);
    }

    // Word-aligned wipe clears all bytes.
    var aligned_buf: [56]u8 align(@alignOf(usize)) = @splat(0xA5);
    wipeAligned(56, &aligned_buf);
    try testing.expect(ctIsZero56(aligned_buf));
}

test "oblivious sortPublicKeys matches lexicographical order across sizes 0..33 and duplicates" {
    const refLessThan = struct {
        fn lt(_: void, lhs: PublicKey, rhs: PublicKey) bool {
            return std.mem.order(u8, &lhs, &rhs) == .lt;
        }
    }.lt;

    var empty: [0]PublicKey = .{};
    sortPublicKeys(&empty);

    var buf_actual: [33]PublicKey = undefined;
    var buf_expect: [33]PublicKey = undefined;

    for (1..34) |n| {
        // 1. Pseudo-random keys with intentional collisions and shared prefixes.
        for (0..n) |i| {
            for (0..56) |b_idx| {
                buf_actual[i][b_idx] = @as(u8, @truncate(b_idx)) *% @as(u8, @truncate(i * 37 + 11)) +% @as(u8, @truncate(n * 19 + i * 7));
            }
            if (i >= 2 and i % 3 == 0) {
                buf_actual[i] = buf_actual[i / 2]; // exact duplicate
            } else if (i >= 1 and i % 4 == 1) {
                buf_actual[i] = buf_actual[i - 1];
                buf_actual[i][55] ^= 0x01; // differ only in LSB
            }
        }
        @memcpy(buf_expect[0..n], buf_actual[0..n]);
        sortPublicKeys(buf_actual[0..n]);
        std.mem.sort(PublicKey, buf_expect[0..n], {}, refLessThan);
        for (0..n) |i| try testing.expectEqual(buf_expect[i], buf_actual[i]);

        // 2. Strictly reverse-sorted input.
        for (0..n) |i| buf_actual[i] = buf_expect[n - 1 - i];
        sortPublicKeys(buf_actual[0..n]);
        for (0..n) |i| try testing.expectEqual(buf_expect[i], buf_actual[i]);
    }
}
