//! Constant-time scalar arithmetic modulo the Decaf448 prime group order `l`
//! (RFC 9496 Section 5 and Section 5.4).
//!
//! Group order (RFC 9496 §5):
//!   l = 2^446 - c
//!   c = 13818066809895115352007386748515426880336692474882178609894547503885
//!     = 0x8335dc163bb124b65129c96fde933d8d723a70aadc873d6d54a7bb0d
//! Note that `2^223 < c < 2^224` (exact width 224 bits = 7 `u32` limbs).
//!
//! Design invariants:
//! - Pure freestanding Zig: no libc, no allocator, no `u128` anywhere (only
//!   `u32 * u32 -> u64` wide multiplies), zero division/modulo instructions,
//!   and zero secret-dependent branches or table lookups.
//! - Every `Scalar` stores 14 little-endian radix-2^32 limbs strictly reduced
//!   to the canonical range `[0, l - 1]`.
//! - Both `Scalar.mul` (14x14 schoolbook product) and `Scalar.fromBytesWide`
//!   (RFC 9496 §5.4 112-byte uniform reduction) delegate to the same 28-limb
//!   Solinas folding routine `reduce28Limbs` using `2^446 == c (mod l)`.

const std = @import("std");
const field = @import("field.zig");
const ctMask = field.ctMask;
const ctBarrierU32 = field.ctBarrierU32;

/// Decaf448 prime group order `l = 2^446 - c` in 14 little-endian `u32` limbs
/// (RFC 9496 §5).
const l_limbs: [14]u32 = .{
    0xab5844f3, 0x2378c292, 0x8dc58f55, 0x216cc272,
    0xaed63690, 0xc44edb49, 0x7cca23e9, 0xffffffff,
    0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    0xffffffff, 0x3fffffff,
};

/// Solinas reduction constant `c = 2^446 - l` in 7 little-endian `u32` limbs
/// (`2^223 < c < 2^224`, 224 bits).
const c_limbs: [7]u32 = .{
    0x54a7bb0d, 0xdc873d6d, 0x723a70aa, 0xde933d8d,
    0x5129c96f, 0x3bb124b6, 0x8335dc16,
};

/// Canonical element of the scalar field Z_l (`[0, l - 1]`) for Decaf448
/// (RFC 9496 §5). Stored as 14 little-endian radix-2^32 limbs.
pub const Scalar = struct {
    limbs: [14]u32,

    /// Additive identity `0 mod l`.
    pub const zero: Scalar = .{ .limbs = @splat(0) };

    /// Multiplicative identity `1 mod l`.
    pub const one: Scalar = .{ .limbs = .{ 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } };

    /// Decodes a canonical 56-byte little-endian scalar strictly in `[0, l - 1]`.
    /// Returns `error.InvalidScalar` if the integer value is `>= l`.
    ///
    /// Performs the full 14-limb comparison via constant-time subtraction of `l`
    /// before checking the validation outcome.
    pub fn fromBytesCanonical(bytes: [56]u8) error{InvalidScalar}!Scalar {
        var limbs: [14]u32 = undefined;
        inline for (0..14) |i| {
            limbs[i] = std.mem.readInt(u32, bytes[i * 4 ..][0..4], .little);
        }
        var diff = subRaw(limbs, l_limbs);
        defer wipe(&diff.limbs);

        // Strictly canonical iff limbs < l, i.e., `limbs - l` underflows (borrow == 1).
        if (ctMask(diff.borrow) == 0) {
            wipe(&limbs);
            return error.InvalidScalar;
        }
        return .{ .limbs = limbs };
    }

    /// Reduces a 112-byte (896-bit) little-endian unsigned integer modulo `l`
    /// in constant time (RFC 9496 §5.4 wide scalar reduction width, statistical
    /// bias `< 2^-448` for uniform inputs).
    pub fn fromBytesWide(bytes: [112]u8) Scalar {
        var wide: [28]u32 = undefined;
        defer wipe(&wide);
        inline for (0..28) |i| {
            wide[i] = std.mem.readInt(u32, bytes[i * 4 ..][0..4], .little);
        }
        return reduce28Limbs(wide);
    }

    /// Encodes this canonical scalar as 56 little-endian bytes.
    pub fn toBytes(self: Scalar) [56]u8 {
        var out: [56]u8 = undefined;
        inline for (0..14) |i| {
            std.mem.writeInt(u32, out[i * 4 ..][0..4], self.limbs[i], .little);
        }
        return out;
    }

    /// Returns `(self + other) mod l` in constant time.
    ///
    /// Invariant: since `self, other <= l - 1`, `self + other <= 2*l - 2 < 2^447 < 2^448`,
    /// so no carry escapes limb 13 and a single conditional subtraction of `l`
    /// yields the canonical result in `[0, l - 1]`.
    pub fn add(self: Scalar, other: Scalar) Scalar {
        var sum = addRaw(self.limbs, other.limbs);
        defer wipe(&sum.limbs);
        return .{ .limbs = condSubL(sum.limbs) };
    }

    /// Returns `(self - other) mod l` in constant time.
    ///
    /// Computes `self - other` modulo 2^448 and conditionally adds `l` when the
    /// subtraction borrows, yielding the canonical result in `[0, l - 1]`.
    pub fn sub(self: Scalar, other: Scalar) Scalar {
        var diff = subRaw(self.limbs, other.limbs);
        defer wipe(&diff.limbs);

        const add_l_mask = ctMask(diff.borrow);
        var out: [14]u32 = undefined;
        var carry: u1 = 0;
        inline for (0..14) |i| {
            const masked_l = l_limbs[i] & add_l_mask;
            const s1 = @addWithOverflow(diff.limbs[i], masked_l);
            const s2 = @addWithOverflow(s1[0], carry);
            out[i] = s2[0];
            carry = s1[1] | s2[1];
        }
        return .{ .limbs = out };
    }

    /// Returns `(-self) mod l` in constant time (`neg(0) == 0`).
    pub fn neg(self: Scalar) Scalar {
        return zero.sub(self);
    }

    /// Returns `(self * other) mod l` in constant time.
    ///
    /// Computes the exact 28-limb (896-bit) 14x14 schoolbook product using only
    /// `u32 * u32 -> u64` widens (peak accumulator `(2^32 - 1)^2 + 2*(2^32 - 1) = 2^64 - 1`)
    /// and reduces modulo `l` via `reduce28Limbs`.
    pub fn mul(self: Scalar, other: Scalar) Scalar {
        var prod: [28]u32 = @splat(0);
        defer wipe(&prod);

        inline for (0..14) |i| {
            var carry: u64 = 0;
            const a_i: u64 = self.limbs[i];
            inline for (0..14) |j| {
                const acc: u64 = a_i *% @as(u64, other.limbs[j]) +% @as(u64, prod[i + j]) +% carry;
                prod[i + j] = @truncate(acc);
                carry = acc >> 32;
            }
            // `prod[i + 14]` has not been written by prior outer iterations and is 0.
            prod[i + 14] = @truncate(carry);
        }

        return reduce28Limbs(prod);
    }

    /// Constant-time selection using a precomputed `0` / `0xFFFF_FFFF` mask.
    pub inline fn ctSelectMask(a: Scalar, b: Scalar, mask: u32) Scalar {
        var out: [14]u32 = undefined;
        inline for (0..14) |i| {
            out[i] = a.limbs[i] ^ (mask & (a.limbs[i] ^ b.limbs[i]));
        }
        return .{ .limbs = out };
    }

    /// Constant-time conditional selection: returns `b` when `cond == 1`, `a` when `0`.
    pub inline fn ctSelect(a: Scalar, b: Scalar, cond: u1) Scalar {
        return ctSelectMask(a, b, ctMask(cond));
    }

    /// Constant-time conditional in-place swap of two scalars when `swap == 1`.
    pub inline fn ctCondSwap(a: *Scalar, b: *Scalar, swap: u1) void {
        const mask = ctMask(swap);
        inline for (0..14) |i| {
            const diff = (a.limbs[i] ^ b.limbs[i]) & mask;
            a.limbs[i] ^= diff;
            b.limbs[i] ^= diff;
        }
    }

    /// Returns `true` iff `self == 0` via constant-time OR-reduction over all 14 limbs.
    pub fn isZero(self: Scalar) bool {
        var acc: u32 = 0;
        inline for (0..14) |i| {
            acc |= self.limbs[i];
        }
        // `(acc | -acc) >> 31` is 1 iff `acc != 0`, 0 iff `acc == 0`.
        const eq_zero: u1 = @truncate(((acc | (0 -% acc)) >> 31) ^ 1);
        return @bitCast(@as(u1, @truncate(ctBarrierU32(eq_zero))));
    }

    /// Returns `true` iff `self == other` via constant-time XOR-OR-reduction over all 14 limbs.
    pub fn ctEql(self: Scalar, other: Scalar) bool {
        var diff: u32 = 0;
        inline for (0..14) |i| {
            diff |= self.limbs[i] ^ other.limbs[i];
        }
        const eq: u1 = @truncate(((diff | (0 -% diff)) >> 31) ^ 1);
        return @bitCast(@as(u1, @truncate(ctBarrierU32(eq))));
    }

    /// Extracts bit `index` (`0` = LSB, `447` = MSB) of this canonical scalar
    /// in constant time with respect to `self`.
    ///
    /// `index` must be a public loop counter strictly less than 448 (bits 446
    /// and 447 are always 0 for canonical scalars `< l < 2^446`).
    pub fn bit(self: Scalar, index: u9) u1 {
        std.debug.assert(index < 448);
        const limb_idx: usize = @intCast(index >> 5);
        const bit_idx: u5 = @truncate(index);
        return @truncate(self.limbs[limb_idx] >> bit_idx);
    }

    /// Securely wipes all limbs in memory to prevent secret data remanence.
    pub fn zeroize(self: *Scalar) void {
        if (!@inComptime()) {
            std.crypto.secureZero(u32, &self.limbs);
        }
    }
};

/// Wipes a temporary limb buffer at runtime without blocking comptime evaluation.
inline fn wipe(buf: []u32) void {
    if (!@inComptime()) {
        std.crypto.secureZero(u32, buf);
    }
}

/// Branchless 14-limb unsigned addition returning `(a + b mod 2^448, carry)`.
inline fn addRaw(a: [14]u32, b: [14]u32) struct { limbs: [14]u32, carry: u1 } {
    var out: [14]u32 = undefined;
    var carry: u1 = 0;
    inline for (0..14) |i| {
        const s1 = @addWithOverflow(a[i], b[i]);
        const s2 = @addWithOverflow(s1[0], carry);
        out[i] = s2[0];
        carry = s1[1] | s2[1];
    }
    return .{ .limbs = out, .carry = carry };
}

/// Branchless 14-limb unsigned subtraction returning `(a - b mod 2^448, borrow)`.
inline fn subRaw(a: [14]u32, b: [14]u32) struct { limbs: [14]u32, borrow: u1 } {
    var out: [14]u32 = undefined;
    var borrow: u1 = 0;
    inline for (0..14) |i| {
        const d1 = @subWithOverflow(a[i], b[i]);
        const d2 = @subWithOverflow(d1[0], borrow);
        out[i] = d2[0];
        borrow = d1[1] | d2[1];
    }
    return .{ .limbs = out, .borrow = borrow };
}

/// Constant-time conditional subtraction of `l`: returns `x - l` if `x >= l`, else `x`.
inline fn condSubL(x: [14]u32) [14]u32 {
    var diff = subRaw(x, l_limbs);
    defer wipe(&diff.limbs);

    // borrow == 1 iff x < l (keep x); borrow == 0 iff x >= l (select diff).
    const keep_x = ctMask(diff.borrow);
    var out: [14]u32 = undefined;
    inline for (0..14) |i| {
        out[i] = diff.limbs[i] ^ (keep_x & (x[i] ^ diff.limbs[i]));
    }
    return out;
}

/// Computes `hi * c` in `hi_len + 7` little-endian `u32` limbs using only
/// `u32 * u32 -> u64` multiplies.
///
/// Peak accumulator: `(2^32 - 1)^2 + 2*(2^32 - 1) = 2^64 - 1 < 2^64` (never overflows).
inline fn mulC(comptime hi_len: usize, hi: [hi_len]u32) [hi_len + 7]u32 {
    var out: [hi_len + 7]u32 = @splat(0);
    inline for (0..hi_len) |i| {
        var carry: u64 = 0;
        const h: u64 = hi[i];
        inline for (0..7) |j| {
            const acc: u64 = h *% @as(u64, c_limbs[j]) +% @as(u64, out[i + j]) +% carry;
            out[i + j] = @truncate(acc);
            carry = acc >> 32;
        }
        // `out[i + 7]` has not been written by prior outer iterations and is 0.
        out[i + 7] = @truncate(carry);
    }
    return out;
}

/// Adds the low 446 bits of `src` (`src[0..13]` and `src[13] & 0x3FFF_FFFF`)
/// into `dst` (`dst_len >= 14`), propagating carry across all remaining limbs.
inline fn addLow446(comptime dst_len: usize, dst: *[dst_len]u32, src: *const [14]u32) void {
    var carry: u64 = 0;
    inline for (0..13) |i| {
        const sum: u64 = @as(u64, dst[i]) +% @as(u64, src[i]) +% carry;
        dst[i] = @truncate(sum);
        carry = sum >> 32;
    }
    const sum13: u64 = @as(u64, dst[13]) +% @as(u64, src[13] & 0x3FFF_FFFF) +% carry;
    dst[13] = @truncate(sum13);
    carry = sum13 >> 32;
    inline for (14..dst_len) |i| {
        const sum: u64 = @as(u64, dst[i]) +% carry;
        dst[i] = @truncate(sum);
        carry = sum >> 32;
    }
}

/// Reduces an 896-bit unsigned integer (`wide`, 28 little-endian `u32` limbs)
/// modulo `l = 2^446 - c` using 3 deterministic Solinas folding rounds
/// (`2^446 == c (mod l)`) followed by 2 constant-time conditional subtractions of `l`.
///
/// Exact worst-case bounds (achieved at `wide = 2^896 - 1`):
/// - Input:   X0 <= 2^896 - 1              (28 limbs, 896 bits)
/// - Round 1: hi1 = floor(X0 / 2^446) < 2^450 (15 limbs, hi1[14] <= 3)
///            X1 = lo(X0) + hi1 * c < 2^674   (22 limbs, r1[21] <= 3)
/// - Round 2: hi2 = floor(X1 / 2^446) < 2^228 (8 limbs,  hi2[7] <= 15)
///            X2 = lo(X1) + hi2 * c < 2^451   (15 limbs, r2[14] <= 4)
/// - Round 3: hi3 = floor(X2 / 2^446) <= 17   (1 limb)
///            X3 = lo(X2) + hi3 * c < 2^446 + 17*c < 2*l < 2^447 (14 limbs)
/// - Final:   2 constant-time conditional subtractions of `l` produce `[0, l - 1]`.
fn reduce28Limbs(wide: [28]u32) Scalar {
    // Round 1: 896 bits (28 limbs) -> < 2^674 (22 limbs).
    var hi1: [15]u32 = undefined;
    defer wipe(&hi1);
    inline for (0..14) |i| {
        hi1[i] = (wide[13 + i] >> 30) | (wide[14 + i] << 2);
    }
    hi1[14] = wide[27] >> 30;

    var r1 = mulC(15, hi1);
    defer wipe(&r1);
    addLow446(22, &r1, wide[0..14]);

    // Round 2: < 2^674 (22 limbs) -> < 2^451 (15 limbs).
    // Since X1 < 2^674, r1[21] <= 3 (bits 2..31 are 0), so hi2 fits in 8 limbs.
    var hi2: [8]u32 = undefined;
    defer wipe(&hi2);
    inline for (0..8) |i| {
        hi2[i] = (r1[13 + i] >> 30) | (r1[14 + i] << 2);
    }

    var r2 = mulC(8, hi2);
    defer wipe(&r2);
    addLow446(15, &r2, r1[0..14]);

    // Round 3: < 2^451 (15 limbs) -> < 2^446 + 17*c < 2*l < 2^447 (14 limbs).
    // Since X2 < 2^451, r2[14] <= 4 and hi3 <= 17.
    const hi3: u64 = (r2[13] >> 30) | (r2[14] << 2);

    var r3: [14]u32 = undefined;
    inline for (0..13) |i| {
        r3[i] = r2[i];
    }
    r3[13] = r2[13] & 0x3FFF_FFFF;

    var carry: u64 = 0;
    inline for (0..7) |j| {
        const acc: u64 = hi3 *% @as(u64, c_limbs[j]) +% @as(u64, r3[j]) +% carry;
        r3[j] = @truncate(acc);
        carry = acc >> 32;
    }
    inline for (7..14) |j| {
        const acc: u64 = @as(u64, r3[j]) +% carry;
        r3[j] = @truncate(acc);
        carry = acc >> 32;
    }

    // Two constant-time conditional subtractions of l guarantee canonical [0, l - 1].
    r3 = condSubL(r3);
    r3 = condSubL(r3);
    return .{ .limbs = r3 };
}

// ============================================================================
// Unit Tests
// ============================================================================

const testing = std.testing;

fn limbsToBytes56(limbs: [14]u32) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..14) |i| {
        std.mem.writeInt(u32, out[i * 4 ..][0..4], limbs[i], .little);
    }
    return out;
}

fn limbsToBytes112(limbs: [28]u32) [112]u8 {
    var out: [112]u8 = undefined;
    for (0..28) |i| {
        std.mem.writeInt(u32, out[i * 4 ..][0..4], limbs[i], .little);
    }
    return out;
}

fn lMinusOne() Scalar {
    var limbs = l_limbs;
    limbs[0] -= 1;
    return .{ .limbs = limbs };
}

fn lMinusTwo() Scalar {
    var limbs = l_limbs;
    limbs[0] -= 2;
    return .{ .limbs = limbs };
}

fn cAsScalar() Scalar {
    var limbs: [14]u32 = @splat(0);
    @memcpy(limbs[0..7], &c_limbs);
    return .{ .limbs = limbs };
}

/// Independent test helper: computes the exact 112-byte little-endian product
/// of two canonical scalars without invoking `Scalar.mul` or `u128`.
fn exactProductBytes(a: Scalar, b: Scalar) [112]u8 {
    var prod: [28]u32 = @splat(0);
    for (0..14) |i| {
        var carry: u64 = 0;
        for (0..14) |j| {
            const acc: u64 = @as(u64, a.limbs[i]) * @as(u64, b.limbs[j]) + @as(u64, prod[i + j]) + carry;
            prod[i + j] = @truncate(acc);
            carry = acc >> 32;
        }
        prod[i + 14] = @truncate(carry);
    }
    return limbsToBytes112(prod);
}

test "l and c constant identity: l + c == 2^446" {
    var c_ext: [14]u32 = @splat(0);
    @memcpy(c_ext[0..7], &c_limbs);

    const sum = addRaw(l_limbs, c_ext);
    try testing.expectEqual(@as(u1, 0), sum.carry);
    for (0..13) |i| {
        try testing.expectEqual(@as(u32, 0), sum.limbs[i]);
    }
    // 2^446 = 2^(13*32 + 30) -> limb 13 equals 0x4000_0000.
    try testing.expectEqual(@as(u32, 0x4000_0000), sum.limbs[13]);

    // Verify 2^223 < c < 2^224 (c is exactly 224 bits wide).
    try testing.expect(c_limbs[6] >= 0x8000_0000);
}

test "fromBytesCanonical boundary values and round-trip encoding" {
    // 0 -> accepted
    const zero_bytes: [56]u8 = @splat(0);
    const s0 = try Scalar.fromBytesCanonical(zero_bytes);
    try testing.expect(s0.ctEql(Scalar.zero));
    try testing.expectEqual(zero_bytes, s0.toBytes());

    // 1 -> accepted
    var one_bytes: [56]u8 = @splat(0);
    one_bytes[0] = 1;
    const s1 = try Scalar.fromBytesCanonical(one_bytes);
    try testing.expect(s1.ctEql(Scalar.one));
    try testing.expectEqual(one_bytes, s1.toBytes());

    // l - 1 -> accepted
    const lm1_bytes = limbsToBytes56(lMinusOne().limbs);
    const slm1 = try Scalar.fromBytesCanonical(lm1_bytes);
    try testing.expect(slm1.ctEql(lMinusOne()));
    try testing.expectEqual(lm1_bytes, slm1.toBytes());

    // l -> rejected
    const l_bytes = limbsToBytes56(l_limbs);
    try testing.expectError(error.InvalidScalar, Scalar.fromBytesCanonical(l_bytes));

    // l + 1 -> rejected
    var lp1_limbs = l_limbs;
    lp1_limbs[0] += 1;
    try testing.expectError(error.InvalidScalar, Scalar.fromBytesCanonical(limbsToBytes56(lp1_limbs)));

    // 2^446 -> rejected
    var pow446: [14]u32 = @splat(0);
    pow446[13] = 0x4000_0000;
    try testing.expectError(error.InvalidScalar, Scalar.fromBytesCanonical(limbsToBytes56(pow446)));

    // 2^448 - 1 (all 0xFF) -> rejected
    const all_ff: [56]u8 = @splat(0xFF);
    try testing.expectError(error.InvalidScalar, Scalar.fromBytesCanonical(all_ff));

    // Mid-limb boundary: limb 6 = l_limbs[6] - 1 with limbs 7..13 matching l -> accepted
    var just_below = l_limbs;
    just_below[6] -= 1;
    just_below[0] = 0xFFFF_FFFF;
    const jb_bytes = limbsToBytes56(just_below);
    const sjb = try Scalar.fromBytesCanonical(jb_bytes);
    try testing.expectEqual(jb_bytes, sjb.toBytes());

    // Mid-limb boundary: limb 6 = l_limbs[6] + 1 with limbs 7..13 matching l -> rejected
    var just_above = l_limbs;
    just_above[6] += 1;
    just_above[0] = 0;
    try testing.expectError(error.InvalidScalar, Scalar.fromBytesCanonical(limbsToBytes56(just_above)));
}

test "add, sub, neg wrap-around and algebraic identities" {
    const lm1 = lMinusOne();
    const lm2 = lMinusTwo();

    // Wrap-around near l and 0.
    try testing.expect(lm1.add(Scalar.one).ctEql(Scalar.zero));
    try testing.expect(Scalar.one.add(lm1).ctEql(Scalar.zero));
    try testing.expect(lm1.add(lm1).ctEql(lm2));
    try testing.expect(Scalar.zero.add(Scalar.zero).ctEql(Scalar.zero));

    try testing.expect(Scalar.zero.sub(Scalar.one).ctEql(lm1));
    try testing.expect(Scalar.zero.sub(Scalar.zero).ctEql(Scalar.zero));
    try testing.expect(Scalar.zero.sub(lm1).ctEql(Scalar.one));
    try testing.expect(lm1.sub(lm1).ctEql(Scalar.zero));
    try testing.expect(Scalar.one.sub(Scalar.one.add(Scalar.one)).ctEql(lm1));

    // Negation boundary cases.
    try testing.expect(Scalar.zero.neg().ctEql(Scalar.zero));
    try testing.expect(Scalar.one.neg().ctEql(lm1));
    try testing.expect(lm1.neg().ctEql(Scalar.one));

    // General test scalars.
    var a_bytes: [56]u8 = undefined;
    var b_bytes: [56]u8 = undefined;
    for (0..55) |i| {
        a_bytes[i] = @truncate(i * 37 + 13);
        b_bytes[i] = @truncate(i * 53 + 91);
    }
    a_bytes[55] = 0x2a;
    b_bytes[55] = 0x31;

    const a = try Scalar.fromBytesCanonical(a_bytes);
    const b = try Scalar.fromBytesCanonical(b_bytes);

    try testing.expect(a.add(a.neg()).ctEql(Scalar.zero));
    try testing.expect(a.neg().add(a).ctEql(Scalar.zero));
    try testing.expect(a.neg().neg().ctEql(a));
    try testing.expect(a.sub(b).ctEql(a.add(b.neg())));
    try testing.expect(a.add(b).sub(b).ctEql(a));
    try testing.expect(a.sub(b).add(b).ctEql(a));
    try testing.expect(a.add(b).ctEql(b.add(a)));
}

test "mul identities, wrap-around, and field laws" {
    const lm1 = lMinusOne();
    const c_scalar = cAsScalar();

    // Identities & wrap-around.
    try testing.expect(Scalar.zero.mul(lm1).ctEql(Scalar.zero));
    try testing.expect(lm1.mul(Scalar.zero).ctEql(Scalar.zero));
    try testing.expect(Scalar.one.mul(lm1).ctEql(lm1));
    try testing.expect(lm1.mul(Scalar.one).ctEql(lm1));
    try testing.expect(lm1.mul(lm1).ctEql(Scalar.one));

    // 2^223 * 2^223 == 2^446 == c (mod l).
    var pow223_limbs: [14]u32 = @splat(0);
    pow223_limbs[6] = 0x8000_0000;
    const pow223: Scalar = .{ .limbs = pow223_limbs };
    try testing.expect(pow223.mul(pow223).ctEql(c_scalar));

    // Construct three deterministic canonical scalars.
    var a_bytes: [56]u8 = undefined;
    var b_bytes: [56]u8 = undefined;
    var d_bytes: [56]u8 = undefined;
    for (0..55) |i| {
        a_bytes[i] = @truncate(i * 37 + 13);
        b_bytes[i] = @truncate(i * 53 + 91);
        d_bytes[i] = @truncate(i * 71 + 7);
    }
    a_bytes[55] = 0x2a;
    b_bytes[55] = 0x31;
    d_bytes[55] = 0x1c;

    const a = try Scalar.fromBytesCanonical(a_bytes);
    const b = try Scalar.fromBytesCanonical(b_bytes);
    const d = try Scalar.fromBytesCanonical(d_bytes);

    // Known reference product `(a * b) mod l` independently computed.
    const expected_ab: Scalar = .{ .limbs = .{
        0x2b685035, 0x265b3b41, 0x18dead9d, 0x29c1a3a6,
        0x626e6b9f, 0xac799472, 0x1e925680, 0x69c2bd79,
        0xceb3c05a, 0xe104ef94, 0x9bc3ca3f, 0x59433ec5,
        0xa46a54bb, 0x28cdd89a,
    } };
    try testing.expect(a.mul(b).ctEql(expected_ab));

    // (l - 1) * x == neg(x).
    try testing.expect(lm1.mul(a).ctEql(a.neg()));
    try testing.expect(a.mul(lm1).ctEql(a.neg()));

    // Commutativity, associativity, distributivity.
    try testing.expect(a.mul(b).ctEql(b.mul(a)));
    try testing.expect(a.mul(b).mul(d).ctEql(a.mul(b.mul(d))));
    try testing.expect(a.mul(b.add(d)).ctEql(a.mul(b).add(a.mul(d))));
    try testing.expect(b.add(d).mul(a).ctEql(b.mul(a).add(d.mul(a))));
}

test "fromBytesWide reference vectors and edge reductions" {
    const c_scalar = cAsScalar();
    const lm1 = lMinusOne();

    // 0 -> 0
    try testing.expect(Scalar.fromBytesWide(@splat(0)).ctEql(Scalar.zero));

    // l (padded to 112 bytes) -> 0
    var wide_l: [28]u32 = @splat(0);
    @memcpy(wide_l[0..14], &l_limbs);
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(wide_l)).ctEql(Scalar.zero));

    // l + 1 -> 1
    var wide_lp1 = wide_l;
    wide_lp1[0] += 1;
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(wide_lp1)).ctEql(Scalar.one));

    // l - 1 -> l - 1
    var wide_lm1 = wide_l;
    wide_lm1[0] -= 1;
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(wide_lm1)).ctEql(lm1));

    // 2 * l -> 0 (tests exact cancellation after conditional subtraction)
    const two_l = addRaw(l_limbs, l_limbs);
    var wide_2l: [28]u32 = @splat(0);
    @memcpy(wide_2l[0..14], &two_l.limbs);
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(wide_2l)).ctEql(Scalar.zero));

    // 2^446 - 1 == l + c - 1 -> c - 1 (hits X3 >= l with hi == 0)
    var wide_446m1: [28]u32 = @splat(0);
    for (0..13) |i| wide_446m1[i] = 0xFFFF_FFFF;
    wide_446m1[13] = 0x3FFF_FFFF;
    var c_minus_1 = c_scalar;
    c_minus_1.limbs[0] -= 1;
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(wide_446m1)).ctEql(c_minus_1));

    // 2^446 -> c
    var wide_446: [28]u32 = @splat(0);
    wide_446[13] = 0x4000_0000;
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(wide_446)).ctEql(c_scalar));

    // 2^448 -> 4 * c
    var wide_448: [28]u32 = @splat(0);
    wide_448[14] = 1;
    const four_c = c_scalar.add(c_scalar).add(c_scalar).add(c_scalar);
    const expected_4c: Scalar = .{ .limbs = .{
        0x529eec34, 0x721cf5b5, 0xc8e9c2ab, 0x7a4cf635,
        0x44a725bf, 0xeec492d9, 0x0cd77058, 0x00000002,
        0,          0,          0,          0,
        0,          0,
    } };
    try testing.expect(four_c.ctEql(expected_4c));
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(wide_448)).ctEql(expected_4c));

    // 2^895 -> independently verified `(2^895) mod l`
    var wide_895: [28]u32 = @splat(0);
    wide_895[27] = 0x8000_0000;
    const expected_895: Scalar = .{ .limbs = .{
        0x824dcdb0, 0xf1a9c92b, 0xe0d8caec, 0xbd799625,
        0xc4750c2c, 0x06b36f11, 0x2f726c1c, 0x570be7b9,
        0xd1e23e22, 0x8d4e60a5, 0xf2683857, 0x90295e5b,
        0xfc11db94, 0x1a01549c,
    } };
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(wide_895)).ctEql(expected_895));

    // 2^896 - 1 (all 0xFF, worst-case maximum input) -> `(2^896 - 1) mod l`
    const all_ff: [112]u8 = @splat(0xFF);
    const expected_all_ff: Scalar = .{ .limbs = .{
        0x049b9b5f, 0xe3539257, 0xc1b195d9, 0x7af32c4b,
        0x88ea1859, 0x0d66de23, 0x5ee4d838, 0xae17cf72,
        0xa3c47c44, 0x1a9cc14b, 0xe4d070af, 0x2052bcb7,
        0xf823b729, 0x3402a939,
    } };
    try testing.expect(Scalar.fromBytesWide(all_ff).ctEql(expected_all_ff));

    // Exact large 896-bit multiple of l: (2^896 - 1) - expected_all_ff == 0 (mod l),
    // and +/- 1 around it -> l - 1 and 1.
    var mult_l_limbs: [28]u32 = @splat(0xFFFF_FFFF);
    var borrow: u1 = 0;
    for (0..14) |i| {
        const d1 = @subWithOverflow(mult_l_limbs[i], expected_all_ff.limbs[i]);
        const d2 = @subWithOverflow(d1[0], borrow);
        mult_l_limbs[i] = d2[0];
        borrow = d1[1] | d2[1];
    }
    for (14..28) |i| {
        const d = @subWithOverflow(mult_l_limbs[i], borrow);
        mult_l_limbs[i] = d[0];
        borrow = d[1];
    }
    try testing.expectEqual(@as(u1, 0), borrow);
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(mult_l_limbs)).ctEql(Scalar.zero));

    var mult_l_minus_1 = mult_l_limbs;
    mult_l_minus_1[0] -= 1;
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(mult_l_minus_1)).ctEql(lm1));

    var mult_l_plus_1 = mult_l_limbs;
    mult_l_plus_1[0] += 1;
    try testing.expect(Scalar.fromBytesWide(limbsToBytes112(mult_l_plus_1)).ctEql(Scalar.one));
}

test "fromBytesWide consistency with mul across multiple pairs" {
    const lm1 = lMinusOne();
    const lm2 = lMinusTwo();
    const c_scalar = cAsScalar();

    var p1_bytes: [56]u8 = undefined;
    var p2_bytes: [56]u8 = undefined;
    var p3_bytes: [56]u8 = undefined;
    for (0..55) |i| {
        p1_bytes[i] = @truncate(i * 19 + 5);
        p2_bytes[i] = @truncate(i * 97 + 211);
        p3_bytes[i] = @truncate(0xFF - i * 3);
    }
    p1_bytes[55] = 0x3e;
    p2_bytes[55] = 0x15;
    p3_bytes[55] = 0x3f;

    const samples = [_]Scalar{
        Scalar.zero,
        Scalar.one,
        lm1,
        lm2,
        c_scalar,
        try Scalar.fromBytesCanonical(p1_bytes),
        try Scalar.fromBytesCanonical(p2_bytes),
        try Scalar.fromBytesCanonical(p3_bytes),
    };

    for (samples) |a| {
        for (samples) |b| {
            const prod_bytes = exactProductBytes(a, b);
            const from_wide = Scalar.fromBytesWide(prod_bytes);
            const from_mul = a.mul(b);
            try testing.expect(from_wide.ctEql(from_mul));
            // Confirm result is strictly canonical (< l).
            const reparsed = try Scalar.fromBytesCanonical(from_mul.toBytes());
            try testing.expect(reparsed.ctEql(from_mul));
        }
    }
}

test "bit extraction on 0, 1, and l - 1" {
    // 0: all 448 bits are 0.
    for (0..448) |idx| {
        try testing.expectEqual(@as(u1, 0), Scalar.zero.bit(@intCast(idx)));
    }

    // 1: bit 0 is 1, bits 1..447 are 0.
    try testing.expectEqual(@as(u1, 1), Scalar.one.bit(0));
    for (1..448) |idx| {
        try testing.expectEqual(@as(u1, 0), Scalar.one.bit(@intCast(idx)));
    }

    // l - 1: bit 445 is 1, bits 446..447 are 0, and every bit matches little-endian toBytes().
    const lm1 = lMinusOne();
    try testing.expectEqual(@as(u1, 0), lm1.bit(0)); // l_limbs[0] = 0xab5844f3 -> lm1[0] = 0xab5844f2
    try testing.expectEqual(@as(u1, 1), lm1.bit(1));
    try testing.expectEqual(@as(u1, 1), lm1.bit(445));
    try testing.expectEqual(@as(u1, 0), lm1.bit(446));
    try testing.expectEqual(@as(u1, 0), lm1.bit(447));

    const lm1_bytes = lm1.toBytes();
    for (0..448) |idx| {
        const expected: u1 = @truncate(lm1_bytes[idx >> 3] >> @as(u3, @truncate(idx)));
        try testing.expectEqual(expected, lm1.bit(@intCast(idx)));
    }
}

test "ctEql, isZero, and zeroize across all 14 limbs" {
    try testing.expect(Scalar.zero.isZero());
    try testing.expect(!Scalar.one.isZero());
    try testing.expect(!lMinusOne().isZero());

    // Single bit set in each of the 14 limbs must make isZero == false and ctEql(0) == false.
    for (0..14) |limb_idx| {
        var s = Scalar.zero;
        s.limbs[limb_idx] = 1;
        try testing.expect(!s.isZero());
        try testing.expect(!s.ctEql(Scalar.zero));
        try testing.expect(s.ctEql(s));
    }

    // Single-bit difference in any limb of l - 1 must be detected by ctEql.
    const lm1 = lMinusOne();
    for (0..14) |limb_idx| {
        var perturbed = lm1;
        perturbed.limbs[limb_idx] ^= 1 << 5;
        try testing.expect(!lm1.ctEql(perturbed));
        try testing.expect(!perturbed.ctEql(lm1));
    }

    // ctSelect and ctCondSwap.
    try testing.expect(Scalar.ctSelect(Scalar.one, lm1, 0).ctEql(Scalar.one));
    try testing.expect(Scalar.ctSelect(Scalar.one, lm1, 1).ctEql(lm1));
    var swap_a = Scalar.one;
    var swap_b = lm1;
    Scalar.ctCondSwap(&swap_a, &swap_b, 0);
    try testing.expect(swap_a.ctEql(Scalar.one) and swap_b.ctEql(lm1));
    Scalar.ctCondSwap(&swap_a, &swap_b, 1);
    try testing.expect(swap_a.ctEql(lm1) and swap_b.ctEql(Scalar.one));

    // zeroize wipes every limb.
    var secret = lm1;
    try testing.expect(!secret.isZero());
    secret.zeroize();
    for (secret.limbs) |limb| {
        try testing.expectEqual(@as(u32, 0), limb);
    }
    try testing.expect(secret.isZero());
    try testing.expect(secret.ctEql(Scalar.zero));
}

test "comptime evaluation compatibility" {
    comptime {
        const two = Scalar.one.add(Scalar.one);
        const lm1 = Scalar.zero.sub(Scalar.one);
        std.debug.assert(lm1.mul(lm1).ctEql(Scalar.one));
        std.debug.assert(two.add(two.neg()).isZero());
    }
}

test "constant-time taint check with timing_safe classify/declassify" {
    const ts = std.crypto.timing_safe;

    var a_bytes: [56]u8 = undefined;
    var b_bytes: [56]u8 = undefined;
    for (0..55) |i| {
        a_bytes[i] = @truncate(i * 41 + 17);
        b_bytes[i] = @truncate(i * 67 + 103);
    }
    a_bytes[55] = 0x25;
    b_bytes[55] = 0x19;

    var a = try Scalar.fromBytesCanonical(a_bytes);
    var b = try Scalar.fromBytesCanonical(b_bytes);
    var wide_bytes = exactProductBytes(a, b);

    // Mark secret inputs as classified (undefined under Valgrind memcheck).
    ts.classify(&a);
    ts.classify(&b);
    ts.classify(&wide_bytes);

    var sum = a.add(b);
    var diff = a.sub(b);
    var prod = a.mul(b);
    var negated = a.neg();
    var reduced = Scalar.fromBytesWide(wide_bytes);
    var eq_prod = prod.ctEql(reduced);
    var eq_self = a.ctEql(a);
    var is_z_a = a.isZero();
    var is_z_cancel = a.add(negated).isZero();
    var b0 = a.bit(0);
    var b445 = a.bit(445);

    // Declassify outputs before performing public assertions.
    ts.declassify(&sum);
    ts.declassify(&diff);
    ts.declassify(&prod);
    ts.declassify(&negated);
    ts.declassify(&reduced);
    ts.declassify(&eq_prod);
    ts.declassify(&eq_self);
    ts.declassify(&is_z_a);
    ts.declassify(&is_z_cancel);
    ts.declassify(&b0);
    ts.declassify(&b445);
    ts.declassify(&a);
    ts.declassify(&b);
    ts.declassify(&wide_bytes);

    try testing.expect(eq_prod);
    try testing.expect(eq_self);
    try testing.expect(!is_z_a);
    try testing.expect(is_z_cancel);
    try testing.expect(sum.sub(b).ctEql(a));
    try testing.expect(diff.add(b).ctEql(a));
    try testing.expect(prod.ctEql(reduced));
    try testing.expectEqual(@as(u1, 1), b0); // a_bytes[0] = 17 (odd)
    try testing.expectEqual(@as(u1, 1), b445); // a_bytes[55] = 0x25 (bit 5 set -> bit 445 = 1)
}
