//! RFC 9496 Section 5 Decaf448 prime-order elliptic curve group over `edwards448`.
//!
//! Underlying curve (RFC 9496 §5.1):
//!   edwards448:  x^2 + y^2 = 1 + d * x^2 * y^2   over F_p,
//!   where p = 2^448 - 2^224 - 1, a = +1, and d = -39081 (non-square in F_p).
//!
//! Group encapsulation (RFC 9496 §6):
//!   Points are represented internally in extended homogeneous coordinates
//!   (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z (Z != 0), representing
//!   cosets in 2*E / E[2] of prime order l = 2^446 - c. The internal `Point`
//!   type is private; callers interact exclusively through the opaque `Element`
//!   API so cofactor and representative invariants cannot be broken.
//!
//! Constant-time & freestanding guarantees:
//! - Pure freestanding Zig: no libc, no heap allocator, no `u128`, zero
//!   division/modulo instructions.
//! - Complete unified Edwards448 addition and complete doubling have zero
//!   exceptional points for any inputs on `edwards448`.
//! - Constant-time scalar multiplication uses signed 4-bit fixed windows
//!   (`recodeSigned4`, `d_k in [-8, 7]`) with unconditional linear constant-time
//!   scans across all 8 table entries (`ctMask` volatile barrier, zero
//!   secret-dependent branches or secret-indexed memory lookups):
//!   * `scalarMul`: 8-entry stack `CachedPoint` table (`111 * 4` doublings +
//!     `112` cached additions of `8M`, which skip the `T` coordinate that the
//!     following doublings never read).
//!   * `scalarMulBase`: `comptime`-derived `[8][8]AffinePoint` radix-2^56 comb
//!     table normalized to `Z = 1` (`13 * 4 = 52` doublings + `112` `8M` mixed
//!     additions).

const std = @import("std");
const field = @import("field.zig");
const Fe = field.Fe;
const ctMask = field.ctMask;
const ctBarrierU32 = field.ctBarrierU32;
const Scalar = @import("scalar.zig").Scalar;

// ============================================================================
// RFC 9496 §5.1 Constants
// ============================================================================

/// Magnitude of the curve parameter `d = -39081 (mod p)` (RFC 9496 §5.1).
const D_ABS: u32 = 39081;

/// Curve constant `1 - d = 1 - (-39081) = 39082` (RFC 9496 §5.1).
const ONE_MINUS_D: u32 = 39082;

/// Non-negative square root `SQRT_MINUS_D = sqrt(-d) = sqrt(39081) mod p`
/// in radix-2^28 limbs (RFC 9496 §5.1).
const SQRT_MINUS_D: Fe = .{ .limbs = .{
    0x5572736, 0x42ef0f4, 0x0ce5296, 0x7bf6aa2,
    0xed26033, 0xf4fd6ed, 0xa839a66, 0x968c14b,
    0x4a2d780, 0xb8d54b6, 0x1a7b8a5, 0x6aa0a1f,
    0xd722fa2, 0x683bf68, 0xbeb24f7, 0x22d962f,
} };

/// Multiplicative inverse `INVSQRT_MINUS_D = 1 / SQRT_MINUS_D (mod p)`
/// in radix-2^28 limbs (RFC 9496 §5.1).
const INVSQRT_MINUS_D: Fe = .{ .limbs = .{
    0x878682c, 0xafbb5eb, 0xe94f353, 0x2479f19,
    0xa15efbb, 0xe2c21fb, 0xabe707e, 0x28a6521,
    0x6ba56f1, 0x5b27a7d, 0x0950c3a, 0xc8075a9,
    0x35a0bca, 0x57902be, 0x2e222c0, 0x6ef4065,
} };

/// Canonical 56-byte encoding of the RFC 9496 §5 generator `2 * B`
/// (`6666...6666 3333...3333`, Appendix B.1 `B[1]`).
const GENERATOR_BYTES: [56]u8 = @as([28]u8, @splat(0x66)) ++ @as([28]u8, @splat(0x33));

// ============================================================================
// RFC 9496 §5.2 Inverse Square Root Ratio
// ============================================================================

const SqrtRatioResult = struct {
    was_square: bool,
    root: Fe,
};

/// Computes `SQRT_RATIO_M1(u, v)` per RFC 9496 §5.2 in constant time.
///
/// Since `p == 3 (mod 4)`, returns:
/// - `(true,  sqrt(u / v))`  if `u` and `v` are nonzero and `u / v` is square;
/// - `(true,  0)`            if `u == 0`;
/// - `(false, 0)`            if `v == 0` and `u != 0`;
/// - `(false, sqrt(-u / v))` if `u` and `v` are nonzero and `u / v` is non-square.
/// In all cases, `root` is non-negative (`!root.isNegative()`).
fn sqrtRatioM1(u: Fe, v: Fe) SqrtRatioResult {
    const r = u.mul(u.mul(v).powP34());
    const check = v.mul(r.sq());
    const was_square = check.ctEql(u);
    return .{
        .was_square = was_square,
        .root = r.ctAbs(),
    };
}

// ============================================================================
// Private Extended-Coordinate Point on edwards448 (RFC 9496 §6)
// ============================================================================

/// Internal extended homogeneous point `(X, Y, Z, T)` on `edwards448`
/// (`x = X/Z`, `y = Y/Z`, `x*y = T/Z`, `Z != 0`).
/// Kept private per RFC 9496 §6 so callers cannot inspect or forge coordinates.
const Point = struct {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,

    const identity: Point = .{
        .x = Fe.zero,
        .y = Fe.one,
        .z = Fe.one,
        .t = Fe.zero,
    };

    /// Complete unified addition on `edwards448` (`a = +1`, `d = -39081`).
    /// Valid without exception for all curve points (including identity,
    /// doubling, and additive inverses) since `a = 1` is square and `d` is
    /// non-square in F_p. Cost: `9M` + 1 small-constant mul.
    fn add(self: Point, other: Point) Point {
        return self.addCached(CachedPoint.fromPoint(other)).toPoint();
    }

    /// Complete unified addition with a `CachedPoint` whose `kt = D_ABS * T2`
    /// has already been pre-multiplied (`5M`, plus `3M`/`4M` to finish).
    inline fn addCached(self: Point, other: CachedPoint) Completed {
        return self.addFormula(other.x, other.y, other.kt, self.z.mul(other.z));
    }

    /// Complete unified mixed addition with an `AffinePoint` (`Z2 = 1`,
    /// `kt = D_ABS * x2 * y2`): `4M`, plus `3M`/`4M` to finish.
    inline fn addAffine(self: Point, other: AffinePoint) Completed {
        return self.addFormula(other.x, other.y, other.kt, self.z);
    }

    /// Shared body of the complete unified addition `(X1, Y1, Z1, T1) + (X2, Y2, Z2, T2)`,
    /// given `x2 = X2`, `y2 = Y2`, `kt2 = D_ABS * T2`, and `d = Z1 * Z2`.
    inline fn addFormula(self: Point, x2: Fe, y2: Fe, kt2: Fe, d: Fe) Completed {
        const a = self.x.mul(x2);
        const b = self.y.mul(y2);
        // C = d * T1 * T2 = -39081 * T1 * T2, so K = -C = 39081 * T1 * T2.
        const k = self.t.mul(kt2);
        return .{
            .e = self.x.add(self.y).mul(x2.add(y2)).sub(a.add(b)),
            .f = d.add(k), // D - C
            .g = d.sub(k), // D + C
            .h = b.sub(a), // B - a * A, with a = +1
        };
    }

    /// Complete dedicated doubling on `edwards448` (`a = +1`).
    /// Valid without exception for all curve points including identity.
    /// Cost: 4 field squarings + 4 field muls (no multiplication by `d`).
    fn dbl(self: Point) Point {
        return self.toProj().dbl().toPoint();
    }

    /// Drops the `T` coordinate, which doubling does not consume.
    inline fn toProj(self: Point) ProjPoint {
        return .{ .x = self.x, .y = self.y, .z = self.z };
    }

    /// Additive inverse `-(X, Y, Z, T) = (-X, Y, Z, -T)` on `edwards448`.
    fn neg(self: Point) Point {
        return .{
            .x = self.x.neg(),
            .y = self.y,
            .z = self.z,
            .t = self.t.neg(),
        };
    }

    /// Constant-time selection across all four coordinates using a precomputed
    /// `0` / `0xFFFF_FFFF` mask.
    inline fn ctSelectMask(a: Point, b: Point, mask: u32) Point {
        return .{
            .x = Fe.ctSelectMask(a.x, b.x, mask),
            .y = Fe.ctSelectMask(a.y, b.y, mask),
            .z = Fe.ctSelectMask(a.z, b.z, mask),
            .t = Fe.ctSelectMask(a.t, b.t, mask),
        };
    }

    /// Constant-time selection across all four coordinates using a single
    /// volatile mask barrier: returns `b` when `cond == 1`, `a` when `cond == 0`.
    fn ctSelect(a: Point, b: Point, cond: u1) Point {
        return ctSelectMask(a, b, ctMask(cond));
    }

    /// Securely wipes all four coordinate buffers at runtime.
    fn zeroize(self: *Point) void {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.t.zeroize();
    }
};

/// Projective point `(X, Y, Z)` on `edwards448` used for consecutive doublings
/// where `T = X * Y / Z` is not consumed until the final step.
const ProjPoint = struct {
    x: Fe,
    y: Fe,
    z: Fe,

    /// Complete doubling (`4S`, plus `3M`/`4M` to finish).
    inline fn dbl(self: ProjPoint) Completed {
        const a = self.x.sq();
        const b = self.y.sq();
        const zz = self.z.sq();
        const c = zz.add(zz); // 2 * Z1^2
        const g = a.add(b);
        return .{
            .e = self.x.add(self.y).sq().sub(g),
            .f = g.sub(c),
            .g = g,
            .h = a.sub(b),
        };
    }

    /// Computes `16 * self` via 3 doublings finished in projective form (`3M + 4S`
    /// each, skipping the unused `T` coordinate) and 1 finished in extended form
    /// (`4M + 4S`). Total cost: `13M + 16S` (saves `3M` per 4-bit window).
    inline fn dbl4(self: ProjPoint) Point {
        return self.dbl().toProj().dbl().toProj().dbl().toProj().dbl().toPoint();
    }
};

/// Result of an addition or doubling before its final products, in "completed"
/// form `(E, F, G, H)`:
///   X3 = E * F,   Y3 = G * H,   Z3 = F * G,   T3 = E * H.
/// A result that is only doubled next is finished with `toProj` (`3M`), which
/// never computes the unused `T3`; any other result is finished with `toPoint` (`4M`).
const Completed = struct {
    e: Fe,
    f: Fe,
    g: Fe,
    h: Fe,

    inline fn toPoint(self: Completed) Point {
        return .{
            .x = self.e.mul(self.f),
            .y = self.g.mul(self.h),
            .z = self.f.mul(self.g),
            .t = self.e.mul(self.h),
        };
    }

    inline fn toProj(self: Completed) ProjPoint {
        return .{
            .x = self.e.mul(self.f),
            .y = self.g.mul(self.h),
            .z = self.f.mul(self.g),
        };
    }
};

/// Pre-scaled extended point `(X, Y, Z, D_ABS * T)` for variable-base windows.
const CachedPoint = struct {
    x: Fe,
    y: Fe,
    z: Fe,
    kt: Fe,

    const identity: CachedPoint = .{
        .x = Fe.zero,
        .y = Fe.one,
        .z = Fe.one,
        .kt = Fe.zero,
    };

    inline fn fromPoint(p: Point) CachedPoint {
        return .{
            .x = p.x,
            .y = p.y,
            .z = p.z,
            .kt = p.t.mulSmall(D_ABS),
        };
    }

    inline fn ctSelectMask(a: CachedPoint, b: CachedPoint, mask: u32) CachedPoint {
        return .{
            .x = Fe.ctSelectMask(a.x, b.x, mask),
            .y = Fe.ctSelectMask(a.y, b.y, mask),
            .z = Fe.ctSelectMask(a.z, b.z, mask),
            .kt = Fe.ctSelectMask(a.kt, b.kt, mask),
        };
    }

    inline fn condNegMask(self: CachedPoint, mask: u32) CachedPoint {
        return .{
            .x = Fe.ctSelectMask(self.x, self.x.neg(), mask),
            .y = self.y,
            .z = self.z,
            .kt = Fe.ctSelectMask(self.kt, self.kt.neg(), mask),
        };
    }

    fn zeroize(self: *CachedPoint) void {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.kt.zeroize();
    }
};

/// Affine pre-scaled point `(x, y, D_ABS * x * y)` with implicit `Z = 1`,
/// used in the `comptime`-derived base-point table (`192` bytes per entry).
const AffinePoint = struct {
    x: Fe,
    y: Fe,
    kt: Fe,

    const identity: AffinePoint = .{
        .x = Fe.zero,
        .y = Fe.one,
        .kt = Fe.zero,
    };

    inline fn toPoint(self: AffinePoint, t: Fe) Point {
        return .{ .x = self.x, .y = self.y, .z = Fe.one, .t = t };
    }

    inline fn ctSelectMask(a: AffinePoint, b: AffinePoint, mask: u32) AffinePoint {
        return .{
            .x = Fe.ctSelectMask(a.x, b.x, mask),
            .y = Fe.ctSelectMask(a.y, b.y, mask),
            .kt = Fe.ctSelectMask(a.kt, b.kt, mask),
        };
    }

    inline fn condNegMask(self: AffinePoint, mask: u32) AffinePoint {
        return .{
            .x = Fe.ctSelectMask(self.x, self.x.neg(), mask),
            .y = self.y,
            .kt = Fe.ctSelectMask(self.kt, self.kt.neg(), mask),
        };
    }

    fn zeroize(self: *AffinePoint) void {
        self.x.zeroize();
        self.y.zeroize();
        self.kt.zeroize();
    }
};

// ============================================================================
// Signed 4-Bit Scalar Recoding & Constant-Time Linear Table Scans
// ============================================================================

/// Recodes a canonical 446-bit `Scalar` (`0 <= scalar < l < 2^446`) into 112
/// signed radix-16 digits `d[0..112]` with `d[k] in [-8, 7]` in constant time:
///   `scalar == sum_{k=0}^{111} d[k] * 16^k`.
///
/// Termination proof (`carry == 0` at exit):
/// Since `scalar < l < 2^446`, bits 446 and 447 are `0`, so the top nibble
/// `k = 111` (bits `444..447`) satisfies `nib <= 3`. With `carry in {0, 1}`,
/// `sum = nib + carry <= 4 < 8`, hence `(sum + 8) >> 4 == 0`.
fn recodeSigned4(scalar: Scalar) [112]i8 {
    var digits: [112]i8 = undefined;
    var carry: u32 = 0;
    inline for (0..14) |limb_idx| {
        const word = scalar.limbs[limb_idx];
        inline for (0..8) |nib_idx| {
            const nib: u32 = (word >> @intCast(nib_idx * 4)) & 0xF;
            const sum: u32 = nib +% carry;
            carry = (sum +% 8) >> 4;
            const signed_d: i32 = @as(i32, @intCast(sum)) - (@as(i32, @intCast(carry)) << 4);
            digits[limb_idx * 8 + nib_idx] = @intCast(signed_d);
        }
    }
    return digits;
}

/// Returns `0xFFFF_FFFF` if `secret == entry` and `0` otherwise, through a volatile barrier.
///
/// The barrier on the *mask* is essential: without it LLVM recognizes
/// `sel ^ (mask & (sel ^ table[j]))` with an all-zeros / all-ones mask as a conditional
/// copy and, depending on the target and tuning, lowers the table scan to real branches
/// on the secret digit. An opaque mask leaves it nothing but bitwise arithmetic.
inline fn ctEqMask(secret: u32, entry: u32) u32 {
    const x: u32 = secret ^ entry;
    // `(x | -x) >> 31` is 1 iff `x != 0`.
    return ctBarrierU32(0 -% (((x | (0 -% x)) >> 31) ^ 1));
}

/// Unconditionally scans all 8 entries of `table` (`[1*P, ..., 8*P]`) in constant
/// time and returns `digit * P` for `digit in [-8, 7]` (`0 -> identity`).
inline fn selectCached8(table: *const [8]CachedPoint, digit: i8) CachedPoint {
    const di: i32 = digit;
    const raw: u32 = @bitCast(di);
    const sign: u1 = @truncate(raw >> 31);
    const sign_mask: u32 = ctMask(sign);
    const abs_d: u32 = ctBarrierU32((raw ^ sign_mask) -% sign_mask); // |digit| in [0, 8]

    var sel = CachedPoint.identity;
    inline for (1..9) |j| {
        sel = CachedPoint.ctSelectMask(sel, table[j - 1], ctEqMask(abs_d, j));
    }
    return sel.condNegMask(sign_mask);
}

/// Unconditionally scans all 8 entries of an affine base-point sub-table
/// (`[1*G_b, ..., 8*G_b]`) in constant time and returns `digit * G_b`.
inline fn selectAffine8(table: *const [8]AffinePoint, digit: i8) AffinePoint {
    const di: i32 = digit;
    const raw: u32 = @bitCast(di);
    const sign: u1 = @truncate(raw >> 31);
    const sign_mask: u32 = ctMask(sign);
    const abs_d: u32 = ctBarrierU32((raw ^ sign_mask) -% sign_mask); // |digit| in [0, 8]

    var sel = AffinePoint.identity;
    inline for (1..9) |j| {
        sel = AffinePoint.ctSelectMask(sel, table[j - 1], ctEqMask(abs_d, j));
    }
    return sel.condNegMask(sign_mask);
}

/// Comptime-derived radix-2^56 base-point table:
///   `BASE_TABLE[b][j - 1] = j * (2^(56 * b) * G)`   for `b in 0..8`, `j in 1..8`,
/// normalized to `Z = 1` via a single Montgomery batch inversion (zero magic hex).
const BASE_TABLE: [8][8]AffinePoint = blk: {
    @setEvalBranchQuota(20_000_000);
    var ext_pts: [64]Point = undefined;
    var base = Element.generator.inner;
    for (0..8) |b| {
        ext_pts[b * 8 + 0] = base;
        const base2 = base.dbl();
        ext_pts[b * 8 + 1] = base2;
        for (2..8) |j| {
            ext_pts[b * 8 + j] = ext_pts[b * 8 + j - 1].add(base);
        }
        if (b < 7) {
            // Advance `base` by 56 bits (`2^56 * base` = 14 x `dbl4`).
            var p = base;
            for (0..14) |_| {
                p = p.toProj().dbl4();
            }
            base = p;
        }
    }

    // Montgomery batch inversion of all 64 non-zero `Z` coordinates using 1 `inv()`.
    var prefix_z: [64]Fe = undefined;
    prefix_z[0] = ext_pts[0].z;
    for (1..64) |i| {
        prefix_z[i] = prefix_z[i - 1].mul(ext_pts[i].z);
    }

    var inv_acc = prefix_z[63].inv();
    var out: [8][8]AffinePoint = undefined;
    var idx: usize = 64;
    while (idx > 0) {
        idx -= 1;
        const z_inv = if (idx > 0) inv_acc.mul(prefix_z[idx - 1]) else inv_acc;
        if (idx > 0) {
            inv_acc = inv_acc.mul(ext_pts[idx].z);
        }
        const x = ext_pts[idx].x.mul(z_inv).reduce();
        const y = ext_pts[idx].y.mul(z_inv).reduce();
        const kt = x.mul(y).mulSmall(D_ABS).reduce();
        out[idx / 8][idx % 8] = .{ .x = x, .y = y, .kt = kt };
    }
    break :blk out;
};

// ============================================================================
// Public Decaf448 Prime-Order Group Element (RFC 9496 §5 & §6)
// ============================================================================

/// Opaque element of the RFC 9496 Decaf448 prime-order group of order `l`.
///
/// Per RFC 9496 §6, the internal `edwards448` representative is an encapsulated
/// implementation detail; callers must use only the group operations below.
pub const Element = struct {
    inner: Point,

    /// Group identity element (internally `(0, 1, 1, 0)`, canonical encoding all-zero).
    pub const identity: Element = .{ .inner = Point.identity };

    /// RFC 9496 §5 canonical generator (`2 * B`), constructed at `comptime` by
    /// decoding the canonical hex encoding `6666...6666 3333...3333`.
    pub const generator: Element = blk: {
        @setEvalBranchQuota(2_000_000);
        break :blk decode(GENERATOR_BYTES) catch unreachable;
    };

    /// Decodes a canonical 56-byte Decaf448 encoding into a group element
    /// per RFC 9496 §5.3.1.
    ///
    /// Rejects non-canonical field encodings (`>= p`), negative field elements
    /// (`LSB == 1`), and encodings whose `SQRT_RATIO_M1` check is non-square.
    pub fn decode(bytes: [56]u8) error{InvalidElement}!Element {
        const s = Fe.fromBytesCanonical(bytes) catch return error.InvalidElement;
        if ((bytes[0] & 1) != 0) return error.InvalidElement;

        const ss = s.sq();
        const u_1 = Fe.one.add(ss);
        const u_1_sq = u_1.sq();
        // u_2 = u_1^2 - 4 * d * s^2 = u_1^2 + 4 * 39081 * s^2  (since d = -39081).
        const u_2 = u_1_sq.add(ss.mulSmall(4 * D_ABS));

        const res = sqrtRatioM1(Fe.one, u_2.mul(u_1_sq));
        if (!res.was_square) return error.InvalidElement;

        const invsqrt = res.root;
        const invsqrt_u1 = invsqrt.mul(u_1);
        const u_3 = s.add(s).mul(invsqrt_u1).mul(SQRT_MINUS_D).ctAbs();
        const x = u_3.mul(invsqrt).mul(u_2).mul(INVSQRT_MINUS_D);
        const y = Fe.one.sub(ss).mul(invsqrt_u1);
        const t = x.mul(y);

        return .{
            .inner = .{
                .x = x,
                .y = y,
                .z = Fe.one,
                .t = t,
            },
        };
    }

    /// Encodes this group element into its unique canonical 56-byte little-endian
    /// representation per RFC 9496 §5.3.2 in constant time.
    ///
    /// Produces identical bytes for every equivalent `edwards448` representative
    /// (independent of projective scaling and 2-torsion coset representative).
    pub fn encode(self: Element) [56]u8 {
        const x0 = self.inner.x;
        const z0 = self.inner.z;
        const t0 = self.inner.t;

        const u_1 = x0.add(t0).mul(x0.sub(t0));
        const invsqrt = sqrtRatioM1(Fe.one, u_1.mulSmall(ONE_MINUS_D).mul(x0.sq())).root;
        const ratio = invsqrt.mul(u_1).mul(SQRT_MINUS_D).ctAbs();
        const u_2 = INVSQRT_MINUS_D.mul(ratio).mul(z0).sub(t0);
        const s = invsqrt.mulSmall(ONE_MINUS_D).mul(x0).mul(u_2).ctAbs();
        return s.toBytes();
    }

    /// Complete constant-time group addition `self + other`.
    pub fn add(self: Element, other: Element) Element {
        return .{ .inner = self.inner.add(other.inner) };
    }

    /// Complete constant-time group subtraction `self - other`.
    pub fn sub(self: Element, other: Element) Element {
        return self.add(other.neg());
    }

    /// Complete constant-time group doubling `2 * self`.
    pub fn dbl(self: Element) Element {
        return .{ .inner = self.inner.dbl() };
    }

    /// Constant-time group negation `-self`.
    pub fn neg(self: Element) Element {
        return .{ .inner = self.inner.neg() };
    }

    /// Constant-time variable-base scalar multiplication `scalar * self`.
    ///
    /// Recodes `scalar` (`< l < 2^446`) into 112 signed 4-bit digits in `[-8, 7]`
    /// and processes windows `k = 111` down to `0` using 4 complete doublings
    /// (`dbl4`) and an unconditional constant-time linear scan across `[1*P..8*P]`.
    pub fn scalarMul(self: Element, scalar: Scalar) Element {
        @setEvalBranchQuota(20_000);
        var digits = recodeSigned4(scalar);
        defer if (!@inComptime()) std.crypto.secureZero(i8, &digits);

        var table: [8]CachedPoint = undefined;
        table[0] = CachedPoint.fromPoint(self.inner);
        var p_acc = self.inner.dbl();
        table[1] = CachedPoint.fromPoint(p_acc);
        for (2..8) |j| {
            p_acc = p_acc.addCached(table[0]).toPoint();
            table[j] = CachedPoint.fromPoint(p_acc);
        }

        var sel = selectCached8(&table, digits[111]);
        defer if (!@inComptime()) sel.zeroize();
        var acc = Point.identity.addCached(sel);

        // Each window computes `acc = 16 * acc + digit * P`. The sum stays in
        // completed form because the next window only doubles it (no `T` needed);
        // just the final sum is finished as a full extended point.
        var k: usize = 111;
        while (k > 0) {
            k -= 1;
            sel = selectCached8(&table, digits[k]);
            acc = acc.toProj().dbl4().addCached(sel);
        }
        return .{ .inner = acc.toPoint() };
    }

    /// Constant-time fixed-base scalar multiplication `scalar * generator`.
    ///
    /// Exploits `16^(14*b + w) == 16^w * 2^(56*b)` over the 112 signed 4-bit digits
    /// of `scalar` and the `comptime`-derived `Z = 1` `BASE_TABLE` (`52` doublings
    /// + `112` `8M` mixed additions with unconditional 8-entry linear scans).
    pub fn scalarMulBase(scalar: Scalar) Element {
        @setEvalBranchQuota(20_000);
        var digits = recodeSigned4(scalar);
        defer if (!@inComptime()) std.crypto.secureZero(i8, &digits);

        var sel = AffinePoint.identity;
        defer if (!@inComptime()) sel.zeroize();

        var acc = Point.identity;
        var w: usize = 14;
        while (w > 0) {
            w -= 1;
            if (w < 13) {
                acc = acc.toProj().dbl4();
            }
            for (0..8) |b| {
                sel = selectAffine8(&BASE_TABLE[b], digits[14 * b + w]);
                acc = acc.addAffine(sel).toPoint();
            }
        }
        return .{ .inner = acc };
    }

    /// Constant-time group equality per RFC 9496 §5.3.3:
    /// returns `true` iff `self` and `other` represent the same Decaf448 element
    /// (`X1 * Y2 == Y1 * X2` in F_p).
    pub fn eql(self: Element, other: Element) bool {
        return self.inner.x.mul(other.inner.y).ctEql(self.inner.y.mul(other.inner.x));
    }

    /// Constant-time check whether `self` equals the group identity element.
    pub fn isIdentity(self: Element) bool {
        return self.eql(Element.identity);
    }

    /// Constant-time conditional selection: returns `b` when `cond == 1`,
    /// `a` when `cond == 0`.
    pub fn ctSelect(a: Element, b: Element, cond: u1) Element {
        return .{ .inner = Point.ctSelect(a.inner, b.inner, cond) };
    }

    /// Constant-time conditional in-place swap of two group elements when `swap == 1`.
    pub fn ctCondSwap(a: *Element, b: *Element, swap: u1) void {
        const mask = ctMask(swap);
        const sel_a = Point.ctSelectMask(a.inner, b.inner, mask);
        const sel_b = Point.ctSelectMask(b.inner, a.inner, mask);
        a.inner = sel_a;
        b.inner = sel_b;
    }

    /// Securely wipes all internal coordinate limbs in memory via 32-bit volatile stores.
    pub fn zeroize(self: *Element) void {
        if (!@inComptime()) {
            self.inner.zeroize();
        }
    }
};

// ============================================================================
// Unit Tests & RFC 9496 Appendix B Verification
// ============================================================================

const testing = std.testing;

fn hexNibble(c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => unreachable,
    };
}

fn hexToBytes56(comptime hex: *const [112]u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..56) |i| {
        out[i] = (hexNibble(hex[2 * i]) << 4) | hexNibble(hex[2 * i + 1]);
    }
    return out;
}

fn scalarFromU32(v: u32) Scalar {
    var bytes: [56]u8 = @splat(0);
    std.mem.writeInt(u32, bytes[0..4], v, .little);
    return Scalar.fromBytesCanonical(bytes) catch unreachable;
}

/// Verifies that an internal `Point` satisfies the homogeneous `edwards448`
/// curve equation `X^2 + Y^2 == Z^2 + d * T^2` and `X * Y == Z * T` with `Z != 0`.
fn expectOnEdwards448(p: Point) !void {
    try testing.expect(!p.z.isZero());
    const lhs_curve = p.x.sq().add(p.y.sq());
    // d = -39081 => Z^2 + d * T^2 = Z^2 - 39081 * T^2
    const rhs_curve = p.z.sq().sub(p.t.sq().mulSmall(D_ABS));
    try testing.expect(lhs_curve.ctEql(rhs_curve));
    try testing.expect(p.x.mul(p.y).ctEql(p.z.mul(p.t)));
}

test "RFC 9496 §5.1 constants and comptime generator invariants" {
    try testing.expect(!SQRT_MINUS_D.isNegative());
    try testing.expect(!INVSQRT_MINUS_D.isNegative());
    try testing.expect(SQRT_MINUS_D.sq().ctEql(Fe.fromU32(D_ABS)));
    try testing.expect(SQRT_MINUS_D.mul(INVSQRT_MINUS_D).ctEql(Fe.one));

    try expectOnEdwards448(Element.identity.inner);
    try expectOnEdwards448(Element.generator.inner);

    try testing.expect(Element.identity.isIdentity());
    try testing.expect(!Element.generator.isIdentity());
    try testing.expectEqual(@as([56]u8, @splat(0)), Element.identity.encode());
    try testing.expectEqual(GENERATOR_BYTES, Element.generator.encode());
}

test "RFC 9496 §5.2 sqrtRatioM1 all four specification cases" {
    const neg_one = Fe.zero.sub(Fe.one);
    const minus_d = Fe.fromU32(D_ABS);
    const d_fe = Fe.zero.sub(minus_d); // d = -39081 (non-square in F_p)

    // Case 1: u != 0, v != 0, u / v is square -> (true, non-negative sqrt(u / v)).
    {
        const r1 = sqrtRatioM1(minus_d, Fe.one);
        try testing.expect(r1.was_square);
        try testing.expect(!r1.root.isNegative());
        try testing.expect(r1.root.ctEql(SQRT_MINUS_D));
        try testing.expect(Fe.one.mul(r1.root.sq()).ctEql(minus_d));

        const r2 = sqrtRatioM1(Fe.one, minus_d);
        try testing.expect(r2.was_square);
        try testing.expect(!r2.root.isNegative());
        try testing.expect(r2.root.ctEql(INVSQRT_MINUS_D));
        try testing.expect(minus_d.mul(r2.root.sq()).ctEql(Fe.one));

        // Arbitrary ratio u = v * w^2 with non-trivial v and w.
        const v = try Fe.fromBytesCanonical(hexToBytes56(
            "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2" ++
                "173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe",
        ));
        const w = try Fe.fromBytesCanonical(hexToBytes56(
            "1d5287bcf1265b90c5fa2f6499ce03386da2d70c4176abe0154a7fb4" ++
                "e91e5388bdf2275c91c6fb30659acf04396ea3d80d4277ace1164b80",
        ));
        const u = v.mul(w.sq());
        const r3 = sqrtRatioM1(u, v);
        try testing.expect(r3.was_square);
        try testing.expect(!r3.root.isNegative());
        try testing.expect(r3.root.ctEql(w.ctAbs()));
        try testing.expect(v.mul(r3.root.sq()).ctEql(u));
    }

    // Case 2: u == 0 (for both v != 0 and v == 0) -> (true, 0).
    {
        for ([_]Fe{ Fe.zero, Fe.one, minus_d, neg_one }) |v| {
            const r = sqrtRatioM1(Fe.zero, v);
            try testing.expect(r.was_square);
            try testing.expect(r.root.isZero());
            try testing.expect(!r.root.isNegative());
        }
    }

    // Case 3: v == 0 and u != 0 -> (false, 0).
    {
        for ([_]Fe{ Fe.one, Fe.fromU32(2), minus_d, neg_one }) |u| {
            const r = sqrtRatioM1(u, Fe.zero);
            try testing.expect(!r.was_square);
            try testing.expect(r.root.isZero());
            try testing.expect(!r.root.isNegative());
        }
    }

    // Case 4: u != 0, v != 0, u / v is non-square -> (false, non-negative sqrt(-u / v)).
    {
        const pairs = [_][2]Fe{
            .{ neg_one, Fe.one }, // -1 is non-square since p == 3 (mod 4)
            .{ Fe.one, neg_one },
            .{ d_fe, Fe.one }, // d = -39081 is non-square
            .{ Fe.one, Fe.fromU32(ONE_MINUS_D) }, // 1 - d = 39082 is non-square
        };
        for (pairs) |pair| {
            const u = pair[0];
            const v = pair[1];
            const r = sqrtRatioM1(u, v);
            try testing.expect(!r.was_square);
            try testing.expect(!r.root.isNegative());
            // v * r^2 == -u (mod p)
            try testing.expect(v.mul(r.root.sq()).ctEql(u.neg()));
        }
    }
}

test "RFC 9496 Appendix B.1: generator multiples B[0]..B[15]" {
    const vectors = [_][56]u8{
        hexToBytes56("0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        hexToBytes56("6666666666666666666666666666666666666666666666666666666633333333333333333333333333333333333333333333333333333333"),
        hexToBytes56("c898eb4f87f97c564c6fd61fc7e49689314a1f818ec85eeb3bd5514ac816d38778f69ef347a89fca817e66defdedce178c7cc709b2116e75"),
        hexToBytes56("a0c09bf2ba7208fda0f4bfe3d0f5b29a543012306d43831b5adc6fe7f8596fa308763db15468323b11cf6e4aeb8c18fe44678f44545a69bc"),
        hexToBytes56("b46f1836aa287c0a5a5653f0ec5ef9e903f436e21c1570c29ad9e5f596da97eeaf17150ae30bcb3174d04bc2d712c8c7789d7cb4fda138f4"),
        hexToBytes56("1c5bbecf4741dfaae79db72dface00eaaac502c2060934b6eaaeca6a20bd3da9e0be8777f7d02033d1b15884232281a41fc7f80eed04af5e"),
        hexToBytes56("86ff0182d40f7f9edb7862515821bd67bfd6165a3c44de95d7df79b8779ccf6460e3c68b70c16aaa280f2d7b3f22d745b97a89906cfc476c"),
        hexToBytes56("502bcb6842eb06f0e49032bae87c554c031d6d4d2d7694efbf9c468d48220c50f8ca28843364d70cee92d6fe246e61448f9db9808b3b2408"),
        hexToBytes56("0c9810f1e2ebd389caa789374d78007974ef4d17227316f40e578b336827da3f6b482a4794eb6a3975b971b5e1388f52e91ea2f1bcb0f912"),
        hexToBytes56("20d41d85a18d5657a29640321563bbd04c2ffbd0a37a7ba43a4f7d263ce26faf4e1f74f9f4b590c69229ae571fe37fa639b5b8eb48bd9a55"),
        hexToBytes56("e6b4b8f408c7010d0601e7eda0c309a1a42720d6d06b5759fdc4e1efe22d076d6c44d42f508d67be462914d28b8edce32e7094305164af17"),
        hexToBytes56("be88bbb86c59c13d8e9d09ab98105f69c2d1dd134dbcd3b0863658f53159db64c0e139d180f3c89b8296d0ae324419c06fa87fc7daaf34c1"),
        hexToBytes56("a456f9369769e8f08902124a0314c7a06537a06e32411f4f93415950a17badfa7442b6217434a3a05ef45be5f10bd7b2ef8ea00c431edec5"),
        hexToBytes56("186e452c4466aa4383b4c00210d52e7922dbf9771e8b47e229a9b7b73c8d10fd7ef0b6e41530f91f24a3ed9ab71fa38b98b2fe4746d51d68"),
        hexToBytes56("4ae7fdcae9453f195a8ead5cbe1a7b9699673b52c40ab27927464887be53237f7f3a21b938d40d0ec9e15b1d5130b13ffed81373a53e2b43"),
        hexToBytes56("841981c3bfeec3f60cfeca75d9d8dc17f46cf0106f2422b59aec580a58f342272e3a5e575a055ddb051390c54c24c6ecb1e0aceb075f6056"),
    };

    var acc = Element.identity;
    for (vectors, 0..) |expected_bytes, i| {
        const scalar_i = scalarFromU32(@intCast(i));
        const by_scalar_mul = Element.scalarMulBase(scalar_i);
        const decoded = try Element.decode(expected_bytes);

        try expectOnEdwards448(acc.inner);
        try expectOnEdwards448(by_scalar_mul.inner);
        try expectOnEdwards448(decoded.inner);

        // Verify encoding via repeated add, via scalarMulBase, and via decode->encode round-trip.
        try testing.expectEqual(expected_bytes, acc.encode());
        try testing.expectEqual(expected_bytes, by_scalar_mul.encode());
        try testing.expectEqual(expected_bytes, decoded.encode());

        // Verify constant-time group equality across all three constructions.
        try testing.expect(acc.eql(decoded));
        try testing.expect(by_scalar_mul.eql(decoded));
        try testing.expect(acc.eql(by_scalar_mul));
        try testing.expectEqual(i == 0, decoded.isIdentity());

        acc = acc.add(Element.generator);
    }
}

test "RFC 9496 Appendix B.2: all 21 invalid encodings rejected" {
    const non_canonical = [_][56]u8{
        hexToBytes56("8e24f838059ee9fef1e209126defe53dcd74ef9b6304601c6966099effffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        hexToBytes56("86fcc7212bd4a0b980928666dc28c444a605ef38e09fb569e28d4443ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        hexToBytes56("866d54bd4c4ff41a55d4eefdbeca73cbd653c7bd3135b383708ec0bdffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        hexToBytes56("4a380ccdab9c86364a89e77a464d64f9157538cfdfa686adc0d5ece4ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        hexToBytes56("f22d9d4c945dd44d11e0b1d3d3d358d959b4844d83b08c44e659d79fffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        hexToBytes56("8cdffc681aa99e9c818c8ef4c3808b58e86acdef1ab68c8477af185bffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        hexToBytes56("0e1c12ac7b5920effbd044e897c57634e2d05b5c27f8fa3df8a086a1ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    };
    const negative_field = [_][56]u8{
        hexToBytes56("15141bd2121837ef71a0016bd11be757507221c26542244f23806f3fd3496b7d4c36826276f3bf5deea2c60c4fa4cec69946876da497e795"),
        hexToBytes56("455d380238434ab740a56267f4f46b7d2eb2dd8ee905e51d7b0ae8a6cb2bae501e67df34ab21fa45946068c9f233939b1d9521a998b7cb93"),
        hexToBytes56("810b1d8e8bf3a9c023294bbfd3d905a97531709bdc0f42390feedd7010f77e98686d400c9c86ed250ceecd9de0a18888ffecda0f4ea1c60d"),
        hexToBytes56("d3af9cc41be0e5de83c0c6273bedcb9351970110044a9a41c7b9b2267cdb9d7bf4dc9c2fdb8bed32878184604f1d9944305a8df4274ce301"),
        hexToBytes56("9312bcab09009e4330ff89c4bc1e9e000d863efc3c863d3b6c507a40fd2cdefde1bf0892b4b5ed9780b91ed1398fb4a7344c605aa5efda74"),
        hexToBytes56("53d11bce9e62a29d63ed82ae93761bdd76e38c21e2822d6ebee5eb1c5b8a03eaf9df749e2490eda9d8ac27d1f71150de93668074d18d1c3a"),
        hexToBytes56("697c1aed3cd8858515d4be8ac158b229fe184d79cb2b06e49210a6f3a7cd537bcd9bd390d96c4ab6a4406da5d93640726285370cfa95df80"),
    };
    const non_square_x2 = [_][56]u8{
        hexToBytes56("58ad48715c9a102569b68b88362a4b0645781f5a19eb7e59c6a4686fd0f0750ff42e3d7af1ab38c29d69b670f31258919c9fdbf6093d06c0"),
        hexToBytes56("8ca37ee2b15693f06e910cf43c4e32f1d5551dda8b1e48cb6ddd55e440dbc7b296b601919a4e4069f59239ca247ff693f7daa42f086122b1"),
        hexToBytes56("982c0ec7f43d9f97c0a74b36db0abd9ca6bfb98123a90782787242c8a523cdc76df14a910d54471127e7662a1059201f902940cd39d57af5"),
        hexToBytes56("baa9ab82d07ca282b968a911a6c3728d74bf2fe258901925787f03ee4be7e3cb6684fd1bcfe5071a9a974ad249a4aaa8ca81264216c68574"),
        hexToBytes56("2ed9ffe2ded67a372b181ac524996402c42970629db03f5e8636cbaf6074b523d154a7a8c4472c4c353ab88cd6fec7da7780834cc5bd5242"),
        hexToBytes56("f063769e4241e76d815800e4933a3a144327a30ec40758ad3723a788388399f7b3f5d45b6351eb8eddefda7d5bff4ee920d338a8b89d8b63"),
        hexToBytes56("5a0104f1f55d152ceb68bc138182499891d90ee8f09b40038ccc1e07cb621fd462f781d045732a4f0bda73f0b2acf94355424ff0388d4b9c"),
    };

    for (non_canonical) |enc| {
        try testing.expectError(error.InvalidFieldElement, Fe.fromBytesCanonical(enc));
        try testing.expectError(error.InvalidElement, Element.decode(enc));
    }
    for (negative_field) |enc| {
        const s = try Fe.fromBytesCanonical(enc);
        try testing.expect(s.isNegative());
        try testing.expectError(error.InvalidElement, Element.decode(enc));
    }
    for (non_square_x2) |enc| {
        const s = try Fe.fromBytesCanonical(enc);
        try testing.expect(!s.isNegative());
        try testing.expectError(error.InvalidElement, Element.decode(enc));
    }

    // Additional boundary rejections: p, 2^448 - 1, 1 (odd), and p - 1 (-1 mod p, non-square).
    const p_bytes = hexToBytes56(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff" ++
            "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    const pm1_bytes = hexToBytes56(
        "feffffffffffffffffffffffffffffffffffffffffffffffffffffff" ++
            "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    var one_bytes: [56]u8 = @splat(0);
    one_bytes[0] = 1;
    const max_bytes: [56]u8 = @splat(0xFF);

    try testing.expectError(error.InvalidElement, Element.decode(p_bytes));
    try testing.expectError(error.InvalidElement, Element.decode(pm1_bytes));
    try testing.expectError(error.InvalidElement, Element.decode(one_bytes));
    try testing.expectError(error.InvalidElement, Element.decode(max_bytes));
}

test "group laws, scalar multiplication identities, representation invariance, and ctSelect" {
    const g = Element.generator;
    const id = Element.identity;
    const p = Element.scalarMulBase(scalarFromU32(7));
    const q = Element.scalarMulBase(scalarFromU32(13));
    const r = Element.scalarMulBase(scalarFromU32(29));

    // Identity, negation, doubling, and subtraction laws.
    try testing.expect(id.dbl().isIdentity());
    try testing.expect(id.neg().isIdentity());
    try testing.expect(id.add(id).isIdentity());
    try testing.expect(id.add(p).eql(p));
    try testing.expect(p.add(id).eql(p));
    try testing.expect(p.add(p).eql(p.dbl()));
    try testing.expect(g.add(g).eql(g.dbl()));
    try testing.expect(p.sub(p).isIdentity());
    try testing.expect(p.add(p.neg()).isIdentity());
    try testing.expect(p.neg().add(p).isIdentity());
    try testing.expect(p.neg().neg().eql(p));
    try testing.expect(p.sub(q).eql(p.add(q.neg())));
    try testing.expect(!g.eql(id));
    try testing.expect(!g.eql(g.neg()));
    try testing.expect(!p.eql(q));

    // Commutativity and associativity.
    try testing.expect(p.add(q).eql(q.add(p)));
    try testing.expect(p.add(q).add(r).eql(p.add(q.add(r))));
    try testing.expectEqual(p.add(q).encode(), q.add(p).encode());

    // Representation invariance: 2-torsion negation (-X, -Y, Z, T) and
    // projective scaling (k*X, k*Y, k*Z, k*T) represent the same element.
    const coset_alt: Element = .{ .inner = .{
        .x = p.inner.x.neg(),
        .y = p.inner.y.neg(),
        .z = p.inner.z,
        .t = p.inner.t,
    } };
    const k = Fe.fromU32(1234567);
    const scaled: Element = .{ .inner = .{
        .x = p.inner.x.mul(k),
        .y = p.inner.y.mul(k),
        .z = p.inner.z.mul(k),
        .t = p.inner.t.mul(k),
    } };
    try testing.expect(p.eql(coset_alt));
    try testing.expect(p.eql(scaled));
    try testing.expectEqual(p.encode(), coset_alt.encode());
    try testing.expectEqual(p.encode(), scaled.encode());

    // Full-width canonical scalars for distributivity, associativity, and group order l.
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
    const lm1 = Scalar.zero.sub(Scalar.one); // l - 1

    // (a + b) * G == a * G + b * G
    const ag = Element.scalarMulBase(a);
    const bg = Element.scalarMulBase(b);
    const ab_sum_g = Element.scalarMulBase(a.add(b));
    try testing.expect(ab_sum_g.eql(ag.add(bg)));
    try testing.expectEqual(ab_sum_g.encode(), ag.add(bg).encode());

    // (a * b) * G == a * (b * G) == b * (a * G)
    const ab_prod_g = Element.scalarMulBase(a.mul(b));
    const a_of_bg = bg.scalarMul(a);
    const b_of_ag = ag.scalarMul(b);
    try testing.expect(ab_prod_g.eql(a_of_bg));
    try testing.expect(ab_prod_g.eql(b_of_ag));
    try testing.expectEqual(ab_prod_g.encode(), a_of_bg.encode());

    // Group order l: (l - 1) * G == -G and (l - 1) * G + G == identity.
    const lm1_g = Element.scalarMulBase(lm1);
    try testing.expect(lm1_g.eql(g.neg()));
    try testing.expectEqual(g.neg().encode(), lm1_g.encode());
    try testing.expect(lm1_g.add(g).isIdentity());
    try testing.expectEqual(@as([56]u8, @splat(0)), lm1_g.add(g).encode());

    // Boundary scalar multiplications.
    try testing.expect(p.scalarMul(Scalar.zero).isIdentity());
    try testing.expect(p.scalarMul(Scalar.one).eql(p));
    try testing.expect(id.scalarMul(a).isIdentity());

    // ctSelect for cond == 0 (selects first arg) and cond == 1 (selects second arg).
    const sel0 = Element.ctSelect(p, q, 0);
    const sel1 = Element.ctSelect(p, q, 1);
    try testing.expect(sel0.eql(p));
    try testing.expect(sel1.eql(q));
    try testing.expectEqual(p.encode(), sel0.encode());
    try testing.expectEqual(q.encode(), sel1.encode());
    try testing.expect(Element.ctSelect(id, g, 0).isIdentity());
    try testing.expect(Element.ctSelect(id, g, 1).eql(g));
}

test "constant-time taint check with std.crypto.timing_safe.classify" {
    const ts = std.crypto.timing_safe;

    var s_bytes: [56]u8 = undefined;
    for (0..55) |i| {
        s_bytes[i] = @truncate(i * 41 + 17);
    }
    s_bytes[55] = 0x25;

    var secret_s = try Scalar.fromBytesCanonical(s_bytes);
    var cond: u1 = 1;
    const base_p = Element.scalarMulBase(scalarFromU32(5));

    // Classify secret inputs before executing group scalar multiplications and selection.
    ts.classify(&secret_s);
    ts.classify(&cond);

    var sg = Element.scalarMulBase(secret_s);
    var sp = base_p.scalarMul(secret_s);
    var chosen = Element.ctSelect(sg, sp, cond);
    var encoded_sg = sg.encode();
    var eq_chosen = chosen.eql(sp);
    var is_id_sg = sg.isIdentity();

    // Declassify outputs prior to test assertions.
    ts.declassify(&secret_s);
    ts.declassify(&cond);
    ts.declassify(&sg);
    ts.declassify(&sp);
    ts.declassify(&chosen);
    ts.declassify(&encoded_sg);
    ts.declassify(&eq_chosen);
    ts.declassify(&is_id_sg);

    try testing.expect(eq_chosen);
    try testing.expect(!is_id_sg);
    try testing.expectEqual(sg.encode(), encoded_sg);
    // 5 * (s * G) == s * (5 * G)
    try testing.expect(sg.scalarMul(scalarFromU32(5)).eql(sp));
}

test "signed 4-bit recoding boundaries and comptime BASE_TABLE affine invariants" {
    const minus_d = Fe.fromU32(D_ABS);
    for (BASE_TABLE) |block| {
        for (block) |pt| {
            // Verify Z = 1 affine curve equation: x^2 + y^2 == 1 - 39081 * x^2 * y^2
            const x2 = pt.x.sq();
            const y2 = pt.y.sq();
            const lhs = x2.add(y2);
            const rhs = Fe.one.sub(x2.mul(y2).mul(minus_d));
            try testing.expect(lhs.ctEql(rhs));
            try testing.expect(pt.kt.ctEql(pt.x.mul(pt.y).mulSmall(D_ABS)));
        }
    }

    // Verify scalarMulBase(s) == generator.scalarMul(s) across carry/borrow nibble boundaries.
    const edge_u32s = [_]u32{ 0, 1, 7, 8, 9, 15, 16, 17, 127, 128, 255, 256, 0x8888_8888, 0xFFFF_FFFF };
    for (edge_u32s) |v| {
        const s = scalarFromU32(v);
        const by_base = Element.scalarMulBase(s);
        const by_var = Element.generator.scalarMul(s);
        try testing.expect(by_base.eql(by_var));
        try testing.expectEqual(by_var.encode(), by_base.encode());
    }
    const lm1 = Scalar.zero.sub(Scalar.one);
    try testing.expectEqual(Element.generator.scalarMul(lm1).encode(), Element.scalarMulBase(lm1).encode());
}
