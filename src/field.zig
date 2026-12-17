//! Constant-time Goldilocks prime field arithmetic (F_p) for Decaf448 (RFC 9496).
//!
//! Prime modulus:
//!   p = 2^448 - 2^224 - 1 = phi^2 - phi - 1,   where phi = 2^224.
//!
//! Representation:
//!   Each field element `Fe` stores 16 unsigned radix-2^28 limbs in little-endian
//!   order (`limbs[0..8]` = low half a0, `limbs[8..16]` = high half a1), so:
//!     val(a) = sum_{i=0}^{15} limbs[i] * 2^(28*i) = a0 + phi * a1.
//!   Because 2 limbs = 56 bits = 7 bytes, canonical 56-byte serialization packs
//!   and unpacks cleanly across 8 aligned 7-byte chunks.
//!
//! Limb-bound invariant:
//!   Every `Fe` accepted and returned by every operation satisfies:
//!     0 <= limbs[i] < LIMB_BOUND  (2^28 + 256)   for all i in 0..16,
//!   while canonical constructors/reducers (`fromU32`, `fromBytesCanonical`,
//!   `reduce`, `ctAbs`) produce strictly normalized limbs `< 2^28`.
//!   Consequently:
//!   - `add` and `sub` fold carries in a single branchless parallel hop
//!     (`carryHop32`) with zero serial dependency chain across limbs.
//!   - `mul` and `sq` are plain schoolbook products over the 8 limb *pairs*
//!     `limbs[m] + phi * limbs[m + 8]` (see "Limb Pairs" below), built only from
//!     `u32 * u32 -> u64` products (zero `u128` helpers on 32-bit MCUs). Every
//!     term is added, never subtracted, every accumulator stays below 2^62, and
//!     the result folds in two parallel hops (`carryPairs`).
//!   - Canonical reduction to `[0, p - 1]` normalizes limbs to `< 2^28`
//!     (`val(r) <= 2^448 - 1 < 2*p`) and performs one conditional subtraction of `p`.
//!
//! Constant-time guarantees:
//!   - Zero secret-dependent branches or memory lookups (table-free).
//!   - Zero division/modulo instructions and zero `u128` software helpers.
//!   - Wrapping limb arithmetic (`+%`, `-%`, `*%`) under proven limb bounds so
//!     debug/safe builds never emit limb-dependent overflow branches.
//!   - All conditional selection routes through `ctMask` with a volatile barrier.

const std = @import("std");

/// Bit width, radix mask, and weak-normalization upper bound for radix-2^28 limbs.
const LIMB_BITS: u5 = 28;
const LIMB_MASK: u32 = (1 << LIMB_BITS) - 1; // 0x0FFF_FFFF
const LIMB_BOUND: u32 = (1 << LIMB_BITS) + 256; // 0x1000_0100 (< 2^29)

/// Radix-2^28 representation of p = 2^448 - 2^224 - 1.
/// All limbs are 2^28 - 1 except limb 8 (weight 2^224), which is 2^28 - 2.
const P_LIMBS: [16]u32 = .{
    0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF,
    0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF,
    0x0FFF_FFFE, 0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF,
    0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF, 0x0FFF_FFFF,
};

/// Radix-2^28 limbs of 2*p used as a positive bias in constant-time subtraction.
/// Since every limb is `< 2^28 + 256` and `2*p[i] >= 2^29 - 4`,
/// `a[i] + 2*p[i] - b[i]` lies strictly in `[2^28 - 259, 3*2^28 + 253]` (no underflow).
const TWO_P_LIMBS: [16]u32 = .{
    0x1FFF_FFFE, 0x1FFF_FFFE, 0x1FFF_FFFE, 0x1FFF_FFFE,
    0x1FFF_FFFE, 0x1FFF_FFFE, 0x1FFF_FFFE, 0x1FFF_FFFE,
    0x1FFF_FFFC, 0x1FFF_FFFE, 0x1FFF_FFFE, 0x1FFF_FFFE,
    0x1FFF_FFFE, 0x1FFF_FFFE, 0x1FFF_FFFE, 0x1FFF_FFFE,
};

/// Converts a 1-bit condition (`0` or `1`) to an all-zeros (`0x0000_0000`) or
/// all-ones (`0xFFFF_FFFF`) 32-bit mask via double `*const volatile u32` barriers.
///
/// Routing both `cond` and the negated mask through `ctBarrierU32` prevents
/// LLVM from recovering boolean value ranges or lowering bitwise selection into
/// secret-dependent branches or memory accesses.
pub inline fn ctMask(cond: u1) u32 {
    if (@inComptime()) {
        return 0 -% @as(u32, cond);
    }
    const c: u32 = ctBarrierU32(cond);
    return ctBarrierU32(0 -% c);
}

/// Passes a 32-bit secret integer through a `*const volatile u32` barrier so
/// LLVM cannot track value ranges or emit secret-dependent branches across a
/// constant-time table scan.
pub inline fn ctBarrierU32(val: u32) u32 {
    if (@inComptime()) {
        return val;
    }
    var v: u32 = val;
    const p: *const volatile u32 = &v;
    return p.*;
}

/// Element of the Goldilocks prime field F_p (p = 2^448 - 2^224 - 1).
///
/// Invariant: all 16 limbs satisfy `0 <= limbs[i] < LIMB_BOUND` (`2^28 + 256`)
/// at all function boundaries, and `< 2^28` after `reduce` / `toBytes`.
pub const Fe = struct {
    limbs: [16]u32,

    /// Additive identity `0` in F_p.
    pub const zero: Fe = .{ .limbs = @splat(0) };

    /// Multiplicative identity `1` in F_p.
    pub const one: Fe = .{ .limbs = .{ 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } };

    /// Constructs a canonical field element from any 32-bit unsigned integer,
    /// splitting bits `28..31` into `limbs[1]` so `< 2^28` holds.
    pub fn fromU32(v: u32) Fe {
        var limbs: [16]u32 = @splat(0);
        limbs[0] = v & LIMB_MASK;
        limbs[1] = v >> LIMB_BITS;
        return .{ .limbs = limbs };
    }

    /// Constructs a field element from 16 radix-2^28 limbs.
    ///
    /// Inputs whose limbs are already `< 2^28` (including weakly-reduced values
    /// in `[p, 2^448 - 1]`) are preserved bit-for-bit; any limb `>= 2^28` is
    /// folded modulo `p` so `< LIMB_BOUND` always holds.
    pub fn fromLimbs(limbs: [16]u32) Fe {
        const a = zipPairs(limbs[0..8].*, limbs[8..16].*);
        var acc: [8]Pair64 = undefined;
        inline for (0..8) |m| {
            acc[m] = a[m];
        }
        return carryPairs(acc);
    }

    /// Decodes a canonical 56-byte little-endian encoding of an element in
    /// `[0, p - 1]` (RFC 9496 §5). Rejects any encoding `>= p` in constant time.
    pub fn fromBytesCanonical(bytes: [56]u8) error{InvalidFieldElement}!Fe {
        var limbs: [16]u32 = undefined;
        // Unpack 8 groups of 7 bytes (56 bits) -> 2 x 28-bit limbs using 64-bit little-endian loads.
        inline for (0..7) |g| {
            const chunk = std.mem.readInt(u64, bytes[g * 7 ..][0..8], .little);
            limbs[2 * g] = @as(u32, @truncate(chunk)) & LIMB_MASK;
            limbs[2 * g + 1] = @as(u32, @truncate(chunk >> LIMB_BITS)) & LIMB_MASK;
        }
        const lo7 = std.mem.readInt(u32, bytes[49..53], .little);
        const hi7 = @as(u32, bytes[52] >> 4) |
            (@as(u32, bytes[53]) << 4) |
            (@as(u32, bytes[54]) << 12) |
            (@as(u32, bytes[55]) << 20);
        limbs[14] = lo7 & LIMB_MASK;
        limbs[15] = hi7;

        // Constant-time strict comparison `limbs < p`:
        // Subtract `P_LIMBS` in radix 2^28 across all 16 limbs.
        // Because `limbs[i], P_LIMBS[i] < 2^28` and `borrow in {0, 1}`, the signed
        // difference lies in `[-2^28, 1]`, so bit 31 of the wrapping `u32`
        // difference is `1` iff a borrow occurred. Final `borrow == 1` iff `< p`.
        var borrow: u32 = 0;
        inline for (0..16) |i| {
            const diff = limbs[i] -% P_LIMBS[i] -% borrow;
            borrow = diff >> 31;
        }
        if (ctMask(@truncate(borrow)) == 0) {
            return error.InvalidFieldElement;
        }
        return .{ .limbs = limbs };
    }

    /// Canonically reduces `self` modulo `p` into `[0, p - 1]` in constant time.
    ///
    /// Proof that one conditional subtraction suffices:
    /// `carryFold32` normalizes every limb strictly to `< 2^28`, so `val(r) <= 2^448 - 1`.
    /// Since `2*p = 2^449 - 2^225 - 2 > 2^448 - 1`, we have `0 <= val(r) < 2*p`.
    /// Subtracting `p` once yields `r - p in [0, 2^224] < p` whenever `r >= p`.
    pub fn reduce(self: Fe) Fe {
        const r = carryFold32(self.limbs);

        var sub_limbs: [16]u32 = undefined;
        var borrow: u32 = 0;
        inline for (0..16) |i| {
            const diff = r.limbs[i] -% P_LIMBS[i] -% borrow;
            sub_limbs[i] = diff & LIMB_MASK;
            borrow = diff >> 31;
        }

        // borrow == 1 => r < p (keep r); borrow == 0 => r >= p (select r - p).
        return ctSelect(.{ .limbs = sub_limbs }, r, @truncate(borrow));
    }

    /// Serializes `self` into its unique canonical 56-byte little-endian
    /// representation in `[0, p - 1]` (RFC 9496 §5).
    pub fn toBytes(self: Fe) [56]u8 {
        const r = self.reduce();
        var bytes: [56]u8 = undefined;
        // Pack 8 pairs of 28-bit limbs -> 8 x 7 = 56 little-endian bytes.
        inline for (0..8) |g| {
            const lo = r.limbs[2 * g];
            const hi = r.limbs[2 * g + 1];
            const b = g * 7;
            bytes[b + 0] = @truncate(lo);
            bytes[b + 1] = @truncate(lo >> 8);
            bytes[b + 2] = @truncate(lo >> 16);
            bytes[b + 3] = @truncate((lo >> 24) | (hi << 4));
            bytes[b + 4] = @truncate(hi >> 4);
            bytes[b + 5] = @truncate(hi >> 12);
            bytes[b + 6] = @truncate(hi >> 20);
        }
        return bytes;
    }

    /// Constant-time field addition `(self + other) mod p`.
    /// Input limbs `< 2^28 + 256` => sums `< 2^29 + 512` => `carryHop32` output `<= 2^28 + 3`.
    pub inline fn add(self: Fe, other: Fe) Fe {
        var sum: [16]u32 = undefined;
        inline for (0..16) |i| {
            sum[i] = self.limbs[i] +% other.limbs[i];
        }
        return carryHop32(sum);
    }

    /// Constant-time field subtraction `(self - other) mod p`.
    /// Adds `2*p` limbwise before subtracting `other`, keeping every limb
    /// strictly in `[2^28 - 259, 3*2^28 + 253]` before folding to `<= 2^28 + 5`.
    pub inline fn sub(self: Fe, other: Fe) Fe {
        var diff: [16]u32 = undefined;
        inline for (0..16) |i| {
            diff[i] = self.limbs[i] +% TWO_P_LIMBS[i] -% other.limbs[i];
        }
        return carryHop32(diff);
    }

    /// Constant-time additive inverse `(-self) mod p`.
    pub inline fn neg(self: Fe) Fe {
        return zero.sub(self);
    }

    /// Constant-time Goldilocks multiplication `(self * other) mod p` using
    /// exclusively widening `u32 * u32 -> u64` products (zero `u128`).
    ///
    /// Both operands are read as 8 limb pairs `A[i] = a_lo[i] + phi * a_hi[i]`
    /// (`phi = 2^224`, see "Limb Pairs" below), and the product is the plain
    /// schoolbook convolution over those pairs:
    ///   prod[k] = sum_{i + j = k} A[i] * B[j]      (in `Z[phi]`, `phi^2 = phi + 1`),
    /// which `reducePairs` folds back to 16 limbs `< LIMB_BOUND`.
    ///
    /// Bounds (limbs `< B = 2^28 + 256`): one pair product is `< 2 * B^2` in its low
    /// lane and `< 3 * B^2` in its high lane; `prod[k]` sums at most 8 of them, and
    /// after folding the largest accumulator is `< 38 * B^2 < 2^62` (see `reducePairs`).
    pub noinline fn mul(self: Fe, other: Fe) Fe {
        const a_lo: Half = self.limbs[0..8].*;
        const a_hi: Half = self.limbs[8..16].*;
        const b_lo: Half = other.limbs[0..8].*;
        const b_hi: Half = other.limbs[8..16].*;

        const a = zipPairs(a_lo, a_hi);
        const b = zipPairs(b_lo, b_hi);
        // phi * B[j] = b_hi[j] + phi * (b_lo[j] + b_hi[j]);   b_lo[j] + b_hi[j] < 2^29 + 512.
        const b_phi = zipPairs(b_hi, b_lo +% b_hi);

        var prod: [15]Pair64 = @splat(@splat(0));
        inline for (0..8) |i| {
            inline for (0..8) |j| {
                prod[i + j] +%= mulPair(a[i], b[j], b_phi[j]);
            }
        }
        return reducePairs(prod);
    }

    /// Constant-time multiplication `(self * k) mod p` by any `u32` scalar `k`.
    /// Each limb product `limbs[i] * k < (2^28 + 256) * 2^32 < 2^61`.
    pub inline fn mulSmall(self: Fe, k: u32) Fe {
        const a = zipPairs(self.limbs[0..8].*, self.limbs[8..16].*);
        const k_wide: Pair64 = @splat(k);
        var acc: [8]Pair64 = undefined;
        inline for (0..8) |m| {
            acc[m] = @as(Pair64, a[m]) *% k_wide;
        }
        return carryPairs(acc);
    }

    /// Constant-time field squaring `(self^2) mod p`: the same pair convolution as
    /// `mul`, with every cross term `A[i] * A[j]` (`i < j`) computed once and doubled
    /// (36 pair products instead of 64).
    ///
    /// Doubled limbs satisfy `2 * limbs[i] < 2^29 + 512 < 2^32`, and `prod[k]` holds
    /// exactly the same sums as `self.mul(self)`, so the bounds of `mul` apply unchanged.
    pub noinline fn sq(self: Fe) Fe {
        return self.sqInlined();
    }

    /// Body of `sq`. `sqn` inlines it so that a chain of squarings keeps its running
    /// value in registers instead of storing and reloading it around every call.
    inline fn sqInlined(self: Fe) Fe {
        const a_lo: Half = self.limbs[0..8].*;
        const a_hi: Half = self.limbs[8..16].*;

        const a = zipPairs(a_lo, a_hi);
        const a_phi = zipPairs(a_hi, a_lo +% a_hi); // phi * A[j]
        const a_twice = zipPairs(a_lo << @splat(1), a_hi << @splat(1)); // 2 * A[i]

        var prod: [15]Pair64 = @splat(@splat(0));
        inline for (0..8) |i| {
            prod[2 * i] +%= mulPair(a[i], a[i], a_phi[i]);
            inline for (i + 1..8) |j| {
                prod[i + j] +%= mulPair(a_twice[i], a[j], a_phi[j]);
            }
        }
        return reducePairs(prod);
    }

    /// Computes `self^((p - 3) / 4) mod p`, used by RFC 9496 §5.2 `SQRT_RATIO_M1`.
    ///
    /// Exponent decomposition:
    ///   (p - 3) / 4 = 2^446 - 2^222 - 1
    ///               = (2^223 - 1) * 2^223 + (2^222 - 1)
    /// Binary pattern (446 bits): 223 ones, one zero (bit 222), 222 ones.
    /// Addition chain cost: 445 squarings (optimal) + 12 multiplications.
    pub fn powP34(self: Fe) Fe {
        // Variable `xN` denotes `self^(2^N - 1)`.
        const x1 = self;
        const x2 = x1.sq().mul(x1); // 2^2 - 1
        const x3 = x2.sq().mul(x1); // 2^3 - 1
        const x6 = x3.sqn(3).mul(x3); // 2^6 - 1
        const x12 = x6.sqn(6).mul(x6); // 2^12 - 1
        const x18 = x12.sqn(6).mul(x6); // 2^18 - 1
        const x36 = x18.sqn(18).mul(x18); // 2^36 - 1
        const x37 = x36.sq().mul(x1); // 2^37 - 1
        const x74 = x37.sqn(37).mul(x37); // 2^74 - 1
        const x111 = x74.sqn(37).mul(x37); // 2^111 - 1
        const x222 = x111.sqn(111).mul(x111); // 2^222 - 1
        const x223 = x222.sq().mul(x1); // 2^223 - 1
        // Shift x223 left by 223 bits (leaving bit 222 = 0) and append x222.
        return x223.sqn(223).mul(x222);
    }

    /// Multiplicative inverse `self^(p - 2) mod p` via `powP34` (`4 * ((p-3)/4) + 1 == p - 2`).
    pub fn inv(self: Fe) Fe {
        const e = self.powP34();
        return self.mul(e.sq().sq());
    }

    /// Constant-time selection using a precomputed `0` / `0xFFFF_FFFF` mask.
    pub inline fn ctSelectMask(a: Fe, b: Fe, mask: u32) Fe {
        const va: @Vector(16, u32) = a.limbs;
        const vb: @Vector(16, u32) = b.limbs;
        const m: @Vector(16, u32) = @splat(mask);
        return .{ .limbs = va ^ (m & (va ^ vb)) };
    }

    /// Constant-time selection: returns `b` if `cond == 1`, `a` if `cond == 0`.
    pub inline fn ctSelect(a: Fe, b: Fe, cond: u1) Fe {
        return ctSelectMask(a, b, ctMask(cond));
    }

    /// Returns `true` iff `self == 0 (mod p)` in constant time.
    pub fn isZero(self: Fe) bool {
        const r = self.reduce();
        var acc: u32 = 0;
        inline for (0..16) |i| {
            acc |= r.limbs[i];
        }
        // `(acc | -acc) >> 31` is 1 iff `acc != 0`, 0 iff `acc == 0`.
        const eq_zero: u1 = @truncate(((acc | (0 -% acc)) >> 31) ^ 1);
        return @bitCast(@as(u1, @truncate(ctMask(eq_zero))));
    }

    /// Returns `true` iff `self` is negative per RFC 9496 §2.1 `IS_NEGATIVE`,
    /// i.e., the canonical representative in `[0, p - 1]` is odd (`LSB == 1`).
    pub fn isNegative(self: Fe) bool {
        const r = self.reduce();
        const lsb: u1 = @truncate(r.limbs[0]);
        return @bitCast(@as(u1, @truncate(ctMask(lsb))));
    }

    /// Constant-time non-negative representative per RFC 9496 §2.1 `CT_ABS`.
    /// Negates `self` iff its canonical representative is odd (`LSB == 1`).
    pub fn ctAbs(self: Fe) Fe {
        const r = self.reduce();
        const is_neg: u1 = @truncate(r.limbs[0]);
        const neg_r = r.neg().reduce();
        return ctSelect(r, neg_r, is_neg);
    }

    /// Constant-time equality modulo `p` (RFC 9496 §2.1 `CT_EQ`).
    pub fn ctEql(self: Fe, other: Fe) bool {
        return self.sub(other).isZero();
    }

    /// Securely zeroes limb storage using a volatile wipe.
    pub fn zeroize(self: *Fe) void {
        if (!@inComptime()) {
            std.crypto.secureZero(u32, &self.limbs);
        }
    }

    /// Computes `self^(2^n) mod p` via `n` repeated squarings.
    fn sqn(self: Fe, n: usize) Fe {
        var r = self;
        for (0..n) |_| {
            r = r.sqInlined();
        }
        return r;
    }
};

// ============================================================================
// Limb Pairs: Arithmetic in Z[phi] / (phi^2 - phi - 1)
// ============================================================================
//
// With `phi = 2^224`, a field element is a radix-2^28 number with 8 digits, where
// digit `m` is the *limb pair*
//   A[m] = limbs[m] + phi * limbs[m + 8],        val(a) = sum_{m=0}^{7} A[m] * 2^(28*m),
// and `p = phi^2 - phi - 1` gives the single reduction rule `phi^2 = phi + 1`:
//   phi * (lo + phi*hi)                   = hi + phi * (lo + hi)
//   (x0 + phi*x1) * (y0 + phi*y1)         = (x0*y0 + x1*y1) + phi * (x0*y1 + x1*y0 + x1*y1).
// Both rules only ever add, so no product term needs a subtraction or a
// non-negativity argument.
//
// A pair is stored as a 2-lane vector (lane 0 = `lo`, lane 1 = `hi`). This is
// portable Zig, not architecture-specific code: targets with SIMD (NEON, SSE2,
// AVX2) evaluate both lanes of every `u32 * u32 -> u64` product in one
// instruction, and targets without SIMD (e.g. Cortex-M4) compile the same source
// to two scalar `u32 * u32 -> u64` products.

/// One half of a field element: the 8 limbs `limbs[0..8]` or `limbs[8..16]`.
const Half = @Vector(8, u32);

/// A limb pair `lo + phi * hi` with 32-bit lanes (operands) or 64-bit lanes
/// (products and accumulators).
const Pair32 = @Vector(2, u32);
const Pair64 = @Vector(2, u64);

/// Pairs up two halves limb by limb: `out[m] = lo[m] + phi * hi[m]`.
inline fn zipPairs(lo: Half, hi: Half) [8]Pair32 {
    var out: [8]Pair32 = undefined;
    inline for (0..8) |m| {
        out[m] = .{ lo[m], hi[m] };
    }
    return out;
}

/// Multiplies a pair by `phi`: `phi * (lo + phi*hi) = hi + phi * (lo + hi)`.
inline fn mulPhi(v: Pair64) Pair64 {
    return .{ v[1], v[0] +% v[1] };
}

/// Widening pair product `x * y`, given `y_phi = phi * y`:
///   (x0 + phi*x1) * y = x0 * y + x1 * (phi * y),
/// i.e. four `u32 * u32 -> u64` products, two per lane:
///   lane 0: x0*y0 + x1*y1,        lane 1: x0*y1 + x1*(y0 + y1).
inline fn mulPair(x: Pair32, y: Pair32, y_phi: Pair32) Pair64 {
    const x0: Pair64 = @splat(x[0]);
    const x1: Pair64 = @splat(x[1]);
    return x0 *% @as(Pair64, y) +% x1 *% @as(Pair64, y_phi);
}

/// Reduces the 15 pair coefficients of a product `sum_{k=0}^{14} prod[k] * 2^(28*k)`
/// modulo `p` to a field element with limbs `< LIMB_BOUND`.
///
/// Since `2^(28*8) = phi`, coefficient `k = m + 8` folds into coefficient `m`
/// multiplied by `phi`. Writing `B = 2^28 + 256` for the input limb bound, `prod[k]`
/// sums `n = min(k, 14 - k) + 1` pair products, each `< 2*B^2` (lane 0) and
/// `< 3*B^2` (lane 1), so after folding
///   lane 0: (2*(m + 1) + 3*(7 - m)) * B^2 = (23 - m)   * B^2,
///   lane 1: (3*(m + 1) + 5*(7 - m)) * B^2 = (38 - 2*m) * B^2 <= 38 * B^2 < 2^62.
inline fn reducePairs(prod: [15]Pair64) Fe {
    var acc: [8]Pair64 = undefined;
    inline for (0..7) |m| {
        acc[m] = prod[m] +% mulPhi(prod[m + 8]);
    }
    acc[7] = prod[7];
    return carryPairs(acc);
}

/// Single-hop parallel carry fold on 16 `u32` limbs (each `< 2^30`, as produced
/// by `add` or `sub`) modulo `p = 2^448 - 2^224 - 1`.
///
/// Splits every limb simultaneously into `lo[i] = acc[i] & LIMB_MASK` (`< 2^28`)
/// and `hi[i] = acc[i] >> 28` (`<= 3`), wrapping `hi[15] * 2^448 == hi[15] * (2^224 + 1)`
/// into limbs 0 and 8. Zero serial dependency chain across limbs; output `<= 2^28 + 5`.
inline fn carryHop32(acc: [16]u32) Fe {
    var out: [16]u32 = undefined;
    out[0] = (acc[0] & LIMB_MASK) +% (acc[15] >> LIMB_BITS);
    inline for (1..8) |i| {
        out[i] = (acc[i] & LIMB_MASK) +% (acc[i - 1] >> LIMB_BITS);
    }
    out[8] = (acc[8] & LIMB_MASK) +% (acc[7] >> LIMB_BITS) +% (acc[15] >> LIMB_BITS);
    inline for (9..16) |i| {
        out[i] = (acc[i] & LIMB_MASK) +% (acc[i - 1] >> LIMB_BITS);
    }
    return .{ .limbs = out };
}

/// One parallel carry hop over 8 pair accumulators: every pair keeps its low 28
/// bits and receives the carry of the pair below it. The carry out of pair 7 has
/// weight `2^(28*8) = phi`, so it re-enters pair 0 multiplied by `phi`
/// (limb 0 gains `carry[15]`, limb 8 gains `carry[7] + carry[15]`).
inline fn carryHopPairs(acc: [8]Pair64) [8]Pair64 {
    const mask: Pair64 = @splat(LIMB_MASK);
    const shift: @Vector(2, u6) = @splat(LIMB_BITS);

    var out: [8]Pair64 = undefined;
    out[0] = (acc[0] & mask) +% mulPhi(acc[7] >> shift);
    inline for (1..8) |m| {
        out[m] = (acc[m] & mask) +% (acc[m - 1] >> shift);
    }
    return out;
}

/// Two-hop parallel carry fold on 8 pair accumulators (each lane `< 2^62`) modulo `p`:
/// - Hop 1: carries `< 2^34` => every lane `< 2^28 + 2*2^34 < 2^36`.
/// - Hop 2: carries `<= 128` (`<= 41` for `mul`/`sq`) => limbs `<= 2^28 + 255 < LIMB_BOUND`.
/// Preserves inputs already `< 2^28` bit-for-bit (all carries are `0`).
inline fn carryPairs(acc: [8]Pair64) Fe {
    const folded = carryHopPairs(carryHopPairs(acc));

    var out: Fe = undefined;
    inline for (0..8) |m| {
        const limb_pair: Pair32 = @truncate(folded[m]);
        out.limbs[m] = limb_pair[0];
        out.limbs[m + 8] = limb_pair[1];
    }
    return out;
}

/// Strictly normalizes 16 `u32` limbs (each `< LIMB_BOUND`) modulo `p` so every
/// output limb is strictly `< 2^28` (used by `reduce` prior to subtracting `p`).
///
/// Proof of `< 2^28` output invariant:
/// - Pass 1 (`0..15`): every limb becomes `< 2^28` with top carry `c1 <= 1`.
///   Folding `c1 * 2^448 == c1 * (2^224 + 1) (mod p)` adds `c1` to limbs 0 and 8.
/// - Pass 2 (`0..15`): top carry `c2 <= 1`. Moreover, `c2 == 1` requires limb 8
///   to carry `1` through limbs `9..15`, which forces `t[8] <= c1 <= 1`.
/// - Final fold: `c2` is folded into limbs 0 and 8 and carried across `0..7`.
///   If `c2 == 0`, no carry occurs; if `c2 == 1`, limb 7 carries `<= 1` into
///   limb 8, yielding `t[8] + carry_7 + c2 <= 1 + 1 + 1 = 3 < 2^28`.
fn carryFold32(acc: [16]u32) Fe {
    var t = acc;

    var c: u32 = 0;
    inline for (0..16) |i| {
        c +%= t[i];
        t[i] = c & LIMB_MASK;
        c >>= LIMB_BITS;
    }
    t[0] +%= c;
    t[8] +%= c;

    c = 0;
    inline for (0..16) |i| {
        c +%= t[i];
        t[i] = c & LIMB_MASK;
        c >>= LIMB_BITS;
    }

    const c2 = c;
    c = c2;
    inline for (0..8) |i| {
        c +%= t[i];
        t[i] = c & LIMB_MASK;
        c >>= LIMB_BITS;
    }
    t[8] +%= c +% c2;

    return .{ .limbs = t };
}

// ============================================================================
// Unit Tests
// ============================================================================

fn expectBounded(fe: Fe) !void {
    for (fe.limbs) |limb| {
        try std.testing.expect(limb < LIMB_BOUND);
    }
}

fn expectNormalized(fe: Fe) !void {
    for (fe.limbs) |limb| {
        try std.testing.expect(limb < (@as(u32, 1) << LIMB_BITS));
    }
}

fn hexToBytes56(comptime hex: *const [112]u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..56) |i| {
        out[i] = (hexNibble(hex[2 * i]) << 4) | hexNibble(hex[2 * i + 1]);
    }
    return out;
}

fn hexNibble(c: u8) u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => unreachable,
    };
}

test "ctMask values and comptime evaluation" {
    try std.testing.expectEqual(@as(u32, 0x0000_0000), ctMask(0));
    try std.testing.expectEqual(@as(u32, 0xFFFF_FFFF), ctMask(1));

    // Verify comptime evaluation (needed for comptime generator construction).
    const cm0 = comptime ctMask(0);
    const cm1 = comptime ctMask(1);
    try std.testing.expectEqual(@as(u32, 0x0000_0000), cm0);
    try std.testing.expectEqual(@as(u32, 0xFFFF_FFFF), cm1);
}

test "fromU32 and fromLimbs normalization" {
    const a = Fe.fromU32(0);
    try expectNormalized(a);
    try std.testing.expect(a.isZero());

    const b = Fe.fromU32(0xFFFF_FFFF);
    try expectNormalized(b);
    try std.testing.expectEqual(@as(u32, 0x0FFF_FFFF), b.limbs[0]);
    try std.testing.expectEqual(@as(u32, 0x0000_000F), b.limbs[1]);
    try std.testing.expect(b.toBytes()[0] == 0xFF and b.toBytes()[3] == 0xFF and b.toBytes()[4] == 0x00);

    // Weakly-reduced inputs with limbs < 2^28 preserve exact limbs and reduce properly.
    const fe_p = Fe.fromLimbs(P_LIMBS);
    try expectNormalized(fe_p);
    try std.testing.expectEqualSlices(u32, &P_LIMBS, &fe_p.limbs);
    try std.testing.expect(fe_p.isZero());
    try std.testing.expect(fe_p.reduce().ctEql(Fe.zero));

    // Unnormalized limbs (>= 2^28) are safely folded to maintain invariant.
    const big = Fe.fromLimbs(@splat(0xFFFF_FFFF));
    try expectBounded(big);
    try expectNormalized(big.reduce());
}

test "canonical encoding and boundary values (0, 1, p-1, p, p+1, 2^448-1)" {
    const zero_bytes: [56]u8 = @splat(0);
    const one_bytes = blk: {
        var b: [56]u8 = @splat(0);
        b[0] = 1;
        break :blk b;
    };
    const p_bytes = hexToBytes56(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff" ++
            "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    const p_minus_1_bytes = hexToBytes56(
        "feffffffffffffffffffffffffffffffffffffffffffffffffffffff" ++
            "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    const p_plus_1_bytes = blk: {
        var b: [56]u8 = @splat(0);
        // p + 1 = 2^448 - 2^224 = 0 in bytes 0..27, 0xFF in bytes 28..55.
        for (28..56) |i| b[i] = 0xFF;
        break :blk b;
    };
    const max_bytes: [56]u8 = @splat(0xFF);

    // Accepted canonical encodings and round-trip.
    const fe0 = try Fe.fromBytesCanonical(zero_bytes);
    try expectNormalized(fe0);
    try std.testing.expectEqual(zero_bytes, fe0.toBytes());
    try std.testing.expect(fe0.ctEql(Fe.zero));

    const fe1 = try Fe.fromBytesCanonical(one_bytes);
    try expectNormalized(fe1);
    try std.testing.expectEqual(one_bytes, fe1.toBytes());
    try std.testing.expect(fe1.ctEql(Fe.one));

    const fe_pm1 = try Fe.fromBytesCanonical(p_minus_1_bytes);
    try expectNormalized(fe_pm1);
    try std.testing.expectEqual(p_minus_1_bytes, fe_pm1.toBytes());
    try std.testing.expect(fe_pm1.add(Fe.one).isZero());

    // Rejected non-canonical encodings (>= p).
    try std.testing.expectError(error.InvalidFieldElement, Fe.fromBytesCanonical(p_bytes));
    try std.testing.expectError(error.InvalidFieldElement, Fe.fromBytesCanonical(p_plus_1_bytes));
    try std.testing.expectError(error.InvalidFieldElement, Fe.fromBytesCanonical(max_bytes));

    // Weakly-reduced [p, 2^448 - 1] elements reduce canonically.
    const max_fe = Fe.fromLimbs(@splat(LIMB_MASK)); // 2^448 - 1 == 2^224 (mod p)
    const max_red = max_fe.reduce();
    try expectNormalized(max_red);
    var expected_2_224: [56]u8 = @splat(0);
    expected_2_224[28] = 1;
    try std.testing.expectEqual(expected_2_224, max_red.toBytes());

    const p_plus_1_fe = Fe.fromLimbs(.{
        0,         0,         0,         0,         0,         0,         0,         0,
        LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK,
    });
    try std.testing.expectEqual(one_bytes, p_plus_1_fe.toBytes());
}

test "carry-fold worst-case double-wrap boundary chains" {
    // Construct worst-case double-wrap where Pass 2 emits c2 == 1 while limb 0 == 2^28 - 1.
    const all_max = Fe.fromLimbs(@splat(LIMB_MASK)); // 2^448 - 1
    const tricky = Fe.fromLimbs(.{
        LIMB_MASK, 0,         0,         0,         0,         0,         0,         0,
        LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK,
    });
    const full_low_chain = Fe.fromLimbs(.{
        LIMB_MASK - 1, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK,
        LIMB_MASK,     LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK, LIMB_MASK,
    });

    const ops = [_]Fe{
        all_max.add(tricky),
        all_max.add(all_max),
        all_max.add(full_low_chain),
        all_max.sub(Fe.zero),
        Fe.zero.sub(all_max),
        all_max.mul(all_max),
        all_max.sq(),
        all_max.mulSmall(0xFFFF_FFFF),
        tricky.mul(full_low_chain),
    };
    for (ops) |res| {
        try expectBounded(res);
        try expectNormalized(res.reduce());
    }

    // Verify exact value: (2^448 - 1) == 2^224 (mod p), so (2^448 - 1)^2 == 2^448 == 2^224 + 1 (mod p).
    var expected_sq: [56]u8 = @splat(0);
    expected_sq[0] = 1;
    expected_sq[28] = 1;
    try std.testing.expectEqual(expected_sq, all_max.sq().toBytes());
    try std.testing.expectEqual(expected_sq, all_max.mul(all_max).toBytes());
}

test "mul, sq, and mulSmall at the maximal weakly-reduced limb bound" {
    // Every limb at `LIMB_BOUND - 1` drives the pair accumulators of `mul`/`sq` to
    // their documented peak (`38 * B^2 < 2^62`); an overflow anywhere would make
    // the result differ from the same product computed on canonical limbs.
    const max: Fe = .{ .limbs = @splat(LIMB_BOUND - 1) };
    const max_canonical = max.reduce();
    try expectNormalized(max_canonical);

    const prod = max.mul(max);
    try expectBounded(prod);
    try std.testing.expect(prod.ctEql(max_canonical.mul(max_canonical)));

    const square = max.sq();
    try expectBounded(square);
    try std.testing.expectEqual(prod.toBytes(), square.toBytes());

    const mixed = max.mul(max_canonical);
    try expectBounded(mixed);
    try std.testing.expectEqual(prod.toBytes(), mixed.toBytes());
    try std.testing.expectEqual(prod.toBytes(), max_canonical.mul(max).toBytes());

    const scaled = max.mulSmall(0xFFFF_FFFF);
    try expectBounded(scaled);
    try std.testing.expect(scaled.ctEql(max_canonical.mul(Fe.fromU32(0xFFFF_FFFF))));

    // `sq` and `mul` agree across a chain of squarings of weakly-reduced values.
    var chained = max;
    for (0..16) |_| {
        const next = chained.sq();
        try expectBounded(next);
        try std.testing.expectEqual(chained.mul(chained).toBytes(), next.toBytes());
        chained = next.add(max); // re-inflate limbs above 2^28 for the next round
    }
}

test "algebraic laws and reference arithmetic vectors" {
    const a_bytes = hexToBytes56(
        "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2" ++
            "173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe",
    );
    const b_bytes = hexToBytes56(
        "1d5287bcf1265b90c5fa2f6499ce03386da2d70c4176abe0154a7fb4" ++
            "e91e5388bdf2275c91c6fb30659acf04396ea3d80d4277ace1164b80",
    );
    const c_bytes = hexToBytes56(
        "99887766554433221100aabbccddeeff0123456789abcdef10203040" ++
            "5060708090a0b0c0d0e0f00102030405060708090a0b0c0d0e0f1011",
    );

    const a = try Fe.fromBytesCanonical(a_bytes);
    const b = try Fe.fromBytesCanonical(b_bytes);
    const c = try Fe.fromBytesCanonical(c_bytes);
    const pm1 = Fe.zero.sub(Fe.one);

    // Exact reference vectors cross-checked against arbitrary-precision F_p arithmetic.
    try std.testing.expectEqual(hexToBytes56(
        "2982dc3691eb449ff852ad0661bb156ec8227dd7308be43e99f24ca7" ++
            "025bb40e69c31d77d02a85df3893ed46a0fa54af0963bc1671cb247f",
    ), a.add(b).toBytes());
    try std.testing.expectEqual(hexToBytes56(
        "eeddcdbdad9d8e7e6d5d4d3e2e1e0efeedddcdbdae9e8d7d6d5e4e3e" ++
            "2e1d0efeedddcdbead9d8d7d6e5e4e3d2e1e0efeeddecdbdad9d8e7e",
    ), a.sub(b).toBytes());
    try std.testing.expectEqual(hexToBytes56(
        "4b9bd75258395f222397ce2d11ccab653b7f7d8705510965b359b415" ++
            "9716ce471cee80ae0385d2a8e719dbf09d6cf6dce3e46c80bfe7d71a",
    ), a.mul(b).toBytes());
    try std.testing.expectEqual(hexToBytes56(
        "123161365256e49d9a5c7992494018e9338f9cfd5341dda7383133e0" ++
            "3bfda96e8e4cecb099d6961dae8bf9f6b15b3788919696bd3e5d5c7f",
    ), a.sq().toBytes());
    try std.testing.expectEqual(hexToBytes56(
        "3cd7c356ea7d11a58f8a1db144d86b5651e4770b9f321d18ab3ed265" ++
            "f27bdf7105992cc0aaa538cc5ff386716cff9226ba4d3833c659ed80",
    ), a.mulSmall(39081).toBytes());
    try std.testing.expectEqual(hexToBytes56(
        "838484846c6b6b6b6c6c6c6c6b6b6b6c6c6c6c6b6b6b6c6c6c6c6b6b" ++
            "f920466b6d6b6b6b6c6c6c6c6b6b6b6c6c6c6c6b6b6b6c6c6c6c6b6b",
    ), a.mulSmall(0xFFFF_FFFF).toBytes());

    // Commutativity, associativity, distributivity.
    try std.testing.expect(a.add(b).ctEql(b.add(a)));
    try std.testing.expect(a.mul(b).ctEql(b.mul(a)));
    try std.testing.expect(a.add(b).add(c).ctEql(a.add(b.add(c))));
    try std.testing.expect(a.mul(b).mul(c).ctEql(a.mul(b.mul(c))));
    try std.testing.expect(a.mul(b.add(c)).ctEql(a.mul(b).add(a.mul(c))));

    // Additive and multiplicative identities and inverses.
    try std.testing.expect(a.sub(b).add(b).ctEql(a));
    try std.testing.expect(a.add(a.neg()).isZero());
    try std.testing.expect(pm1.add(Fe.one).isZero());
    try std.testing.expect(pm1.mul(pm1).ctEql(Fe.one));
    try std.testing.expect(a.sq().ctEql(a.mul(a)));
    try std.testing.expect(b.sq().ctEql(b.mul(b)));

    // mulSmall consistency with full mul across RFC 9496 constants and edge scalars.
    for ([_]u32{ 0, 1, 2, 4, 39081, 39082, 0x0FFF_FFFF, 0x1000_0000, 0xFFFF_FFFF }) |k| {
        const ms = a.mulSmall(k);
        try expectBounded(ms);
        try expectNormalized(ms.reduce());
        try std.testing.expect(ms.ctEql(a.mul(Fe.fromU32(k))));
    }

    // Limb-bound checks on all arithmetic outputs.
    try expectBounded(a.add(b));
    try expectBounded(a.sub(b));
    try expectBounded(a.neg());
    try expectBounded(a.mul(b));
    try expectBounded(a.sq());
    try expectBounded(pm1);
}

test "powP34: RFC 9496 SQRT_MINUS_D, INVSQRT_MINUS_D, and Fermat inverse" {
    const minus_d = Fe.fromU32(39081); // -d in Edwards448 (square in F_p)

    // 39081^((p-3)/4) = +-1/sqrt(39081); ctAbs gives canonical even INVSQRT_MINUS_D.
    const raw_invsqrt = minus_d.powP34();
    try expectBounded(raw_invsqrt);
    try std.testing.expectEqual(hexToBytes56(
        "d3978747a14450ac0c6b610e86db4410ea45e03d1d818f41e5ad59d7" ++
            "0da9452958d8a4c5f36a6fa5f83735f4a51cd46fa83fdd1dadf90b91",
    ), raw_invsqrt.toBytes());

    const invsqrt_minus_d = raw_invsqrt.ctAbs();
    try expectNormalized(invsqrt_minus_d);
    try std.testing.expect(!invsqrt_minus_d.isNegative());
    try std.testing.expect(minus_d.mul(invsqrt_minus_d.sq()).ctEql(Fe.one));
    try std.testing.expectEqual(hexToBytes56(
        "2c6878b85ebbaf53f3949ef17924bbef15ba1fc2e27e70be1a52a628" ++
            "f156bad6a7275b3a0c95905a07c8ca0b5ae32b9057c022e25206f46e",
    ), invsqrt_minus_d.toBytes());

    // RFC 9496 §5.2 SQRT_RATIO_M1 formula: r = u * (u * v)^((p - 3) / 4).
    // For u = 39081, v = 1: r = sqrt(39081) = SQRT_MINUS_D.
    const sqrt_minus_d = minus_d.mul(minus_d.mul(Fe.one).powP34()).ctAbs();
    try expectNormalized(sqrt_minus_d);
    try std.testing.expect(!sqrt_minus_d.isNegative());
    try std.testing.expect(sqrt_minus_d.sq().ctEql(minus_d));
    try std.testing.expect(sqrt_minus_d.mul(invsqrt_minus_d).ctEql(Fe.one));
    try std.testing.expectEqual(hexToBytes56(
        "362757450fef429652ce20aaf67b3360d2de6efdf4669a83ba148c96" ++
            "80d7a2644bd5b8a5b8a7f1a1a06aa22f728df63b68f724ebfb62d922",
    ), sqrt_minus_d.toBytes());

    // Non-square ratio: u = -1 (p - 1), v = 1. Since p == 3 (mod 4), -1 is non-square,
    // so v * r^2 == -u == 1.
    const neg_one = Fe.zero.sub(Fe.one);
    const r_nonsq = neg_one.mul(neg_one.mul(Fe.one).powP34());
    try std.testing.expect(Fe.one.mul(r_nonsq.sq()).ctEql(neg_one.neg()));

    // Fermat inverse identity: 4 * ((p - 3) / 4) = p - 3, so
    //   a * (a.powP34()^4) = a^(p - 2) = a^-1 (mod p),
    // hence a * a^(p - 2) == 1 for every non-zero a.
    const large_a = try Fe.fromBytesCanonical(hexToBytes56(
        "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2" ++
            "173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe",
    ));
    const large_b = try Fe.fromBytesCanonical(hexToBytes56(
        "1d5287bcf1265b90c5fa2f6499ce03386da2d70c4176abe0154a7fb4" ++
            "e91e5388bdf2275c91c6fb30659acf04396ea3d80d4277ace1164b80",
    ));
    try std.testing.expectEqual(hexToBytes56(
        "2bfcbd297dd460909443be410b5b6fdb0cf70ec7f28b76be58623bdf" ++
            "3195251dad8498efeccd7ffea8a92b470b3bdb85a7f07b546b804c40",
    ), large_a.powP34().toBytes());

    const samples = [_]Fe{
        Fe.one,
        Fe.fromU32(2),
        Fe.fromU32(5),
        minus_d,
        Fe.fromU32(39082),
        neg_one,
        large_a,
        large_b,
    };
    for (samples) |x| {
        const e = x.powP34();
        try expectBounded(e);
        const inv = x.mul(e.sq().sq());
        try std.testing.expect(inv.mul(x).ctEql(Fe.one));
        try std.testing.expect(x.inv().mul(x).ctEql(Fe.one));
    }

    // Zero edge case.
    try std.testing.expect(Fe.zero.powP34().isZero());
}

test "isNegative, ctAbs, ctSelect, isZero, ctEql, and zeroize" {
    const pm1 = Fe.zero.sub(Fe.one); // p - 1 is EVEN (p is odd)
    const pm2 = Fe.zero.sub(Fe.fromU32(2)); // p - 2 is ODD
    const two = Fe.fromU32(2);

    // isNegative checks (RFC 9496 §2.1: negative iff canonical LSB == 1).
    try std.testing.expect(!Fe.zero.isNegative());
    try std.testing.expect(Fe.one.isNegative());
    try std.testing.expect(!two.isNegative());
    try std.testing.expect(!pm1.isNegative());
    try std.testing.expect(pm2.isNegative());
    try std.testing.expect(!Fe.fromLimbs(P_LIMBS).isNegative()); // p == 0 (mod p)

    // ctAbs checks.
    const abs0 = Fe.zero.ctAbs();
    const abs1 = Fe.one.ctAbs();
    const abspm1 = pm1.ctAbs();
    const abs2 = two.ctAbs();
    const abspm2 = pm2.ctAbs();
    for ([_]Fe{ abs0, abs1, abspm1, abs2, abspm2 }) |v| {
        try expectNormalized(v);
        try std.testing.expect(!v.isNegative());
    }
    try std.testing.expect(abs0.ctEql(Fe.zero));
    try std.testing.expect(abs1.ctEql(pm1));
    try std.testing.expect(abspm1.ctEql(pm1));
    try std.testing.expect(abs2.ctEql(two));
    try std.testing.expect(abspm2.ctEql(two));

    // ctSelect checks.
    const x = Fe.fromU32(123456);
    const y = Fe.fromU32(987654);
    try std.testing.expect(Fe.ctSelect(x, y, 0).ctEql(x));
    try std.testing.expect(Fe.ctSelect(x, y, 1).ctEql(y));

    // isZero & ctEql with non-canonical representations.
    const unreduced_p = Fe.fromLimbs(P_LIMBS);
    try std.testing.expect(Fe.zero.isZero());
    try std.testing.expect(unreduced_p.isZero());
    try std.testing.expect(!Fe.one.isZero());
    try std.testing.expect(!pm1.isZero());
    try std.testing.expect(unreduced_p.ctEql(Fe.zero));
    try std.testing.expect(!Fe.one.ctEql(Fe.zero));
    try std.testing.expect(!pm1.ctEql(Fe.one));

    // zeroize wipes all limbs.
    var secret = Fe.fromLimbs(@splat(0x0123_4567));
    secret.zeroize();
    for (secret.limbs) |limb| {
        try std.testing.expectEqual(@as(u32, 0), limb);
    }
}

test "constant-time taint checks with std.crypto.timing_safe.classify" {
    const ts = std.crypto.timing_safe;

    var a = try Fe.fromBytesCanonical(hexToBytes56(
        "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2" ++
            "173c6186abd0f51a3f6489aed3f81d42678cb1d6fb20456a8fb4d9fe",
    ));
    var b = try Fe.fromBytesCanonical(hexToBytes56(
        "1d5287bcf1265b90c5fa2f6499ce03386da2d70c4176abe0154a7fb4" ++
            "e91e5388bdf2275c91c6fb30659acf04396ea3d80d4277ace1164b80",
    ));
    var cond: u1 = 1;

    ts.classify(&a);
    ts.classify(&b);
    ts.classify(&cond);

    var sum = a.add(b);
    var diff = a.sub(b);
    var neg_a = a.neg();
    var prod = a.mul(b);
    var prod_small = a.mulSmall(39081);
    var sq_a = a.sq();
    var pow_a = a.powP34();
    var sel = Fe.ctSelect(a, b, cond);
    var abs_a = a.ctAbs();
    var is_z = diff.isZero();
    var is_neg = a.isNegative();
    var eq_sel = sel.ctEql(b);
    var bytes_prod = prod.toBytes();

    ts.declassify(&a);
    ts.declassify(&b);
    ts.declassify(&cond);
    ts.declassify(&sum);
    ts.declassify(&diff);
    ts.declassify(&neg_a);
    ts.declassify(&prod);
    ts.declassify(&prod_small);
    ts.declassify(&sq_a);
    ts.declassify(&pow_a);
    ts.declassify(&sel);
    ts.declassify(&abs_a);
    ts.declassify(&is_z);
    ts.declassify(&is_neg);
    ts.declassify(&eq_sel);
    ts.declassify(&bytes_prod);

    try std.testing.expect(sum.sub(b).ctEql(a));
    try std.testing.expect(diff.add(b).ctEql(a));
    try std.testing.expect(a.add(neg_a).isZero());
    try std.testing.expect(prod_small.ctEql(a.mul(Fe.fromU32(39081))));
    try std.testing.expect(sq_a.ctEql(a.mul(a)));
    try std.testing.expect(a.mul(pow_a.sq().sq()).mul(a).ctEql(Fe.one));
    try std.testing.expect(!is_z);
    try std.testing.expect(is_neg); // 0x0b is odd -> negative
    try std.testing.expect(!abs_a.isNegative());
    try std.testing.expect(eq_sel);
    try std.testing.expectEqual(prod.toBytes(), bytes_prod);
}

test "comptime Fe evaluation (for comptime generator construction)" {
    const res = comptime blk: {
        @setEvalBranchQuota(500_000);
        const minus_d = Fe.fromU32(39081);
        const invsqrt = minus_d.powP34().ctAbs();
        const sqrt_val = minus_d.mul(invsqrt).ctAbs();
        const check = sqrt_val.sq().sub(minus_d);
        break :blk .{
            .sqrt_bytes = sqrt_val.toBytes(),
            .is_zero = check.isZero(),
        };
    };

    try std.testing.expect(res.is_zero);
    try std.testing.expectEqual(hexToBytes56(
        "362757450fef429652ce20aaf67b3360d2de6efdf4669a83ba148c96" ++
            "80d7a2644bd5b8a5b8a7f1a1a06aa22f728df63b68f724ebfb62d922",
    ), res.sqrt_bytes);
}
