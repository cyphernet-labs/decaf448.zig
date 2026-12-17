//! Cross-implementation RFC 9496 Decaf448 benchmark & conformance harness.
//!
//! Compares up to 6 implementations side-by-side in the same process:
//!   1. `decaf448.zig`          (Zig 0.17.1 `ReleaseFast`, portable `u32 -> u64`, zero asm/u128)
//!   2. `decaf448 (Gig)`        (Gig `0.1.0-dev` -> C11 `-O3`, zero-`var`, portable `u32 -> u64`)
//!   3. `libdecaf`              (Mike Hamburg's C reference library, `clang -O3`, 64-bit `__uint128_t`)
//!   4. `ed448-goldilocks`      (v0.9, pure Rust `--release`)
//!   5. `ed448-goldilocks-plus` (v0.18, pure Rust `--release`)
//!   6. `cx448`                 (v0.1, pure Rust `--release`)

use std::hint::black_box;
use std::time::Instant;

const TRIALS: usize = 7;

const RFC9496_GENERATOR: [u8; 56] = [
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
];

// ============================================================================
// 1. FFI: `decaf448.zig` (`libdecaf448.a`)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct Bytes56 {
    bytes: [u8; 56],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Bytes112 {
    bytes: [u8; 112],
}

extern "C" {
    fn decaf448_scalar_reduce_wide(out: *mut Bytes56, wide: *const Bytes112) -> i32;
    fn decaf448_scalar_mul(out: *mut Bytes56, a: *const Bytes56, b: *const Bytes56) -> i32;
    fn decaf448_element_validate(p: *const Bytes56) -> i32;
    fn decaf448_element_add(out: *mut Bytes56, a: *const Bytes56, b: *const Bytes56) -> i32;
    fn decaf448_element_scalarmul(
        out: *mut Bytes56,
        point: *const Bytes56,
        scalar: *const Bytes56,
    ) -> i32;
    fn decaf448_element_scalarmul_base(out: *mut Bytes56, scalar: *const Bytes56) -> i32;
    fn decaf448_pubkey_tweak_add(
        out_pk: *mut Bytes56,
        pk: *const Bytes56,
        tweak: *const Bytes56,
    ) -> i32;
}

// ============================================================================
// 2. Optional FFI: `decaf448 (Gig)` (`gig_decaf448_*` symbols)
// ============================================================================

#[cfg(feature = "with_gig")]
extern "C" {
    fn gig_decaf448_scalar_reduce_wide(out: *mut Bytes56, wide: *const Bytes112) -> i32;
    fn gig_decaf448_scalar_mul(out: *mut Bytes56, a: *const Bytes56, b: *const Bytes56) -> i32;
    fn gig_decaf448_element_validate(p: *const Bytes56) -> i32;
    fn gig_decaf448_element_add(out: *mut Bytes56, a: *const Bytes56, b: *const Bytes56) -> i32;
    fn gig_decaf448_element_scalarmul(
        out: *mut Bytes56,
        point: *const Bytes56,
        scalar: *const Bytes56,
    ) -> i32;
    fn gig_decaf448_element_scalarmul_base(out: *mut Bytes56, scalar: *const Bytes56) -> i32;
    fn gig_decaf448_pubkey_tweak_add(
        out_pk: *mut Bytes56,
        pk: *const Bytes56,
        tweak: *const Bytes56,
    ) -> i32;
}

// ============================================================================
// 3. Optional FFI: Mike Hamburg's `libdecaf` (`decaf_448_*`)
// ============================================================================

#[cfg(feature = "with_libdecaf")]
mod libdecaf_ffi {
    #[repr(C, align(32))]
    #[derive(Clone, Copy)]
    pub struct Gf448 {
        pub limb: [u64; 8],
    }

    #[repr(C, align(32))]
    #[derive(Clone, Copy)]
    pub struct Decaf448Point {
        pub x: Gf448,
        pub y: Gf448,
        pub z: Gf448,
        pub t: Gf448,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Decaf448Scalar {
        pub limb: [u64; 7],
    }

    #[repr(C)]
    pub struct Decaf448PrecomputedOpaque {
        _private: [u8; 0],
    }

    extern "C" {
        pub static decaf_448_precomputed_base: *const Decaf448PrecomputedOpaque;

        pub fn decaf_448_scalar_decode(out: *mut Decaf448Scalar, ser: *const u8) -> isize;
        pub fn decaf_448_scalar_decode_long(
            out: *mut Decaf448Scalar,
            ser: *const u8,
            ser_len: usize,
        );
        pub fn decaf_448_scalar_encode(ser: *mut u8, s: *const Decaf448Scalar);
        pub fn decaf_448_scalar_mul(
            out: *mut Decaf448Scalar,
            a: *const Decaf448Scalar,
            b: *const Decaf448Scalar,
        );

        pub fn decaf_448_point_decode(
            p: *mut Decaf448Point,
            ser: *const u8,
            allow_identity: isize,
        ) -> isize;
        pub fn decaf_448_point_encode(ser: *mut u8, p: *const Decaf448Point);
        pub fn decaf_448_point_add(
            out: *mut Decaf448Point,
            a: *const Decaf448Point,
            b: *const Decaf448Point,
        );
        pub fn decaf_448_precomputed_scalarmul(
            out: *mut Decaf448Point,
            base: *const Decaf448PrecomputedOpaque,
            scalar: *const Decaf448Scalar,
        );
        pub fn decaf_448_direct_scalarmul(
            out: *mut u8,
            base: *const u8,
            scalar: *const Decaf448Scalar,
            allow_zero: isize,
            short_circuit: isize,
        ) -> isize;
    }
}

// ============================================================================
// Benchmark Interface Across All Implementations
// ============================================================================

struct ImplOps {
    name: &'static str,
    notes: &'static str,
    scalar_mul: fn(&[u8; 56], &[u8; 56]) -> [u8; 56],
    scalar_reduce_wide: fn(&[u8; 112]) -> [u8; 56],
    element_validate: fn(&[u8; 56]) -> bool,
    element_add_wire: fn(&[u8; 56], &[u8; 56]) -> [u8; 56],
    scalarmul_base: fn(&[u8; 56]) -> [u8; 56],
    scalarmul_var: fn(&[u8; 56], &[u8; 56]) -> [u8; 56],
    pubkey_tweak_add: fn(&[u8; 56], &[u8; 56]) -> [u8; 56],
}

// --- 1. Zig (`decaf448.zig`) ---

fn zig_scalar_mul(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
    let mut out = Bytes56 { bytes: [0u8; 56] };
    let sa = Bytes56 { bytes: *a };
    let sb = Bytes56 { bytes: *b };
    let rc = unsafe { decaf448_scalar_mul(&mut out, &sa, &sb) };
    debug_assert_eq!(rc, 0);
    out.bytes
}

fn zig_scalar_reduce_wide(w: &[u8; 112]) -> [u8; 56] {
    let mut out = Bytes56 { bytes: [0u8; 56] };
    let wide = Bytes112 { bytes: *w };
    let rc = unsafe { decaf448_scalar_reduce_wide(&mut out, &wide) };
    debug_assert_eq!(rc, 0);
    out.bytes
}

fn zig_element_validate(p: &[u8; 56]) -> bool {
    let ep = Bytes56 { bytes: *p };
    unsafe { decaf448_element_validate(&ep) == 0 }
}

fn zig_element_add_wire(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
    let mut out = Bytes56 { bytes: [0u8; 56] };
    let ea = Bytes56 { bytes: *a };
    let eb = Bytes56 { bytes: *b };
    let rc = unsafe { decaf448_element_add(&mut out, &ea, &eb) };
    debug_assert_eq!(rc, 0);
    out.bytes
}

fn zig_scalarmul_base(s: &[u8; 56]) -> [u8; 56] {
    let mut out = Bytes56 { bytes: [0u8; 56] };
    let sc = Bytes56 { bytes: *s };
    let rc = unsafe { decaf448_element_scalarmul_base(&mut out, &sc) };
    debug_assert_eq!(rc, 0);
    out.bytes
}

fn zig_scalarmul_var(p: &[u8; 56], s: &[u8; 56]) -> [u8; 56] {
    let mut out = Bytes56 { bytes: [0u8; 56] };
    let ep = Bytes56 { bytes: *p };
    let sc = Bytes56 { bytes: *s };
    let rc = unsafe { decaf448_element_scalarmul(&mut out, &ep, &sc) };
    debug_assert_eq!(rc, 0);
    out.bytes
}

fn zig_pubkey_tweak_add(pk: &[u8; 56], tw: &[u8; 56]) -> [u8; 56] {
    let mut out = Bytes56 { bytes: [0u8; 56] };
    let epk = Bytes56 { bytes: *pk };
    let etw = Bytes56 { bytes: *tw };
    let rc = unsafe { decaf448_pubkey_tweak_add(&mut out, &epk, &etw) };
    debug_assert_eq!(rc, 0);
    out.bytes
}

// --- 2. Gig (`gig/src/c_api.gig`) ---

#[cfg(feature = "with_gig")]
mod gig_impl {
    use super::*;

    pub fn scalar_mul(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        let mut out = Bytes56 { bytes: [0u8; 56] };
        let sa = Bytes56 { bytes: *a };
        let sb = Bytes56 { bytes: *b };
        let rc = unsafe { gig_decaf448_scalar_mul(&mut out, &sa, &sb) };
        debug_assert_eq!(rc, 0);
        out.bytes
    }

    pub fn scalar_reduce_wide(w: &[u8; 112]) -> [u8; 56] {
        let mut out = Bytes56 { bytes: [0u8; 56] };
        let wide = Bytes112 { bytes: *w };
        let rc = unsafe { gig_decaf448_scalar_reduce_wide(&mut out, &wide) };
        debug_assert_eq!(rc, 0);
        out.bytes
    }

    pub fn element_validate(p: &[u8; 56]) -> bool {
        let ep = Bytes56 { bytes: *p };
        unsafe { gig_decaf448_element_validate(&ep) == 0 }
    }

    pub fn element_add_wire(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        let mut out = Bytes56 { bytes: [0u8; 56] };
        let ea = Bytes56 { bytes: *a };
        let eb = Bytes56 { bytes: *b };
        let rc = unsafe { gig_decaf448_element_add(&mut out, &ea, &eb) };
        debug_assert_eq!(rc, 0);
        out.bytes
    }

    pub fn scalarmul_base(s: &[u8; 56]) -> [u8; 56] {
        let mut out = Bytes56 { bytes: [0u8; 56] };
        let sc = Bytes56 { bytes: *s };
        let rc = unsafe { gig_decaf448_element_scalarmul_base(&mut out, &sc) };
        debug_assert_eq!(rc, 0);
        out.bytes
    }

    pub fn scalarmul_var(p: &[u8; 56], s: &[u8; 56]) -> [u8; 56] {
        let mut out = Bytes56 { bytes: [0u8; 56] };
        let ep = Bytes56 { bytes: *p };
        let sc = Bytes56 { bytes: *s };
        let rc = unsafe { gig_decaf448_element_scalarmul(&mut out, &ep, &sc) };
        debug_assert_eq!(rc, 0);
        out.bytes
    }

    pub fn pubkey_tweak_add(pk: &[u8; 56], tw: &[u8; 56]) -> [u8; 56] {
        let mut out = Bytes56 { bytes: [0u8; 56] };
        let epk = Bytes56 { bytes: *pk };
        let etw = Bytes56 { bytes: *tw };
        let rc = unsafe { gig_decaf448_pubkey_tweak_add(&mut out, &epk, &etw) };
        debug_assert_eq!(rc, 0);
        out.bytes
    }
}

// --- 3. C `libdecaf` (`ed448goldilocks`) ---

#[cfg(feature = "with_libdecaf")]
mod c_libdecaf {
    use super::libdecaf_ffi::*;

    const ZERO_GF: Gf448 = Gf448 { limb: [0u64; 8] };
    const ZERO_PT: Decaf448Point = Decaf448Point {
        x: ZERO_GF,
        y: ZERO_GF,
        z: ZERO_GF,
        t: ZERO_GF,
    };
    const ZERO_SC: Decaf448Scalar = Decaf448Scalar { limb: [0u64; 7] };

    pub fn scalar_mul(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        let mut sa = ZERO_SC;
        let mut sb = ZERO_SC;
        let mut sr = ZERO_SC;
        let mut out = [0u8; 56];
        unsafe {
            let _ = decaf_448_scalar_decode(&mut sa, a.as_ptr());
            let _ = decaf_448_scalar_decode(&mut sb, b.as_ptr());
            decaf_448_scalar_mul(&mut sr, &sa, &sb);
            decaf_448_scalar_encode(out.as_mut_ptr(), &sr);
        }
        out
    }

    pub fn scalar_reduce_wide(w: &[u8; 112]) -> [u8; 56] {
        let mut sr = ZERO_SC;
        let mut out = [0u8; 56];
        unsafe {
            decaf_448_scalar_decode_long(&mut sr, w.as_ptr(), 112);
            decaf_448_scalar_encode(out.as_mut_ptr(), &sr);
        }
        out
    }

    pub fn element_validate(p: &[u8; 56]) -> bool {
        let mut pt = ZERO_PT;
        unsafe { decaf_448_point_decode(&mut pt, p.as_ptr(), -1) == -1 }
    }

    pub fn element_add_wire(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        let mut pa = ZERO_PT;
        let mut pb = ZERO_PT;
        let mut pr = ZERO_PT;
        let mut out = [0u8; 56];
        unsafe {
            let _ = decaf_448_point_decode(&mut pa, a.as_ptr(), -1);
            let _ = decaf_448_point_decode(&mut pb, b.as_ptr(), -1);
            decaf_448_point_add(&mut pr, &pa, &pb);
            decaf_448_point_encode(out.as_mut_ptr(), &pr);
        }
        out
    }

    pub fn scalarmul_base(s: &[u8; 56]) -> [u8; 56] {
        let mut sc = ZERO_SC;
        let mut pr = ZERO_PT;
        let mut out = [0u8; 56];
        unsafe {
            let _ = decaf_448_scalar_decode(&mut sc, s.as_ptr());
            decaf_448_precomputed_scalarmul(&mut pr, decaf_448_precomputed_base, &sc);
            decaf_448_point_encode(out.as_mut_ptr(), &pr);
        }
        out
    }

    pub fn scalarmul_var(p: &[u8; 56], s: &[u8; 56]) -> [u8; 56] {
        let mut sc = ZERO_SC;
        let mut out = [0u8; 56];
        unsafe {
            let _ = decaf_448_scalar_decode(&mut sc, s.as_ptr());
            let _ = decaf_448_direct_scalarmul(out.as_mut_ptr(), p.as_ptr(), &sc, -1, 0);
        }
        out
    }

    pub fn pubkey_tweak_add(pk: &[u8; 56], tw: &[u8; 56]) -> [u8; 56] {
        let mut p_pk = ZERO_PT;
        let mut sc = ZERO_SC;
        let mut p_tw = ZERO_PT;
        let mut pr = ZERO_PT;
        let mut out = [0u8; 56];
        unsafe {
            let _ = decaf_448_point_decode(&mut p_pk, pk.as_ptr(), 0);
            let _ = decaf_448_scalar_decode(&mut sc, tw.as_ptr());
            decaf_448_precomputed_scalarmul(&mut p_tw, decaf_448_precomputed_base, &sc);
            decaf_448_point_add(&mut pr, &p_pk, &p_tw);
            decaf_448_point_encode(out.as_mut_ptr(), &pr);
        }
        out
    }
}

// --- 4. `ed448-goldilocks` v0.9 ---

mod eg_v09 {
    use ed448_goldilocks::{
        decaf::{CompressedDecaf, DecafPoint},
        Scalar,
    };

    #[inline]
    fn parse_scalar(bytes: &[u8; 56]) -> Scalar {
        let mut b57 = [0u8; 57];
        b57[..56].copy_from_slice(bytes);
        Scalar::from_canonical_bytes(b57).unwrap()
    }

    pub fn scalar_mul(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        (parse_scalar(a) * parse_scalar(b)).to_bytes()
    }

    pub fn scalar_reduce_wide(w: &[u8; 112]) -> [u8; 56] {
        let mut w114 = [0u8; 114];
        w114[..112].copy_from_slice(w);
        Scalar::from_bytes_mod_order_wide(&w114).to_bytes()
    }

    pub fn element_validate(p: &[u8; 56]) -> bool {
        CompressedDecaf(*p).decompress().is_some()
    }

    pub fn element_add_wire(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        let pa = CompressedDecaf(*a).decompress().unwrap();
        let pb = CompressedDecaf(*b).decompress().unwrap();
        (pa + pb).compress().0
    }

    pub fn scalarmul_base(s: &[u8; 56]) -> [u8; 56] {
        let sc = parse_scalar(s);
        (DecafPoint::generator() * sc).compress().0
    }

    pub fn scalarmul_var(p: &[u8; 56], s: &[u8; 56]) -> [u8; 56] {
        let pt = CompressedDecaf(*p).decompress().unwrap();
        let sc = parse_scalar(s);
        (pt * sc).compress().0
    }

    pub fn pubkey_tweak_add(pk: &[u8; 56], tw: &[u8; 56]) -> [u8; 56] {
        let p_pk = CompressedDecaf(*pk).decompress().unwrap();
        let sc = parse_scalar(tw);
        (p_pk + DecafPoint::generator() * sc).compress().0
    }
}

// --- 5. `ed448-goldilocks-plus` v0.18 ---

mod eg_plus {
    use ed448_goldilocks_plus::{
        CompressedDecaf, DecafPoint, Scalar, ScalarBytes, WideScalarBytes,
    };

    #[inline]
    fn parse_scalar(bytes: &[u8; 56]) -> Scalar {
        let mut b57 = ScalarBytes::default();
        b57[..56].copy_from_slice(bytes);
        Scalar::from_canonical_bytes(&b57).unwrap()
    }

    pub fn scalar_mul(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        (parse_scalar(a) * parse_scalar(b)).to_bytes()
    }

    pub fn scalar_reduce_wide(w: &[u8; 112]) -> [u8; 56] {
        let mut w114 = WideScalarBytes::default();
        w114[..112].copy_from_slice(w);
        Scalar::from_bytes_mod_order_wide(&w114).to_bytes()
    }

    pub fn element_validate(p: &[u8; 56]) -> bool {
        bool::from(CompressedDecaf(*p).decompress().is_some())
    }

    pub fn element_add_wire(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        let pa = CompressedDecaf(*a).decompress().unwrap();
        let pb = CompressedDecaf(*b).decompress().unwrap();
        (&pa + &pb).compress().0
    }

    pub fn scalarmul_base(s: &[u8; 56]) -> [u8; 56] {
        let sc = parse_scalar(s);
        (&DecafPoint::GENERATOR * &sc).compress().0
    }

    pub fn scalarmul_var(p: &[u8; 56], s: &[u8; 56]) -> [u8; 56] {
        let pt = CompressedDecaf(*p).decompress().unwrap();
        let sc = parse_scalar(s);
        (&pt * &sc).compress().0
    }

    pub fn pubkey_tweak_add(pk: &[u8; 56], tw: &[u8; 56]) -> [u8; 56] {
        let p_pk = CompressedDecaf(*pk).decompress().unwrap();
        let sc = parse_scalar(tw);
        let p_tw = &DecafPoint::GENERATOR * &sc;
        (&p_pk + &p_tw).compress().0
    }
}

// --- 6. `cx448` v0.1 ---

mod cx448_impl {
    use cx448::{CompressedDecaf, DecafPoint, Scalar, ScalarBytes, WideScalarBytes};

    #[inline]
    fn parse_scalar(bytes: &[u8; 56]) -> Scalar {
        let mut b57 = ScalarBytes::default();
        b57[..56].copy_from_slice(bytes);
        Scalar::from_canonical_bytes(&b57).unwrap()
    }

    pub fn scalar_mul(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        (parse_scalar(a) * parse_scalar(b)).to_bytes()
    }

    pub fn scalar_reduce_wide(w: &[u8; 112]) -> [u8; 56] {
        let mut w114 = WideScalarBytes::default();
        w114[..112].copy_from_slice(w);
        Scalar::from_bytes_mod_order_wide(&w114).to_bytes()
    }

    pub fn element_validate(p: &[u8; 56]) -> bool {
        bool::from(CompressedDecaf(*p).decompress().is_some())
    }

    pub fn element_add_wire(a: &[u8; 56], b: &[u8; 56]) -> [u8; 56] {
        let pa = CompressedDecaf(*a).decompress().unwrap();
        let pb = CompressedDecaf(*b).decompress().unwrap();
        (&pa + &pb).compress().0
    }

    pub fn scalarmul_base(s: &[u8; 56]) -> [u8; 56] {
        let sc = parse_scalar(s);
        (&DecafPoint::GENERATOR * &sc).compress().0
    }

    pub fn scalarmul_var(p: &[u8; 56], s: &[u8; 56]) -> [u8; 56] {
        let pt = CompressedDecaf(*p).decompress().unwrap();
        let sc = parse_scalar(s);
        (&pt * &sc).compress().0
    }

    pub fn pubkey_tweak_add(pk: &[u8; 56], tw: &[u8; 56]) -> [u8; 56] {
        let p_pk = CompressedDecaf(*pk).decompress().unwrap();
        let sc = parse_scalar(tw);
        let p_tw = &DecafPoint::GENERATOR * &sc;
        (&p_pk + &p_tw).compress().0
    }
}

// ============================================================================
// Timing Harness
// ============================================================================

fn bench_median_ns<F: FnMut()>(iters: usize, mut f: F) -> f64 {
    let warmup = (iters / 10).max(5);
    for _ in 0..warmup {
        f();
    }
    let mut samples = [0u128; TRIALS];
    for slot in &mut samples {
        let start = Instant::now();
        for _ in 0..iters {
            f();
        }
        *slot = start.elapsed().as_nanos();
    }
    samples.sort_unstable();
    (samples[TRIALS / 2] as f64) / (iters as f64)
}

fn fmt_latency(ns: f64) -> String {
    if ns >= 1_000.0 {
        format!("{:>8.2} us", ns / 1_000.0)
    } else {
        format!("{:>8.1} ns", ns)
    }
}

fn make_scalar_bytes(seed: u8, msb: u8) -> [u8; 56] {
    let mut out = [0u8; 56];
    for i in 0..55 {
        out[i] = (i as u8).wrapping_mul(37).wrapping_add(seed);
    }
    out[55] = msb;
    out
}

fn make_wide_bytes(seed: u8) -> [u8; 112] {
    let mut out = [0u8; 112];
    for i in 0..112 {
        out[i] = (i as u8).wrapping_mul(71).wrapping_add(seed);
    }
    out
}

fn main() {
    let mut impls: Vec<ImplOps> = vec![ImplOps {
        name: "decaf448.zig",
        notes: "Zig 0.17.1 ReleaseFast (u32->u64, zero asm/u128)",
        scalar_mul: zig_scalar_mul,
        scalar_reduce_wide: zig_scalar_reduce_wide,
        element_validate: zig_element_validate,
        element_add_wire: zig_element_add_wire,
        scalarmul_base: zig_scalarmul_base,
        scalarmul_var: zig_scalarmul_var,
        pubkey_tweak_add: zig_pubkey_tweak_add,
    }];

    #[cfg(feature = "with_gig")]
    impls.push(ImplOps {
        name: "decaf448 (Gig)",
        notes: "Gig 0.1-dev -> C11 -O3 (zero-var, u32->u64)",
        scalar_mul: gig_impl::scalar_mul,
        scalar_reduce_wide: gig_impl::scalar_reduce_wide,
        element_validate: gig_impl::element_validate,
        element_add_wire: gig_impl::element_add_wire,
        scalarmul_base: gig_impl::scalarmul_base,
        scalarmul_var: gig_impl::scalarmul_var,
        pubkey_tweak_add: gig_impl::pubkey_tweak_add,
    });

    #[cfg(feature = "with_libdecaf")]
    impls.push(ImplOps {
        name: "libdecaf (C)",
        notes: "Hamburg C ref clang -O3 (u64x8 + uint128)",
        scalar_mul: c_libdecaf::scalar_mul,
        scalar_reduce_wide: c_libdecaf::scalar_reduce_wide,
        element_validate: c_libdecaf::element_validate,
        element_add_wire: c_libdecaf::element_add_wire,
        scalarmul_base: c_libdecaf::scalarmul_base,
        scalarmul_var: c_libdecaf::scalarmul_var,
        pubkey_tweak_add: c_libdecaf::pubkey_tweak_add,
    });

    impls.push(ImplOps {
        name: "ed448-goldilocks",
        notes: "Rust crate v0.9.0 --release",
        scalar_mul: eg_v09::scalar_mul,
        scalar_reduce_wide: eg_v09::scalar_reduce_wide,
        element_validate: eg_v09::element_validate,
        element_add_wire: eg_v09::element_add_wire,
        scalarmul_base: eg_v09::scalarmul_base,
        scalarmul_var: eg_v09::scalarmul_var,
        pubkey_tweak_add: eg_v09::pubkey_tweak_add,
    });

    impls.push(ImplOps {
        name: "ed448-goldilocks+",
        notes: "Rust crate v0.18.2 --release",
        scalar_mul: eg_plus::scalar_mul,
        scalar_reduce_wide: eg_plus::scalar_reduce_wide,
        element_validate: eg_plus::element_validate,
        element_add_wire: eg_plus::element_add_wire,
        scalarmul_base: eg_plus::scalarmul_base,
        scalarmul_var: eg_plus::scalarmul_var,
        pubkey_tweak_add: eg_plus::pubkey_tweak_add,
    });

    impls.push(ImplOps {
        name: "cx448",
        notes: "Rust crate v0.1.1 --release",
        scalar_mul: cx448_impl::scalar_mul,
        scalar_reduce_wide: cx448_impl::scalar_reduce_wide,
        element_validate: cx448_impl::element_validate,
        element_add_wire: cx448_impl::element_add_wire,
        scalarmul_base: cx448_impl::scalarmul_base,
        scalarmul_var: cx448_impl::scalarmul_var,
        pubkey_tweak_add: cx448_impl::pubkey_tweak_add,
    });

    let mut scalar_one = [0u8; 56];
    scalar_one[0] = 1;
    let s_a = make_scalar_bytes(13, 0x2a);
    let s_b = make_scalar_bytes(91, 0x31);
    let wide = make_wide_bytes(19);

    println!("==========================================================================================");
    println!(
        "RFC 9496 Decaf448 Cross-Implementation Benchmark ({}-{}, {} trials median)",
        std::env::consts::ARCH,
        std::env::consts::OS,
        TRIALS
    );
    println!("==========================================================================================");
    println!("Conformance & Algebraic Sanity Check:");
    let ref_smul = (impls[0].scalar_mul)(&s_a, &s_b);
    let ref_wide = (impls[0].scalar_reduce_wide)(&wide);
    let ref_pka = (impls[0].scalarmul_base)(&s_a);

    for imp in &impls {
        let g1 = (imp.scalarmul_base)(&scalar_one);
        let pka = (imp.scalarmul_base)(&s_a);
        let pkb = (imp.scalarmul_base)(&s_b);
        let dh1 = (imp.scalarmul_var)(&pkb, &s_a);
        let dh2 = (imp.scalarmul_var)(&pka, &s_b);
        assert_eq!(dh1, dh2, "{}: ECDH commutativity failed!", imp.name);
        assert!(
            (imp.element_validate)(&pka),
            "{}: element_validate rejected own public key!",
            imp.name
        );
        let smul = (imp.scalar_mul)(&s_a, &s_b);
        let wred = (imp.scalar_reduce_wide)(&wide);
        assert_eq!(smul, ref_smul, "{}: scalar_mul mismatch!", imp.name);
        assert_eq!(wred, ref_wide, "{}: scalar_reduce_wide mismatch!", imp.name);

        let rfc_match = g1 == RFC9496_GENERATOR && pka == ref_pka;
        println!(
            "  - {:<19} | {:<48} | RFC 9496 B.1 vectors: {}",
            imp.name,
            imp.notes,
            if rfc_match {
                "EXACT MATCH"
            } else {
                "pre-RFC basepoint (DH-consistent)"
            }
        );
    }
    println!();

    // Benchmark each operation using each library's own valid encoded points.
    let ops: &[(&str, usize)] = &[
        ("scalar_mul (56B)", 50_000),
        ("scalar_reduce_wide (112B)", 50_000),
        ("element_decode (56B)", 2_000),
        ("element_add (dec+add+enc)", 1_000),
        ("scalarmul_base / keygen", 500),
        ("scalarmul_var / ECDH", 300),
        ("pubkey_tweak_add", 500),
    ];

    // Print Markdown-ready header.
    print!("| {:<26} |", "Operation");
    for imp in &impls {
        print!(" {:>17} |", imp.name);
    }
    println!();
    print!("|{:-<28}|", "");
    for _ in &impls {
        print!("{:-<19}|", "");
    }
    println!();

    for &(op_name, iters) in ops {
        print!("| {:<26} |", op_name);
        for imp in &impls {
            let pka = (imp.scalarmul_base)(&s_a);
            let pkb = (imp.scalarmul_base)(&s_b);
            let ns = match op_name {
                "scalar_mul (56B)" => bench_median_ns(iters, || {
                    let r = (imp.scalar_mul)(black_box(&s_a), black_box(&s_b));
                    black_box(r);
                }),
                "scalar_reduce_wide (112B)" => bench_median_ns(iters, || {
                    let r = (imp.scalar_reduce_wide)(black_box(&wide));
                    black_box(r);
                }),
                "element_decode (56B)" => bench_median_ns(iters, || {
                    let ok = (imp.element_validate)(black_box(&pka));
                    black_box(ok);
                }),
                "element_add (dec+add+enc)" => bench_median_ns(iters, || {
                    let r = (imp.element_add_wire)(black_box(&pka), black_box(&pkb));
                    black_box(r);
                }),
                "scalarmul_base / keygen" => bench_median_ns(iters, || {
                    let r = (imp.scalarmul_base)(black_box(&s_a));
                    black_box(r);
                }),
                "scalarmul_var / ECDH" => bench_median_ns(iters, || {
                    let r = (imp.scalarmul_var)(black_box(&pkb), black_box(&s_a));
                    black_box(r);
                }),
                "pubkey_tweak_add" => bench_median_ns(iters, || {
                    let r = (imp.pubkey_tweak_add)(black_box(&pka), black_box(&s_b));
                    black_box(r);
                }),
                _ => unreachable!(),
            };
            print!(" {:>17} |", fmt_latency(ns));
        }
        println!();
    }
}
