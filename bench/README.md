# Decaf448 Benchmarks

This directory contains two complementary benchmark suites:

1. **`bench/bench.zig`** — zero-dependency native Zig microbenchmarks (`zig build bench -Doptimize=ReleaseFast`) covering `Scalar`, in-memory `Element`, and wire-to-wire 56-byte key/tweaking operations.
2. **`bench/compare/` + `bench/run_compare.sh`** — cross-implementation RFC 9496 Decaf448 conformance & performance suite comparing up to **6 implementations** in a single process:
   - **`decaf448.zig`** (this repository, Zig `0.17.1` `ReleaseFast` — portable 32-bit `u32 * u32 -> u64` limbs, zero assembly, zero `u128`)
   - **`decaf448 (Gig)`** (`gig/src/`, pure zero-`var` Gig `0.1.0-dev` `-OReleaseFast` -> C11 `-O3` — portable `u32 * u32 -> u64` limbs, zero assembly, zero `u128`)
   - **`libdecaf`** (Mike Hamburg's C reference library `ed448goldilocks`, `clang -O3` — 64-bit `uint64_t[8]` + `__uint128_t` hardware widens)
   - **`ed448-goldilocks`** (`v0.9.0`, Rust `--release`, `fiat_u64_backend`)
   - **`ed448-goldilocks-plus`** (`v0.18.2`, Rust `--release`)
   - **`cx448`** (`v0.1.1`, Rust `--release`)

---

## Running Benchmarks

### 1. Native Zig Microbenchmarks (Zero External Dependencies)

```sh
zig build bench -Doptimize=ReleaseFast
```

### 2. Cross-Implementation Comparison (Zig vs. Rust Crates)

Requires only `zig` and `cargo`:

```sh
./bench/run_compare.sh
# or directly:
cd bench/compare && cargo run --release
```

### 3. Full 6-Way Comparison (Zig + Gig + C `libdecaf` + Rust Crates)

Pass `--with-libdecaf` (clones Mike Hamburg's `libdecaf` into `.zig-cache/bench-deps/libdecaf-src` if `LIBDECAF_SRC` is unset) and set `GIG_BIN` / `GIG_LIB_DIR` if `gig` is not already on `PATH`:

```sh
GIG_BIN=/path/to/gig GIG_LIB_DIR=/path/to/gig/lib ./bench/run_compare.sh --with-libdecaf
```

Before timing, `decaf448-bench-compare` verifies RFC 9496 Appendix B.1 generator consistency, ECDH commutativity (`s_a * (s_b * G) == s_b * (s_a * G)`), and bit-for-bit scalar equivalence across all active libraries.

---

## Reference Results (Apple Silicon `aarch64-macos`, Median of 7 Trials)

Every figure below is the median of 5 consecutive runs of `decaf448-bench-compare` (each run itself reports a median of 7 trials) on an Apple M3 Max.

### Optimization History (`aarch64-macos`)

"Previous" is the signed-window / Karatsuba revision; "Current" adds the limb-pair field product, the shared completed-coordinate point formulas, the inlined squaring chain, double volatile-barriered masks, and intermediate `Element` / aligned-buffer zeroization (Zig), and the completed-coordinate point formulas and barrier-protected table scan (Gig).

| Operation (56B C ABI) | Zig Baseline | Zig Previous | Zig Current | vs. Previous | vs. Baseline |
|---|---:|---:|---:|---:|---:|
| `scalar_reduce_wide` (112B) | 161.8 ns | 105.3 ns | **115.9 ns** | 0.91x | **1.40x** |
| `element_validate` / `decode` | 22.15 us | 12.76 us | **8.12 us** | 1.57x | **2.73x** |
| `element_add` (dec+add+enc) | 67.35 us | 38.88 us | **24.89 us** | 1.56x | **2.71x** |
| `scalarmul_base` / `pubkey_from_seckey` | 532.31 us | 67.34 us | **35.03 us** | 1.92x | **15.20x** |
| `scalarmul_var` (ECDH) | 552.78 us | 200.51 us | **98.22 us** | 2.04x | **5.63x** |
| `pubkey_tweak_add` | 580.64 us | 82.92 us | **44.24 us** | 1.87x | **13.12x** |

| Operation (56B C ABI) | Gig Baseline | Gig Previous | Gig Current | vs. Previous | vs. Baseline |
|---|---:|---:|---:|---:|---:|
| `scalar_reduce_wide` (112B) | 146.7 ns | 88.8 ns | **96.1 ns** | 0.92x | **1.53x** |
| `element_validate` / `decode` | 21.16 us | 14.67 us | **15.59 us** | 0.94x | **1.36x** |
| `element_add` (dec+add+enc) | 64.46 us | 44.37 us | **47.68 us** | 0.93x | **1.35x** |
| `scalarmul_base` / `pubkey_from_seckey` | 514.48 us | 80.27 us | **85.34 us** | 0.94x | **6.03x** |
| `scalarmul_var` (ECDH) | 532.68 us | 225.99 us | **233.43 us** | 0.97x | **2.28x** |
| `pubkey_tweak_add` | 554.32 us | 96.28 us | **102.16 us** | 0.94x | **5.43x** |

Scalar arithmetic modulo $\ell$ and the Gig field arithmetic were not changed in the current revision (`decaf448_scalar_reduce_wide` in `c_api.zig` adds `wipeAligned` staging cleanup); movements of a few percent in unchanged rows (including `decode` for Gig) are code-placement and run-to-run variation. Timed in isolation, `decode` in `decaf448.zig` is 8.08 us. The barrier on the Gig table scan adds about 7% executed instructions to base-point multiplication.

### 6-Way Ecosystem Comparison (`aarch64-macos`)

| Operation | `decaf448.zig` | `decaf448 (Gig)` | `libdecaf (C)` | `ed448-goldilocks` | `ed448-goldilocks+` | `cx448` |
|---|---:|---:|---:|---:|---:|---:|
| `scalar_mul` (56B) | 188.7 ns | **163.0 ns** | 975.2 ns | 324.8 ns | 641.3 ns | 6.88 us |
| `scalar_reduce_wide` (112B) | 115.9 ns | **96.1 ns** | 521.1 ns | 435.0 ns | 1.26 us | 13.73 us |
| `element_decode` (56B) | 8.12 us | 15.59 us | **6.62 us** | 8.42 us | 29.86 us | 24.72 us |
| `element_add` (dec+add+enc) | 24.89 us | 47.68 us | **19.55 us** | 25.67 us | 91.02 us | 74.00 us |
| `scalarmul_base` / keygen | 35.03 us | 85.34 us | **23.71 us** | 238.66 us | 593.97 us | 526.61 us |
| `scalarmul_var` / ECDH | 98.22 us | 233.43 us | **80.20 us** | 244.75 us | 623.84 us | 547.30 us |
| `pubkey_tweak_add` | 44.24 us | 102.16 us | **30.28 us** | 246.65 us | 623.42 us | 549.97 us |

### Native Zig Microbenchmarks (`zig build bench -Doptimize=ReleaseFast`)

| Operation | Previous | Current | Speedup |
|---|---:|---:|---:|
| `Element.add` (in-memory) | 384.4 ns | **188.9 ns** | 2.03x |
| `Element.dbl` (in-memory) | 290.8 ns | **146.3 ns** | 1.99x |
| `Element.decode` (56B) | 13.23 us | **8.08 us** | 1.64x |
| `Element.encode` (56B) | 13.38 us | **8.18 us** | 1.64x |
| `Element.scalarMulBase` (point) | 54.50 us | **26.80 us** | 2.03x |
| `Element.scalarMul` (point) | 175.04 us | **81.35 us** | 2.15x |
| `derivePublicKey` (56B -> 56B) | 67.81 us | **34.99 us** | 1.94x |
| `tweakAddPublic` (56B -> 56B) | 81.82 us | **43.51 us** | 1.88x |
| scalarmul wire-to-wire (56B) | 201.95 us | **97.34 us** | 2.07x |

### Architectural Notes

- **Unified 32-bit `u32 * u32 -> u64` vs. 64-bit `__uint128_t`:** Both `decaf448.zig` and `decaf448 (Gig)` intentionally use a **single unified 32-bit limb implementation** (`[16]u32` radix-$2^{28}$ for $\mathbb{F}_p$, `[14]u32` radix-$2^{32}$ for $\mathbb{Z}_\ell$) with **zero `u128` operations** and **zero architecture-specific assembly**, so the exact same audited code runs identically on 32-bit bare-metal MCUs (ARM Cortex-M4 `UMULL`/`UMLAL` without `__multi3` compiler-rt helpers) and 64-bit CPUs.
- **Limb pairs in `decaf448.zig`:** `Fe.mul` / `Fe.sq` are schoolbook products over 8 limb pairs `limbs[m] + phi * limbs[m + 8]` ($\phi = 2^{224}$, $\phi^2 = \phi + 1$), written with portable 2-lane `@Vector` types. A product costs 256 (`mul`) or 144 (`sq`) `u32 x u32 -> u64` multiplies, but a SIMD target executes them two per instruction (128 / 72 NEON `umlal`). This matters on Apple Silicon in particular, where the scalar fused multiply-add that LLVM emits for the Karatsuba code (`umaddl`) runs at only about one per cycle, while NEON `umlal` runs at about 2.7 per cycle with two products each.
- **Targets without SIMD (e.g. Cortex-M4):** the same source compiles to scalar multiplies. Under QEMU's Cortex-M4 emulation (executed-instruction counts, which are exact but not cycle-accurate), whole operations execute 2–8% more instructions than the previous revision (`ReleaseFast`: `scalarmul` +3.7%, `scalarmul_base` +7.5%, `pubkey_tweak_add` +6.7%, `element_add` +2.1%; `ReleaseSmall`: +6.5%, +7.2%, +6.5%, +2.6%), while keeping compact code size (`.text` 152 KB in `ReleaseFast`, 123 KB -> 110 KB in `ReleaseSmall`) and reducing the largest stack frame (`Element.scalarMul`) from 19.7 KB to 9.6 KB (`ReleaseFast`) / 14.8 KB (`ReleaseSmall`).
- **`decaf448 (Gig)` keeps the scalar field product:** Gig is built here through its C backend, which lowers `@Vector` operations to per-element C loops that `clang -O3` does not turn back into SIMD, so the limb-pair product would run as 256 scalar multiplies (measured: `mul` 64 ns vs. 38 ns). The Gig field module therefore still uses the 2-level Karatsuba product (144 multiplies), which is why its group operations did not move in this revision.
- `libdecaf` (`arch_ref64`) and `ed448-goldilocks` (`fiat_u64_backend`) use 64-bit radix-$2^{56}$ limbs backed by `64 x 64 -> 128-bit` `__uint128_t` multiplies (16 wide multiplies per $\mathbb{F}_p$ Karatsuba product). With 32-bit limbs, `decaf448.zig` is now within 1.2x–1.5x of `libdecaf` on group operations; `decaf448 (Gig)` trails `libdecaf` by 2.4x–3.6x.
- `decaf448.zig` **outperforms all three Rust crates on every benchmarked operation**, and `decaf448 (Gig)` outperforms them on `scalarmul_base`, `scalarmul_var`, `pubkey_tweak_add`, `scalar_mul`, and `scalar_reduce_wide`. Both outperform `libdecaf` by **4.5x–6.0x** on scalar arithmetic modulo $\ell$.
