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

"Previous" is the signed-window / Karatsuba revision; "Current" adds the limb-pair field product, the shared completed-coordinate point formulas, the inlined squaring chain, and the barrier-protected vectorized table scan (Zig), and the completed-coordinate point formulas and barrier-protected table scan (Gig).

| Operation (56B C ABI) | Zig Baseline | Zig Previous | Zig Current | vs. Previous | vs. Baseline |
|---|---:|---:|---:|---:|---:|
| `scalar_reduce_wide` (112B) | 161.8 ns | 105.3 ns | **109.8 ns** | 0.96x | **1.47x** |
| `element_validate` / `decode` | 22.15 us | 12.76 us | **7.97 us** | 1.60x | **2.78x** |
| `element_add` (dec+add+enc) | 67.35 us | 38.88 us | **24.24 us** | 1.60x | **2.78x** |
| `scalarmul_base` / `pubkey_from_seckey` | 532.31 us | 67.34 us | **34.25 us** | 1.97x | **15.54x** |
| `scalarmul_var` (ECDH) | 552.78 us | 200.51 us | **95.67 us** | 2.10x | **5.78x** |
| `pubkey_tweak_add` | 580.64 us | 82.92 us | **42.56 us** | 1.95x | **13.64x** |

| Operation (56B C ABI) | Gig Baseline | Gig Previous | Gig Current | vs. Previous | vs. Baseline |
|---|---:|---:|---:|---:|---:|
| `scalar_reduce_wide` (112B) | 146.7 ns | 88.8 ns | **94.5 ns** | 0.94x | **1.55x** |
| `element_validate` / `decode` | 21.16 us | 14.67 us | **15.29 us** | 0.96x | **1.38x** |
| `element_add` (dec+add+enc) | 64.46 us | 44.37 us | **46.36 us** | 0.96x | **1.39x** |
| `scalarmul_base` / `pubkey_from_seckey` | 514.48 us | 80.27 us | **83.08 us** | 0.97x | **6.19x** |
| `scalarmul_var` (ECDH) | 532.68 us | 225.99 us | **229.29 us** | 0.99x | **2.32x** |
| `pubkey_tweak_add` | 554.32 us | 96.28 us | **99.18 us** | 0.97x | **5.59x** |

Scalar arithmetic modulo $\ell$ and the Gig field arithmetic were not changed in the current revision; movements of a few percent in those rows (including `decode` for Gig) are code-placement noise between builds of the benchmark binary. Timed in isolation, `decode` in `decaf448.zig` is 7.47 us. The barrier on the Gig table scan adds about 7% executed instructions to base-point multiplication.

### 6-Way Ecosystem Comparison (`aarch64-macos`)

| Operation | `decaf448.zig` | `decaf448 (Gig)` | `libdecaf (C)` | `ed448-goldilocks` | `ed448-goldilocks+` | `cx448` |
|---|---:|---:|---:|---:|---:|---:|
| `scalar_mul` (56B) | 189.2 ns | **160.9 ns** | 947.1 ns | 317.0 ns | 621.9 ns | 6.74 us |
| `scalar_reduce_wide` (112B) | 109.8 ns | **94.5 ns** | 508.9 ns | 427.0 ns | 1.22 us | 13.45 us |
| `element_decode` (56B) | 7.97 us | 15.29 us | **6.41 us** | 8.22 us | 29.28 us | 24.00 us |
| `element_add` (dec+add+enc) | 24.24 us | 46.36 us | **19.26 us** | 24.91 us | 88.04 us | 72.12 us |
| `scalarmul_base` / keygen | 34.25 us | 83.08 us | **23.08 us** | 232.43 us | 538.91 us | 512.53 us |
| `scalarmul_var` / ECDH | 95.67 us | 229.29 us | **78.51 us** | 241.43 us | 608.92 us | 536.08 us |
| `pubkey_tweak_add` | 42.56 us | 99.18 us | **29.61 us** | 241.93 us | 561.80 us | 537.30 us |

### Native Zig Microbenchmarks (`zig build bench -Doptimize=ReleaseFast`)

| Operation | Previous | Current | Speedup |
|---|---:|---:|---:|
| `Element.add` (in-memory) | 384.4 ns | **186.5 ns** | 2.06x |
| `Element.dbl` (in-memory) | 290.8 ns | **144.2 ns** | 2.02x |
| `Element.decode` (56B) | 13.23 us | **7.49 us** | 1.77x |
| `Element.encode` (56B) | 13.38 us | **7.56 us** | 1.77x |
| `Element.scalarMulBase` (point) | 54.50 us | **26.35 us** | 2.07x |
| `Element.scalarMul` (point) | 175.04 us | **79.70 us** | 2.20x |
| `derivePublicKey` (56B -> 56B) | 67.81 us | **34.41 us** | 1.97x |
| `tweakAddPublic` (56B -> 56B) | 81.82 us | **42.45 us** | 1.93x |
| scalarmul wire-to-wire (56B) | 201.95 us | **95.77 us** | 2.11x |

### Architectural Notes

- **Unified 32-bit `u32 * u32 -> u64` vs. 64-bit `__uint128_t`:** Both `decaf448.zig` and `decaf448 (Gig)` intentionally use a **single unified 32-bit limb implementation** (`[16]u32` radix-$2^{28}$ for $\mathbb{F}_p$, `[14]u32` radix-$2^{32}$ for $\mathbb{Z}_\ell$) with **zero `u128` operations** and **zero architecture-specific assembly**, so the exact same audited code runs identically on 32-bit bare-metal MCUs (ARM Cortex-M4 `UMULL`/`UMLAL` without `__multi3` compiler-rt helpers) and 64-bit CPUs.
- **Limb pairs in `decaf448.zig`:** `Fe.mul` / `Fe.sq` are schoolbook products over 8 limb pairs `limbs[m] + phi * limbs[m + 8]` ($\phi = 2^{224}$, $\phi^2 = \phi + 1$), written with portable 2-lane `@Vector` types. A product costs 256 (`mul`) or 144 (`sq`) `u32 x u32 -> u64` multiplies, but a SIMD target executes them two per instruction (128 / 72 NEON `umlal`). This matters on Apple Silicon in particular, where the scalar fused multiply-add that LLVM emits for the Karatsuba code (`umaddl`) runs at only about one per cycle, while NEON `umlal` runs at about 2.7 per cycle with two products each.
- **Targets without SIMD (e.g. Cortex-M4):** the same source compiles to scalar multiplies. Under QEMU's Cortex-M4 emulation (executed-instruction counts, which are exact but not cycle-accurate), whole operations execute 2–8% more instructions than the previous revision (`ReleaseFast`: `scalarmul` +3.7%, `scalarmul_base` +7.5%, `pubkey_tweak_add` +6.7%, `element_add` +2.1%; `ReleaseSmall`: +6.5%, +7.2%, +6.5%, +2.6%), while the library is smaller than before (`.text` 152 KB -> 145 KB in `ReleaseFast`, 123 KB -> 110 KB in `ReleaseSmall`) and the largest stack frame (`Element.scalarMul`) drops from 19.7 KB to 9.6 KB (`ReleaseFast`) / 14.8 KB (`ReleaseSmall`).
- **`decaf448 (Gig)` keeps the scalar field product:** Gig is built here through its C backend, which lowers `@Vector` operations to per-element C loops that `clang -O3` does not turn back into SIMD, so the limb-pair product would run as 256 scalar multiplies (measured: `mul` 64 ns vs. 38 ns). The Gig field module therefore still uses the 2-level Karatsuba product (144 multiplies), which is why its group operations did not move in this revision.
- `libdecaf` (`arch_ref64`) and `ed448-goldilocks` (`fiat_u64_backend`) use 64-bit radix-$2^{56}$ limbs backed by `64 x 64 -> 128-bit` `__uint128_t` multiplies (16 wide multiplies per $\mathbb{F}_p$ Karatsuba product). With 32-bit limbs, `decaf448.zig` is now within 1.2x–1.5x of `libdecaf` on group operations; `decaf448 (Gig)` trails `libdecaf` by 2.4x–3.6x.
- `decaf448.zig` **outperforms all three Rust crates on every benchmarked operation**, and `decaf448 (Gig)` outperforms them on `scalarmul_base`, `scalarmul_var`, `pubkey_tweak_add`, `scalar_mul`, and `scalar_reduce_wide`. Both outperform `libdecaf` by **4.6x–5.9x** on scalar arithmetic modulo $\ell$.
