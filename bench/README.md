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

### Before vs. After Optimization (`aarch64-macos`)

| Operation (56B C ABI) | Zig Baseline | Zig Optimized | Speedup | Gig Baseline | Gig Optimized | Speedup |
|---|---:|---:|---:|---:|---:|---:|
| `scalar_reduce_wide` (112B) | 161.8 ns | **105.3 ns** | **1.54x** | 146.7 ns | **88.8 ns** | **1.65x** |
| `element_validate` / `decode` | 22.15 us | **12.76 us** | **1.74x** | 21.16 us | **14.67 us** | **1.44x** |
| `element_add` (dec+add+enc) | 67.35 us | **38.88 us** | **1.73x** | 64.46 us | **44.37 us** | **1.45x** |
| `scalarmul_base` / `pubkey_from_seckey` | 532.31 us | **67.34 us** | **7.90x** | 514.48 us | **80.27 us** | **6.41x** |
| `scalarmul_var` (ECDH) | 552.78 us | **200.51 us** | **2.76x** | 532.68 us | **225.99 us** | **2.36x** |
| `pubkey_tweak_add` | 580.64 us | **82.92 us** | **7.00x** | 554.32 us | **96.28 us** | **5.76x** |

### 6-Way Ecosystem Comparison (`aarch64-macos`)

| Operation | `decaf448.zig` | `decaf448 (Gig)` | `libdecaf (C)` | `ed448-goldilocks` | `ed448-goldilocks+` | `cx448` |
|---|---:|---:|---:|---:|---:|---:|
| `scalar_mul` (56B) | 198.5 ns | **162.7 ns** | 953.6 ns | 322.2 ns | 616.0 ns | 6.40 us |
| `scalar_reduce_wide` (112B) | 105.3 ns | **88.8 ns** | 490.4 ns | 427.2 ns | 1.19 us | 12.82 us |
| `element_decode` (56B) | 12.76 us | 14.67 us | **6.42 us** | 8.22 us | 28.37 us | 24.75 us |
| `element_add` (dec+add+enc) | 38.88 us | 44.37 us | **19.29 us** | 24.96 us | 85.34 us | 72.30 us |
| `scalarmul_base` / keygen | 67.34 us | 80.27 us | **23.04 us** | 232.88 us | 572.41 us | 512.65 us |
| `scalarmul_var` / ECDH | 200.51 us | 225.99 us | **78.55 us** | 241.64 us | 598.39 us | 535.95 us |
| `pubkey_tweak_add` | 82.92 us | 96.28 us | **29.64 us** | 242.27 us | 597.38 us | 536.48 us |

### Architectural Notes

- **Unified 32-bit `u32 * u32 -> u64` vs. 64-bit `__uint128_t`:** Both `decaf448.zig` and `decaf448 (Gig)` intentionally use a **single unified 32-bit limb implementation** (`[16]u32` radix-$2^{28}$ for $\mathbb{F}_p$, `[14]u32` radix-$2^{32}$ for $\mathbb{Z}_\ell$) with **zero `u128` operations** and **zero architecture-specific assembly**, so the exact same audited code runs identically on 32-bit bare-metal MCUs (ARM Cortex-M4 `UMULL`/`UMLAL` without `__multi3` compiler-rt helpers) and 64-bit CPUs.
- `libdecaf` (`arch_ref64`) and `ed448-goldilocks` (`fiat_u64_backend`) use 64-bit radix-$2^{56}$ limbs backed by `64 x 64 -> 128-bit` `__uint128_t` multiplies (16 wide multiplies per $\mathbb{F}_p$ Karatsuba product vs. 144 `u32 x u32 -> u64` multiplies), explaining `libdecaf`'s ~2.5x edge on raw $\mathbb{F}_p$-bound operations on 64-bit hosts.
- Despite using strictly 32-bit `u32 -> u64` limbs, `decaf448.zig` and `decaf448 (Gig)` **outperform all three Rust crates on `scalarmul_base`, `scalarmul_var`, `pubkey_tweak_add`, `scalar_mul`, and `scalar_reduce_wide`**, and outperform `libdecaf` by **4.8x–5.9x** on scalar arithmetic modulo $\ell$.
