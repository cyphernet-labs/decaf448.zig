# Decaf448.zig and libdecaf448

*__NB: The library has not undergone a full audit yet; use it at your own risks.
It is strictly advised against using the library in any production system.__*

A minimal, human-auditable, native Zig implementation of the **Decaf448** prime-order elliptic curve group ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)), exporting a pure Zig module, a memory-safe **[Gig](https://gig-lang.org)** implementation with structured concurrency and stackful coroutines (`gig/`), a freestanding static C library (`libdecaf448.a` + `include/decaf448.h`), `no_std`-compatible Rust crates (`decaf448-ffi` + `decaf448`), and a typed Python package (`decaf448`).

Designed for security-critical systems and bare-metal embedded targets:

- **Small & auditable**: 1,338 non-comment lines of production Zig across 6 focused files (plus 101 non-comment lines in `include/decaf448.h`) — readable end-to-end by a single human reviewer in one sitting.
- **Zero `libc`, zero allocator**: Pure freestanding Zig (`Zig 0.17.1`), fixed stack footprint, no OS syscalls, no heap allocation, no external dependencies.
- **Unified 32-bit limb arithmetic**: Uses radix-$2^{28}$ `[16]u32` limbs for $\mathbb{F}_p$ (2-level Karatsuba + parallel single/two-hop carry folding) and radix-$2^{32}$ `[14]u32` limbs for $\mathbb{Z}_\ell$, restricting all wide products to `u32 * u32 -> u64` (zero `u128` software helpers on 32-bit MCUs, one single code path to audit).
- **Constant-time secret operations**: Signed 4-bit fixed-window scalar multiplication (`scalarMul` over an 8-entry stack table; `scalarMulBase` over a `comptime`-derived `Z = 1` radix-$2^{56}$ generator table) with unconditional linear constant-time table scans, volatile-barriered masks, zero division/modulo instructions, and `defer` zeroization of secret temporaries.
- **Hash- and protocol-agnostic core**: Exposes scalar arithmetic (including RFC 9496 §5.4 112-byte wide reduction), Decaf448 group operations, key validation/derivation, and homomorphic additive key tweaking. Higher-level protocols (Schnorr, BIP-32, VRF, etc.) belong in separate libraries layered on top.

### Scope

| In Scope | Out of Scope |
| --- | --- |
| Goldilocks prime field $\mathbb{F}_p$ ($p = 2^{448} - 2^{224} - 1$) | Hash functions (SHA-256, SHAKE, HMAC) |
| Scalar field $\mathbb{Z}_\ell$ + 112-byte wide reduction | Signature schemes (Schnorr, EdDSA / Ed448) |
| RFC 9496 Decaf448 group encode/decode/equality/ops | HD key derivation framing (BIP-32 / BIP-39) |
| Private/public key validation & derivation (`sk * G`) | X448 Diffie-Hellman or encryption (ECIES) |
| Homomorphic additive key tweaking (`sk + t`, `P + t*G`) | Elligator / hash-to-group (RFC 9496 §5.3.4) |
| Freestanding typed C99/C11/C++ static library & header | Dynamic memory allocation or OS RNG |

---

## Architecture & Code Layout

All math flows strictly upward from 32-bit limbs into the encapsulated RFC 9496 group, key helpers, and thin C ABI wrapper:

```text
src/field.zig ──┐
                ├──▶ src/decaf448.zig ──┐
src/scalar.zig ─┴───────────────────────┴──▶ src/keys.zig ──▶ src/root.zig ──▶ src/c_api.zig ──▶ include/decaf448.h
```

| File | Prod Lines | Prod SLOC* | Purpose |
| --- | ---: | ---: | --- |
| `src/field.zig` | 526 | 333 | Goldilocks field $\mathbb{F}_p$ (`[16]u32`, 2-level Karatsuba `mul`/`sq`, parallel `carryHop32`/`64`, `powP34`) |
| `src/scalar.zig` | 351 | 219 | Scalar field $\mathbb{Z}_\ell$ (`[14]u32`, unrolled 3-round 28-limb Solinas reduction) |
| `src/decaf448.zig` | 643 | 431 | Complete Edwards448 ops, signed 4-bit CT `scalarMul`, `comptime` `BASE_TABLE` `scalarMulBase`, RFC 9496 `Element` |
| `src/keys.zig` | 121 | 48 | `SecretKey` / `PublicKey` validation, `derivePublicKey`, `tweakAddSecret`/`Public` |
| `src/root.zig` | 57 | 16 | Pure-Zig public module re-exports + `zeroize` (zero C `export fn` symbols) |
| `src/c_api.zig` | 461 | 291 | 21 `callconv(.c)` exports, ABI assertions, null & aliasing guards, wiping |
| `include/decaf448.h` | 347 | 101 | Standalone freestanding C99/C11/C++ header (`<stddef.h>`, `<stdint.h>` only) |
| **Total (`src/*.zig`)** | **2,159** | **1,338** | *(Plus 2,824 lines of inline unit, RFC 9496 vector, ABI, and taint tests)* |

*\*Non-comment, non-blank production source lines (excluding inline `test` sections).*

---

## Building & Testing

Requires **Zig `0.17.1`** (`minimum_zig_version` in `build.zig.zon`).

```sh
# Build static library and install C header into zig-out/
zig build -Doptimize=ReleaseFast
# Produces:
#   zig-out/lib/libdecaf448.a
#   zig-out/include/decaf448.h

# Run all 45 tests (core math, RFC 9496 Appendix B.1/B.2 vectors,
# key/tweak homomorphism, C header parity, aliasing/null guards, taint tests)
zig build test
zig build test -Doptimize=ReleaseSafe
zig build test -Doptimize=ReleaseFast

# Run native performance microbenchmarks
zig build bench -Doptimize=ReleaseFast

# Verify freestanding 32-bit MCU cross-compilation (ARM Cortex-M4, zero libc)
zig build check-embedded -Doptimize=ReleaseFast
zig build check-embedded -Doptimize=ReleaseSmall
```

---

## Usage

### Native Zig Module

`src/root.zig` exports zero C symbols, so downstream Zig libraries can safely import the `decaf448` module even when `libdecaf448.a` is also linked in the same binary.

Add the package to your `build.zig.zon` and import the `"decaf448"` module in `build.zig`:

```zig
const decaf448 = @import("decaf448");

pub fn example(raw_sk: decaf448.SecretKey, uniform_112: [112]u8) !void {
    var sk = raw_sk;
    defer decaf448.zeroize(&sk);

    // Derive canonical 56-byte public key P = sk * G
    const pk = try decaf448.derivePublicKey(sk);

    // Derive a uniform 446-bit canonical tweak from 112 uniform bytes (RFC 9496 §5.4)
    var t_scalar = decaf448.Scalar.fromBytesWide(uniform_112);
    defer t_scalar.zeroize();
    var tweak: decaf448.Tweak = t_scalar.toBytes();
    defer decaf448.zeroize(&tweak);

    // Homomorphic additive tweaking:
    //   derivePublicKey(tweakAddSecret(sk, tweak)) == tweakAddPublic(pk, tweak)
    var child_sk = try decaf448.tweakAddSecret(sk, tweak);
    defer decaf448.zeroize(&child_sk);
    const child_pk = try decaf448.tweakAddPublic(pk, tweak);
    _ = child_pk;
}
```

### C / C++ Static Library

Compile and link against `zig-out/include/decaf448.h` and `zig-out/lib/libdecaf448.a` (no `-lm`, no extra libraries; freestanding targets only need compiler-provided `memcpy`/`memset` if emitted):

```c
#include "decaf448.h"

int derive_and_tweak(
    decaf448_pubkey_t *out_child_pk,
    const decaf448_seckey_t *sk,
    const decaf448_tweak_t *tweak
) {
    decaf448_seckey_t child_sk;
    int rc = decaf448_seckey_tweak_add(&child_sk, sk, tweak);
    if (rc != DECAF448_OK) {
        return rc;
    }

    rc = decaf448_pubkey_from_seckey(out_child_pk, &child_sk);
    decaf448_zeroize(&child_sk, sizeof(child_sk));
    return rc;
}
```

#### C API Summary

All 21 exported symbols use typed wrapper structs (`decaf448_scalar_t`, `decaf448_wide_scalar_t`, `decaf448_element_t`, `decaf448_seckey_t`, `decaf448_pubkey_t`, `decaf448_tweak_t`), check all pointers for `NULL`, stage outputs on the stack (in-place aliasing `out == in` is always safe and outputs stay untouched on error), and return `decaf448_status_t` (`0` = `DECAF448_OK`, negative on error):

- **Scalar mod $\ell$ (6)**: `decaf448_scalar_validate`, `decaf448_scalar_reduce_wide`, `decaf448_scalar_add`, `decaf448_scalar_sub`, `decaf448_scalar_mul`, `decaf448_scalar_neg`
- **Decaf448 group (9)**: `decaf448_element_identity`, `decaf448_element_generator`, `decaf448_element_validate`, `decaf448_element_equal`, `decaf448_element_add`, `decaf448_element_sub`, `decaf448_element_neg`, `decaf448_element_scalarmul`, `decaf448_element_scalarmul_base`
- **Keys & additive tweaking (5)**: `decaf448_seckey_validate`, `decaf448_pubkey_validate`, `decaf448_pubkey_from_seckey`, `decaf448_seckey_tweak_add`, `decaf448_pubkey_tweak_add`
- **Memory wiping (1)**: `decaf448_zeroize`

Status codes (`decaf448_status_t`): `DECAF448_OK (0)`, `DECAF448_ERR_NULL_PTR (-1)`, `DECAF448_ERR_INVALID_SCALAR (-2)`, `DECAF448_ERR_INVALID_ELEMENT (-3)`, `DECAF448_ERR_INVALID_KEY (-4)`, `DECAF448_ERR_INVALID_TWEAK (-5)`, `DECAF448_ERR_NOT_EQUAL (-6)`.

### Rust Crates (`rust/decaf448-ffi` & `rust/decaf448`)

The `rust/` Cargo workspace provides both raw `#![no_std]` C ABI bindings (`decaf448-ffi`) and a high-level `#![no_std]`-compatible Rust crate (`decaf448`) with arithmetic operator traits, redacted `Debug` formatting, and automatic secret zeroization on `Drop`:

```rust
use decaf448::{SecretKey, Tweak};

let sk = SecretKey::from_bytes_wide(&[42u8; 112])?;
let pk = sk.public_key();

let tweak = Tweak::from_bytes_wide(&[7u8; 112]);
let child_sk = sk.tweak_add(&tweak)?;
let child_pk = pk.tweak_add(&tweak)?;
assert_eq!(child_sk.public_key(), child_pk);
```

Run the Rust workspace tests and `no_std` check:

```sh
cargo test --manifest-path rust/Cargo.toml --workspace
cargo check --manifest-path rust/Cargo.toml --workspace --no-default-features
```

### Python Package (`python/` — `decaf448`)

The `python/` directory provides a native `abi3` (Python 3.9+) PyO3/Maturin extension package `decaf448` with full PEP 561 `.pyi` type stubs:

```python
import os
from decaf448 import SecretKey, Tweak

sk = SecretKey.from_bytes_wide(os.urandom(112))
pk = sk.public_key()

tweak = Tweak.from_bytes_wide(os.urandom(112))
assert sk.tweak_add(tweak).public_key() == pk.tweak_add(tweak)
```

Build and test with `uv` and `maturin`:

```sh
cd python
uv venv .venv --python 3.12
uv tool run maturin develop --uv
.venv/bin/python -m unittest discover -s tests -v
```

### Gig Package (`gig/` — Memory-Safe + Stackful Coroutines)

The [`gig/`](gig/README.md) directory provides a complete standalone implementation in **[Gig](https://gig-lang.org)** ([`UBIDECO/gig`](https://github.com/UBIDECO/gig)) with zero `var` / `&mut`, affine `unique` secret types (`SecretKey`, `Tweak`, `SecretScalar`) that wipe themselves automatically on scope exit (`deinit`), `freeze` deep immutability, lexical `region` arenas, and structured concurrency (`scope`, `spawn`, `join`) over cooperative stackful coroutines (`std.Io.FiberBackend`) or OS threads (`std.Io.Threaded`) without `async` function coloring:

```gig
const raw_sk = try decaf448.SecretKey.fromBytesWide(seed);
const pk = raw_sk.publicKey();
const shared_sk = freeze(move raw_sk);

const r_point = try decaf448.doubleScalarMulBase(io, s, pk.toElement(), e.neg());
```

See [`gig/README.md`](gig/README.md) and [`gig/examples/concurrent_wallet.gig`](gig/examples/concurrent_wallet.gig) for build and test commands.

---

## Benchmarks vs. Existing Decaf448 Implementations

Run the built-in native Zig benchmark suite or the cross-implementation comparison suite in [`bench/`](bench/README.md):

```sh
# 1. Native Zig microbenchmarks (zero external dependencies)
zig build bench -Doptimize=ReleaseFast

# 2. Cross-implementation suite (decaf448.zig, Gig, C libdecaf, and Rust crates)
./bench/run_compare.sh --with-libdecaf
```

Median latencies across 7 trials on Apple Silicon (`aarch64-macos`), verifying exact RFC 9496 Appendix B.1 vector parity across all 6 implementations:

| Operation | `decaf448.zig` | `decaf448 (Gig)` | `libdecaf (C)` | `ed448-goldilocks` | `ed448-goldilocks+` | `cx448` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `scalar_mul` (56B) | 198.5 ns | **162.7 ns** | 953.6 ns | 322.2 ns | 616.0 ns | 6.40 us |
| `scalar_reduce_wide` (112B) | 105.3 ns | **88.8 ns** | 490.4 ns | 427.2 ns | 1.19 us | 12.82 us |
| `element_decode` (56B) | 12.76 us | 14.67 us | **6.42 us** | 8.22 us | 28.37 us | 24.75 us |
| `element_add` (dec+add+enc) | 38.88 us | 44.37 us | **19.29 us** | 24.96 us | 85.34 us | 72.30 us |
| `scalarmul_base` / keygen | 67.34 us | 80.27 us | **23.04 us** | 232.88 us | 572.41 us | 512.65 us |
| `scalarmul_var` / ECDH | 200.51 us | 225.99 us | **78.55 us** | 241.64 us | 598.39 us | 535.95 us |
| `pubkey_tweak_add` | 82.92 us | 96.28 us | **29.64 us** | 242.27 us | 597.38 us | 536.48 us |

Both `decaf448.zig` and `decaf448 (Gig)` use a single portable 32-bit `u32 * u32 -> u64` limb engine (zero `u128`, zero assembly) so identical code runs on 32-bit ARM Cortex-M4 MCUs and 64-bit hosts, whereas `libdecaf` (`arch_ref64`) and `ed448-goldilocks` (`fiat_u64_backend`) use 64-bit `__uint128_t` limbs. Even with strictly 32-bit limbs, `decaf448.zig` and `decaf448 (Gig)` lead all implementations on $\mathbb{Z}_\ell$ scalar ops (4.8x–5.9x faster than `libdecaf`) and outperform all three Rust crates on `scalarmul_base` (3x–8.5x faster), `scalarmul_var`, and `pubkey_tweak_add`. See [`bench/README.md`](bench/README.md) for methodology and before/after optimization breakdowns.

---

## Human Audit Guide

This repository was intentionally structured so that **one experienced cryptographer or systems engineer can audit every line of production code by eye** without wading through code generators, target-specific assembly variants, or deep dependency trees.

A complete manual audit — including independent constant verification, mathematical bound checks, side-channel review, and disassembly inspection — should take **~2–4 hours**. Follow the bottom-up methodology below rather than reading files in random order.

### 1. Preparation: Pin the Exact Commit & Reference Spec

1. Pin a clean checkout and record the exact Zig compiler version (`zig version`), because compiler codegen directly affects constant-time properties.
2. Open **[RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)** Section 2.1 (`IS_NEGATIVE`, `CT_ABS`, `CT_EQ`), Section 5 (Decaf448), Section 6 (API encapsulation), and Appendix B (test vectors) side-by-side with the code.
3. Verify the repository has **zero external dependencies** by checking `build.zig.zon` (`.dependencies = .{}`) and scanning imports across `src/*.zig` (only `@import("std")` and local relative files).

### 2. Recommended Bottom-Up Code Audit Order

Audit strictly from the bottom of the dependency graph upward, checking the concrete invariants listed for each file.

#### Phase 1 — Independent Verification of All Hardcoded Constants (~10 min)

Before trusting any arithmetic, independently recompute every mathematical constant in an external arbitrary-precision tool (e.g., Python or SageMath) directly from RFC 9496 §5 and compare bit-for-bit against the source:

- `src/field.zig`: `P_LIMBS` ($p = 2^{448} - 2^{224} - 1$ in radix $2^{28}$) and `TWO_P_LIMBS` (`2 * P_LIMBS[i]`, unnormalized radix-$2^{28}$ limbs summing to $2p$).
- `src/scalar.zig`: `l_limbs` ($\ell = 2^{446} - c$ in 14 little-endian `u32` limbs) and `c_limbs` ($c = 2^{446} - \ell$ in 7 `u32` limbs; confirm $2^{223} < c < 2^{224}$).
- `src/decaf448.zig`: `D_ABS = 39081`, `ONE_MINUS_D = 39082`, `SQRT_MINUS_D` ($\sqrt{39081} \bmod p$, non-negative/even), `INVSQRT_MINUS_D` ($\text{SQRT\_MINUS\_D}^{-1} \bmod p$), and `GENERATOR_BYTES` (`0x66` × 28 ++ `0x33` × 28).

Quick independent check script:

```sh
python3 - <<'EOF'
p = 2**448 - 2**224 - 1
l = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
c = 2**446 - l
sqrt_md = pow(39081, (p + 1) // 4, p)
if sqrt_md & 1:
    sqrt_md = p - sqrt_md
invsqrt_md = pow(sqrt_md, -1, p)

p_limbs = [(p >> (28*i)) & 0x0fffffff for i in range(16)]
two_p_limbs = [2 * x for x in p_limbs]
assert sum(x * (1 << (28*i)) for i, x in enumerate(two_p_limbs)) == 2 * p

print("P_LIMBS:        ", [hex(x) for x in p_limbs])
print("TWO_P_LIMBS:    ", [hex(x) for x in two_p_limbs])
print("l_limbs:        ", [hex((l >> (32*i)) & 0xffffffff) for i in range(14)])
print("c_limbs:        ", [hex((c >> (32*i)) & 0xffffffff) for i in range(7)])
print("SQRT_MINUS_D:   ", [hex((sqrt_md >> (28*i)) & 0x0fffffff) for i in range(16)])
print("INVSQRT_MINUS_D:", [hex((invsqrt_md >> (28*i)) & 0x0fffffff) for i in range(16)])
EOF
```

#### Phase 2 — Goldilocks Field Arithmetic: `src/field.zig` (lines 1–526, 333 SLOC)

Check these six high-risk areas by hand:

1. **Limb-bound invariant ($0 \le \text{limbs}[i] < \text{LIMB\_BOUND} = 2^{28} + 256$)**: Verify that every arithmetic operation (`fromLimbs`, `add`, `sub`, `neg`, `mul`, `mulSmall`, `sq`, `ctSelect`) outputs limbs strictly $< 2^{28} + 256$, while canonical constructors/reducers (`fromU32`, `fromBytesCanonical`, `reduce`, `ctAbs`) output limbs strictly $< 2^{28}$.
2. **Subtraction bias (`sub`)**: Confirm `a[i] +% TWO_P_LIMBS[i] -% b[i]` can never underflow `u32` (minimum is $0 + (2^{29}-4) - (2^{28}+255) = 2^{28}-259 > 0$) and stays $< 2^{30}$ (maximum is $3 \cdot 2^{28} + 253$), and that `TWO_P_LIMBS` represents $2p \equiv 0 \pmod p$.
3. **2-level Karatsuba Goldilocks identity & bounds (`mul4`, `mul8`, `mul`, `sq`, `recombineKaratsuba`)**:
   - Verify the outer identity using $\phi = 2^{224}$ and $\phi^2 \equiv \phi + 1 \pmod p$:
     $$(a_0 + \phi a_1)(b_0 + \phi b_1) \equiv (P_0 + P_1) + \phi(P_2 - P_0) \pmod p$$
     and the inner 8-limb Karatsuba split `mul8` over three 4×4 schoolbook `mul4` products (144 total `u32 * u32 -> u64` multiplies).
   - Verify **no unsigned underflow** in `q2[k] - q0[k] - q1[k]` (`mul8`) or `p2[k] - p0[k]` (`recombineKaratsuba`): since limb sums are term-by-term non-negative, both differences are $\ge 0$ at every index.
   - Verify **no `u32`/`u64` overflow**: inner Karatsuba sums are $< 4(2^{28}+256) < 2^{31}$, `mul4` entries are $< 4 \cdot 2^{61} < 2^{63}$, `recombineKaratsuba` peak at limb 8 (`m = 0`) is $< 39 \cdot 2^{56} < 2^{62}$, and `sq8` doubling `ai << 1` stays $< 2^{30} + 1024 < 2^{32}$.
4. **Parallel & strict carry-folding proofs (`carryHop32`, `carryHop64`, `carryFold32`)**:
   - In `carryHop32` (`add`/`sub`), `acc[i] >> 28 <= 3`, so simultaneous single-hop wrap (`acc[15] >> 28` into limbs 0 and 8) yields $\le (2^{28}-1) + 6 < \text{LIMB\_BOUND}$.
   - In `carryHop64` (`mul`/`sq`/`mulSmall`), Hop 1 bounds `t[i] < 2^{36}` and Hop 2 bounds `t[i] >> 28 <= 128`, yielding $\le (2^{28}-1) + 256$ (`<= 2^{28} + 155` for `mul`/`sq`).
   - In `carryFold32` (`reduce`), trace Pass 1 (`c1 <= 1`), Pass 2 (`c2 <= 1`, forcing `t[8] <= 1` when `c2 == 1`), and final fold (`<= 3 < 2^{28}`) so every limb is strictly $< 2^{28}$ prior to subtracting `P_LIMBS`.
5. **Canonical reduction & parsing (`reduce`, `fromBytesCanonical`, `toBytes`)**:
   - Verify 8 × 7-byte = 56-byte little-endian bit packing/unpacking has no off-by-one shifts or overlapping masks.
   - Verify that after `carryFold32`, $\text{val}(r) \le 2^{448}-1 < 2p$, so **one** conditional subtraction of `P_LIMBS` suffices to guarantee $[0, p-1]$.
   - Verify `diff >> 31` detects borrow accurately for radix-$2^{28}$ `u32` limbs.
6. **Addition chain (`powP34`)**: Sum the binary exponents step by step (`x1 -> x2 -> x3 -> x6 -> x12 -> x18 -> x36 -> x37 -> x74 -> x111 -> x222 -> x223 -> x223.sqn(223).mul(x222)`) and verify it equals $(2^{223}-1)\cdot 2^{223} + (2^{222}-1) = 2^{446} - 2^{222} - 1 = (p - 3)/4$.

#### Phase 3 — Scalar Arithmetic: `src/scalar.zig` (lines 1–351, 219 SLOC)

Check these five invariants by hand:

1. **Canonical range invariant**: Every `Scalar` holds `[14]u32` in $[0, \ell - 1]$ (bits 446 and 447 are always `0`).
2. **`add` / `sub` / `neg`**:
   - Since $\ell < 2^{446}$, $a + b \le 2\ell - 2 < 2^{447} < 2^{448}$, so `addRaw` never overflows limb 13 and one `condSubL` produces $[0, \ell - 1]$.
   - In `sub`, confirm conditional addition of `l_limbs` occurs iff `diff.borrow == 1`, and that `neg(0) == 0`.
3. **Wide multiplication (`mul`, `mulC`)**: Confirm inner `u64` accumulator `a_i * b_j + prod[i+j] + carry` has maximum $(2^{32}-1)^2 + (2^{32}-1) + (2^{32}-1) = 2^{64} - 1$ — exact fit with zero `u64` overflow.
4. **3-round Solinas folding (`reduce28Limbs`)**: Verify the bit-446 split `(x[13+i] >> 30) | (x[14+i] << 2)` and `x[13] & 0x3FFF_FFFF`, then verify the worst-case bounds at $X_0 = 2^{896} - 1$:
   - Round 1: $X_1 = \text{lo}_{446}(X_0) + \lfloor X_0 / 2^{446} \rfloor \cdot c < 2^{674}$ (fits in 22 limbs, `r1[21] <= 3`, so `hi2` fits in 8 limbs).
   - Round 2: $X_2 < 2^{451}$ (fits in 15 limbs, `r2[14] <= 4`, so `hi3 <= 17`).
   - Round 3: $X_3 < 2^{446} + 17c < 2\ell < 2^{447}$ (fits strictly in 14 limbs with no carry out of limb 13).
   - Finalization: Confirm two calls to `condSubL` strictly map $[0, 2\ell - 1]$ into $[0, \ell - 1]$ (in fact $X_3 < 2\ell$ implies one suffices; the second provides margin against off-by-one boundary errors).
5. **Secret wiping**: Verify `defer wipe(...)` clears `diff`, `prod`, `wide`, `hi1`, `r1`, `hi2`, `r2` on every path, and `fromBytesCanonical` wipes `limbs` on rejection.

#### Phase 4 — Curve & RFC 9496 Decaf448 Group: `src/decaf448.zig` (lines 1–643, 431 SLOC)

Compare every formula line-for-line against RFC 9496:

1. **`sqrtRatioM1` (RFC 9496 §5.2)**: Check `r = u * (u*v)^((p-3)/4)`, `check = v * r^2`, `was_square = CT_EQ(check, u)`, and `root = CT_ABS(r)` across all four §5.2 edge cases ($u/v$ square, $u = 0$, $v = 0 \land u \ne 0$, $u/v$ non-square).
2. **Complete Edwards448 formulas (`Point.add`, `addCached`, `addAffine`, `ProjPoint.dbl`, `Point.neg`)**:
   - Curve is `edwards448`: $x^2 + y^2 = 1 + d x^2 y^2$ with $a = +1$ (square) and $d = -39081$ (non-square in $\mathbb{F}_p$), so the unified addition and doubling formulas are **complete** (zero exceptional cases, including identity, $P + P$, and $P + (-P)$).
   - Check signs carefully: $C = d \cdot T_1 T_2 = -39081 \cdot T_1 T_2$, so with `k = 39081 * T1 * T2 = -C` (`kt = 39081 * T2` in `CachedPoint`/`AffinePoint`, `Z2 = 1` in `AffinePoint`), verify `f = d + k` ($D - C$), `g = d - k` ($D + C$), and `h = b - a` ($B - a A$ for $a = +1$).
   - Verify `Point.dbl4` performs 3 projective doublings (`ProjPoint.dbl`, skipping dead `T`) followed by `ProjPoint.dblExt` to restore `T = E * H`.
3. **RFC 9496 §5.3.1 `decode`**: Verify all three rejection conditions — non-canonical field encoding ($\ge p$), negative field element (`bytes[0] & 1 != 0` on canonical $[0, p-1]$), and non-square (`!res.was_square`) — and check the sign in `u_2 = u_1^2 - 4 d s^2 = u_1^2 + 4 \cdot 39081 \cdot s^2`.
4. **RFC 9496 §5.3.2 `encode` & §5.3.3 `eql`**: Verify `u_1`, `invsqrt`, `ratio`, `u_2`, `s`, and `X1 * Y2 == Y1 * X2` verbatim against RFC 9496, including `ctAbs` placements. Verify `encode` is independent of projective scaling and 2-torsion representative.
5. **RFC 9496 §6 encapsulation**: Verify `Point`, `ProjPoint`, `CachedPoint`, and `AffinePoint` are module-private and `Element` leaks no raw coordinates.
6. **Signed 4-bit constant-time `scalarMul` & `scalarMulBase`**:
   - Verify `recodeSigned4` recodes any canonical scalar $< \ell < 2^{446}$ into 112 digits $d_k \in [-8, 7]$ with exact final `carry == 0` (since top nibble $k = 111$ has bits $444..447 \le 3$, so $\text{sum} \le 4 < 8$).
   - Verify `selectCached8` and `selectAffine8` pass `|d_k|` through `ctBarrierU32` and unconditionally scan all 8 table entries (`1..8`) on every window, followed by constant-time `condNeg(sign)` — zero secret-dependent memory addresses or branches.
   - Verify `BASE_TABLE` is derived purely at `comptime` from `Element.generator` (`BASE_TABLE[b][j-1] = j * 2^(56*b) * G`) and batch-normalized to $Z = 1$, and that `digits` and `sel` are wiped via `defer`.

#### Phase 5 — Keys, Additive Tweaking & Pure-Zig Boundary: `src/keys.zig` (121 lines, 48 SLOC) & `src/root.zig` (57 lines, 16 SLOC)

1. **Key & tweak domain checks (`src/keys.zig`)**:
   - `SecretKey`: must reject `0` and `>= l` (`error.InvalidSecretKey`).
   - `PublicKey`: must reject invalid Decaf448 encodings **and** the all-zero identity element (`error.InvalidPublicKey`).
   - `Tweak`: must reject `>= l` (`error.InvalidTweak`), while allowing `t == 0` as the identity tweak.
   - **Tweak cancellation**: Confirm `tweakAddSecret(sk, l - sk)` rejects a zero result (`error.InvalidSecretKey`), and `tweakAddPublic(pk, l - sk)` rejects an identity result (`error.InvalidPublicKey`).
2. **Wiping & exports**: Confirm every parsed `Scalar` in `src/keys.zig` has an immediate `defer ...zeroize()`, and confirm `src/root.zig` contains **zero** `export` declarations.

#### Phase 6 — C ABI & Header Parity: `include/decaf448.h` & `src/c_api.zig` (lines 1–463, 288 SLOC)

1. **Header cleanliness (`include/decaf448.h`)**: Verify only freestanding `<stddef.h>` and `<stdint.h>` are included, `extern "C"` guards wrap declarations, and every enum value, struct definition, and function prototype matches `src/c_api.zig`.
2. **Null safety**: Verify every pointer parameter of all 20 `c_int`-returning functions is nullable (`?*`) and returns `DECAF448_ERR_NULL_PTR` on `null`; verify `decaf448_zeroize(NULL, _)` and `decaf448_zeroize(_, 0)` are no-ops.
3. **In-place aliasing & error atomicity**: Verify every output-writing function computes into a local stack variable and only writes `out_ptr.bytes = staged` after all fallible steps succeed — ensuring `out == a`, `out == b`, `out == point`, `out_sk == sk`, `out_pk == pk`, and overlapping `out`/`wide` are safe and error paths leave outputs unchanged.
4. **Secret wiping in wrappers**: Verify every temporary `Scalar` and secret byte staging buffer (`decaf448_scalar_*`, `decaf448_element_scalarmul*`, `decaf448_seckey_tweak_add`) is wiped via `defer`.

---

### 3. Side-Channel & Compiled-Binary Verification

Source-level constant-time code is **necessary but not sufficient** — an optimizing compiler can still reintroduce secret-dependent branches or helper calls during lowering. Always audit the compiled artifact built with your exact production flags and target CPU:

#### A. Symbol & Dependency Audit (Zero `libc` / `u128` / OS Symbols)

```sh
zig build -Doptimize=ReleaseFast
nm -g zig-out/lib/libdecaf448.a

# Freestanding ARM Cortex-M4 check:
zig build-lib -target thumb-freestanding-none -mcpu cortex_m4 -OReleaseSmall \
    -femit-bin=/tmp/libdecaf448_m4.a src/c_api.zig
nm -g /tmp/libdecaf448_m4.a
rm -f /tmp/libdecaf448_m4.a
```

Verify:
- Exactly the **21** `decaf448_*` global text (`T`) symbols are exported.
- Zero `u128` compiler-rt symbols (`__multi3`, `__udivti3`, etc.), zero allocator/OS symbols, and zero `libc` functions beyond standard freestanding compiler intrinsics (`memcpy`/`memset`/`bzero`) if emitted.

#### B. Disassembly Audit (Verify Compiler Preserved Constant-Time Execution)

Disassemble the release archive for your target architecture (`llvm-objdump -d` or `arm-none-eabi-objdump -d`):

```sh
llvm-objdump -d zig-out/lib/libdecaf448.a > /tmp/decaf448.asm
```

Inspect the lowered machine code of `decaf448_pubkey_from_seckey`, `decaf448_element_scalarmul`, `decaf448_element_scalarmul_base`, `decaf448_seckey_tweak_add`, and `decaf448_scalar_mul`:
- **No secret-dependent conditional branches** inside `scalarMul`, `Point.add`/`dbl`/`ctSelect`, `Fe.mul`/`sq`/`reduce`/`ctSelect`, `Scalar.add`/`sub`/`mul`/`reduce28Limbs` (only loop counter branches and top-level public validation/null checks).
- **Confirm the volatile barrier in `ctMask` works**: Check that `ctSelect` lowers to bitwise mask arithmetic (`and`/`eor`/`orr` or `csel`) rather than conditional jumps.
- **No integer division instructions** (`div`, `idiv`, `udiv`, `sdiv`).
- **Verify target MCU hardware timing**: The library uses `u32 * u32 -> u64` (`UMULL`/`UMLAL` on ARM). Verify your specific microcontroller core executes 32×32→64 multiplies in constant time (e.g., ARM Cortex-M4/M7/M33 do; some Cortex-M3 cores have data-dependent early-termination `UMULL` latency).

#### C. Dynamic Constant-Time Taint & Timing Tests

- **Valgrind / `ctgrind` taint check**: Every module includes tests wrapping secret inputs with `std.crypto.timing_safe.classify` and `declassify` (which emit Valgrind memcheck client requests). On a Valgrind-supported platform (e.g. Linux x86_64/aarch64), build the release test binary with `-fvalgrind` and run it under Valgrind to confirm zero `"Conditional jump or move depends on uninitialised value(s)"` errors on secret paths:
  ```sh
  zig test -fvalgrind -OReleaseFast --test-no-exec -femit-bin=/tmp/decaf448-test src/root.zig
  valgrind --error-exitcode=1 --track-origins=yes /tmp/decaf448-test
  rm -f /tmp/decaf448-test
  ```
- **Statistical timing test**: On real target hardware, run a Welch's *t*-test harness (e.g., `dudect`) comparing `decaf448_pubkey_from_seckey` and `decaf448_seckey_tweak_add` across fixed vs. random keys, all-zeros/low-Hamming-weight vs. dense scalars, and boundary values (`1`, `l - 1`).

---

### 4. Independent Test & Cross-Implementation Verification

Never rely solely on tests written alongside the implementation:

1. **Verify test vectors against the published RFC**: Diff the 16 generator multiples (`B[0]`–`B[15]`) and 21 invalid encodings embedded in `src/decaf448.zig` and `src/keys.zig` directly against [RFC 9496 Appendix B.1 & B.2](https://www.rfc-editor.org/rfc/rfc9496.txt).
2. **Differential fuzzing**: Write a short external harness comparing `decaf448.zig` against an independent reference implementation (such as Mike Hamburg's `libdecaf` or an independent Python/SageMath RFC 9496 implementation) across thousands of random and adversarial inputs (near $0$, $p-1$, $p$, $\ell-1$, $\ell$, $2^{446}$, $2^{448}-1$, and 112-byte wide scalars).
3. **Header & strict C compliance check**: Compile `include/decaf448.h` under strict freestanding C99, C11, and C++11:
   ```sh
   zig cc  -std=c99   -ffreestanding -Wall -Wextra -Wpedantic -Werror -c -x c   include/decaf448.h -o /tmp/decaf448_hdr.o
   zig cc  -std=c11   -ffreestanding -Wall -Wextra -Wpedantic -Werror -c -x c   include/decaf448.h -o /tmp/decaf448_hdr.o
   zig c++ -std=c++11 -ffreestanding -Wall -Wextra -Wpedantic -Werror -c -x c++ include/decaf448.h -o /tmp/decaf448_hdr.o
   rm -f /tmp/decaf448_hdr.o
   ```

---

### 5. Secret Memory Wiping, Threat Model & Known Limitations

Auditors and integrators should evaluate the exact security boundary of this library:

- **In-scope protections**:
  - Software timing and cache/SRAM-bank side channels across all private-key, scalar, and tweak arithmetic (table-free, branch-free, division-free).
  - Strict canonical input validation rejecting non-canonical encodings, negative field elements, non-square points, zero secret keys, identity public keys, and tweak cancellations.
  - Explicit `defer` zeroization (`std.crypto.secureZero`) of secret stack temporaries in `scalar.zig`, `decaf448.zig`, `keys.zig`, and `c_api.zig`.
- **Caller responsibilities & inherent language/ABI limits**:
  - **Caller buffers**: Callers must wipe their own `SecretKey`, `Scalar`, `Tweak`, and `decaf448_seckey_t` buffers with `decaf448.zeroize` / `decaf448_zeroize`.
  - **Compiler register spills & by-value returns**: In Zig and C, passing or returning structs by value (`Fe`, `Point`, `Scalar`, `[56]u8`) can leave copies in CPU registers or red-zone/stack spill slots outside the scope of `secureZero`. High-assurance firmware requiring zero post-call stack/register remanence should scrub caller stack frames and volatile registers at the enclave/interrupt boundary.
  - **Validation error paths**: Functions that parse untrusted inputs (`validateSecretKey`, `tweakAddSecret`, `Element.decode`) return early on *invalid* inputs; the boolean validity outcome is part of the API contract and is not hidden.
- **Out-of-scope threats**:
  - Physical side-channel attacks (SPA/DPA power analysis, electromagnetic emanations) — table-free constant-time code does **not** include randomized projective coordinates or scalar blinding.
  - Fault-injection / glitching attacks (voltage, clock, laser).
  - Entropy generation and protocol-level security (e.g., nonce generation, domain separation, or transcript binding in upper-layer signature/KDF libraries).

---

## References

- [RFC 9496: The ristretto255 and decaf448 Groups](https://www.rfc-editor.org/rfc/rfc9496)
- [Architecture & Implementation Plan](docs/plan.md)
