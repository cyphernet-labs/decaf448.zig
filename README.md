# Decaf448.zig and libdecaf448

*__NB: The library has not undergone a full audit yet; use it at your own risks.
It is strictly advised against using the library in any production system.__*

A minimal, human-auditable, native Zig implementation of the **Decaf448** prime-order elliptic curve group ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)), exporting a pure Zig module, a memory-safe **[Gig](https://gig-lang.org)** implementation with structured concurrency and stackful coroutines (`gig/`), a freestanding static C library (`libdecaf448.a` + `include/decaf448.h`), `no_std`-compatible Rust crates (`decaf448-ffi` + `decaf448`), a typed Python package (`decaf448`), a **Swift 6** package (`swift/`), a zero-dependency **JavaScript / TypeScript WebAssembly** package (`js/`), a **Kotlin / JVM 22+ Project Panama FFM** package (`kotlin/`), a **Go 1.24+** module (`go/`), and a **Flutter & Dart** native FFI package (`flutter/`).

Designed for security-critical systems and bare-metal embedded targets:

- **Small & auditable**: 1,285 non-comment lines of production Zig across 6 focused files (plus 101 non-comment lines in `include/decaf448.h`) — readable end-to-end by a single human reviewer in one sitting.
- **Zero `libc`, zero allocator**: Pure freestanding Zig (`Zig 0.17.1`), fixed stack footprint, no OS syscalls, no heap allocation, no external dependencies.
- **Unified 32-bit limb arithmetic**: Uses radix-$2^{28}$ `[16]u32` limbs for $\mathbb{F}_p$ (schoolbook product over 8 limb pairs in $\mathbb{Z}[\phi]/(\phi^2 - \phi - 1)$ with $\phi = 2^{224}$, written as portable 2-lane vectors, + parallel single/two-hop carry folding) and radix-$2^{32}$ `[14]u32` limbs for $\mathbb{Z}_\ell$, restricting all wide products to `u32 * u32 -> u64` (zero `u128` software helpers on 32-bit MCUs, one single code path to audit; SIMD-capable CPUs evaluate two products per instruction from the same source).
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
| `src/field.zig` | 553 | 308 | Goldilocks field $\mathbb{F}_p$ (`[16]u32`, limb-pair schoolbook `mul`/`sq`, parallel `carryHop32`/`carryPairs`, `powP34`) |
| `src/scalar.zig` | 351 | 219 | Scalar field $\mathbb{Z}_\ell$ (`[14]u32`, unrolled 3-round 28-limb Solinas reduction) |
| `src/decaf448.zig` | 638 | 403 | Complete Edwards448 ops, signed 4-bit CT `scalarMul`, `comptime` `BASE_TABLE` `scalarMulBase`, RFC 9496 `Element` |
| `src/keys.zig` | 435 | 252 | `SecretKey` / `PublicKey` / `KeyPair`, `derivePublicKey`, `tweakAdd*`, 56B CT helpers, oblivious `sortPublicKeys`, `wipeAligned` |
| `src/root.zig` | 111 | 30 | Pure-Zig public module re-exports + `zeroize` (zero C `export fn` symbols) |
| `src/c_api.zig` | 461 | 291 | 21 `callconv(.c)` exports, ABI assertions, null & aliasing guards, wiping |
| `include/decaf448.h` | 347 | 101 | Standalone freestanding C99/C11/C++ header (`<stddef.h>`, `<stdint.h>` only) |
| **Total (`src/*.zig`)** | **2,181** | **1,285** | *(Plus 2,847 lines of inline unit, RFC 9496 vector, ABI, and taint tests)* |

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

# Run all 46 tests (core math, RFC 9496 Appendix B.1/B.2 vectors,
# key/tweak homomorphism, C header parity, aliasing/null guards, taint tests)
zig build test
zig build test -Doptimize=ReleaseSafe
zig build test -Doptimize=ReleaseFast

# Run native performance microbenchmarks
zig build bench -Doptimize=ReleaseFast

# Verify freestanding 32-bit MCU cross-compilation (ARM Cortex-M4, zero libc)
zig build check-embedded -Doptimize=ReleaseFast
zig build check-embedded -Doptimize=ReleaseSmall

# Trace-check constant-time execution of the compiled library under QEMU
# (Cortex-M4, AArch64, x86-64, RISC-V in several optimize modes; needs QEMU,
# see tools/ct-trace/README.md)
zig build ct-check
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

### Swift 6 Package (`swift/` — `Decaf448`)

The [`swift/`](swift/README.md) directory provides a zero-dependency **Swift 6** package (`import Decaf448`) with typed `throws(Decaf448Error)`, `Sendable` types, `SecretBox<T>` automatic `decaf448_zeroize` cleanup on `deinit`, `KeyPair` (`Keypair` alias), `PublicKey.order` / `PublicKey.sort`, and reusable constant-time & hex helpers:

```swift
import Decaf448

let kp = try KeyPair.fromWideBytes([UInt8](repeating: 0x42, count: wideScalarLength))
let tweak = try Tweak.fromWideBytes([UInt8](repeating: 0x07, count: wideScalarLength))
let childKp = try kp.tweakAdd(tweak)
assert(childKp.publicKey == (try kp.publicKey.tweakAdd(tweak)))
```

Run tests or stage a zero-Zig multi-platform `.artifactbundle`:

```sh
(cd swift && swift test)
./swift/scripts/package.sh --version 0.2.0
```

### JavaScript / TypeScript Package (`js/` — `decaf448` via WebAssembly)

The [`js/`](js/README.md) directory provides a zero-dependency ES module + TypeScript (`.d.ts`) package backed by a stripped, zero-import `wasm32-freestanding` WebAssembly build of `libdecaf448` (`wasm/decaf448.wasm`), plus reusable `./wasm` (`createWasmRuntime`, `ScratchArena`, `defLayout`) primitives for downstream Decaf448 protocol packages:

```js
import { KeyPair, Tweak } from 'decaf448';

using kp = KeyPair.fromWideBytes(new Uint8Array(112).fill(0x42));
using tweak = Tweak.fromWideBytes(new Uint8Array(112).fill(0x07));
using childKp = kp.tweakAdd(tweak);
console.assert(childKp.publicKey().equals(kp.publicKey().tweakAdd(tweak)));
```

Run Node tests and dry-run packaging:

```sh
cd js
npm test
npm pack --dry-run
```

### Kotlin / JVM 22+ Package (`kotlin/` — `io.cyphernet:decaf448` via Project Panama)

The [`kotlin/`](kotlin/README.md) directory provides a zero-dependency **Kotlin / JVM 22+** library bound to `libdecaf448` via the Java Foreign Function & Memory API (`java.lang.foreign.*`), with off-heap `SecretSegment` (`Arena.ofShared()` + `Cleaner` + `decaf448_zeroize`), `Linker.Option.critical(true)` zero-copy heap `ByteArray` wiping, and reusable `Decaf448Layouts` & `Decaf448Native` helpers:

```kotlin
import io.cyphernet.decaf448.KeyPair
import io.cyphernet.decaf448.Tweak

KeyPair.fromWideBytes(ByteArray(112) { 0x42 }).use { kp ->
    Tweak.fromWideBytes(ByteArray(112) { 0x07 }).use { tweak ->
        kp.tweakAdd(tweak).use { childKp ->
            check(childKp.publicKey() == kp.publicKey().tweakAdd(tweak))
        }
    }
}
```

Run tests or build a 6-platform Maven Central Portal `.zip` bundle:

```sh
./kotlin/scripts/test.sh
./kotlin/scripts/package-maven.sh
```

### Go Module (`go/` — `github.com/cyphernet-labs/decaf448.zig/go`)

The [`go/`](go/README.md) directory provides a zero-dependency **Go 1.24+** module (`package decaf448`) with off-heap C-allocated `SecretBuffer` secret storage (`io.Closer` + `runtime.AddCleanup` + `decaf448_zeroize`), constant-time `OrderPublicKeys` / `SortPublicKeysInPlace`, reusable `StructLayout` & `LoadNativeLibrary` helpers, and zero-Zig 6-platform static `libdecaf448.a` packaging:

```go
import (
	"bytes"
	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

kp, err := decaf448.KeyPairFromWideBytes(bytes.Repeat([]byte{0x42}, decaf448.WideScalarLen))
defer kp.Close()
tweak, err := decaf448.TweakFromWideBytes(bytes.Repeat([]byte{0x07}, decaf448.WideScalarLen))
defer tweak.Close()
childKp, err := kp.TweakAdd(tweak)
defer childKp.Close()
```

Run tests or stage a zero-Zig 6-platform statically linked Go module:

```sh
./go/scripts/test.sh
./go/scripts/package.sh --version 0.2.0
```

### Flutter & Dart Package (`flutter/` — `decaf448` via `code_assets`)

The [`flutter/`](flutter/README.md) directory provides a modern **Flutter & Dart 3.10+** `package_ffi` library (`package:decaf448/decaf448.dart`) bound to `libdecaf448` via Dart Build Hooks (`hook/build.dart` + `code_assets` + leaf `@Native` FFI) across **Android, iOS, macOS, Linux, and Windows**, with off-heap `SecretPointer` (`Finalizer` + `decaf448_zeroize`) and reusable `ScratchArena` & `Decaf448Ffi` helpers:

```dart
import 'dart:typed_data';
import 'package:decaf448/decaf448.dart';

final kp = KeyPair.fromWideBytes(Uint8List.fromList(List.filled(wideScalarLen, 0x42)));
final tweak = Tweak.fromWideBytes(Uint8List.fromList(List.filled(wideScalarLen, 0x07)));
final childKp = kp.tweakAdd(tweak);
assert(childKp.publicKey() == kp.publicKey().tweakAdd(tweak));
childKp.dispose();
tweak.dispose();
kp.dispose();
```

Run analyzer/tests or stage a 12-platform `pub.dev` bundle:

```sh
./flutter/scripts/test.sh
./flutter/scripts/package.sh --version 0.2.0 --out-dir /tmp/decaf448-flutter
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
| `scalar_mul` (56B) | 188.7 ns | **163.0 ns** | 975.2 ns | 324.8 ns | 641.3 ns | 6.88 us |
| `scalar_reduce_wide` (112B) | 115.9 ns | **96.1 ns** | 521.1 ns | 435.0 ns | 1.26 us | 13.73 us |
| `element_decode` (56B) | 8.12 us | 15.59 us | **6.62 us** | 8.42 us | 29.86 us | 24.72 us |
| `element_add` (dec+add+enc) | 24.89 us | 47.68 us | **19.55 us** | 25.67 us | 91.02 us | 74.00 us |
| `scalarmul_base` / keygen | 35.03 us | 85.34 us | **23.71 us** | 238.66 us | 593.97 us | 526.61 us |
| `scalarmul_var` / ECDH | 98.22 us | 233.43 us | **80.20 us** | 244.75 us | 623.84 us | 547.30 us |
| `pubkey_tweak_add` | 44.24 us | 102.16 us | **30.28 us** | 246.65 us | 623.42 us | 549.97 us |

Both `decaf448.zig` and `decaf448 (Gig)` use a single portable 32-bit `u32 * u32 -> u64` limb engine (zero `u128`, zero assembly) so identical code runs on 32-bit ARM Cortex-M4 MCUs and 64-bit hosts, whereas `libdecaf` (`arch_ref64`) and `ed448-goldilocks` (`fiat_u64_backend`) use 64-bit `__uint128_t` limbs. `decaf448.zig` writes its field products over 2-lane limb pairs, which SIMD-capable hosts (NEON here; SSE2/AVX2 on x86-64) evaluate two products per instruction: with strictly 32-bit limbs it is within 1.2x–1.5x of `libdecaf` on group operations and faster than all three Rust crates on every row. `decaf448 (Gig)` compiles through Gig's C backend, which lowers vectors to scalar loops, so it keeps the scalar 2-level Karatsuba field product. Both lead all implementations on $\mathbb{Z}_\ell$ scalar ops (4.5x–6.0x faster than `libdecaf`) and outperform all three Rust crates on `scalarmul_base` (Zig 6.8x–17x, Gig 2.8x–7.0x faster), `scalarmul_var`, and `pubkey_tweak_add`. See [`bench/README.md`](bench/README.md) for methodology and before/after optimization breakdowns.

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

#### Phase 2 — Goldilocks Field Arithmetic: `src/field.zig` (lines 1–553, 308 SLOC)

Check these six high-risk areas by hand:

1. **Limb-bound invariant ($0 \le \text{limbs}[i] < \text{LIMB\_BOUND} = 2^{28} + 256$)**: Verify that every arithmetic operation (`fromLimbs`, `add`, `sub`, `neg`, `mul`, `mulSmall`, `sq`, `ctSelect`) outputs limbs strictly $< 2^{28} + 256$, while canonical constructors/reducers (`fromU32`, `fromBytesCanonical`, `reduce`, `ctAbs`) output limbs strictly $< 2^{28}$.
2. **Subtraction bias (`sub`)**: Confirm `a[i] +% TWO_P_LIMBS[i] -% b[i]` can never underflow `u32` (minimum is $0 + (2^{29}-4) - (2^{28}+255) = 2^{28}-259 > 0$) and stays $< 2^{30}$ (maximum is $3 \cdot 2^{28} + 253$), and that `TWO_P_LIMBS` represents $2p \equiv 0 \pmod p$.
3. **Limb-pair schoolbook product & bounds (`zipPairs`, `mulPhi`, `mulPair`, `mul`, `sq`, `reducePairs`)**:
   - Verify the two pair identities for $\phi = 2^{224}$ and $\phi^2 \equiv \phi + 1 \pmod p$, where a limb pair is `limbs[m] + phi * limbs[m + 8]`: `mulPhi` computes $\phi\,(x_0 + \phi x_1) = x_1 + \phi\,(x_0 + x_1)$, and `mulPair` computes
     $$(x_0 + \phi x_1)(y_0 + \phi y_1) \equiv (x_0 y_0 + x_1 y_1) + \phi\,\bigl(x_0 y_1 + x_1 (y_0 + y_1)\bigr) \pmod p$$
     as four `u32 * u32 -> u64` products (two per vector lane).
   - Verify `mul` accumulates `prod[i + j] += A[i] * B[j]` over all 64 index pairs, that `sq` accumulates the 8 diagonal terms plus each cross term `i < j` once with the doubled operand `2 * A[i]`, and that `reducePairs` folds coefficient `m + 8` into coefficient `m` through `mulPhi` (because $2^{28 \cdot 8} = \phi$).
   - Verify there is **no subtraction** anywhere in the product (every term is added, so there is no underflow case to argue) and **no `u32`/`u64` overflow**: with $B = 2^{28}+256$, the sums `lo + hi` and the doubled limbs are $< 2B < 2^{32}$, one pair product is $< 2B^2$ (lane 0) and $< 3B^2$ (lane 1), and the folded accumulators are at most $(23 - m)B^2$ and $(38 - 2m)B^2 \le 38B^2 < 2^{62}$.
   - Confirm `Pair32`/`Pair64`/`Half` are plain `@Vector` types with no intrinsics and no target checks: a target without SIMD compiles the same lines to scalar `u32 * u32 -> u64` multiplies.
4. **Parallel & strict carry-folding proofs (`carryHop32`, `carryHopPairs`/`carryPairs`, `carryFold32`)**:
   - In `carryHop32` (`add`/`sub`), `acc[i] >> 28 <= 3`, so simultaneous single-hop wrap (`acc[15] >> 28` into limbs 0 and 8) yields $\le (2^{28}-1) + 6 < \text{LIMB\_BOUND}$.
   - In `carryPairs` (`mul`/`sq`/`mulSmall`/`fromLimbs`), verify the carry out of pair 7 re-enters pair 0 through `mulPhi` (limb 0 gains `carry[15]`, limb 8 gains `carry[7] + carry[15]`), that Hop 1 bounds every lane $< 2^{36}$, and that Hop 2 carries are `<= 128` (`<= 41` for `mul`/`sq`), yielding $\le (2^{28}-1) + 256$ (`<= 2^{28} + 44` for `mul`/`sq`).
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

#### Phase 4 — Curve & RFC 9496 Decaf448 Group: `src/decaf448.zig` (lines 1–638, 403 SLOC)

Compare every formula line-for-line against RFC 9496:

1. **`sqrtRatioM1` (RFC 9496 §5.2)**: Check `r = u * (u*v)^((p-3)/4)`, `check = v * r^2`, `was_square = CT_EQ(check, u)`, and `root = CT_ABS(r)` across all four §5.2 edge cases ($u/v$ square, $u = 0$, $v = 0 \land u \ne 0$, $u/v$ non-square).
2. **Complete Edwards448 formulas (`Point.addFormula` behind `add`/`addCached`/`addAffine`, `ProjPoint.dbl`, `Completed`, `Point.neg`)**:
   - Curve is `edwards448`: $x^2 + y^2 = 1 + d x^2 y^2$ with $a = +1$ (square) and $d = -39081$ (non-square in $\mathbb{F}_p$), so the unified addition and doubling formulas are **complete** (zero exceptional cases, including identity, $P + P$, and $P + (-P)$).
   - Check signs carefully: $C = d \cdot T_1 T_2 = -39081 \cdot T_1 T_2$, so with `k = 39081 * T1 * T2 = -C` (`kt = 39081 * T2` in `CachedPoint`/`AffinePoint`, `Z2 = 1` in `AffinePoint`), verify `f = d + k` ($D - C$), `g = d - k` ($D + C$), and `h = b - a` ($B - a A$ for $a = +1$).
   - Verify `Completed` finishes every addition and doubling as `X3 = E * F`, `Y3 = G * H`, `Z3 = F * G` (`toProj`) plus `T3 = E * H` (`toPoint`), that `ProjPoint.dbl4` finishes its first 3 doublings with `toProj` and the last with `toPoint`, and that `toProj` is only applied to results whose next use is a doubling (inside `dbl4` and in the `scalarMul` window loop), since doubling never reads `T`.
3. **RFC 9496 §5.3.1 `decode`**: Verify all three rejection conditions — non-canonical field encoding ($\ge p$), negative field element (`bytes[0] & 1 != 0` on canonical $[0, p-1]$), and non-square (`!res.was_square`) — and check the sign in `u_2 = u_1^2 - 4 d s^2 = u_1^2 + 4 \cdot 39081 \cdot s^2`.
4. **RFC 9496 §5.3.2 `encode` & §5.3.3 `eql`**: Verify `u_1`, `invsqrt`, `ratio`, `u_2`, `s`, and `X1 * Y2 == Y1 * X2` verbatim against RFC 9496, including `ctAbs` placements. Verify `encode` is independent of projective scaling and 2-torsion representative.
5. **RFC 9496 §6 encapsulation**: Verify `Point`, `ProjPoint`, `Completed`, `CachedPoint`, and `AffinePoint` are module-private and `Element` leaks no raw coordinates.
6. **Signed 4-bit constant-time `scalarMul` & `scalarMulBase`**:
   - Verify `recodeSigned4` recodes any canonical scalar $< \ell < 2^{446}$ into 112 digits $d_k \in [-8, 7]$ with exact final `carry == 0` (since top nibble $k = 111$ has bits $444..447 \le 3$, so $\text{sum} \le 4 < 8$).
   - Verify `selectCached8` and `selectAffine8` pass `|d_k|` through `ctBarrierU32`, unconditionally scan all 8 table entries (`1..8`) on every window, and take every per-entry mask from `ctEqMask`, whose result also passes through the volatile barrier, followed by constant-time `condNeg(sign)` — zero secret-dependent memory addresses or branches. The barrier on the mask itself is load-bearing: when the compiler can see that a mask is all-zeros / all-ones it may lower `sel ^ (mask & (sel ^ table[j]))` to a conditional copy, i.e. to branches or address selection on the secret digit (observed with LLVM on x86-64, RISC-V, and several AArch64 tunings).
   - Verify `BASE_TABLE` is derived purely at `comptime` from `Element.generator` (`BASE_TABLE[b][j-1] = j * 2^(56*b) * G`) and batch-normalized to $Z = 1$, and that `digits` and `sel` are wiped via `defer`.

#### Phase 5 — Keys, Additive Tweaking & Pure-Zig Boundary: `src/keys.zig` & `src/root.zig`

1. **Key & tweak domain checks (`src/keys.zig`)**:
   - `SecretKey`: must reject `0` and `>= l` (`error.InvalidSecretKey`).
   - `PublicKey`: must reject invalid Decaf448 encodings **and** the all-zero identity element (`error.InvalidPublicKey`).
   - `Tweak`: must reject `>= l` (`error.InvalidTweak`), while allowing `t == 0` as the identity tweak.
   - **Tweak cancellation**: Confirm `tweakAddSecret(sk, l - sk)` and `KeyPair.tweakAdd(l - sk)` reject a zero result (`error.InvalidSecretKey`), and `tweakAddPublic(pk, l - sk)` rejects an identity result (`error.InvalidPublicKey`).
2. **Constant-time 56-byte helpers & oblivious sorting**: Confirm `ctMaskU32` / `ctMaskU8` route both `cond` and `0 -% c` through `ctBarrierU32`, `KeyPair.eql` combines 14-word comparisons with bitwise `&` (never short-circuit `and`), and `sortPublicKeys` uses Batcher's non-recursive odd-even merge sort (`ctLessThan56` + `ctCondSwap56`) with loop bounds and memory addresses depending strictly on `pubkeys.len`.
3. **Wiping & exports**: Confirm every parsed `Scalar`, intermediate `Element`, and word-aligned staging buffer (`wipeAligned`) in `src/keys.zig` has an immediate `defer` wipe, and confirm `src/root.zig` contains **zero** `export` declarations.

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
- **Check the table scans on your exact target and flags**: inside `scalarMul` and `scalarMulBase` the only conditional branches must be loop tests on public counters, and no load address may depend on a digit. Whether a compiler keeps a masked scan branch-free depends on the target, CPU tuning, and optimize mode, so re-check every configuration you ship. `zig build ct-check` automates this: it executes the secret-dependent functions with many different secrets under a QEMU instruction tracer and requires identical instruction-address and memory-address sequences (add your configuration to `ct_matrix` in `build.zig`).
- **No integer division instructions** (`div`, `idiv`, `udiv`, `sdiv`).
- **Verify target MCU hardware timing**: The library uses `u32 * u32 -> u64` (`UMULL`/`UMLAL` on ARM; on SIMD targets the field products lower to vector widening multiplies such as NEON `UMULL`/`UMLAL` or x86 `PMULUDQ`). Verify your specific microcontroller core executes 32×32→64 multiplies in constant time (e.g., ARM Cortex-M4/M7/M33 do; some Cortex-M3 cores have data-dependent early-termination `UMULL` latency).

#### C. Dynamic Constant-Time Taint & Timing Tests

- **Executed-trace check**: `zig build ct-check` runs every secret-dependent C API function bare-metal under QEMU on Cortex-M4, AArch64, x86-64 and RISC-V builds, with 24 secrets per operation, and fails if any two secrets produce different instruction or memory-access traces; `-Dct-diff=<a>,<b>` reports the first divergence. It covers control flow and memory access patterns, not operand-dependent instruction latency (see [`tools/ct-trace/README.md`](tools/ct-trace/README.md)).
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
- [Multi-Language Release & Publishing Guide](docs/publishing.md)
- [Architecture & Implementation Plan](docs/plan.md)
