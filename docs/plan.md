# Decaf448 Native Zig & C API — Implementation Plan

- **Plan Name**: `decaf448-zig-c-api`
- **Target Toolchain**: Zig `0.17.1`
- **Scope**: Pure RFC 9496 Decaf448 field, scalar, group, key, and additive-tweak math (hash-agnostic)
- **Constraints**: No `libc`, no heap allocator, constant-time secret-scalar operations, freestanding embedded compatible

## Table of Contents

1. [Requirements](#1-requirements)
2. [Technical Design](#2-technical-design)
3. [Testing](#3-testing)
4. [Delivery Plan](#4-delivery-plan)

---

## 1. Requirements

### Overview & Goals

Build a minimal, human-auditable, native Zig 0.17.1 implementation of the **Decaf448** prime-order elliptic curve group (RFC 9496) exposing both a clean Zig module (`decaf448`) and a trivial static C library (`libdecaf448.a` + `include/decaf448.h`).

The library serves as a pure, hash-agnostic cryptographic math foundation for security-critical and bare-metal embedded environments: small enough to review end-to-end by eye, thoroughly documented, completely free of `libc` and heap allocation, and strictly constant-time on all secret-scalar and private-key operations.

### Scope

#### In Scope

- **Goldilocks Field Arithmetic ($\mathbb{F}_p$)**: Constant-time radix-$2^{28}$ `[16]u32` arithmetic modulo $p = 2^{448} - 2^{224} - 1$.
- **Scalar Arithmetic ($\mathbb{Z}_\ell$)**: Constant-time `[14]u32` arithmetic modulo the Decaf448 prime group order $\ell$, including canonical 56-byte parsing, 112-byte uniform wide reduction (`fromBytesWide`, RFC 9496 §5.4 width), `add`, `sub`, `mul`, `neg`, equality, zero check, and zeroization.
- **Decaf448 Group (RFC 9496)**: Complete Edwards448 point operations (`add`, `sub`, `dbl`, `neg`), table-free constant-time scalar multiplication (`scalarMul`, `scalarMulBase`), canonical 56-byte `encode`/`decode`, constant-time group equality (`eql`), `identity`, `generator`, and `isIdentity`.
- **Keys & Additive Key Tweaking**: Canonical 56-byte private keys ($1 \le x < \ell$), canonical 56-byte public keys ($P = x \cdot G \neq \mathcal{I}$), key validation, private-to-public key derivation, and homomorphic additive key tweaking (`tweakAddSecret` / `tweakAddPublic`).
- **C ABI & Header**: Freestanding C99/C11 header (`include/decaf448.h`) with typed byte-wrapper structs, status-code returns, scalar/group/key/tweak operations, and zeroization helper; static library artifact (`libdecaf448.a`).
- **Build & Embedded Verification**: Zig package module (`decaf448`), unit/vector tests, C ABI verification tests, and freestanding 32-bit MCU cross-compilation check.

#### Out of Scope

- EdDSA / Ed448 (RFC 8032) signing or 57-byte Edwards448 point encoding.
- X448 Diffie-Hellman key exchange, ECIES, or any encryption scheme.
- Higher-level signature schemes, hierarchical key-derivation protocols, or hash-function transcripts (implemented in separate libraries built on top of `decaf448`).
- Elligator / hash-to-group (`fromUniform` / RFC 9496 §5.3.4) or multi-scalar multiplication / batching.
- Multiplicative key tweaking (`tweak_mul`) or human-readable key serialization formats.
- Template CLI executable (`src/main.zig`).

### User Stories

- **As a firmware developer**, I want to link `libdecaf448.a` and include `decaf448.h` on a 32-bit bare-metal microcontroller without `libc` or `malloc` so that I can perform Decaf448 scalar/group arithmetic and key operations with bounded stack usage.
- **As a security auditor**, I want the entire core curve implementation organized into short, well-documented, single-purpose Zig files with one unified 32-bit arithmetic path so that I can verify every constant, formula, and side-channel invariant by eye.
- **As a protocol library author**, I want to import the `decaf448` Zig module (or link `libdecaf448.a`) to get encapsulated RFC 9496 `Scalar`, `Element`, key derivation, and homomorphic additive key tweaking without reimplementing curve arithmetic or risking cofactor/representation bugs.
- **As a C/FFI consumer**, I want typed C structs (`decaf448_scalar_t`, `decaf448_wide_scalar_t`, `decaf448_element_t`, `decaf448_seckey_t`, `decaf448_pubkey_t`, `decaf448_tweak_t`) so the C compiler prevents accidentally swapping scalars, group elements, tweaks, public keys, and secret keys.

### Functional Requirements

1. **RFC 9496 Compliance**:
   - Encoding, decoding, equality, and canonical generator (`6666...3333...`) MUST match RFC 9496 Section 5 and pass all Appendix B.1 (generator multiples) and Appendix B.2 (invalid encodings) test vectors.
   - Non-canonical field encodings ($\ge p$), negative decoded values (`LSB == 1`), and non-square values MUST be rejected.
2. **Scalar & Group Primitives**:
   - `Scalar` supports canonical 56-byte little-endian parsing ($< \ell$), 112-byte uniform wide reduction mod $\ell$ (statistical bias $< 2^{-448}$), `add`, `sub`, `mul`, `neg`, constant-time equality, zero check, bit extraction, and `zeroize`.
   - `Element` exposes complete group operations (`add`, `sub`, `dbl`, `neg`, `scalarMul`, `scalarMulBase`, `eql`, `isIdentity`, `ctSelect`) while keeping internal Edwards448 coordinates private per RFC 9496 §6.
3. **Keys & Additive Key Tweaking**:
   - Private keys are 56-byte canonical little-endian scalars in $[1, \ell - 1]$; zero and $\ge \ell$ MUST be rejected.
   - Public keys are 56-byte canonical Decaf448 encodings of $P = x \cdot G$; the identity element (all-zero encoding) MUST be rejected as a valid public key.
   - `tweakAddSecret` computes $(x + t) \bmod \ell$ (rejecting non-canonical inputs or a zero result); `tweakAddPublic` computes $P + t \cdot G$ (rejecting non-canonical/identity inputs or an identity result), maintaining $(x + t) \cdot G = P + t \cdot G$.
4. **C API Ergonomics & Safety**:
   - Every C function validates non-null pointers, returns `0` (`DECAF448_OK`) on success or a negative `decaf448_status_t` error code on failure, and supports in-place output/input pointer aliasing (`out == in`).
   - Exposes `decaf448_zeroize(void *ptr, size_t len)` for C callers to wipe secret buffers.
   - C symbol exports live exclusively in `src/c_api.zig` (not `src/root.zig`) so downstream Zig packages importing the `decaf448` module can build their own static C archives without duplicate symbol collisions against `libdecaf448.a`.

### Non-Functional Requirements

- **Auditability & Documentation**: Target ~650–850 lines of clean, dependency-free production Zig (excluding tests) split across small single-responsibility files, with doc comments citing RFC 9496 sections, mathematical formulas, and limb-bound invariants.
- **Freestanding / Embedded Compatibility**: Zero dependency on `libc`, OS syscalls, OS RNG, or `std.mem.Allocator`. Fixed, small stack footprint (target $< 4\text{ KiB}$ peak stack per call). Header depends only on freestanding `<stddef.h>` and `<stdint.h>`.
- **Constant-Time & Side-Channel Hardening**:
  - All operations touching secret scalars, private keys, or tweaks MUST execute with zero secret-dependent branches, zero secret-dependent memory lookups/tables, zero division/modulo instructions, and zero `u128` software-emulation calls on 32-bit MCUs.
  - All stack temporaries holding secret scalars or intermediates MUST be wiped via `std.crypto.secureZero` before returning (on both success and error paths).
- **Toolchain**: Targets Zig `0.17.1` (matching `build.zig.zon`).

---

## 2. Technical Design

### Current Implementation

The repository (`decaf448.zig`) is a freshly initialized Zig `0.17.1` package containing only default `zig init` boilerplate:

- `build.zig` — defines a `decaf448_zig` module (`src/root.zig`) and an executable (`src/main.zig`).
- `build.zig.zon` — package `.decaf448_zig`, `.minimum_zig_version = "0.17.1"`, zero external dependencies.
- `src/root.zig` & `src/main.zig` — template stub functions and demo tests.

Zig `0.17.1`'s standard library (`std.crypto`) includes freestanding `std.crypto.timing_safe` and `std.crypto.secureZero`, but contains **no** Curve448, Edwards448, or Decaf448 code.

### Key Decisions

1. **Pure Hash-Agnostic Core**: Limit `decaf448.zig` strictly to RFC 9496 field/scalar/group arithmetic, key validation/derivation, and additive key tweaking, with zero protocol or hash-function coupling. *Rationale*: Maximizes auditability, avoids opinionated hash dependencies, and lets higher-level protocol libraries compose cleanly on top of `decaf448`.
2. **Unified 32-Bit Limbs (`[16]u32` for $\mathbb{F}_p$, `[14]u32` for $\mathbb{Z}_\ell$)**: Use radix-$2^{28}$ 16-limb `u32` arithmetic for Goldilocks field elements and radix-$2^{32}$ 14-limb `u32` arithmetic for scalars, restricting all wide products to `u32 * u32 -> u64`. *Rationale*: One single auditable code path for 32-bit and 64-bit targets; completely avoids `__multi3` (`u128`) compiler-rt helpers on 32-bit MCUs (Cortex-M, RV32) which may be slow or non-constant-time.
3. **Solinas Reduction for Scalars ($2^{446} \equiv c \pmod \ell$)**: Implement `Scalar.mul` and 112-byte `Scalar.fromBytesWide` via the same 28-limb Solinas folding helper using $c = 2^{446} - \ell < 2^{223}$. *Rationale*: Eliminates Montgomery/Barrett domain conversions and precomputed reciprocals; reduces 896 bits to $< 2\ell$ in 3 deterministic rounds + 2 constant-time subtractions.
4. **Table-Free Complete Constant-Time Scalar Multiplication**: Use complete unified Edwards448 addition + dedicated complete doubling with a fixed 446-iteration double-and-always-add loop and volatile-barriered `ctSelect`. *Rationale*: ~15 lines of auditable code, zero secret-indexed memory tables (eliminating cache and SRAM-bank side channels), zero exceptional curve points, and minimal stack usage for embedded MCUs.
5. **Separated Zig Module (`src/root.zig`) and C ABI Entry Point (`src/c_api.zig`)**: Keep all `export fn` symbols isolated in `src/c_api.zig`, while downstream Zig packages import the pure Zig `decaf448` module rooted at `src/root.zig`. *Rationale*: Downstream Zig libraries can build their own static C archives and be linked alongside `libdecaf448.a` with zero duplicate symbol collisions.
6. **Typed C Wrapper Structs (`include/decaf448.h`)**: Wrap fixed byte arrays in named C structs (`decaf448_scalar_t`, `decaf448_wide_scalar_t`, `decaf448_element_t`, `decaf448_seckey_t`, `decaf448_pubkey_t`, `decaf448_tweak_t`) with `comptime` size assertions in `src/c_api.zig`. *Rationale*: Compile-time C type safety with zero heap allocation or ABI padding; canonical 56-byte `decaf448_element_t` keeps the C ABI trivial and preserves RFC 9496 §6 representation encapsulation.

### Proposed Changes

#### 1. Goldilocks Field Arithmetic (`src/field.zig`)

- Prime $p = 2^{448} - 2^{224} - 1 = \phi^2 - \phi - 1$ ($\phi = 2^{224}$).
- `Fe` stores 16 unsigned 28-bit limbs (`limbs[0..8]` = low half $a_0$, `limbs[8..16]` = high half $a_1$). Packing/unpacking aligns cleanly at 2 limbs = 56 bits = 7 bytes (8 pairs = 56 bytes).
- **Karatsuba Goldilocks Multiplication**: Given normalized limbs $< 2^{28}$, compute $P_0 = a_0 b_0$, $P_1 = a_1 b_1$, $P_2 = (a_0+a_1)(b_0+b_1)$ in `u64` (each split into low 8 limbs $L_k$ and high 7 limbs $H_k$). Applying $\phi^2 = \phi + 1$ twice yields:
  - Low half ($0..7$): $L_0 + L_1 + (H_2 - H_0)$
  - High half ($8..15$): $H_1 + (L_2 - L_0) + H_2$
  Because $s_a[i] \ge a_0[i]$ and $s_b[j] \ge b_0[j]$ term-by-term, both differences are strictly non-negative, all accumulators stay $< 2^{61} < 2^{64}$ (zero overflow, zero signed math), followed by two carry-fold passes (carrying limb 15 into limbs 0 and 8).
- **Canonical Reduction & Equality**: Subtract $p$ (whose radix-$2^{28}$ limbs are all `0x0FFFFFFF` except `limbs[8] = 0x0FFFFFFE`) in constant time and select via `ctMask(borrow == 0)`.
- **Volatile Constant-Time Mask (`ctMask`)**: Converts `cond: u1` to `0` or `0xFFFF_FFFF` through a `*const volatile u32` barrier so LLVM cannot lower bitwise selection into conditional branches.
- **Exponentiation `powP34`**: Addition chain for $(p - 3)/4 = 2^{446} - 2^{222} - 1 = (2^{223}-1) \cdot 2^{223} + (2^{222}-1)$ (223 ones, one zero, 222 ones) used by `sqrtRatioM1`.

#### 2. Scalar Arithmetic mod $\ell$ (`src/scalar.zig`)

- Group order $\ell = 2^{446} - c$ where $c = 13818066809895115352007386748515426880336692474882178609894547503885 < 2^{223}$ (7 `u32` limbs).
- `Scalar` stores `[14]u32` (little-endian radix $2^{32}$, always reduced to $[0, \ell - 1]$).
- `reduce28Limbs` folds an 896-bit (28-limb) integer by repeatedly splitting at bit 446 ($x = x_{\text{lo}} + 2^{446} x_{\text{hi}} \equiv x_{\text{lo}} + c \cdot x_{\text{hi}}$) 3 times ($896 \to 674 \to 452 \to < 2\ell$), followed by 2 constant-time conditional subtractions of $\ell$. Both `mul` (14×14 schoolbook `u32 * u32 -> u64`) and `fromBytesWide` (112 bytes) delegate directly to `reduce28Limbs`.
- `add`, `sub`, and `neg` operate branchlessly with constant-time conditional subtraction/addition of $\ell$.
- `fromBytesCanonical` enforces strict $< \ell$ via constant-time borrow check; `isZero` OR-reduces all 14 limbs without branching; `zeroize` wipes limbs with `std.crypto.secureZero`.

#### 3. Edwards448 Curve & Decaf448 Group (`src/decaf448.zig`)

- Private `Point = struct { x: Fe, y: Fe, z: Fe, t: Fe }` on `edwards448` ($x^2 + y^2 = 1 + d x^2 y^2$, $a = 1$, $d = -39081$, non-square in $\mathbb{F}_p$). Exposed only through opaque `Element` per RFC 9496 §6.
- Complete unified `add` (8 `Fe.mul` + 1 small-constant multiply by `39081`), `sub` (`add(neg)`), `neg`, and dedicated complete `dbl` (`4M + 3S`, no multiplication by `d`). All are valid without exception for identity, doubling, and inverses.
- `scalarMul` and `scalarMulBase` run a fixed 446-iteration MSB-to-LSB double-and-always-add loop (`dbl`, `add`, `Point.ctSelect`), guaranteeing uniform timing and memory access traces.
- Exact RFC 9496 Section 5 formulas:
  - `sqrtRatioM1(u, v)` (§5.2): `r = u * (u*v)^((p-3)/4)`, check `v * r^2 == u`, return `(was_square, ctAbs(r))`.
  - `decode(bytes)` (§5.3.1): reject non-canonical ($\ge p$) and negative (`LSB == 1`), compute `ss, u1, u2, invsqrt, u3, x, y, t`, reject if `!was_square`.
  - `encode(elem)` (§5.3.2): compute `u1, invsqrt, ratio, u2, s = ctAbs(...)`, serialize 56 little-endian bytes.
  - `eql(a, b)` (§5.3.3): constant-time `CT_EQ(a.x * b.y, a.y * b.x)`.
  - Canonical generator `Element.generator`: `2 * B` constructed at `comptime` (decoded from the RFC 9496 §5 generator hex `6666...3333...`).

#### 4. Keys & Additive Key Tweaking (`src/keys.zig`)

- `validateSecretKey(sk)`: checks canonical scalar parsing ($< \ell$) and non-zero ($1 \le x < \ell$), wiping the temporary `Scalar`.
- `validatePublicKey(pk)`: checks canonical Decaf448 decoding and rejects the identity element.
- `derivePublicKey(sk)`: parses canonical non-zero $x$, returns `Element.scalarMulBase(x).encode()`, wiping $x$ via `defer x.zeroize()`.
- `tweakAddSecret(sk, tweak)`: parses canonical non-zero $x$ and canonical $t < \ell$, computes $x' = (x + t) \bmod \ell$, rejects $x' = 0$ (`InvalidSecretKey`), returns $x'.\text{toBytes}()$, wiping $x$, $t$, and $x'$.
- `tweakAddPublic(pk, tweak)`: decodes canonical non-identity $P$ and canonical $t < \ell$, computes $P' = P + t \cdot G$, rejects $P' = \mathcal{I}$ (`InvalidPublicKey`), returns $P'.\text{encode}()$, wiping $t$.

#### 5. Public Zig Root, C ABI, Build Artifacts & Freestanding Setup (`src/root.zig`, `src/c_api.zig`, `include/decaf448.h`, `build.zig`, `build.zig.zon`)

- `src/root.zig` re-exports `Scalar`, `Element`, `Error`, key types (`SecretKey`, `PublicKey`, `Tweak`), key/tweak functions, and `zeroize` with zero `export fn` symbols.
- `src/c_api.zig` bridges all C functions with null-pointer checks, `comptime` layout assertions against the C ABI, local stack staging so `out == in` pointer aliasing is always safe, and `defer` zeroization of secret temporaries.
- `build.zig` replaces the template executable with:
  - Exposed Zig module `decaf448` (`src/root.zig`).
  - Static C library `libdecaf448.a` via `b.addLibrary(.{ .linkage = .static, .name = "decaf448", .root_module = ... })` rooted at `src/c_api.zig` with `.link_libc = false` and installed header `include/decaf448.h`.
  - `test` step running Zig unit/RFC tests plus C header `@cImport("decaf448.h")` ABI verification tests.
  - `check-embedded` step cross-compiling `libdecaf448.a` for `thumb-freestanding-none` (ARM Cortex-M4) with `.link_libc = false`.
- `build.zig.zon` adds `"include"` to `.paths` so downstream Zig packages can access `include/decaf448.h` directly through the package dependency.

### Data Models / Contracts

#### Native Zig Public API (`src/root.zig`)

```zig
pub const Scalar = @import("scalar.zig").Scalar;
pub const Element = @import("decaf448.zig").Element;

pub const Error = error{
    InvalidScalar,
    InvalidElement,
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidTweak,
};

pub const SecretKey = [56]u8;
pub const PublicKey = [56]u8;
pub const Tweak = [56]u8;

pub fn validateSecretKey(sk: SecretKey) Error!void;
pub fn validatePublicKey(pk: PublicKey) Error!void;
pub fn derivePublicKey(sk: SecretKey) Error!PublicKey;

pub fn tweakAddSecret(sk: SecretKey, tweak: Tweak) Error!SecretKey;
pub fn tweakAddPublic(pk: PublicKey, tweak: Tweak) Error!PublicKey;

pub fn zeroize(buf: []u8) void;

// Scalar (src/scalar.zig) — canonical element of Z_l ([0, l - 1])
//   pub const zero: Scalar;
//   pub const one: Scalar;
//   pub fn fromBytesCanonical(bytes: [56]u8) error{InvalidScalar}!Scalar;
//   pub fn fromBytesWide(bytes: [112]u8) Scalar;
//   pub fn toBytes(self: Scalar) [56]u8;
//   pub fn add(self: Scalar, other: Scalar) Scalar;
//   pub fn sub(self: Scalar, other: Scalar) Scalar;
//   pub fn mul(self: Scalar, other: Scalar) Scalar;
//   pub fn neg(self: Scalar) Scalar;
//   pub fn isZero(self: Scalar) bool;
//   pub fn ctEql(self: Scalar, other: Scalar) bool;
//   pub fn bit(self: Scalar, index: u9) u1;
//   pub fn zeroize(self: *Scalar) void;
//
// Element (src/decaf448.zig) — opaque RFC 9496 prime-order group element
//   pub const identity: Element;
//   pub const generator: Element;
//   pub fn decode(bytes: [56]u8) error{InvalidElement}!Element;
//   pub fn encode(self: Element) [56]u8;
//   pub fn add(self: Element, other: Element) Element;
//   pub fn sub(self: Element, other: Element) Element;
//   pub fn dbl(self: Element) Element;
//   pub fn neg(self: Element) Element;
//   pub fn scalarMul(self: Element, scalar: Scalar) Element;
//   pub fn scalarMulBase(scalar: Scalar) Element;
//   pub fn eql(self: Element, other: Element) bool;
//   pub fn isIdentity(self: Element) bool;
//   pub fn ctSelect(a: Element, b: Element, cond: u1) Element;
```

#### C Header Contract (`include/decaf448.h`)

Includes standard header guards (`DECAF448_H`) and `extern "C"` wrappers for C++ compatibility.

```c
#include <stddef.h>
#include <stdint.h>

#define DECAF448_SCALAR_LEN      56u
#define DECAF448_WIDE_SCALAR_LEN 112u
#define DECAF448_ELEMENT_LEN     56u
#define DECAF448_PUBKEY_LEN      56u

typedef enum {
    DECAF448_OK                  =  0,
    DECAF448_ERR_NULL_PTR        = -1,
    DECAF448_ERR_INVALID_SCALAR  = -2,
    DECAF448_ERR_INVALID_ELEMENT = -3,
    DECAF448_ERR_INVALID_KEY     = -4,
    DECAF448_ERR_INVALID_TWEAK   = -5,
    DECAF448_ERR_NOT_EQUAL       = -6
} decaf448_status_t;

typedef struct { uint8_t bytes[56];  } decaf448_scalar_t;
typedef struct { uint8_t bytes[112]; } decaf448_wide_scalar_t;
typedef struct { uint8_t bytes[56];  } decaf448_element_t;
typedef struct { uint8_t bytes[56];  } decaf448_seckey_t;
typedef struct { uint8_t bytes[56];  } decaf448_pubkey_t;
typedef struct { uint8_t bytes[56];  } decaf448_tweak_t;

/* Scalar arithmetic mod l */
int decaf448_scalar_validate(const decaf448_scalar_t *s);
int decaf448_scalar_reduce_wide(
    decaf448_scalar_t *out,
    const decaf448_wide_scalar_t *wide
);
int decaf448_scalar_add(
    decaf448_scalar_t *out,
    const decaf448_scalar_t *a,
    const decaf448_scalar_t *b
);
int decaf448_scalar_sub(
    decaf448_scalar_t *out,
    const decaf448_scalar_t *a,
    const decaf448_scalar_t *b
);
int decaf448_scalar_mul(
    decaf448_scalar_t *out,
    const decaf448_scalar_t *a,
    const decaf448_scalar_t *b
);
int decaf448_scalar_neg(
    decaf448_scalar_t *out,
    const decaf448_scalar_t *a
);

/* Decaf448 prime-order group operations (canonical 56-byte encodings) */
int decaf448_element_identity(decaf448_element_t *out);
int decaf448_element_generator(decaf448_element_t *out);
int decaf448_element_validate(const decaf448_element_t *elem);
int decaf448_element_equal(
    const decaf448_element_t *a,
    const decaf448_element_t *b
);
int decaf448_element_add(
    decaf448_element_t *out,
    const decaf448_element_t *a,
    const decaf448_element_t *b
);
int decaf448_element_sub(
    decaf448_element_t *out,
    const decaf448_element_t *a,
    const decaf448_element_t *b
);
int decaf448_element_neg(
    decaf448_element_t *out,
    const decaf448_element_t *a
);
int decaf448_element_scalarmul(
    decaf448_element_t *out,
    const decaf448_element_t *point,
    const decaf448_scalar_t *scalar
);
int decaf448_element_scalarmul_base(
    decaf448_element_t *out,
    const decaf448_scalar_t *scalar
);

/* Private / public keys & additive tweaking */
int decaf448_seckey_validate(const decaf448_seckey_t *sk);
int decaf448_pubkey_validate(const decaf448_pubkey_t *pk);
int decaf448_pubkey_from_seckey(
    decaf448_pubkey_t *out_pk,
    const decaf448_seckey_t *sk
);
int decaf448_seckey_tweak_add(
    decaf448_seckey_t *out_sk,
    const decaf448_seckey_t *sk,
    const decaf448_tweak_t *tweak
);
int decaf448_pubkey_tweak_add(
    decaf448_pubkey_t *out_pk,
    const decaf448_pubkey_t *pk,
    const decaf448_tweak_t *tweak
);

/* Constant-time memory wiping */
void decaf448_zeroize(void *ptr, size_t len);
```

### File Structure

- `build.zig` — **modified**: configure Zig module `decaf448`, static C library (`libdecaf448.a`), header install, test suite, and freestanding embedded check.
- `build.zig.zon` — **modified**: add `"include"` to `.paths`.
- `src/main.zig` — **removed**: drop unused `zig init` CLI template.
- `src/field.zig` — **added**: radix-$2^{28}$ `[16]u32` Goldilocks field $\mathbb{F}_p$ arithmetic and volatile `ctMask`.
- `src/scalar.zig` — **added**: `[14]u32` scalar field $\mathbb{Z}_\ell$ arithmetic and 28-limb Solinas reduction.
- `src/decaf448.zig` — **added**: complete Edwards448 curve ops, table-free CT scalar mul, and RFC 9496 Decaf448 `Element` codec.
- `src/keys.zig` — **added**: key validation, public key derivation, and homomorphic additive key tweaking (`tweakAddSecret`, `tweakAddPublic`).
- `src/root.zig` — **modified**: public Zig API re-exports (no C exports) and end-to-end tests.
- `src/c_api.zig` — **added**: `callconv(.c)` exported symbols, struct layout assertions, and null/aliasing guards.
- `include/decaf448.h` — **added**: standalone freestanding C99/C11 header.

### Architecture Diagram

All cryptographic math flows strictly upward from 32-bit limbs (`field.zig`, `scalar.zig`) into the encapsulated RFC 9496 group (`decaf448.zig`) and key/tweak helpers (`keys.zig`), re-exported as a pure Zig module by `root.zig` and wrapped in a separate zero-allocation C ABI entry point (`c_api.zig`, `include/decaf448.h`).

```mermaid
graph LR
  F[field.zig] --> G[decaf448.zig]
  S[scalar.zig] --> G
  S --> K[keys.zig]
  G --> K
  S --> R[root.zig]
  G --> R
  K --> R
  R --> C[c_api.zig]
  C --> I[decaf448.h]
```

### Risks

- **Compiler-Introduced Secret Branches**: Optimizing compilers (LLVM) can transform bitwise masks into conditional branches when optimizing `u1` conditions. *Mitigation*: Route all constant-time mask generation through a volatile barrier in `ctMask`, annotate secret tests with `std.crypto.timing_safe.classify`/`declassify`, and inspect generated assembly on release builds (`-Doptimize=ReleaseSafe` / `ReleaseFast`).
- **Limb Overflow in `Fe` Arithmetic**: Unreduced `add`/`sub` outputs fed into Karatsuba `mul` could push `u64` accumulators past $2^{64}$. *Mitigation*: Enforce a documented normalization invariant (limbs $< 2^{28}$ after `add`/`sub`/`mul`), keeping peak Karatsuba sums below $2^{61}$, and add comptime/debug assertions checking limb bounds in tests.
- **Secret Data Remanence on Stack**: Intermediate `Scalar` values in key derivation, tweaking, and C ABI wrappers could linger in stack frames after returning. *Mitigation*: Enforce `defer scalar.zeroize()` and `defer std.crypto.secureZero(...)` on every secret temporary across `keys.zig` and `c_api.zig` (on both success and error paths).
- **C ABI Struct Layout / Aliasing Bugs**: Caller passing `out == in` (e.g. `out_sk == sk` or `out == a`) or mismatched header definitions could corrupt outputs. *Mitigation*: Stage outputs in local stack variables before writing to `out_*`, and enforce `comptime` `@sizeOf`/`@offsetOf` assertions in `src/c_api.zig` plus `@cImport("decaf448.h")` verification tests.

---

## 3. Testing

### Validation Approach

All verification runs automatically via Zig's build runner without external dependencies:

1. `zig build test` — executes unit tests across `field.zig`, `scalar.zig`, `decaf448.zig`, `keys.zig`, `root.zig`, and `c_api.zig` (including `@cImport("decaf448.h")` ABI round-trip tests) in both `Debug` and `ReleaseSafe`/`ReleaseFast` optimization modes.
2. `zig build` — produces `zig-out/lib/libdecaf448.a` and `zig-out/include/decaf448.h`.
3. `zig build check-embedded` — cross-compiles `libdecaf448.a` for `thumb-freestanding-none` (Cortex-M4, `.link_libc = false`) and verifies zero undefined libc/OS/allocator symbols (e.g., checking symbol table with `zig objcopy`/`nm` if available).

### Key Scenarios

- **RFC 9496 Official Test Vectors**:
  - Appendix B.1: Verify encodings of $0 \cdot G, 1 \cdot G, \dots, 15 \cdot G$ match RFC 9496 hex strings byte-for-byte.
  - Appendix B.2: Verify every official invalid 56-byte encoding is rejected by `Element.decode` and `validatePublicKey`.
- **Field & Scalar Algebraic Laws**:
  - Commutativity, associativity, distributivity, additive/multiplicative inverses, `(a + p) mod p == a`, `(a * b) mod l` matching 112-byte `fromBytesWide` reduction, `neg(a) + a == 0`, and `sqrtRatioM1` square vs. non-square outputs.
- **Group Laws & Encapsulation**:
  - `decode(encode(P)) == P` via `Element.eql`, `(a + b) * G == a * G + b * G`, `l * G == identity`, complete `add(P, P) == dbl(P)`, `sub(P, P) == identity`, and `add(P, -P) == identity`.
- **Keys & Additive Tweaking Homomorphism**:
  - Valid key derivation round-trips and cross-check between Zig API and C API.
  - For multiple keys and tweaks: `derivePublicKey(tweakAddSecret(sk, t)) == tweakAddPublic(derivePublicKey(sk), t)`.
- **C API & Header Parity**:
  - Import `include/decaf448.h` via `@cImport` in a Zig test to confirm every C struct size (`56`, `112`), field offset, enum value, and all 21 exported C functions compile and pass scalar, group, key, tweaking, and zeroization workflows.

### Edge Cases

- **Non-canonical & Boundary Inputs**:
  - Field encodings $p, p+1, 2^{448}-1$, and odd (negative) field elements rejected on decode.
  - Scalar encodings $\ell, \ell+1, 2^{448}-1$ rejected by `Scalar.fromBytesCanonical` and `Tweak`; $0$, $\ell$, $\ell+1$, and $2^{448}-1$ rejected for `SecretKey`.
  - Identity element (`[56]u8{0...}`) accepted by `Element.decode` and `decaf448_element_validate`, but rejected by `validatePublicKey` and `tweakAddPublic`.
- **Tweak Cancellation**:
  - `tweakAddSecret(sk, l - sk)` returns `InvalidSecretKey` instead of producing a zero secret key.
  - `tweakAddPublic(pk, l - sk)` returns `InvalidPublicKey` instead of returning the identity element.
- **C Pointer Safety & Zeroization**:
  - `NULL` passed for any pointer returns `DECAF448_ERR_NULL_PTR`.
  - In-place pointer aliasing (`out == a`, `out == b`, `out_sk == sk`, `out_pk == pk`) across scalar, element, and tweak functions matches non-aliased results byte-for-byte.
  - `decaf448_zeroize` zeroes every byte of a secret buffer (and handles `NULL` / `len == 0` safely).
- **Constant-Time Taint Checks**:
  - Wrap secret inputs in `std.crypto.timing_safe.classify` / `declassify` inside dedicated tests for `Scalar` operations, `Element.scalarMul`, `Element.scalarMulBase`, `derivePublicKey`, and `tweakAddSecret` so Valgrind/ctgrind verification is built into the test suite.

### Test Changes

- **Remove**: Template tests in `src/main.zig` and `add` stub test in `src/root.zig`.
- **Add**: Inline `test` blocks in `src/field.zig`, `src/scalar.zig`, `src/decaf448.zig`, `src/keys.zig`, `src/root.zig`, and `src/c_api.zig` (wired through `zig build test` in `build.zig`).

---

## 4. Delivery Plan

### Milestone 1: Implement Goldilocks field and scalar arithmetic

Constant-time 32-bit-limb Goldilocks field arithmetic ($\mathbb{F}_p$) and group-order scalar arithmetic ($\mathbb{Z}_\ell$) are implemented and verified by unit tests.

- [ ] Create `src/field.zig` implementing `Fe` with unified radix-$2^{28}$ `[16]u32` limbs (`u32 * u32 -> u64` only, zero `u128`), Karatsuba/Solinas multiplication ($\phi^2 = \phi + 1$), squaring, constant-time add/sub/neg, canonical `reduce`, `fromBytesCanonical`, `toBytes`, `isZero`, `isNegative`, `ctAbs`, `ctSelect` with volatile value barrier, and the $(p-3)/4$ addition chain (`powP34`).
- [ ] Create `src/scalar.zig` implementing `Scalar` with `[14]u32` limbs, branchless `add`, `sub`, `mul`, `neg`, 112-byte (28-limb) Solinas reduction ($2^{446} \equiv c \pmod \ell$), `fromBytesCanonical`, `fromBytesWide`, `toBytes`, `isZero`, `ctEql`, `bit`, and `zeroize`.
- [ ] Add unit tests in both modules covering field identities, boundary values ($0, 1, p-1, p, 2^{448}-1$), $(p-3)/4$ square-root checks, scalar wrap-around ($\ell-1, \ell, 2^{448}-1$), and `fromBytesWide` consistency with `mul`.

### Milestone 2: Implement Edwards448 curve, RFC 9496 Decaf448 group, and key/tweak primitives

RFC 9496 Decaf448 prime-order group operations, table-free constant-time scalar multiplication, key derivation, and homomorphic additive tweaking pass official RFC 9496 Appendix B test vectors and algebraic tests.

- [ ] Create `src/decaf448.zig` with private `Point` (extended coordinates `(X, Y, Z, T)` on `edwards448`, $a = 1, d = -39081$) and opaque public `Element` wrapper per RFC 9496 §6.
- [ ] Implement complete unified Edwards448 `add`, `sub`, dedicated complete `dbl`, `neg`, and constant-time `ctSelect` over all four coordinates.
- [ ] Implement table-free constant-time `scalarMul` (fixed 446-iteration double-and-always-add) and `scalarMulBase` using the RFC 9496 canonical generator (`2*B`, encoding `6666...3333...`).
- [ ] Implement RFC 9496 §5.2 `sqrtRatioM1`, §5.3.1 `decode` (strict canonical check), §5.3.2 `encode`, §5.3.3 `eql` (`CT_EQ(x1*y2, y1*x2)`), and `isIdentity`.
- [ ] Create `src/keys.zig` implementing `validateSecretKey`, `validatePublicKey`, `derivePublicKey`, `tweakAddSecret`, and `tweakAddPublic` with mandatory secret zeroization.
- [ ] Replace template code in `src/root.zig` with clean, documented public Zig re-exports (no C exports) and unit tests verifying RFC 9496 Appendix B.1/B.2 vectors, group laws, tweaking homomorphism, tweak cancellation, and `std.crypto.timing_safe.classify`/`declassify` constant-time annotations.

### Milestone 3: Expose typed C ABI, header, and freestanding embedded build

The static library `libdecaf448.a` and typed C header `include/decaf448.h` build without libc or allocator, pass C ABI integration tests, and cross-compile cleanly for 32-bit freestanding embedded targets.

- [ ] Create `include/decaf448.h` (freestanding C99/C11 + `extern "C"`, `<stddef.h>` and `<stdint.h>` only) declaring typed byte-wrapper structs, `decaf448_status_t`, documentation comments, and all 21 exported C functions (scalar, group element, key, additive-tweak, and zeroize).
- [ ] Create `src/c_api.zig` implementing `export fn ... callconv(.c)` wrappers with `comptime` struct size/layout assertions, null-pointer guards, aliasing-safe stack temporaries (`out == in` support), status-code mapping, secret temporary zeroization, and `decaf448_zeroize`.
- [ ] Update `build.zig` and `build.zig.zon` (removing template `src/main.zig`, adding `"include"` to package `.paths`): expose the pure Zig module `decaf448`, install `libdecaf448.a` (`b.addLibrary` with `.linkage = .static`, `.link_libc = false`, rooted at `src/c_api.zig`) and `include/decaf448.h`, add a `test` step including `@cImport("decaf448.h")` ABI verification tests, and add a `check-embedded` step compiling `libdecaf448.a` for `thumb-freestanding-none` (Cortex-M4) with zero libc.
