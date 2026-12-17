# Decaf448 in Gig (`decaf448` & `libdecaf448`)

*__NB: The library has not undergone a full audit yet; use it at your own risks.
It is strictly advised against using the library in any production system.__*

A memory-safe, constant-time **[Gig](https://gig-lang.org)** ([`UBIDECO/gig`](https://github.com/UBIDECO/gig)) implementation of the **Decaf448** prime-order elliptic curve group ([RFC 9496](https://www.rfc-editor.org/rfc/rfc9496)), providing:

1. **Pure-Gig module (`gig/src/root.gig`)** — compile-time memory safety via affine `unique` secret handles (`SecretKey`, `Tweak`, `SecretScalar`), automatic scope-exit volatile wiping (`deinit`), deep `freeze` sharing, lexical `region` arenas, and **structured concurrency + stackful coroutines** (`scope`, `spawn`, `join`, `std.Io`) with zero `async` function coloring.
2. **Freestanding C static library (`gig/src/c_api.gig` + `gig/include/decaf448.h`)** — drop-in ABI-identical 21-symbol C99/C11/C++ archive (`libdecaf448.a`) isolating raw C pointers behind Gig's explicit `unsafe` boundary.

---

## Why Gig? Memory Safety + Stackful Coroutines Instead of `async`

### 1. Compile-Time Memory & Secret Safety

- **Zero `var`, zero `&mut`:** Every binding in `gig/src/*.gig` is immutable (`const` only). Loops lower to guaranteed $O(1)$-stack tail calls (`tail return`).
- **Affine `unique` secrets with automatic volatile `deinit`:** `SecretKey`, `Tweak`, and `SecretScalar` are returned as `unique` handles.
  - Implicit copying or use-after-move (e.g. using a `SecretKey` after `sk.zeroize()` or `move sk`) is a **compile-time error**.
  - Leaving any lexical scope—on normal fallthrough, `break`, early `return`, or `try` error propagation—automatically invokes `deinit`, wiping all 56 secret bytes through volatile stores.
  - Formatting via `{f}` requires `.redacted()` (`SecretKey([REDACTED])`), preventing accidental secret leakage into logs.
- **Deep `freeze` for lock-free concurrent sharing:** `const shared_sk: frozen SecretKey = freeze(move sk);` consumes exclusive ownership and seals the key into a deeply immutable `frozen` value that can be shared across concurrent fibers or OS threads with zero locks and zero copies.
- **Lexical `region` lifetimes:** Dynamic batch helpers such as `tweakAddPublicBatchRegion` allocate into a caller's `region name { ... }` (`std.lang.Region`) and return `region(r) []PublicKey`. Returning or storing that slice outside `region name` is rejected at compile time.
- **Minimal, auditable `unsafe` boundary:** Field, scalar, curve, key, and concurrency modules contain **zero `unsafe` blocks** in their arithmetic—the only `unsafe` blocks in the pure-Gig library are the volatile constant-time barriers (`field.ctMask`, `field.ctBarrierU32`), the 8x-unrolled volatile byte wiper (`field.wipeRawBytes` called by `deinit`), and the raw-pointer C FFI exports in `c_api.gig`.

### 2. Structured Concurrency & Stackful Coroutines (Zero `async` Coloring)

Instead of `async`/`await` state machines and colored function signatures, `decaf448` integrates directly with Gig's stackful `std.Io` capability and `scope` / `spawn` / `join`:

- **Cooperative stackful suspension (`*Io` methods):** `Element.scalarMulIo`, `Element.scalarMulBaseIo`, `SecretKey.publicKeyIo`, `PublicKey.tweakAddIo`, `derivePublicKeyIo`, and `tweakAddPublicIo` are ordinary functions taking `io: std.Io`. They yield and check cancellation at **6 fixed, secret-independent public window checkpoints** (`(win_idx & 15) == 15` in `scalarMulIo` and `(w < 13) and ((w & 1) == 1)` in `scalarMulBaseIo`), keeping fiber schedulers responsive without introducing secret-dependent branches.
- **Runtime-agnostic `scope(io)`:** The exact same caller and library code runs:
  - **Cooperatively on stackful coroutines** when passed `std.Io.FiberBackend` (`Evented`), switching guarded 64 KiB fiber stacks in user space.
  - **In parallel across OS threads** when passed `std.Io.Threaded`, with zero code changes.
- **Structured cancellation & borrow safety:** Every task spawned in `scope(io)` is guaranteed to finish before any stack slice (`[]Element`, `[]Scalar`, `[][56]u8`) it borrows is reclaimed. If any task in a batch fails validation (`error.InvalidPublicKey`, `error.InvalidSecretKey`, `error.InvalidElement`) or `io.requestCancel()` fires, `scope(io)` cancels sibling tasks at their next `io.yield()` checkpoint and waits in an uncancelable drain before unwinding.

---

## Module Layout

```text
gig/
├── README.md                        # Package documentation, safety & concurrency guide
├── include/
│   └── decaf448.h                   # Freestanding C99/C11/C++ header (21 symbols)
├── examples/
│   └── concurrent_wallet.gig        # End-to-end affine keys + scope/spawn/join example
└── src/
    ├── field.gig                    # Goldilocks field F_p ([16]u32, Karatsuba, ctMask, powP34)
    ├── scalar.gig                   # Scalar field Z_l ([14]u32, 3-round Solinas, SecretScalar)
    ├── decaf448.gig                 # Complete Edwards448, RFC 9496 Element, scalarMulIo
    ├── keys.gig                     # Affine unique SecretKey & Tweak, PublicKey, tweaking
    ├── concurrent.gig               # Structured concurrency (scope/spawn/join) batch & MSM ops
    ├── root.gig                     # Pure-Gig module entry point (zero C exports)
    └── c_api.gig                    # 21 callconv(.c) exports behind explicit `unsafe`
```

---

## Usage

### Pure-Gig Example (Affine Keys + Stackful Coroutines)

```gig
const std = @import("std");
const decaf448 = @import("decaf448");

pub fn verifyBatchSession(io: std.Io, seed: [112]u8) !void {
    // Affine `unique SecretKey`: automatically wiped via volatile stores on scope exit.
    const raw_sk = try decaf448.SecretKey.fromBytesWide(seed);
    const pk = raw_sk.publicKey();

    // Freeze into `frozen SecretKey` to share read-only across concurrent fibers/threads.
    const shared_sk = freeze(move raw_sk);

    // Spawn concurrent stackful coroutines (or OS threads on `Io.Threaded`) in `scope(io)`:
    const c1, const c2 = blk: {
        scope(io) {
            const t1 = spawn deriveChild(io, shared_sk, pk, 1);
            const t2 = spawn deriveChild(io, shared_sk, pk, 2);
            break :blk .{ try join t1, try join t2 };
        }
    };

    // Multi-scalar multiplication across bounded 4-task `scope(io)` waves (zero heap alloc):
    const pts = [2]decaf448.Element{ c1.toElement(), c2.toElement() };
    const scs = [2]decaf448.Scalar{
        decaf448.Scalar.fromU64(3),
        decaf448.Scalar.fromU64(5),
    };
    const combined = try decaf448.multiScalarMul(io, &pts, &scs);
    std.debug.assert(!combined.isIdentity());
}

fn deriveChild(
    io: std.Io,
    master_sk: frozen decaf448.SecretKey,
    master_pk: decaf448.PublicKey,
    idx: u64,
) !decaf448.PublicKey {
    const tweak = decaf448.Tweak.fromScalar(decaf448.Scalar.fromU64(idx));
    const child_sk = try (&master_sk).tweakAdd(&tweak);
    const child_pk = try master_pk.tweakAddIo(&tweak, io);
    std.debug.assert((try child_sk.publicKeyIo(io)).ctEql(child_pk));
    return child_pk;
}
```

---

## Building & Testing with `gig`

Requires the **[Gig compiler](https://github.com/UBIDECO/gig)** (`gig`).

```sh
# 1. Check canonical Gig formatting across all sources and examples
gig fmt --check gig/src gig/examples

# 2. Run the full Gig unit, RFC 9496 vector, memory-safety, and concurrency test suite
#    (Linux x86_64 executes both cooperative `FiberBackend` fibers and `Io.Threaded` OS threads)
gig test -target x86_64-linux gig/src/root.gig
gig test -target x86_64-linux gig/src/c_api.gig

# 3. Build the concurrent wallet example importing `decaf448` as a Gig module
gig build-exe -target x86_64-linux \
    --dep decaf448 \
    -Mroot=gig/examples/concurrent_wallet.gig \
    -Mdecaf448=gig/src/root.gig

# 4. Build the freestanding C static archive (`libdecaf448.a`)
gig build-lib -target x86_64-linux -OReleaseFast \
    -femit-bin=gig/gig-out/libdecaf448.a gig/src/c_api.gig

# 5. Portable C11 backend emission (`-ofmt=c`) for non-Linux hosts (e.g. macOS):
gig build-lib -ofmt=c -OReleaseFast \
    -femit-bin=gig/gig-out/decaf448.c gig/src/c_api.gig

# 6. Benchmark alongside Zig, C `libdecaf`, and Rust crates (see ../bench/README.md):
GIG_BIN=/path/to/gig GIG_LIB_DIR=/path/to/gig/lib ./bench/run_compare.sh --with-libdecaf
```
