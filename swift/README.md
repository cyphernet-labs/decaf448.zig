# `decaf448` — Swift 6 Bindings

Safe, zero-dependency **Swift 6** package for the RFC 9496 **Decaf448** prime-order elliptic curve group, scalar field arithmetic ($\mathbb{Z}_\ell$), canonical 56-byte keys, `KeyPair`, and homomorphic additive key tweaking—backed by the freestanding, constant-time Zig implementation in `libdecaf448`.

Designed as a standalone Swift package (`import Decaf448`) and as the shared foundational Swift module for downstream Decaf448 protocols (`x448decaf`, `schnorr448`).

## Highlights

- **RFC 9496 Decaf448 Group & Scalar Field**: `Element` (`+`, `-`, unary `-`, `*`, `double()`, `scalarMulBase(_:)`, `Comparable` unsigned lexicographic ordering, `Hashable`) and `Scalar` (`+`, `-`, `*`, unary `-`, `fromWideBytes(_:)` 112-byte uniform reduction).
- **Canonical Keys, `KeyPair`, & Homomorphic Tweaking**: `SecretKey`, `PublicKey` (`order(_:_:)`, `sort(_:)`), `Tweak`, and `KeyPair` (`Keypair` alias) with cancellation rejection.
- **Shared Cryptographic Hygiene**:
  - `SecretBox<T>` heap-allocates fixed-size C secret structs and wipes them via `decaf448_zeroize` on `deinit` (reusable by downstream packages).
  - `Scalar`, `SecretKey`, `Tweak`, and `KeyPair` compare in constant time and redact secrets in `String(reflecting:)`.
  - Exports `zeroize`, `constantTimeEqual`, `constantTimeIsZero`, `encodeHex`, and `decodeHex`.
- **Typed Throws & Concurrency**: Every fallible API uses Swift 6 typed `throws(Decaf448Error)` and all public types conform to `Sendable`.
- **Zero-Zig Consumer Distribution**: `./swift/scripts/package.sh` cross-compiles 9 Apple & Linux targets into a precompiled `staticLibrary` `.artifactbundle`.

## Quick Start

```swift
import Decaf448

let seed = [UInt8](repeating: 0x42, count: wideScalarLength)
let kp = try KeyPair.fromWideBytes(seed)

let tweak = try Tweak.fromWideBytes([UInt8](repeating: 0x07, count: wideScalarLength))
let childKp = try kp.tweakAdd(tweak)
assert(childKp.publicKey == (try kp.publicKey.tweakAdd(tweak)))
```

## Running Tests

```sh
cd swift
swift test
```

## Staging & Publishing

```sh
# Cross-compile all 9 Apple/Linux targets and verify the staged package:
./swift/scripts/package.sh --version 0.2.0
```

See [`../docs/publishing.md`](../docs/publishing.md) for Swift Package Registry (SE-0292) and Swift Package Index release instructions.

## License

Apache-2.0
