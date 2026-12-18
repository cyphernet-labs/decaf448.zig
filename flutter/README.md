# `decaf448` — Flutter & Dart Native FFI Bindings

Idiomatic **Flutter & Dart 3.10+** native FFI package (`package:decaf448/decaf448.dart`) for the RFC 9496 **Decaf448** prime-order elliptic curve group, scalar field arithmetic ($\mathbb{Z}_\ell$), canonical 56-byte keys, `KeyPair`, and homomorphic additive key tweaking—bound directly to the freestanding, constant-time Zig implementation in `libdecaf448` via Dart Build Hooks (`hook/build.dart` + `code_assets` + `@Native(..., isLeaf: true)`).

Supports **Android**, **iOS**, **macOS**, **Linux**, and **Windows** out of the box, and publicly exports `SecretPointer`, `ScratchArena`, `Decaf448Layouts`, `Decaf448Native`, and `Decaf448Ffi` as the shared foundational Flutter/Dart module for downstream Decaf448 protocols (`x448decaf`, `schnorr448`).

## Highlights

- **Modern Flutter `package_ffi` (`code_assets`)**: Zero MethodChannel overhead and zero platform boilerplate—uses leaf `@Native` `dart:ffi` bindings resolved automatically by `hook/build.dart`.
- **RFC 9496 Decaf448 Group & Scalar Field**: `Element` (`+`, `-`, unary `-`, `*`, `double()`, `scalarMulBase()`, `Comparable` unsigned lexicographic ordering) and `Scalar` (`+`, `-`, `*`, unary `-`, `fromWideBytes()` 112-byte uniform reduction, `fromBigInt()`/`toBigInt()`).
- **Canonical Keys, `KeyPair`, & Homomorphic Tweaking**: `SecretKey`, `PublicKey` (`order()`, constant-time `sortPublicKeysInPlace()` & `sort()`), `Tweak`, and `KeyPair` (`Keypair` alias) with cancellation rejection.
- **Off-Heap Secret Memory Hygiene (`SecretPointer`)**:
  - `Scalar`, `SecretKey`, `Tweak`, and `KeyPair` live off-heap in C-allocated memory wiped via `decaf448_zeroize` on deterministic `.dispose()` / `.close()` / `.zeroize()` or Dart GC `Finalizer` cleanup, and redact secrets in `toString()`.
  - Exports `zeroize`, `zeroizePointer`, `withWipedScratch`, `ctEq`, `ctIsZero`, `encodeHex`, and `decodeHex`.
- **Zero-Zig Consumer Distribution**: `./flutter/scripts/package.sh` cross-compiles all **12 Android, iOS, macOS, Linux, and Windows** targets into a self-contained `pub.dev` bundle.

## Quick Start

```dart
import 'dart:typed_data';
import 'package:decaf448/decaf448.dart';

void main() {
  final kp = KeyPair.fromWideBytes(Uint8List.fromList(List.filled(wideScalarLen, 0x42)));
  final tweak = Tweak.fromWideBytes(Uint8List.fromList(List.filled(wideScalarLen, 0x07)));
  try {
    final childKp = kp.tweakAdd(tweak);
    try {
      assert(childKp.publicKey() == kp.publicKey().tweakAdd(tweak));
    } finally {
      childKp.dispose();
    }
  } finally {
    tweak.dispose();
    kp.dispose();
  }
}
```

## Running Tests & Packaging

```sh
# Run dart analyze --fatal-infos + full unit, RFC 9496, and C ABI test suites:
./flutter/scripts/test.sh

# Or via Flutter / Dart CLI directly:
cd flutter && flutter test

# Cross-compile all 12 mobile & desktop targets into a zero-Zig pub.dev bundle:
./flutter/scripts/package.sh --version 0.2.0 --out-dir /tmp/decaf448-flutter
dart pub publish --dry-run -C /tmp/decaf448-flutter
```

## License

Apache-2.0
