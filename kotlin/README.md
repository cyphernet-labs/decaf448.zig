# `decaf448` — Kotlin / JVM 22+ Project Panama Bindings

Idiomatic, zero-dependency **Kotlin / JVM 22+** package (`io.cyphernet:decaf448`) for the RFC 9496 **Decaf448** prime-order elliptic curve group, scalar field arithmetic ($\mathbb{Z}_\ell$), canonical 56-byte keys, `KeyPair`, and homomorphic additive key tweaking—bound directly to the freestanding Zig `libdecaf448` core via the **Java 22+ Foreign Function & Memory (Project Panama) API** (`java.lang.foreign.*`).

Designed as a standalone JVM library (`import io.cyphernet.decaf448.*`) and as the shared foundational Kotlin module for downstream Decaf448 protocols (`x448decaf`, `schnorr448`), publicly exporting `Decaf448Layouts`, `Decaf448Native`, `Decaf448Ffi`, and `SecretSegment`.

## Highlights

- **Zero JNI Boilerplate & Zero External Runtime Dependencies**: Uses pure JDK 22+ `Linker.nativeLinker()`, `MemorySegment`, and `StructLayout` verified at class-load time.
- **Off-Heap Secret Storage (`SecretSegment`)**: `Scalar`, `SecretKey`, `Tweak`, and `KeyPair` live off-heap in isolated `Arena.ofShared()` segments wiped via `decaf448_zeroize` on deterministic `.close()` / `.use { ... }` or GC `Cleaner` fallback, and redact secrets in `toString()`.
- **Zero-Copy Heap Wiping**: `zeroize(ByteArray)` invokes `decaf448_zeroize` with `Linker.Option.critical(true)` directly on JVM heap arrays.
- **All-in-One Cross-Platform Maven JAR**: `./kotlin/scripts/package-maven.sh` cross-compiles all 6 64-bit desktop/server targets (`macos-aarch64`, `macos-x86_64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `windows-aarch64`) into a single Maven Central Portal `.zip` bundle.

## Quick Start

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

> Run your JVM with `--enable-native-access=ALL-UNNAMED` so Project Panama downcalls execute without restricted-method warnings.

## Running Tests & Packaging

```sh
# Standalone JDK 22+ + kotlinc test runner:
./kotlin/scripts/test.sh

# Or via Gradle (JDK 22+):
cd kotlin && gradle test

# Build a complete 6-platform Maven Central Portal bundle:
./kotlin/scripts/package-maven.sh
```

## License

Apache-2.0
