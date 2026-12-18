# `decaf448` — Go Bindings

Idiomatic, zero-dependency **Go 1.24+** module (`github.com/cyphernet-labs/decaf448.zig/go`, `package decaf448`) for the RFC 9496 **Decaf448** prime-order elliptic curve group, scalar field arithmetic ($\mathbb{Z}_\ell$), canonical 56-byte keys, `KeyPair`, and homomorphic additive key tweaking—backed by the freestanding, constant-time Zig implementation in `libdecaf448`.

Designed as a standalone Go library and as the shared foundational Go module for downstream Decaf448 protocols (`x448decaf`, `schnorr448`), publicly exporting `SecretBuffer`, `StructLayout` descriptors, `DetectPlatform`, `LoadNativeLibrary`, and all 21 `Ffi*` C ABI wrappers.

## Highlights

- **RFC 9496 Decaf448 Group & Scalar Field**: `Element` (`Add`, `Sub`, `Neg`, `Double`, `ScalarMul`, `ScalarMulBase`, `Compare` unsigned lexicographic ordering, `MarshalBinary`/`UnmarshalBinary`) and `Scalar` (`Add`, `Sub`, `Mul`, `MulElement`, `Neg`, `ScalarFromWideBytes` 112-byte uniform reduction, `ScalarFromBigInt`/`BigInt`).
- **Canonical Keys, `KeyPair`, & Homomorphic Tweaking**: `SecretKey`, `PublicKey` (`OrderPublicKeys`, constant-time `SortPublicKeysInPlace` & `SortPublicKeys`), `Tweak`, and `KeyPair` (`Keypair` alias) with cancellation rejection.
- **Off-Heap Secret Memory Hygiene (`SecretBuffer`)**:
  - `Scalar`, `SecretKey`, `Tweak`, and `KeyPair` live off-heap in C-allocated buffers outside the Go GC heap, wiped via `decaf448_zeroize` on deterministic `.Close()` / `.Zeroize()` (`io.Closer`) or automatically via Go 1.24+ `runtime.AddCleanup`, and redact secrets in `String()` / `GoString()`.
  - Exports `Zeroize`, `ZeroizePtr`, `ConstantTimeEqual` (`CtEq`), `ConstantTimeIsZero` (`CtIsZero`), `EncodeHex`, and `DecodeHex`.
- **Zero-Zig Static Single-Binary Distribution**: `./go/scripts/package.sh` cross-compiles zero-`libc` static `libdecaf448.a` archives for all **6 64-bit Go platforms** (`darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, `windows_amd64`, `windows_arm64`) so `go build` produces a single self-contained static executable with zero Zig dependency.

## Quick Start

```go
package main

import (
	"bytes"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

func main() {
	kp, err := decaf448.KeyPairFromWideBytes(bytes.Repeat([]byte{0x42}, decaf448.WideScalarLen))
	if err != nil {
		panic(err)
	}
	defer kp.Close()

	tweak, err := decaf448.TweakFromWideBytes(bytes.Repeat([]byte{0x07}, decaf448.WideScalarLen))
	if err != nil {
		panic(err)
	}
	defer tweak.Close()

	childKp, err := kp.TweakAdd(tweak)
	if err != nil {
		panic(err)
	}
	defer childKp.Close()

	tweakedPk, err := kp.PublicKey().TweakAdd(tweak)
	if err != nil || !childKp.PublicKey().Equal(tweakedPk) {
		panic("homomorphism check failed")
	}
}
```

## Running Tests & Packaging

```sh
# Run go vet + full unit, RFC 9496, and C ABI test suites:
./go/scripts/test.sh

# Or directly with go test:
cd go && go test -v ./...

# Stage a zero-Zig 6-platform statically linked Go module:
./go/scripts/package.sh --version 0.2.0
```

## License

Apache-2.0
