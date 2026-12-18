import 'dart:ffi';
import 'dart:io';

/// Asset identifier bound by `hook/build.dart` for `@Native` declarations.
const String decaf448AssetId = 'package:decaf448/src/ffi.dart';

/// Canonical encoded Decaf448 scalar length in bytes (`56`).
const int scalarLen = 56;

/// Wide scalar input length in bytes (`112`, RFC 9496 Section 5.4).
const int wideScalarLen = 112;

/// Canonical encoded RFC 9496 Decaf448 group element length in bytes (`56`).
const int elementLen = 56;

/// Canonical encoded Decaf448 secret key length in bytes (`56`).
const int secretKeyLen = 56;

/// Canonical encoded Decaf448 public key length in bytes (`56`).
const int publicKeyLen = 56;

/// Canonical encoded Decaf448 additive tweak length in bytes (`56`).
const int tweakLen = 56;

/// C ABI `DECAF448_OK` status code (`0`).
const int decaf448Ok = 0;

/// C ABI `DECAF448_ERR_NULL_PTR` status code (`-1`).
const int decaf448ErrNullPtr = -1;

/// C ABI `DECAF448_ERR_INVALID_SCALAR` status code (`-2`).
const int decaf448ErrInvalidScalar = -2;

/// C ABI `DECAF448_ERR_INVALID_ELEMENT` status code (`-3`).
const int decaf448ErrInvalidElement = -3;

/// C ABI `DECAF448_ERR_INVALID_KEY` status code (`-4`).
const int decaf448ErrInvalidKey = -4;

/// C ABI `DECAF448_ERR_INVALID_TWEAK` status code (`-5`).
const int decaf448ErrInvalidTweak = -5;

/// C ABI `DECAF448_ERR_NOT_EQUAL` status code (`-6`).
const int decaf448ErrNotEqual = -6;

/// Native C struct `decaf448_scalar_t` (`{ uint8_t bytes[56]; }`).
final class Decaf448ScalarStruct extends Struct {
  @Array(56)
  external Array<Uint8> bytes;
}

/// Native C struct `decaf448_wide_scalar_t` (`{ uint8_t bytes[112]; }`).
final class Decaf448WideScalarStruct extends Struct {
  @Array(112)
  external Array<Uint8> bytes;
}

/// Native C struct `decaf448_element_t` (`{ uint8_t bytes[56]; }`).
final class Decaf448ElementStruct extends Struct {
  @Array(56)
  external Array<Uint8> bytes;
}

/// Native C struct `decaf448_seckey_t` (`{ uint8_t bytes[56]; }`).
final class Decaf448SeckeyStruct extends Struct {
  @Array(56)
  external Array<Uint8> bytes;
}

/// Native C struct `decaf448_pubkey_t` (`{ uint8_t bytes[56]; }`).
final class Decaf448PubkeyStruct extends Struct {
  @Array(56)
  external Array<Uint8> bytes;
}

/// Native C struct `decaf448_tweak_t` (`{ uint8_t bytes[56]; }`).
final class Decaf448TweakStruct extends Struct {
  @Array(56)
  external Array<Uint8> bytes;
}

/// Verified C ABI struct byte sizes matching `include/decaf448.h`.
abstract final class Decaf448Layouts {
  static final int scalarSize = _verify('decaf448_scalar_t', sizeOf<Decaf448ScalarStruct>(), scalarLen);
  static final int wideScalarSize = _verify('decaf448_wide_scalar_t', sizeOf<Decaf448WideScalarStruct>(), wideScalarLen);
  static final int elementSize = _verify('decaf448_element_t', sizeOf<Decaf448ElementStruct>(), elementLen);
  static final int seckeySize = _verify('decaf448_seckey_t', sizeOf<Decaf448SeckeyStruct>(), secretKeyLen);
  static final int pubkeySize = _verify('decaf448_pubkey_t', sizeOf<Decaf448PubkeyStruct>(), publicKeyLen);
  static final int tweakSize = _verify('decaf448_tweak_t', sizeOf<Decaf448TweakStruct>(), tweakLen);

  static int _verify(String name, int actual, int expected) {
    if (actual != expected) {
      throw StateError('ABI size mismatch for $name: expected $expected, got $actual');
    }
    return actual;
  }
}

/// Host target metadata exported so downstream Dart/Flutter packages (`x448decaf`,
/// `schnorr448`) can share OS/CPU detection and shared-library naming conventions.
final class Decaf448PlatformInfo {
  final String variantId;
  final String zigTriple;
  final String libPrefix;
  final String libSuffix;

  const Decaf448PlatformInfo({
    required this.variantId,
    required this.zigTriple,
    required this.libPrefix,
    required this.libSuffix,
  });

  String sharedLibName(String baseName) => '$libPrefix$baseName$libSuffix';
}

/// Reusable host platform & explicit `DynamicLibrary` helper for downstream protocol packages.
abstract final class Decaf448Native {
  static Decaf448PlatformInfo detectHostPlatform() {
    final abi = Abi.current();
    return switch (abi) {
      Abi.macosArm64 => const Decaf448PlatformInfo(
        variantId: 'macos-arm64',
        zigTriple: 'aarch64-macos.14.0',
        libPrefix: 'lib',
        libSuffix: '.dylib',
      ),
      Abi.macosX64 => const Decaf448PlatformInfo(
        variantId: 'macos-x64',
        zigTriple: 'x86_64-macos.14.0',
        libPrefix: 'lib',
        libSuffix: '.dylib',
      ),
      Abi.iosArm64 => const Decaf448PlatformInfo(
        variantId: 'ios-arm64',
        zigTriple: 'aarch64-ios.16.0',
        libPrefix: 'lib',
        libSuffix: '.dylib',
      ),
      Abi.iosX64 => const Decaf448PlatformInfo(
        variantId: 'ios-x64-simulator',
        zigTriple: 'x86_64-ios.16.0-simulator',
        libPrefix: 'lib',
        libSuffix: '.dylib',
      ),
      Abi.androidArm64 => const Decaf448PlatformInfo(
        variantId: 'android-arm64',
        zigTriple: 'aarch64-linux-android',
        libPrefix: 'lib',
        libSuffix: '.so',
      ),
      Abi.androidArm => const Decaf448PlatformInfo(
        variantId: 'android-arm',
        zigTriple: 'arm-linux-androideabi',
        libPrefix: 'lib',
        libSuffix: '.so',
      ),
      Abi.androidX64 => const Decaf448PlatformInfo(
        variantId: 'android-x64',
        zigTriple: 'x86_64-linux-android',
        libPrefix: 'lib',
        libSuffix: '.so',
      ),
      Abi.linuxX64 => const Decaf448PlatformInfo(
        variantId: 'linux-x64',
        zigTriple: 'x86_64-linux-gnu',
        libPrefix: 'lib',
        libSuffix: '.so',
      ),
      Abi.linuxArm64 => const Decaf448PlatformInfo(
        variantId: 'linux-arm64',
        zigTriple: 'aarch64-linux-gnu',
        libPrefix: 'lib',
        libSuffix: '.so',
      ),
      Abi.windowsX64 => const Decaf448PlatformInfo(
        variantId: 'windows-x64',
        zigTriple: 'x86_64-windows-gnu',
        libPrefix: '',
        libSuffix: '.dll',
      ),
      Abi.windowsArm64 => const Decaf448PlatformInfo(
        variantId: 'windows-arm64',
        zigTriple: 'aarch64-windows-gnu',
        libPrefix: '',
        libSuffix: '.dll',
      ),
      _ => throw UnsupportedError('Unsupported Dart FFI ABI: $abi'),
    };
  }

  /// Opens an explicit dynamic library specified via environment variables if set.
  static DynamicLibrary? openFromEnvironment({
    required String baseName,
    required String explicitPathEnv,
    required String explicitDirEnv,
  }) {
    final plat = detectHostPlatform();
    final rawPath = Platform.environment[explicitPathEnv]?.trim() ?? '';
    if (rawPath.isNotEmpty && File(rawPath).existsSync()) {
      return DynamicLibrary.open(rawPath);
    }
    final rawDir = Platform.environment[explicitDirEnv]?.trim() ?? '';
    if (rawDir.isNotEmpty) {
      final cand = File('$rawDir${Platform.pathSeparator}${plat.sharedLibName(baseName)}');
      if (cand.existsSync()) {
        return DynamicLibrary.open(cand.path);
      }
    }
    return null;
  }
}

@Native<Int Function(Pointer<Decaf448ScalarStruct>)>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_scalar_validate',
  isLeaf: true,
)
external int _scalarValidate(Pointer<Decaf448ScalarStruct> s);

@Native<
  Int Function(
    Pointer<Decaf448ScalarStruct>,
    Pointer<Decaf448WideScalarStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_scalar_reduce_wide',
  isLeaf: true,
)
external int _scalarReduceWide(
  Pointer<Decaf448ScalarStruct> out,
  Pointer<Decaf448WideScalarStruct> wide,
);

@Native<
  Int Function(
    Pointer<Decaf448ScalarStruct>,
    Pointer<Decaf448ScalarStruct>,
    Pointer<Decaf448ScalarStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_scalar_add',
  isLeaf: true,
)
external int _scalarAdd(
  Pointer<Decaf448ScalarStruct> out,
  Pointer<Decaf448ScalarStruct> a,
  Pointer<Decaf448ScalarStruct> b,
);

@Native<
  Int Function(
    Pointer<Decaf448ScalarStruct>,
    Pointer<Decaf448ScalarStruct>,
    Pointer<Decaf448ScalarStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_scalar_sub',
  isLeaf: true,
)
external int _scalarSub(
  Pointer<Decaf448ScalarStruct> out,
  Pointer<Decaf448ScalarStruct> a,
  Pointer<Decaf448ScalarStruct> b,
);

@Native<
  Int Function(
    Pointer<Decaf448ScalarStruct>,
    Pointer<Decaf448ScalarStruct>,
    Pointer<Decaf448ScalarStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_scalar_mul',
  isLeaf: true,
)
external int _scalarMul(
  Pointer<Decaf448ScalarStruct> out,
  Pointer<Decaf448ScalarStruct> a,
  Pointer<Decaf448ScalarStruct> b,
);

@Native<
  Int Function(Pointer<Decaf448ScalarStruct>, Pointer<Decaf448ScalarStruct>)
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_scalar_neg',
  isLeaf: true,
)
external int _scalarNeg(
  Pointer<Decaf448ScalarStruct> out,
  Pointer<Decaf448ScalarStruct> a,
);

@Native<Int Function(Pointer<Decaf448ElementStruct>)>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_identity',
  isLeaf: true,
)
external int _elementIdentity(Pointer<Decaf448ElementStruct> out);

@Native<Int Function(Pointer<Decaf448ElementStruct>)>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_generator',
  isLeaf: true,
)
external int _elementGenerator(Pointer<Decaf448ElementStruct> out);

@Native<Int Function(Pointer<Decaf448ElementStruct>)>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_validate',
  isLeaf: true,
)
external int _elementValidate(Pointer<Decaf448ElementStruct> elem);

@Native<
  Int Function(Pointer<Decaf448ElementStruct>, Pointer<Decaf448ElementStruct>)
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_equal',
  isLeaf: true,
)
external int _elementEqual(
  Pointer<Decaf448ElementStruct> a,
  Pointer<Decaf448ElementStruct> b,
);

@Native<
  Int Function(
    Pointer<Decaf448ElementStruct>,
    Pointer<Decaf448ElementStruct>,
    Pointer<Decaf448ElementStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_add',
  isLeaf: true,
)
external int _elementAdd(
  Pointer<Decaf448ElementStruct> out,
  Pointer<Decaf448ElementStruct> a,
  Pointer<Decaf448ElementStruct> b,
);

@Native<
  Int Function(
    Pointer<Decaf448ElementStruct>,
    Pointer<Decaf448ElementStruct>,
    Pointer<Decaf448ElementStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_sub',
  isLeaf: true,
)
external int _elementSub(
  Pointer<Decaf448ElementStruct> out,
  Pointer<Decaf448ElementStruct> a,
  Pointer<Decaf448ElementStruct> b,
);

@Native<
  Int Function(Pointer<Decaf448ElementStruct>, Pointer<Decaf448ElementStruct>)
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_neg',
  isLeaf: true,
)
external int _elementNeg(
  Pointer<Decaf448ElementStruct> out,
  Pointer<Decaf448ElementStruct> a,
);

@Native<
  Int Function(
    Pointer<Decaf448ElementStruct>,
    Pointer<Decaf448ElementStruct>,
    Pointer<Decaf448ScalarStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_scalarmul',
  isLeaf: true,
)
external int _elementScalarmul(
  Pointer<Decaf448ElementStruct> out,
  Pointer<Decaf448ElementStruct> point,
  Pointer<Decaf448ScalarStruct> scalar,
);

@Native<
  Int Function(Pointer<Decaf448ElementStruct>, Pointer<Decaf448ScalarStruct>)
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_element_scalarmul_base',
  isLeaf: true,
)
external int _elementScalarmulBase(
  Pointer<Decaf448ElementStruct> out,
  Pointer<Decaf448ScalarStruct> scalar,
);

@Native<Int Function(Pointer<Decaf448SeckeyStruct>)>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_seckey_validate',
  isLeaf: true,
)
external int _seckeyValidate(Pointer<Decaf448SeckeyStruct> sk);

@Native<Int Function(Pointer<Decaf448PubkeyStruct>)>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_pubkey_validate',
  isLeaf: true,
)
external int _pubkeyValidate(Pointer<Decaf448PubkeyStruct> pk);

@Native<
  Int Function(Pointer<Decaf448PubkeyStruct>, Pointer<Decaf448SeckeyStruct>)
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_pubkey_from_seckey',
  isLeaf: true,
)
external int _pubkeyFromSeckey(
  Pointer<Decaf448PubkeyStruct> outPk,
  Pointer<Decaf448SeckeyStruct> sk,
);

@Native<
  Int Function(
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Decaf448SeckeyStruct>,
    Pointer<Decaf448TweakStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_seckey_tweak_add',
  isLeaf: true,
)
external int _seckeyTweakAdd(
  Pointer<Decaf448SeckeyStruct> outSk,
  Pointer<Decaf448SeckeyStruct> sk,
  Pointer<Decaf448TweakStruct> tweak,
);

@Native<
  Int Function(
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Decaf448PubkeyStruct>,
    Pointer<Decaf448TweakStruct>,
  )
>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_pubkey_tweak_add',
  isLeaf: true,
)
external int _pubkeyTweakAdd(
  Pointer<Decaf448PubkeyStruct> outPk,
  Pointer<Decaf448PubkeyStruct> pk,
  Pointer<Decaf448TweakStruct> tweak,
);

@Native<Void Function(Pointer<Void>, Size)>(
  assetId: decaf448AssetId,
  symbol: 'decaf448_zeroize',
  isLeaf: true,
)
external void _zeroize(Pointer<Void> ptr, int len);

/// Low-level leaf FFI bindings to all 21 exported C ABI symbols in `libdecaf448`.
abstract final class Decaf448Ffi {
  static int scalarValidate(Pointer<Decaf448ScalarStruct> s) =>
      _scalarValidate(s);

  static int scalarReduceWide(
    Pointer<Decaf448ScalarStruct> out,
    Pointer<Decaf448WideScalarStruct> wide,
  ) => _scalarReduceWide(out, wide);

  static int scalarAdd(
    Pointer<Decaf448ScalarStruct> out,
    Pointer<Decaf448ScalarStruct> a,
    Pointer<Decaf448ScalarStruct> b,
  ) => _scalarAdd(out, a, b);

  static int scalarSub(
    Pointer<Decaf448ScalarStruct> out,
    Pointer<Decaf448ScalarStruct> a,
    Pointer<Decaf448ScalarStruct> b,
  ) => _scalarSub(out, a, b);

  static int scalarMul(
    Pointer<Decaf448ScalarStruct> out,
    Pointer<Decaf448ScalarStruct> a,
    Pointer<Decaf448ScalarStruct> b,
  ) => _scalarMul(out, a, b);

  static int scalarNeg(
    Pointer<Decaf448ScalarStruct> out,
    Pointer<Decaf448ScalarStruct> a,
  ) => _scalarNeg(out, a);

  static int elementIdentity(Pointer<Decaf448ElementStruct> out) =>
      _elementIdentity(out);

  static int elementGenerator(Pointer<Decaf448ElementStruct> out) =>
      _elementGenerator(out);

  static int elementValidate(Pointer<Decaf448ElementStruct> elem) =>
      _elementValidate(elem);

  static int elementEqual(
    Pointer<Decaf448ElementStruct> a,
    Pointer<Decaf448ElementStruct> b,
  ) => _elementEqual(a, b);

  static int elementAdd(
    Pointer<Decaf448ElementStruct> out,
    Pointer<Decaf448ElementStruct> a,
    Pointer<Decaf448ElementStruct> b,
  ) => _elementAdd(out, a, b);

  static int elementSub(
    Pointer<Decaf448ElementStruct> out,
    Pointer<Decaf448ElementStruct> a,
    Pointer<Decaf448ElementStruct> b,
  ) => _elementSub(out, a, b);

  static int elementNeg(
    Pointer<Decaf448ElementStruct> out,
    Pointer<Decaf448ElementStruct> a,
  ) => _elementNeg(out, a);

  static int elementScalarmul(
    Pointer<Decaf448ElementStruct> out,
    Pointer<Decaf448ElementStruct> point,
    Pointer<Decaf448ScalarStruct> scalar,
  ) => _elementScalarmul(out, point, scalar);

  static int elementScalarmulBase(
    Pointer<Decaf448ElementStruct> out,
    Pointer<Decaf448ScalarStruct> scalar,
  ) => _elementScalarmulBase(out, scalar);

  static int seckeyValidate(Pointer<Decaf448SeckeyStruct> sk) =>
      _seckeyValidate(sk);

  static int pubkeyValidate(Pointer<Decaf448PubkeyStruct> pk) =>
      _pubkeyValidate(pk);

  static int pubkeyFromSeckey(
    Pointer<Decaf448PubkeyStruct> outPk,
    Pointer<Decaf448SeckeyStruct> sk,
  ) => _pubkeyFromSeckey(outPk, sk);

  static int seckeyTweakAdd(
    Pointer<Decaf448SeckeyStruct> outSk,
    Pointer<Decaf448SeckeyStruct> sk,
    Pointer<Decaf448TweakStruct> tweak,
  ) => _seckeyTweakAdd(outSk, sk, tweak);

  static int pubkeyTweakAdd(
    Pointer<Decaf448PubkeyStruct> outPk,
    Pointer<Decaf448PubkeyStruct> pk,
    Pointer<Decaf448TweakStruct> tweak,
  ) => _pubkeyTweakAdd(outPk, pk, tweak);

  static void zeroize(Pointer<Void> ptr, int len) => _zeroize(ptr, len);
}
