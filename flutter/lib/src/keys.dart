import 'dart:ffi';
import 'dart:typed_data';

import 'decaf448_impl.dart';
import 'error.dart';
import 'ffi.dart';
import 'util.dart';

/// Canonical 56-byte additive key tweak scalar in `[0, l - 1]`.
///
/// Zero is a valid canonical tweak (identity operation). Stored off-heap in a
/// [SecretPointer] wiped on [close]/[dispose]/[zeroize] or GC finalization.
final class Tweak {
  static const int len = tweakLen;
  static const int wideLen = wideScalarLen;

  final SecretPointer _secret;

  Tweak._(this._secret);

  /// Identity tweak `0 mod l`.
  factory Tweak.zero() => Tweak._(SecretPointer.allocate(tweakLen));

  /// Validates that [bytes] is 56 bytes long and encodes a canonical tweak in `[0, l - 1]`.
  static void validate(Uint8List bytes) {
    requireFixedBytes(bytes, tweakLen);
    withWipedScratch((arena) {
      final staged = arena.stageFixed<Decaf448ScalarStruct>(bytes, tweakLen);
      if (Decaf448Ffi.scalarValidate(staged) != decaf448Ok) {
        throw const InvalidTweakException();
      }
    });
  }

  /// Validates and constructs a [Tweak] from 56 canonical little-endian bytes.
  factory Tweak.fromBytes(Uint8List bytes) {
    validate(bytes);
    return Tweak._(SecretPointer.copyOf(bytes));
  }

  /// Reduces 112 uniform bytes modulo `l` (RFC 9496 Section 5.4) into a [Tweak].
  factory Tweak.fromWideBytes(Uint8List wideBytes) {
    final scalar = Scalar.fromWideBytes(wideBytes);
    try {
      return Tweak.fromScalar(scalar);
    } finally {
      scalar.close();
    }
  }

  /// Alias for [Tweak.fromWideBytes].
  factory Tweak.fromBytesWide(Uint8List wideBytes) =>
      Tweak.fromWideBytes(wideBytes);

  /// Copies a canonical [Scalar] into a [Tweak].
  factory Tweak.fromScalar(Scalar scalar) => Tweak._(
    scalar.secretPointerInternal.clone(() => const InvalidTweakException()),
  );

  /// Decodes a 112-character hexadecimal string into a canonical [Tweak].
  factory Tweak.fromHex(String hex) {
    final decoded = decodeHex(hex, expectedByteLen: tweakLen, wipeOnError: true);
    try {
      return Tweak.fromBytes(decoded);
    } finally {
      zeroizeBytes(decoded);
    }
  }

  /// Whether this [Tweak] has been zeroized.
  bool get isClosed => _secret.isClosed;

  /// Invokes [block] with the off-heap `decaf448_tweak_t*` pointer, or throws if closed.
  R withPointer<R>(R Function(Pointer<Decaf448TweakStruct> ptr) block) =>
      _secret.withPointer(
        () => const InvalidTweakException('Tweak has been zeroized'),
        (ptr) => block(ptr.cast<Decaf448TweakStruct>()),
      );

  /// Converts this tweak into an independent off-heap [Scalar].
  Scalar toScalar() => Scalar.fromSecretPointerInternal(
    _secret.clone(() => const InvalidTweakException('Tweak has been zeroized')),
  );

  /// Whether `this == 0` in constant time.
  bool get isZero {
    final s = toScalar();
    try {
      return s.isZero;
    } finally {
      s.close();
    }
  }

  /// Returns a fresh 56-byte little-endian copy of this tweak.
  Uint8List toBytes() => _secret.toBytes(
    () => const InvalidTweakException('Tweak has been zeroized'),
  );

  /// Encodes this tweak as lowercase hexadecimal.
  String toHex() {
    final raw = toBytes();
    try {
      return encodeHexLower(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Encodes this tweak as uppercase hexadecimal.
  String toUpperHex() {
    final raw = toBytes();
    try {
      return encodeHexUpper(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Creates an independent off-heap copy of this tweak.
  Tweak copy() => Tweak._(
    _secret.clone(() => const InvalidTweakException('Tweak has been zeroized')),
  );

  /// Alias for [copy].
  Tweak clone() => copy();

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return !isClosed;
    if (other is! Tweak || isClosed || other.isClosed) return false;
    final a = toBytes();
    final b = other.toBytes();
    try {
      return ctEq(a, b);
    } finally {
      zeroizeBytes(a);
      zeroizeBytes(b);
    }
  }

  @override
  int get hashCode {
    final raw = toBytes();
    try {
      return Object.hashAll(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Deterministically wipes this tweak's off-heap memory via `decaf448_zeroize`.
  void zeroize() => _secret.zeroize();

  /// Alias for [zeroize].
  void close() => _secret.close();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => _secret.dispose();

  @override
  String toString() => isClosed ? 'Tweak([ZEROIZED])' : 'Tweak([REDACTED])';
}

/// Canonical 56-byte Decaf448 secret key scalar strictly in `[1, l - 1]`.
///
/// Stored off-heap in a [SecretPointer] wiped on [close]/[dispose]/[zeroize]
/// or GC finalization, compared in constant time, and redacted in [toString].
final class SecretKey {
  static const int len = secretKeyLen;
  static const int wideLen = wideScalarLen;

  final SecretPointer _secret;

  SecretKey._(this._secret);

  /// Validates that [bytes] is 56 bytes long and encodes a canonical non-zero secret key in `[1, l - 1]`.
  static void validate(Uint8List bytes) {
    requireFixedBytes(bytes, secretKeyLen);
    withWipedScratch((arena) {
      final staged = arena.stageFixed<Decaf448SeckeyStruct>(
        bytes,
        secretKeyLen,
      );
      if (Decaf448Ffi.seckeyValidate(staged) != decaf448Ok) {
        throw const InvalidSecretKeyException();
      }
    });
  }

  /// Validates and constructs a [SecretKey] from 56 canonical little-endian bytes.
  factory SecretKey.fromBytes(Uint8List bytes) {
    requireFixedBytes(bytes, secretKeyLen);
    final sp = SecretPointer.copyOf(bytes);
    final rc = sp.withPointer(
      () => const InvalidSecretKeyException(),
      (ptr) => Decaf448Ffi.seckeyValidate(ptr.cast<Decaf448SeckeyStruct>()),
    );
    if (rc != decaf448Ok) {
      sp.close();
      throw const InvalidSecretKeyException();
    }
    return SecretKey._(sp);
  }

  /// Reduces 112 uniform bytes modulo `l` (RFC 9496 Section 5.4) into a [SecretKey].
  factory SecretKey.fromWideBytes(Uint8List wideBytes) {
    final scalar = Scalar.fromWideBytes(wideBytes);
    try {
      return SecretKey.fromScalar(scalar);
    } finally {
      scalar.close();
    }
  }

  /// Alias for [SecretKey.fromWideBytes].
  factory SecretKey.fromBytesWide(Uint8List wideBytes) =>
      SecretKey.fromWideBytes(wideBytes);

  /// Converts a non-zero [Scalar] into a [SecretKey].
  factory SecretKey.fromScalar(Scalar scalar) {
    if (scalar.isZero) {
      throw const InvalidSecretKeyException();
    }
    return SecretKey._(
      scalar.secretPointerInternal.clone(
        () => const InvalidSecretKeyException(),
      ),
    );
  }

  /// Decodes a 112-character hexadecimal string into a validated [SecretKey].
  factory SecretKey.fromHex(String hex) {
    final decoded = decodeHex(
      hex,
      expectedByteLen: secretKeyLen,
      wipeOnError: true,
    );
    try {
      return SecretKey.fromBytes(decoded);
    } finally {
      zeroizeBytes(decoded);
    }
  }

  /// Whether this [SecretKey] has been zeroized.
  bool get isClosed => _secret.isClosed;

  /// Invokes [block] with the off-heap `decaf448_seckey_t*` pointer, or throws if closed.
  R withPointer<R>(R Function(Pointer<Decaf448SeckeyStruct> ptr) block) =>
      _secret.withPointer(
        () => const InvalidSecretKeyException('SecretKey has been zeroized'),
        (ptr) => block(ptr.cast<Decaf448SeckeyStruct>()),
      );

  /// Converts this secret key into an independent off-heap [Scalar].
  Scalar toScalar() => Scalar.fromSecretPointerInternal(
    _secret.clone(
      () => const InvalidSecretKeyException('SecretKey has been zeroized'),
    ),
  );

  /// Returns a fresh 56-byte little-endian copy of this secret key.
  Uint8List toBytes() => _secret.toBytes(
    () => const InvalidSecretKeyException('SecretKey has been zeroized'),
  );

  /// Encodes this secret key as lowercase hexadecimal.
  String toHex() {
    final raw = toBytes();
    try {
      return encodeHexLower(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Encodes this secret key as uppercase hexadecimal.
  String toUpperHex() {
    final raw = toBytes();
    try {
      return encodeHexUpper(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Creates an independent off-heap copy of this secret key.
  SecretKey copy() => SecretKey._(
    _secret.clone(
      () => const InvalidSecretKeyException('SecretKey has been zeroized'),
    ),
  );

  /// Alias for [copy].
  SecretKey clone() => copy();

  /// Derives the canonical [PublicKey] `P = sk * G` in constant time.
  PublicKey publicKey() => withPointer(
    (skPtr) => withWipedScratch((arena) {
      final pkPtr = arena.allocStruct<Decaf448PubkeyStruct>(publicKeyLen);
      final rc = Decaf448Ffi.pubkeyFromSeckey(pkPtr, skPtr);
      if (rc != decaf448Ok) {
        throw Decaf448Exception.fromStatus(rc, keyIsPublic: false);
      }
      return PublicKey._(arena.readBytes(pkPtr, publicKeyLen));
    }),
  );

  /// Bundles an independent copy of this secret key with its derived [PublicKey].
  KeyPair keyPair() => KeyPair.fromSecretKey(this);

  /// Alias for [keyPair] matching `schnorr448` conventions.
  KeyPair keypair() => keyPair();

  /// Computes the additively tweaked secret key `(this + tweak) mod l` in constant time.
  SecretKey tweakAdd(Tweak tweak) => withPointer(
    (skPtr) => tweak.withPointer((twPtr) {
      final out = SecretPointer.allocate(secretKeyLen);
      final rc = out.withPointer(
        () => const InvalidSecretKeyException(),
        (outPtr) => Decaf448Ffi.seckeyTweakAdd(
          outPtr.cast<Decaf448SeckeyStruct>(),
          skPtr,
          twPtr,
        ),
      );
      if (rc != decaf448Ok) {
        out.close();
        throw Decaf448Exception.fromStatus(rc, keyIsPublic: false);
      }
      return SecretKey._(out);
    }),
  );

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return !isClosed;
    if (other is! SecretKey || isClosed || other.isClosed) return false;
    final a = toBytes();
    final b = other.toBytes();
    try {
      return ctEq(a, b);
    } finally {
      zeroizeBytes(a);
      zeroizeBytes(b);
    }
  }

  @override
  int get hashCode {
    final raw = toBytes();
    try {
      return Object.hashAll(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Deterministically wipes this secret key's off-heap memory via `decaf448_zeroize`.
  void zeroize() => _secret.zeroize();

  /// Alias for [zeroize].
  void close() => _secret.close();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => _secret.dispose();

  @override
  String toString() =>
      isClosed ? 'SecretKey([ZEROIZED])' : 'SecretKey([REDACTED])';
}

/// Canonical 56-byte non-identity RFC 9496 Decaf448 public key (`P = sk * G != I`).
final class PublicKey implements Comparable<PublicKey> {
  static const int len = publicKeyLen;

  final Uint8List _rawBytes;

  PublicKey._(this._rawBytes);

  /// Validates that [bytes] is 56 bytes long and a canonical non-identity Decaf448 public key.
  static void validate(Uint8List bytes) {
    requireFixedBytes(bytes, publicKeyLen);
    withWipedScratch((arena) {
      final staged = arena.stageFixed<Decaf448PubkeyStruct>(
        bytes,
        publicKeyLen,
      );
      if (Decaf448Ffi.pubkeyValidate(staged) != decaf448Ok) {
        throw const InvalidPublicKeyException();
      }
    });
  }

  /// Derives the canonical [PublicKey] from [secretKey].
  factory PublicKey.fromSecretKey(SecretKey secretKey) => secretKey.publicKey();

  /// Validates and constructs a [PublicKey] from 56 canonical RFC 9496 bytes.
  factory PublicKey.fromBytes(Uint8List bytes) {
    validate(bytes);
    return PublicKey._(Uint8List.fromList(bytes));
  }

  /// Decodes a 112-character hexadecimal string into a validated [PublicKey].
  factory PublicKey.fromHex(String hex) => PublicKey.fromBytes(
    decodeHex(hex, expectedByteLen: publicKeyLen, wipeOnError: false),
  );

  /// Converts a non-identity [Element] into a [PublicKey].
  factory PublicKey.fromElement(Element element) {
    if (element.isIdentity) {
      throw const InvalidPublicKeyException();
    }
    return PublicKey._(Uint8List.fromList(element.rawBytesInternal));
  }

  /// Alias for [PublicKey.fromElement].
  static PublicKey tryFromElement(Element element) =>
      PublicKey.fromElement(element);

  /// Branchlessly orders two [PublicKey] values in ascending unsigned byte-lexicographical order.
  static (PublicKey, PublicKey) order(PublicKey a, PublicKey b) =>
      orderPublicKeys(a, b);

  /// Returns a new sorted list of [PublicKey] values in ascending unsigned byte-lexicographical order.
  static List<PublicKey> sort(List<PublicKey> pubkeys) =>
      sortPublicKeys(pubkeys);

  /// Returns this public key as a Decaf448 group [Element].
  Element toElement() =>
      Element.fromValidatedBytesInternal(Uint8List.fromList(_rawBytes));

  /// Returns a fresh 56-byte canonical RFC 9496 encoding copy.
  Uint8List toBytes() => Uint8List.fromList(_rawBytes);

  /// Encodes this public key as lowercase hexadecimal.
  String toHex() => encodeHexLower(_rawBytes);

  /// Encodes this public key as uppercase hexadecimal.
  String toUpperHex() => encodeHexUpper(_rawBytes);

  /// Computes the additively tweaked public key `this + tweak * G`.
  PublicKey tweakAdd(Tweak tweak) => withWipedScratch((arena) {
    final pkPtr = arena.stageFixed<Decaf448PubkeyStruct>(
      _rawBytes,
      publicKeyLen,
    );
    final outPtr = arena.allocStruct<Decaf448PubkeyStruct>(publicKeyLen);
    final rc = tweak.withPointer(
      (twPtr) => Decaf448Ffi.pubkeyTweakAdd(outPtr, pkPtr, twPtr),
    );
    if (rc != decaf448Ok) {
      throw Decaf448Exception.fromStatus(rc, keyIsPublic: true);
    }
    return PublicKey._(arena.readBytes(outPtr, publicKeyLen));
  });

  bool operator <(PublicKey other) => compareTo(other) < 0;
  bool operator <=(PublicKey other) => compareTo(other) <= 0;
  bool operator >(PublicKey other) => compareTo(other) > 0;
  bool operator >=(PublicKey other) => compareTo(other) >= 0;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    if (other is! PublicKey) return false;
    return ctEq(_rawBytes, other._rawBytes);
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  int compareTo(PublicKey other) =>
      compareUnsignedLex(_rawBytes, other._rawBytes);

  @override
  String toString() => toHex();
}

/// Validated Decaf448 key pair bundling an off-heap [SecretKey] with its derived [PublicKey].
final class KeyPair {
  final SecretKey _secret;
  final PublicKey _pub;

  KeyPair._(this._secret, this._pub);

  /// Constructs a [KeyPair] from an independent copy of [secretKey].
  factory KeyPair.fromSecretKey(SecretKey secretKey) {
    final skCopy = secretKey.copy();
    try {
      return KeyPair._(skCopy, skCopy.publicKey());
    } on Object {
      skCopy.close();
      rethrow;
    }
  }

  /// Validates 56 canonical secret-key bytes and derives the paired [PublicKey].
  factory KeyPair.fromBytes(Uint8List bytes) {
    final sk = SecretKey.fromBytes(bytes);
    return KeyPair._(sk, sk.publicKey());
  }

  /// Reduces 112 uniform bytes modulo `l` into a [KeyPair].
  factory KeyPair.fromWideBytes(Uint8List wideBytes) {
    final sk = SecretKey.fromWideBytes(wideBytes);
    return KeyPair._(sk, sk.publicKey());
  }

  /// Alias for [KeyPair.fromWideBytes].
  factory KeyPair.fromBytesWide(Uint8List wideBytes) =>
      KeyPair.fromWideBytes(wideBytes);

  /// Decodes a 112-character hexadecimal secret key into a [KeyPair].
  factory KeyPair.fromHex(String hex) {
    final sk = SecretKey.fromHex(hex);
    return KeyPair._(sk, sk.publicKey());
  }

  /// Whether this key pair's secret key has been zeroized.
  bool get isClosed => _secret.isClosed;

  /// Returns an independent off-heap copy of the paired [SecretKey].
  SecretKey secretKey() => _secret.copy();

  /// Returns the cached derived [PublicKey].
  PublicKey publicKey() => _pub;

  /// Returns a new additively tweaked [KeyPair] `(sk + tweak mod l, pk + tweak * G)`.
  KeyPair tweakAdd(Tweak tweak) {
    final newSk = _secret.tweakAdd(tweak);
    try {
      final newPk = _pub.tweakAdd(tweak);
      return KeyPair._(newSk, newPk);
    } on Object {
      newSk.close();
      rethrow;
    }
  }

  /// Creates an independent off-heap copy of this key pair.
  KeyPair copy() => KeyPair._(_secret.copy(), _pub);

  /// Alias for [copy].
  KeyPair clone() => copy();

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return !isClosed;
    if (other is! KeyPair || isClosed || other.isClosed) return false;
    final skEq = _secret == other._secret;
    final pkEq = _pub == other._pub;
    return skEq && pkEq;
  }

  @override
  int get hashCode => Object.hash(_secret, _pub);

  /// Deterministically wipes the paired [SecretKey].
  void zeroize() => _secret.zeroize();

  /// Alias for [zeroize].
  void close() => _secret.close();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => _secret.dispose();

  @override
  String toString() => 'KeyPair(secretKey=$_secret, publicKey=PublicKey($_pub))';
}

/// Naming alias matching `schnorr448`'s `Keypair`.
typedef Keypair = KeyPair;

int _ctLessThan56(Uint8List a, Uint8List b) {
  var lt = 0;
  var eq = 1;
  for (var i = 0; i < publicKeyLen; i++) {
    final ai = a[i];
    final bi = b[i];
    final aLtB = ((ai - bi) >> 31) & 1;
    final aGtB = ((bi - ai) >> 31) & 1;
    final neq = aLtB | aGtB;
    lt |= eq & aLtB;
    eq &= 1 ^ neq;
  }
  return lt;
}

void _ctCondSwap56(Uint8List a, Uint8List b, int swap) {
  final mask = (-swap) & 0xff;
  for (var i = 0; i < publicKeyLen; i++) {
    final diff = (a[i] ^ b[i]) & mask;
    a[i] ^= diff;
    b[i] ^= diff;
  }
}

/// Branchlessly orders two [PublicKey] values in ascending unsigned byte-lexicographical order (`lo <= hi`).
(PublicKey, PublicKey) orderPublicKeys(PublicKey a, PublicKey b) {
  final lo = Uint8List.fromList(a._rawBytes);
  final hi = Uint8List.fromList(b._rawBytes);
  _ctCondSwap56(lo, hi, _ctLessThan56(hi, lo));
  return (PublicKey._(lo), PublicKey._(hi));
}

/// Sorts [pubkeys] in place in ascending unsigned byte-lexicographical order
/// in constant time using Batcher's non-recursive odd-even merge sort.
void sortPublicKeysInPlace(List<PublicKey> pubkeys) {
  final n = pubkeys.length;
  if (n < 2) return;

  final bufs = List<Uint8List>.generate(
    n,
    (i) => Uint8List.fromList(pubkeys[i]._rawBytes),
    growable: false,
  );

  var topBit = 1;
  while ((topBit << 1) <= (n - 1)) {
    topBit <<= 1;
  }

  for (var p = topBit; p > 0; p >>= 1) {
    var q = topBit;
    var r = 0;
    var d = p;
    while (true) {
      for (var i = 0; i < n - d; i++) {
        if ((i & p) == r) {
          final swap = _ctLessThan56(bufs[i + d], bufs[i]);
          _ctCondSwap56(bufs[i], bufs[i + d], swap);
        }
      }
      if (q == p) break;
      d = q - p;
      q >>= 1;
      r = p;
    }
  }

  for (var i = 0; i < n; i++) {
    pubkeys[i] = PublicKey._(bufs[i]);
  }
}

/// Returns a new list of [PublicKey] values sorted in ascending unsigned byte-lexicographical order.
List<PublicKey> sortPublicKeys(List<PublicKey> pubkeys) {
  final copy = List<PublicKey>.of(pubkeys);
  sortPublicKeysInPlace(copy);
  return copy;
}
