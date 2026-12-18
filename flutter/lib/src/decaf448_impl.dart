import 'dart:ffi';
import 'dart:typed_data';

import 'error.dart';
import 'ffi.dart';
import 'util.dart';

/// Canonical element of the Decaf448 scalar field `Z_l` (`[0, l - 1]`).
///
/// Stored off-heap in a [SecretPointer] wiped via `decaf448_zeroize` on
/// [close]/[dispose]/[zeroize] or Dart GC finalization, compared in constant
/// time, and redacted in [toString].
final class Scalar {
  static const int len = scalarLen;
  static const int wideLen = wideScalarLen;

  final SecretPointer _secret;

  Scalar._(this._secret);

  /// Additive identity `0 mod l`.
  factory Scalar.zero() => Scalar._(SecretPointer.allocate(scalarLen));

  /// Multiplicative identity `1 mod l`.
  factory Scalar.one() {
    final sp = SecretPointer.allocate(scalarLen);
    sp.withPointer(() => const InvalidScalarException(), (ptr) {
      ptr.value = 1;
    });
    return Scalar._(sp);
  }

  /// Constructs a canonical [Scalar] from a non-negative 64-bit Dart [int].
  factory Scalar.fromInt(int value) {
    if (value < 0) {
      throw InvalidScalarException('Negative scalar: $value');
    }
    final buf = Uint8List(scalarLen);
    var v = value;
    for (var i = 0; i < 8; i++) {
      buf[i] = v & 0xff;
      v = v >>> 8;
    }
    try {
      return Scalar.fromBytes(buf);
    } finally {
      zeroizeBytes(buf);
    }
  }

  /// Validates and constructs a canonical [Scalar] from a [BigInt] in `[0, l - 1]`.
  factory Scalar.fromBigInt(BigInt value) {
    if (value.isNegative) {
      throw const InvalidScalarException();
    }
    final le = Uint8List(scalarLen);
    var rem = value;
    final byteMask = BigInt.from(0xff);
    for (var i = 0; i < scalarLen && rem > BigInt.zero; i++) {
      le[i] = (rem & byteMask).toInt();
      rem = rem >> 8;
    }
    if (rem > BigInt.zero) {
      zeroizeBytes(le);
      throw const InvalidScalarException();
    }
    try {
      return Scalar.fromBytes(le);
    } finally {
      zeroizeBytes(le);
    }
  }

  /// Validates that [bytes] is 56 bytes long and encodes a canonical scalar in `[0, l - 1]`.
  static void validate(Uint8List bytes) {
    requireFixedBytes(bytes, scalarLen);
    withWipedScratch((arena) {
      final staged = arena.stageFixed<Decaf448ScalarStruct>(bytes, scalarLen);
      if (Decaf448Ffi.scalarValidate(staged) != decaf448Ok) {
        throw const InvalidScalarException();
      }
    });
  }

  /// Decodes and validates a canonical 56-byte little-endian [Scalar].
  factory Scalar.fromBytes(Uint8List bytes) {
    requireFixedBytes(bytes, scalarLen);
    final sp = SecretPointer.copyOf(bytes);
    final rc = sp.withPointer(
      () => const InvalidScalarException(),
      (ptr) => Decaf448Ffi.scalarValidate(ptr.cast<Decaf448ScalarStruct>()),
    );
    if (rc != decaf448Ok) {
      sp.close();
      throw const InvalidScalarException();
    }
    return Scalar._(sp);
  }

  /// Reduces 112 little-endian bytes modulo `l` in constant time (RFC 9496 Section 5.4).
  factory Scalar.fromWideBytes(Uint8List wideBytes) {
    requireFixedBytes(wideBytes, wideScalarLen);
    final out = SecretPointer.allocate(scalarLen);
    withWipedScratch((arena) {
      final widePtr = arena.stageFixed<Decaf448WideScalarStruct>(
        wideBytes,
        wideScalarLen,
      );
      final rc = out.withPointer(
        () => const InvalidScalarException(),
        (outPtr) => Decaf448Ffi.scalarReduceWide(
          outPtr.cast<Decaf448ScalarStruct>(),
          widePtr,
        ),
      );
      if (rc != decaf448Ok) {
        out.close();
        throw Decaf448Exception.fromStatus(rc);
      }
    });
    return Scalar._(out);
  }

  /// Alias for [Scalar.fromWideBytes].
  factory Scalar.fromBytesWide(Uint8List wideBytes) =>
      Scalar.fromWideBytes(wideBytes);

  /// Decodes a 112-character hexadecimal string into a canonical [Scalar].
  factory Scalar.fromHex(String hex) {
    final decoded = decodeHex(
      hex,
      expectedByteLen: scalarLen,
      wipeOnError: true,
    );
    try {
      return Scalar.fromBytes(decoded);
    } finally {
      zeroizeBytes(decoded);
    }
  }

  /// Internal constructor used by `Tweak` and `SecretKey` conversions.
  factory Scalar.fromSecretPointerInternal(SecretPointer sp) => Scalar._(sp);

  /// Internal accessor used by `Tweak` and `SecretKey` conversions.
  SecretPointer get secretPointerInternal => _secret;

  /// Whether this [Scalar] has been zeroized.
  bool get isClosed => _secret.isClosed;

  /// Invokes [block] with the off-heap `decaf448_scalar_t*` pointer, or throws if closed.
  R withPointer<R>(R Function(Pointer<Decaf448ScalarStruct> ptr) block) =>
      _secret.withPointer(
        () => const InvalidScalarException('Scalar has been zeroized'),
        (ptr) => block(ptr.cast<Decaf448ScalarStruct>()),
      );

  /// Whether `this == 0` in constant time.
  bool get isZero {
    final raw = toBytes();
    try {
      return ctIsZero(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Returns a fresh 56-byte little-endian copy of this scalar.
  Uint8List toBytes() => _secret.toBytes(
    () => const InvalidScalarException('Scalar has been zeroized'),
  );

  /// Converts this scalar to an unsigned [BigInt].
  BigInt toBigInt() {
    final le = toBytes();
    try {
      var acc = BigInt.zero;
      for (var i = scalarLen - 1; i >= 0; i--) {
        acc = (acc << 8) | BigInt.from(le[i]);
      }
      return acc;
    } finally {
      zeroizeBytes(le);
    }
  }

  /// Encodes this scalar as lowercase hexadecimal.
  String toHex() {
    final raw = toBytes();
    try {
      return encodeHexLower(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Encodes this scalar as uppercase hexadecimal.
  String toUpperHex() {
    final raw = toBytes();
    try {
      return encodeHexUpper(raw);
    } finally {
      zeroizeBytes(raw);
    }
  }

  /// Creates an independent off-heap copy of this scalar.
  Scalar copy() => Scalar._(
    _secret.clone(() => const InvalidScalarException('Scalar has been zeroized')),
  );

  /// Alias for [copy].
  Scalar clone() => copy();

  /// Computes `(this + rhs) mod l` in constant time.
  Scalar add(Scalar rhs) => withPointer(
    (aPtr) => rhs.withPointer((bPtr) {
      final out = SecretPointer.allocate(scalarLen);
      final rc = out.withPointer(
        () => const InvalidScalarException(),
        (outPtr) => Decaf448Ffi.scalarAdd(
          outPtr.cast<Decaf448ScalarStruct>(),
          aPtr,
          bPtr,
        ),
      );
      if (rc != decaf448Ok) {
        out.close();
        throw Decaf448Exception.fromStatus(rc);
      }
      return Scalar._(out);
    }),
  );

  /// Computes `(this - rhs) mod l` in constant time.
  Scalar sub(Scalar rhs) => withPointer(
    (aPtr) => rhs.withPointer((bPtr) {
      final out = SecretPointer.allocate(scalarLen);
      final rc = out.withPointer(
        () => const InvalidScalarException(),
        (outPtr) => Decaf448Ffi.scalarSub(
          outPtr.cast<Decaf448ScalarStruct>(),
          aPtr,
          bPtr,
        ),
      );
      if (rc != decaf448Ok) {
        out.close();
        throw Decaf448Exception.fromStatus(rc);
      }
      return Scalar._(out);
    }),
  );

  /// Computes `(this * rhs) mod l` in constant time.
  Scalar mul(Scalar rhs) => withPointer(
    (aPtr) => rhs.withPointer((bPtr) {
      final out = SecretPointer.allocate(scalarLen);
      final rc = out.withPointer(
        () => const InvalidScalarException(),
        (outPtr) => Decaf448Ffi.scalarMul(
          outPtr.cast<Decaf448ScalarStruct>(),
          aPtr,
          bPtr,
        ),
      );
      if (rc != decaf448Ok) {
        out.close();
        throw Decaf448Exception.fromStatus(rc);
      }
      return Scalar._(out);
    }),
  );

  /// Computes `this * element` in constant time with respect to `this`.
  Element mulElement(Element element) => element.scalarMul(this);

  /// Computes `(-this) mod l` in constant time.
  Scalar neg() => withPointer((aPtr) {
    final out = SecretPointer.allocate(scalarLen);
    final rc = out.withPointer(
      () => const InvalidScalarException(),
      (outPtr) => Decaf448Ffi.scalarNeg(
        outPtr.cast<Decaf448ScalarStruct>(),
        aPtr,
      ),
    );
    if (rc != decaf448Ok) {
      out.close();
      throw Decaf448Exception.fromStatus(rc);
    }
    return Scalar._(out);
  });

  Scalar operator +(Scalar rhs) => add(rhs);
  Scalar operator -(Scalar rhs) => sub(rhs);
  Scalar operator *(Scalar rhs) => mul(rhs);
  Scalar operator -() => neg();

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return !isClosed;
    if (other is! Scalar || isClosed || other.isClosed) return false;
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

  /// Deterministically wipes this scalar's off-heap memory via `decaf448_zeroize`.
  void zeroize() => _secret.zeroize();

  /// Alias for [zeroize].
  void close() => _secret.close();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => _secret.dispose();

  @override
  String toString() => isClosed ? 'Scalar([ZEROIZED])' : 'Scalar([REDACTED])';
}

/// Canonical RFC 9496 **Decaf448** prime-order elliptic curve group element (`56` bytes).
final class Element implements Comparable<Element> {
  static const int len = elementLen;

  final Uint8List _rawBytes;

  Element._(this._rawBytes);

  /// Internal constructor from an already-validated 56-byte buffer copy.
  factory Element.fromValidatedBytesInternal(Uint8List validatedCopy) =>
      Element._(validatedCopy);

  /// Internal read-only view of raw canonical bytes.
  Uint8List get rawBytesInternal => _rawBytes;

  /// Group identity element (all-zero 56-byte encoding).
  factory Element.identity() => withWipedScratch((arena) {
    final out = arena.allocStruct<Decaf448ElementStruct>(elementLen);
    final rc = Decaf448Ffi.elementIdentity(out);
    if (rc != decaf448Ok) {
      throw Decaf448Exception.fromStatus(rc);
    }
    return Element._(arena.readBytes(out, elementLen));
  });

  /// Canonical RFC 9496 Section 5 Decaf448 generator `G`.
  factory Element.generator() => withWipedScratch((arena) {
    final out = arena.allocStruct<Decaf448ElementStruct>(elementLen);
    final rc = Decaf448Ffi.elementGenerator(out);
    if (rc != decaf448Ok) {
      throw Decaf448Exception.fromStatus(rc);
    }
    return Element._(arena.readBytes(out, elementLen));
  });

  /// Validates that [bytes] is 56 bytes long and a canonical RFC 9496 Section 5.3.1 encoding.
  static void validate(Uint8List bytes) {
    requireFixedBytes(bytes, elementLen);
    withWipedScratch((arena) {
      final staged = arena.stageFixed<Decaf448ElementStruct>(bytes, elementLen);
      if (Decaf448Ffi.elementValidate(staged) != decaf448Ok) {
        throw const InvalidElementException();
      }
    });
  }

  /// Decodes and validates a canonical 56-byte RFC 9496 Decaf448 encoding.
  factory Element.decode(Uint8List bytes) {
    validate(bytes);
    return Element._(Uint8List.fromList(bytes));
  }

  /// Alias for [Element.decode].
  factory Element.fromBytes(Uint8List bytes) => Element.decode(bytes);

  /// Decodes a 112-character hexadecimal string into an [Element].
  factory Element.fromHex(String hex) => Element.decode(
    decodeHex(hex, expectedByteLen: elementLen, wipeOnError: false),
  );

  /// Computes `scalar * G` in constant time with respect to [scalar].
  static Element scalarMulBase(Scalar scalar) => withWipedScratch((arena) {
    final out = arena.allocStruct<Decaf448ElementStruct>(elementLen);
    final rc = scalar.withPointer(
      (sPtr) => Decaf448Ffi.elementScalarmulBase(out, sPtr),
    );
    if (rc != decaf448Ok) {
      throw Decaf448Exception.fromStatus(rc);
    }
    return Element._(arena.readBytes(out, elementLen));
  });

  /// Whether this element is the group identity in constant time.
  bool get isIdentity => withWipedScratch((arena) {
    final a = arena.stageFixed<Decaf448ElementStruct>(_rawBytes, elementLen);
    final id = arena.allocStruct<Decaf448ElementStruct>(elementLen);
    Decaf448Ffi.elementIdentity(id);
    return Decaf448Ffi.elementEqual(a, id) == decaf448Ok;
  });

  /// Returns a fresh 56-byte canonical RFC 9496 encoding copy.
  Uint8List encode() => Uint8List.fromList(_rawBytes);

  /// Alias for [encode].
  Uint8List toBytes() => encode();

  /// Encodes this element as lowercase hexadecimal.
  String toHex() => encodeHexLower(_rawBytes);

  /// Encodes this element as uppercase hexadecimal.
  String toUpperHex() => encodeHexUpper(_rawBytes);

  /// Computes `2 * this` in the Decaf448 group.
  Element double() => this + this;

  /// Alias for [double].
  Element doubled() => double();

  /// Computes `scalar * this` in constant time with respect to [scalar].
  Element scalarMul(Scalar scalar) => withWipedScratch((arena) {
    final p = arena.stageFixed<Decaf448ElementStruct>(_rawBytes, elementLen);
    final out = arena.allocStruct<Decaf448ElementStruct>(elementLen);
    final rc = scalar.withPointer(
      (sPtr) => Decaf448Ffi.elementScalarmul(out, p, sPtr),
    );
    if (rc != decaf448Ok) {
      throw Decaf448Exception.fromStatus(rc);
    }
    return Element._(arena.readBytes(out, elementLen));
  });

  /// Computes `this + rhs` in the Decaf448 group.
  Element add(Element rhs) => withWipedScratch((arena) {
    final a = arena.stageFixed<Decaf448ElementStruct>(_rawBytes, elementLen);
    final b = arena.stageFixed<Decaf448ElementStruct>(rhs._rawBytes, elementLen);
    final out = arena.allocStruct<Decaf448ElementStruct>(elementLen);
    final rc = Decaf448Ffi.elementAdd(out, a, b);
    if (rc != decaf448Ok) {
      throw Decaf448Exception.fromStatus(rc);
    }
    return Element._(arena.readBytes(out, elementLen));
  });

  /// Computes `this - rhs` in the Decaf448 group.
  Element sub(Element rhs) => withWipedScratch((arena) {
    final a = arena.stageFixed<Decaf448ElementStruct>(_rawBytes, elementLen);
    final b = arena.stageFixed<Decaf448ElementStruct>(rhs._rawBytes, elementLen);
    final out = arena.allocStruct<Decaf448ElementStruct>(elementLen);
    final rc = Decaf448Ffi.elementSub(out, a, b);
    if (rc != decaf448Ok) {
      throw Decaf448Exception.fromStatus(rc);
    }
    return Element._(arena.readBytes(out, elementLen));
  });

  /// Computes `-this` in the Decaf448 group.
  Element neg() => withWipedScratch((arena) {
    final a = arena.stageFixed<Decaf448ElementStruct>(_rawBytes, elementLen);
    final out = arena.allocStruct<Decaf448ElementStruct>(elementLen);
    final rc = Decaf448Ffi.elementNeg(out, a);
    if (rc != decaf448Ok) {
      throw Decaf448Exception.fromStatus(rc);
    }
    return Element._(arena.readBytes(out, elementLen));
  });

  Element operator +(Element rhs) => add(rhs);
  Element operator -(Element rhs) => sub(rhs);
  Element operator -() => neg();
  Element operator *(Scalar scalar) => scalarMul(scalar);

  bool operator <(Element other) => compareTo(other) < 0;
  bool operator <=(Element other) => compareTo(other) <= 0;
  bool operator >(Element other) => compareTo(other) > 0;
  bool operator >=(Element other) => compareTo(other) >= 0;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    if (other is! Element) return false;
    return withWipedScratch((arena) {
      final a = arena.stageFixed<Decaf448ElementStruct>(_rawBytes, elementLen);
      final b = arena.stageFixed<Decaf448ElementStruct>(
        other._rawBytes,
        elementLen,
      );
      return Decaf448Ffi.elementEqual(a, b) == decaf448Ok;
    });
  }

  @override
  int get hashCode => Object.hashAll(_rawBytes);

  @override
  int compareTo(Element other) => compareUnsignedLex(_rawBytes, other._rawBytes);

  @override
  String toString() => toHex();
}
