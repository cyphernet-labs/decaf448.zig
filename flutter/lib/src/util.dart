import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'error.dart';
import 'ffi.dart';

final class _SecretToken {
  Pointer<Uint8> ptr;
  final int byteSize;
  bool closed = false;

  _SecretToken(this.ptr, this.byteSize);

  void wipeAndFree() {
    if (!closed) {
      closed = true;
      final p = ptr;
      ptr = nullptr;
      if (p != nullptr) {
        if (byteSize > 0) {
          Decaf448Ffi.zeroize(p.cast<Void>(), byteSize);
        }
        calloc.free(p);
      }
    }
  }
}

/// Off-heap native buffer for secret cryptographic material that wipes its
/// bytes via `decaf448_zeroize` on deterministic [zeroize]/[close]/[dispose]
/// or automatically upon Dart GC reachability via [Finalizer].
///
/// Exported so downstream Flutter/Dart packages (`x448decaf`, `schnorr448`) can
/// manage off-heap secret structs without duplicating native cleanup logic.
final class SecretPointer implements Finalizable {
  static final Finalizer<_SecretToken> _finalizer = Finalizer<_SecretToken>(
    (token) => token.wipeAndFree(),
  );

  final _SecretToken _token;

  SecretPointer._(this._token) {
    _finalizer.attach(this, _token, detach: this);
  }

  /// Allocates a zero-initialized off-heap secret buffer of [byteSize] bytes.
  factory SecretPointer.allocate(int byteSize) {
    if (byteSize < 0) {
      throw ArgumentError.value(byteSize, 'byteSize', 'Must be non-negative');
    }
    final allocLen = byteSize == 0 ? 1 : byteSize;
    final ptr = calloc<Uint8>(allocLen);
    return SecretPointer._(_SecretToken(ptr, byteSize));
  }

  /// Allocates an off-heap secret buffer initialized with a copy of [bytes].
  factory SecretPointer.copyOf(Uint8List bytes) {
    final sp = SecretPointer.allocate(bytes.length);
    if (bytes.isNotEmpty) {
      sp._token.ptr.asTypedList(bytes.length).setAll(0, bytes);
    }
    return sp;
  }

  /// Byte length of this off-heap secret buffer.
  int get byteSize => _token.byteSize;

  /// Whether this secret buffer has been zeroized and freed.
  bool get isClosed => _token.closed;

  /// Invokes [block] with the native off-heap pointer while keeping `this` live,
  /// or throws [closedError] if already zeroized.
  R withPointer<R>(
    Decaf448Exception Function() closedError,
    R Function(Pointer<Uint8> ptr) block,
  ) {
    if (_token.closed || _token.ptr == nullptr) {
      throw closedError();
    }
    return block(_token.ptr);
  }

  /// Copies the off-heap bytes into a fresh [Uint8List], or throws [closedError] if closed.
  Uint8List toBytes(Decaf448Exception Function() closedError) =>
      withPointer(closedError, (ptr) {
        final out = Uint8List(_token.byteSize);
        if (_token.byteSize > 0) {
          out.setAll(0, ptr.asTypedList(_token.byteSize));
        }
        return out;
      });

  /// Allocates an independent off-heap [SecretPointer] copy, or throws [closedError] if closed.
  SecretPointer clone(Decaf448Exception Function() closedError) =>
      withPointer(closedError, (ptr) {
        final dup = SecretPointer.allocate(_token.byteSize);
        if (_token.byteSize > 0) {
          dup._token.ptr
              .asTypedList(_token.byteSize)
              .setAll(0, ptr.asTypedList(_token.byteSize));
        }
        return dup;
      });

  /// Deterministically wipes the native buffer via `decaf448_zeroize` and frees it.
  void zeroize() {
    if (!_token.closed) {
      _finalizer.detach(this);
      _token.wipeAndFree();
    }
  }

  /// Alias for [zeroize].
  void close() => zeroize();

  /// Flutter-idiomatic alias for [zeroize].
  void dispose() => zeroize();
}

/// Scoped off-heap scratch allocator that wipes every temporary native buffer
/// via `decaf448_zeroize` before freeing it.
final class ScratchArena {
  final List<(Pointer<Uint8>, int)> _allocs = [];

  /// Allocates a zeroed off-heap buffer of [byteLen] bytes tracked for wiping.
  Pointer<Uint8> allocBytes(int byteLen) {
    final actual = byteLen <= 0 ? 1 : byteLen;
    final ptr = calloc<Uint8>(actual);
    _allocs.add((ptr, actual));
    return ptr;
  }

  /// Stages [bytes] into a freshly allocated off-heap buffer of [expectedLen] bytes.
  Pointer<T> stageFixed<T extends NativeType>(Uint8List bytes, int expectedLen) {
    requireFixedBytes(bytes, expectedLen);
    final ptr = allocBytes(expectedLen);
    if (expectedLen > 0) {
      ptr.asTypedList(expectedLen).setAll(0, bytes);
    }
    return ptr.cast<T>();
  }

  /// Allocates a zeroed off-heap struct buffer of [byteLen] bytes.
  Pointer<T> allocStruct<T extends NativeType>(int byteLen) =>
      allocBytes(byteLen).cast<T>();

  /// Copies [byteLen] bytes out of [ptr] into a fresh [Uint8List].
  Uint8List readBytes<T extends NativeType>(Pointer<T> ptr, int byteLen) {
    final out = Uint8List(byteLen);
    if (byteLen > 0) {
      out.setAll(0, ptr.cast<Uint8>().asTypedList(byteLen));
    }
    return out;
  }

  void _wipeAndFreeAll() {
    for (final (ptr, len) in _allocs) {
      Decaf448Ffi.zeroize(ptr.cast<Void>(), len);
      calloc.free(ptr);
    }
    _allocs.clear();
  }
}

/// Runs [block] with a [ScratchArena] whose allocations are wiped via `decaf448_zeroize` in `finally`.
R withWipedScratch<R>(R Function(ScratchArena arena) block) {
  final arena = ScratchArena();
  try {
    return block(arena);
  } finally {
    arena._wipeAndFreeAll();
  }
}

/// Overwrites all bytes in [bytes] with zeros in place.
void zeroize(Uint8List bytes) {
  if (bytes.isEmpty) return;
  bytes.fillRange(0, bytes.length, 0);
  var sink = 0;
  for (var i = 0; i < bytes.length; i++) {
    sink |= bytes[i];
  }
  if (sink != 0) {
    throw StateError('Failed to zeroize Uint8List');
  }
}

/// Non-shadowed alias for [zeroize] usable inside classes that define `.zeroize()`.
void zeroizeBytes(Uint8List bytes) => zeroize(bytes);

/// Overwrites [byteLen] bytes starting at [ptr] with zeros via `decaf448_zeroize`.
void zeroizePointer(Pointer<Void> ptr, int byteLen) {
  if (ptr == nullptr || byteLen <= 0) return;
  Decaf448Ffi.zeroize(ptr, byteLen);
}

/// Verifies `bytes.length == expectedLen`, throwing [InvalidLengthException] otherwise.
Uint8List requireFixedBytes(Uint8List bytes, int expectedLen) {
  if (bytes.length != expectedLen) {
    throw InvalidLengthException(expected: expectedLen, actual: bytes.length);
  }
  return bytes;
}

/// Compares two [Uint8List] buffers in constant time when their lengths match.
bool ctEq(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// Checks whether all bytes in [bytes] equal zero in constant time.
bool ctIsZero(Uint8List bytes) {
  var acc = 0;
  for (var i = 0; i < bytes.length; i++) {
    acc |= bytes[i];
  }
  return acc == 0;
}

/// Compares two [Uint8List] buffers in unsigned byte-lexicographical order (`<0`, `0`, `>0`).
int compareUnsignedLex(Uint8List a, Uint8List b) {
  final minLen = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < minLen; i++) {
    final ua = a[i];
    final ub = b[i];
    if (ua != ub) {
      return ua.compareTo(ub);
    }
  }
  return a.length.compareTo(b.length);
}

const String _hexLowerChars = '0123456789abcdef';
const String _hexUpperChars = '0123456789ABCDEF';

/// Encodes [bytes] as lowercase hexadecimal.
String encodeHexLower(Uint8List bytes) => encodeHex(bytes, uppercase: false);

/// Encodes [bytes] as uppercase hexadecimal.
String encodeHexUpper(Uint8List bytes) => encodeHex(bytes, uppercase: true);

/// Encodes [bytes] as lowercase or uppercase hexadecimal.
String encodeHex(Uint8List bytes, {bool uppercase = false}) {
  final table = uppercase ? _hexUpperChars : _hexLowerChars;
  final codes = Uint16List(bytes.length * 2);
  for (var i = 0; i < bytes.length; i++) {
    final v = bytes[i];
    codes[2 * i] = table.codeUnitAt(v >> 4);
    codes[2 * i + 1] = table.codeUnitAt(v & 0x0f);
  }
  return String.fromCharCodes(codes);
}

int _decodeNibble(int codeUnit) {
  if (codeUnit >= 0x30 && codeUnit <= 0x39) {
    return codeUnit - 0x30;
  }
  if (codeUnit >= 0x61 && codeUnit <= 0x66) {
    return codeUnit - 0x61 + 10;
  }
  if (codeUnit >= 0x41 && codeUnit <= 0x46) {
    return codeUnit - 0x41 + 10;
  }
  return -1;
}

/// Decodes a hexadecimal string into a [Uint8List].
///
/// When [expectedByteLen] is non-null, requires `hex.length == expectedByteLen * 2`;
/// when [wipeOnError] is `true`, securely wipes partially decoded secret bytes on failure.
Uint8List decodeHex(
  String hex, {
  int? expectedByteLen,
  bool wipeOnError = false,
}) {
  if (expectedByteLen != null) {
    if (hex.length != expectedByteLen * 2) {
      throw const InvalidHexException();
    }
  } else if ((hex.length & 1) != 0) {
    throw const InvalidHexException();
  }

  final outLen = expectedByteLen ?? (hex.length >> 1);
  final out = Uint8List(outLen);
  for (var i = 0; i < outLen; i++) {
    final hi = _decodeNibble(hex.codeUnitAt(2 * i));
    final lo = _decodeNibble(hex.codeUnitAt(2 * i + 1));
    if (hi < 0 || lo < 0) {
      if (wipeOnError) {
        zeroize(out);
      }
      throw const InvalidHexException();
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}
