import 'ffi.dart';

/// Machine-readable error codes for [Decaf448Exception] variants.
enum Decaf448ErrorCode {
  invalidScalar,
  invalidElement,
  invalidSecretKey,
  invalidPublicKey,
  invalidTweak,
  invalidLength,
  invalidHex,
}

/// Base exception thrown by Decaf448 operations.
///
/// Open for subclassing so downstream Dart/Flutter protocol packages
/// (`x448decaf`, `schnorr448`) can extend [Decaf448Exception].
class Decaf448Exception implements Exception {
  final Decaf448ErrorCode code;
  final String message;

  const Decaf448Exception(this.code, this.message);

  /// Maps a negative `decaf448_status_t` C ABI status code to a typed [Decaf448Exception].
  factory Decaf448Exception.fromStatus(int rc, {bool keyIsPublic = false}) {
    switch (rc) {
      case decaf448ErrInvalidScalar:
        return const InvalidScalarException();
      case decaf448ErrInvalidElement:
        return const InvalidElementException();
      case decaf448ErrInvalidKey:
        return keyIsPublic
            ? const InvalidPublicKeyException()
            : const InvalidSecretKeyException();
      case decaf448ErrInvalidTweak:
        return const InvalidTweakException();
      default:
        throw StateError('Unexpected libdecaf448 status code: $rc');
    }
  }

  @override
  String toString() => 'Decaf448Exception(${code.name}): $message';
}

/// Thrown when a scalar encoding is non-canonical (`>= l`), negative, or zeroized.
final class InvalidScalarException extends Decaf448Exception {
  const InvalidScalarException([
    String message = 'Invalid canonical Decaf448 scalar (expected value in [0, l - 1])',
  ]) : super(Decaf448ErrorCode.invalidScalar, message);
}

/// Thrown when a 56-byte Decaf448 group element fails RFC 9496 Section 5.3.1 decoding.
final class InvalidElementException extends Decaf448Exception {
  const InvalidElementException([
    String message = 'Invalid canonical RFC 9496 Decaf448 element encoding',
  ]) : super(Decaf448ErrorCode.invalidElement, message);
}

/// Thrown when a secret key is zero, `>= l`, cancelled by tweaking, or zeroized.
final class InvalidSecretKeyException extends Decaf448Exception {
  const InvalidSecretKeyException([
    String message =
        'Invalid Decaf448 secret key (expected canonical non-zero scalar in [1, l - 1])',
  ]) : super(Decaf448ErrorCode.invalidSecretKey, message);
}

/// Thrown when a public key is invalid or encodes the group identity element.
final class InvalidPublicKeyException extends Decaf448Exception {
  const InvalidPublicKeyException([
    String message =
        'Invalid Decaf448 public key (expected canonical non-identity group element)',
  ]) : super(Decaf448ErrorCode.invalidPublicKey, message);
}

/// Thrown when a tweak is non-canonical (`>= l`) or zeroized.
final class InvalidTweakException extends Decaf448Exception {
  const InvalidTweakException([
    String message = 'Invalid Decaf448 tweak (expected canonical scalar in [0, l - 1])',
  ]) : super(Decaf448ErrorCode.invalidTweak, message);
}

/// Thrown when an input byte buffer does not match the expected fixed byte length.
final class InvalidLengthException extends Decaf448Exception {
  final int expected;
  final int actual;

  InvalidLengthException({required this.expected, required this.actual})
    : super(
        Decaf448ErrorCode.invalidLength,
        'Invalid byte length: expected $expected bytes, got $actual',
      );
}

/// Thrown when a hexadecimal string has an invalid length or non-hex characters.
final class InvalidHexException extends Decaf448Exception {
  const InvalidHexException([
    String message = 'Invalid hexadecimal string',
  ]) : super(Decaf448ErrorCode.invalidHex, message);
}
