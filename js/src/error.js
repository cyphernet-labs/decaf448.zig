import {
  DECAF448_ERR_INVALID_ELEMENT,
  DECAF448_ERR_INVALID_KEY,
  DECAF448_ERR_INVALID_SCALAR,
  DECAF448_ERR_INVALID_TWEAK,
} from './_wasm.js';

export const ErrorCode = Object.freeze({
  INVALID_SCALAR: 'INVALID_SCALAR',
  INVALID_ELEMENT: 'INVALID_ELEMENT',
  INVALID_SECRET_KEY: 'INVALID_SECRET_KEY',
  INVALID_PUBLIC_KEY: 'INVALID_PUBLIC_KEY',
  INVALID_TWEAK: 'INVALID_TWEAK',
  INVALID_LENGTH: 'INVALID_LENGTH',
  INVALID_HEX: 'INVALID_HEX',
});

const CODE_MESSAGES = Object.freeze({
  [ErrorCode.INVALID_SCALAR]: 'non-canonical Decaf448 scalar encoding (>= l)',
  [ErrorCode.INVALID_ELEMENT]: 'invalid canonical RFC 9496 Decaf448 element encoding',
  [ErrorCode.INVALID_SECRET_KEY]:
    'invalid Decaf448 secret key (zero, >= l, or tweak cancellation)',
  [ErrorCode.INVALID_PUBLIC_KEY]:
    'invalid Decaf448 public key (invalid encoding, identity, or tweak cancellation)',
  [ErrorCode.INVALID_TWEAK]: 'non-canonical Decaf448 tweak scalar (>= l)',
  [ErrorCode.INVALID_HEX]: 'invalid hexadecimal string',
});

/**
 * Error class thrown by `decaf448` operations.
 *
 * Subclass-friendly (`X448DecafError extends Decaf448Error`,
 * `Schnorr448Error extends Decaf448Error`) so downstream protocol errors are
 * catchable as `Decaf448Error`.
 */
export class Decaf448Error extends Error {
  constructor(code, message, details) {
    const msg =
      message ??
      (code === ErrorCode.INVALID_LENGTH && details
        ? `invalid byte length: expected ${details.expected} bytes, got ${details.actual}`
        : (CODE_MESSAGES[code] ?? String(code)));
    super(msg);
    this.name = new.target.name;
    this.code = code;
    if (details?.expected !== undefined) {
      this.expected = details.expected;
    }
    if (details?.actual !== undefined) {
      this.actual = details.actual;
    }
  }

  static invalidLength(expected, actual) {
    return new this(ErrorCode.INVALID_LENGTH, undefined, { expected, actual });
  }

  static fromStatus(rc, keyIsPublic = false) {
    switch (rc) {
      case DECAF448_ERR_INVALID_SCALAR:
        return new this(ErrorCode.INVALID_SCALAR);
      case DECAF448_ERR_INVALID_ELEMENT:
        return new this(ErrorCode.INVALID_ELEMENT);
      case DECAF448_ERR_INVALID_KEY:
        return new this(keyIsPublic ? ErrorCode.INVALID_PUBLIC_KEY : ErrorCode.INVALID_SECRET_KEY);
      case DECAF448_ERR_INVALID_TWEAK:
        return new this(ErrorCode.INVALID_TWEAK);
      default:
        throw new Error(`unexpected libdecaf448 C ABI status code: ${rc}`);
    }
  }
}
