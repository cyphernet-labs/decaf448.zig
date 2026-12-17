import { Decaf448Error, ErrorCode } from './error.js';

export const CUSTOM_INSPECT = Symbol.for('nodejs.util.inspect.custom');

export const secretFinalizer =
  typeof FinalizationRegistry !== 'undefined'
    ? new FinalizationRegistry((buf) => {
        if (buf instanceof Uint8Array) {
          buf.fill(0);
        }
      })
    : null;

/**
 * Overwrites a `Uint8Array` (or `ArrayBufferView`) with zeros in place.
 */
export function zeroize(buf) {
  if (buf instanceof Uint8Array) {
    buf.fill(0);
    return;
  }
  if (ArrayBuffer.isView(buf)) {
    new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength).fill(0);
    return;
  }
  throw new TypeError('zeroize expects a Uint8Array or ArrayBufferView');
}

export function requireUint8Array(value, label = 'input') {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${label} must be a Uint8Array`);
  }
  return value;
}

export function requireFixedBytes(
  value,
  expectedLen,
  label = 'input',
  ErrorClass = Decaf448Error,
) {
  requireUint8Array(value, label);
  if (value.length !== expectedLen) {
    throw ErrorClass.invalidLength(expectedLen, value.length);
  }
  return value;
}

/**
 * Constant-time equality over two `Uint8Array` buffers when their lengths match.
 */
export function ctEq(a, b) {
  requireUint8Array(a, 'a');
  requireUint8Array(b, 'b');
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Constant-time all-zero check over a `Uint8Array`.
 */
export function ctIsZero(a) {
  requireUint8Array(a, 'input');
  let acc = 0;
  for (let i = 0; i < a.length; i++) {
    acc |= a[i];
  }
  return acc === 0;
}

/**
 * Unsigned lexicographical byte comparison (`-1`, `0`, `+1`).
 */
export function compareBytesLex(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) {
      return a[i] < b[i] ? -1 : 1;
    }
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

const HEX_LOWER = '0123456789abcdef';
const HEX_UPPER = '0123456789ABCDEF';

export function encodeHexLower(bytes) {
  requireUint8Array(bytes, 'bytes');
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out += HEX_LOWER[b >>> 4] + HEX_LOWER[b & 0x0f];
  }
  return out;
}

export function encodeHexUpper(bytes) {
  requireUint8Array(bytes, 'bytes');
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    out += HEX_UPPER[b >>> 4] + HEX_UPPER[b & 0x0f];
  }
  return out;
}

export function encodeHex(bytes, uppercase = false) {
  return uppercase ? encodeHexUpper(bytes) : encodeHexLower(bytes);
}

function decodeNibble(code) {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  return -1;
}

/**
 * Decodes a hexadecimal string into a `Uint8Array`.
 *
 * If `expectedByteLen` is provided, requires `str.length === expectedByteLen * 2`;
 * otherwise requires an even-length string. When `wipeOnErr` is `true`, wipes any
 * partially decoded bytes before throwing `Decaf448Error(INVALID_HEX)`.
 */
export function decodeHex(str, expectedByteLen = undefined, wipeOnErr = false) {
  if (typeof str !== 'string') {
    throw new TypeError('hex string must be a string');
  }
  if (expectedByteLen !== undefined) {
    if (str.length !== expectedByteLen * 2) {
      throw new Decaf448Error(ErrorCode.INVALID_HEX);
    }
  } else if ((str.length & 1) !== 0) {
    throw new Decaf448Error(ErrorCode.INVALID_HEX);
  }

  const outLen = expectedByteLen ?? str.length >>> 1;
  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    const hi = decodeNibble(str.charCodeAt(2 * i));
    const lo = decodeNibble(str.charCodeAt(2 * i + 1));
    if (hi < 0 || lo < 0) {
      if (wipeOnErr) {
        out.fill(0);
      }
      throw new Decaf448Error(ErrorCode.INVALID_HEX);
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}
