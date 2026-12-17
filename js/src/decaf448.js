import {
  DECAF448_ELEMENT_LEN,
  DECAF448_OK,
  DECAF448_SCALAR_LEN,
  DECAF448_WIDE_SCALAR_LEN,
  LAYOUTS,
  withScratch,
} from './_wasm.js';
import { Decaf448Error, ErrorCode } from './error.js';
import {
  CUSTOM_INSPECT,
  compareBytesLex,
  ctEq,
  ctIsZero,
  decodeHex,
  encodeHexLower,
  encodeHexUpper,
  requireFixedBytes,
  secretFinalizer,
  zeroize,
} from './util.js';

export const SCALAR_LEN = DECAF448_SCALAR_LEN;
export const WIDE_SCALAR_LEN = DECAF448_WIDE_SCALAR_LEN;
export const ELEMENT_LEN = DECAF448_ELEMENT_LEN;

const PRIVATE_CTOR = Symbol('decaf448.privateCtor');

function registerSecret(target, bytes) {
  secretFinalizer?.register(target, bytes, target);
}

/**
 * Canonical element of the Decaf448 scalar field `Z_l` (`[0, l - 1]`).
 */
export class Scalar {
  static LEN = SCALAR_LEN;
  static WIDE_LEN = WIDE_SCALAR_LEN;

  #bytes;
  #zeroized = false;

  constructor(token, validatedBytes) {
    if (token !== PRIVATE_CTOR) {
      throw new TypeError('Use Scalar.fromBytes / Scalar.fromWideBytes / Scalar.fromHex');
    }
    this.#bytes = validatedBytes;
    registerSecret(this, this.#bytes);
  }

  #requireLive() {
    if (this.#zeroized) {
      throw new Decaf448Error(ErrorCode.INVALID_SCALAR, 'Scalar has been zeroized');
    }
    return this.#bytes;
  }

  static _fromValidatedBytes(bytes) {
    return new Scalar(PRIVATE_CTOR, bytes);
  }

  _borrowBytes() {
    return this.#requireLive();
  }

  static zero() {
    return new Scalar(PRIVATE_CTOR, new Uint8Array(SCALAR_LEN));
  }

  static one() {
    const out = new Uint8Array(SCALAR_LEN);
    out[0] = 1;
    return new Scalar(PRIVATE_CTOR, out);
  }

  static fromBigInt(value) {
    if (typeof value !== 'bigint') {
      throw new TypeError('value must be a bigint');
    }
    if (value < 0n) {
      throw new Decaf448Error(ErrorCode.INVALID_SCALAR);
    }
    const buf = new Uint8Array(SCALAR_LEN);
    let rem = value;
    for (let i = 0; i < SCALAR_LEN; i++) {
      buf[i] = Number(rem & 0xffn);
      rem >>= 8n;
    }
    if (rem !== 0n) {
      zeroize(buf);
      throw new Decaf448Error(ErrorCode.INVALID_SCALAR);
    }
    try {
      return Scalar.fromBytes(buf);
    } finally {
      zeroize(buf);
    }
  }

  static fromInt(value) {
    if (typeof value === 'bigint') {
      return Scalar.fromBigInt(value);
    }
    if (!Number.isSafeInteger(value)) {
      throw new TypeError('value must be a safe integer or bigint');
    }
    return Scalar.fromBigInt(BigInt(value));
  }

  static validate(bytes) {
    requireFixedBytes(bytes, SCALAR_LEN, 'scalar');
    const rc = withScratch((arena, exp) => {
      const ptr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, bytes);
      return exp.decaf448_scalar_validate(ptr);
    });
    if (rc !== DECAF448_OK) {
      throw new Decaf448Error(ErrorCode.INVALID_SCALAR);
    }
  }

  static fromBytes(bytes) {
    Scalar.validate(bytes);
    return new Scalar(PRIVATE_CTOR, bytes.slice());
  }

  static fromSlice(bytes) {
    return Scalar.fromBytes(bytes);
  }

  static fromWideBytes(wideBytes) {
    requireFixedBytes(wideBytes, WIDE_SCALAR_LEN, 'wideScalar');
    const reduced = withScratch((arena, exp) => {
      const widePtr = arena.writeStructBytes(LAYOUTS.decaf448_wide_scalar_t, wideBytes);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_scalar_t);
      const rc = exp.decaf448_scalar_reduce_wide(outPtr, widePtr);
      if (rc !== DECAF448_OK) {
        throw Decaf448Error.fromStatus(rc);
      }
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(PRIVATE_CTOR, reduced);
  }

  static fromBytesWide(wideBytes) {
    return Scalar.fromWideBytes(wideBytes);
  }

  static fromHex(hex) {
    const decoded = decodeHex(hex, SCALAR_LEN, true);
    try {
      return Scalar.fromBytes(decoded);
    } finally {
      zeroize(decoded);
    }
  }

  isZero() {
    return ctIsZero(this.#requireLive());
  }

  toBytes() {
    return this.#requireLive().slice();
  }

  toBigInt() {
    const raw = this.#requireLive();
    let acc = 0n;
    for (let i = SCALAR_LEN - 1; i >= 0; i--) {
      acc = (acc << 8n) | BigInt(raw[i]);
    }
    return acc;
  }

  toHex() {
    return encodeHexLower(this.#requireLive());
  }

  toUpperHex() {
    return encodeHexUpper(this.#requireLive());
  }

  clone() {
    return new Scalar(PRIVATE_CTOR, this.#requireLive().slice());
  }

  add(rhs) {
    if (!(rhs instanceof Scalar)) {
      throw new TypeError('rhs must be a Scalar');
    }
    const a = this.#requireLive();
    const b = rhs.#requireLive();
    const out = withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, a);
      const bPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, b);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_scalar_t);
      const rc = exp.decaf448_scalar_add(outPtr, aPtr, bPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(PRIVATE_CTOR, out);
  }

  addMod(rhs) {
    return this.add(rhs);
  }

  sub(rhs) {
    if (!(rhs instanceof Scalar)) {
      throw new TypeError('rhs must be a Scalar');
    }
    const a = this.#requireLive();
    const b = rhs.#requireLive();
    const out = withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, a);
      const bPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, b);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_scalar_t);
      const rc = exp.decaf448_scalar_sub(outPtr, aPtr, bPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(PRIVATE_CTOR, out);
  }

  subMod(rhs) {
    return this.sub(rhs);
  }

  mul(rhs) {
    if (rhs instanceof Element) {
      return rhs.scalarMul(this);
    }
    if (!(rhs instanceof Scalar)) {
      throw new TypeError('rhs must be a Scalar or Element');
    }
    const a = this.#requireLive();
    const b = rhs.#requireLive();
    const out = withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, a);
      const bPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, b);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_scalar_t);
      const rc = exp.decaf448_scalar_mul(outPtr, aPtr, bPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(PRIVATE_CTOR, out);
  }

  mulMod(rhs) {
    if (!(rhs instanceof Scalar)) {
      throw new TypeError('rhs must be a Scalar');
    }
    return this.mul(rhs);
  }

  neg() {
    const a = this.#requireLive();
    const out = withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, a);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_scalar_t);
      const rc = exp.decaf448_scalar_neg(outPtr, aPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, SCALAR_LEN);
    });
    return new Scalar(PRIVATE_CTOR, out);
  }

  negMod() {
    return this.neg();
  }

  equals(other) {
    if (!(other instanceof Scalar)) return false;
    if (this.#zeroized || other.#zeroized) return false;
    return ctEq(this.#bytes, other.#bytes);
  }

  zeroize() {
    if (!this.#zeroized) {
      zeroize(this.#bytes);
      secretFinalizer?.unregister(this);
      this.#zeroized = true;
    }
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return this.#zeroized ? 'Scalar([ZEROIZED])' : 'Scalar([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }
}

/**
 * Canonical RFC 9496 **Decaf448** prime-order elliptic curve group element (`56` bytes).
 */
export class Element {
  static LEN = ELEMENT_LEN;

  #bytes;

  constructor(token, validatedBytes) {
    if (token !== PRIVATE_CTOR) {
      throw new TypeError('Use Element.fromBytes / Element.decode / Element.identity / Element.generator');
    }
    this.#bytes = validatedBytes;
  }

  static _fromValidatedBytes(bytes) {
    return new Element(PRIVATE_CTOR, bytes);
  }

  _borrowBytes() {
    return this.#bytes;
  }

  static identity() {
    const bytes = withScratch((arena, exp) => {
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_element_t);
      const rc = exp.decaf448_element_identity(outPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(PRIVATE_CTOR, bytes);
  }

  static generator() {
    const bytes = withScratch((arena, exp) => {
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_element_t);
      const rc = exp.decaf448_element_generator(outPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(PRIVATE_CTOR, bytes);
  }

  static validate(bytes) {
    requireFixedBytes(bytes, ELEMENT_LEN, 'element');
    const rc = withScratch((arena, exp) => {
      const ptr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, bytes);
      return exp.decaf448_element_validate(ptr);
    });
    if (rc !== DECAF448_OK) {
      throw new Decaf448Error(ErrorCode.INVALID_ELEMENT);
    }
  }

  static decode(bytes) {
    Element.validate(bytes);
    return new Element(PRIVATE_CTOR, bytes.slice());
  }

  static fromBytes(bytes) {
    return Element.decode(bytes);
  }

  static fromSlice(bytes) {
    return Element.decode(bytes);
  }

  static fromHex(hex) {
    return Element.decode(decodeHex(hex, ELEMENT_LEN, false));
  }

  static scalarMulBase(scalar) {
    if (!(scalar instanceof Scalar)) {
      throw new TypeError('scalar must be a Scalar');
    }
    const sBytes = scalar._borrowBytes();
    const out = withScratch((arena, exp) => {
      const sPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, sBytes);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_element_t);
      const rc = exp.decaf448_element_scalarmul_base(outPtr, sPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(PRIVATE_CTOR, out);
  }

  isIdentity() {
    return withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, this.#bytes);
      const idPtr = arena.allocStruct(LAYOUTS.decaf448_element_t);
      exp.decaf448_element_identity(idPtr);
      return exp.decaf448_element_equal(aPtr, idPtr) === DECAF448_OK;
    });
  }

  encode() {
    return this.#bytes.slice();
  }

  toBytes() {
    return this.#bytes.slice();
  }

  toHex() {
    return encodeHexLower(this.#bytes);
  }

  toUpperHex() {
    return encodeHexUpper(this.#bytes);
  }

  double() {
    return this.add(this);
  }

  scalarMul(scalar) {
    if (!(scalar instanceof Scalar)) {
      throw new TypeError('scalar must be a Scalar');
    }
    const sBytes = scalar._borrowBytes();
    const out = withScratch((arena, exp) => {
      const pPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, this.#bytes);
      const sPtr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, sBytes);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_element_t);
      const rc = exp.decaf448_element_scalarmul(outPtr, pPtr, sPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(PRIVATE_CTOR, out);
  }

  add(rhs) {
    if (!(rhs instanceof Element)) {
      throw new TypeError('rhs must be an Element');
    }
    const out = withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, this.#bytes);
      const bPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, rhs.#bytes);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_element_t);
      const rc = exp.decaf448_element_add(outPtr, aPtr, bPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(PRIVATE_CTOR, out);
  }

  sub(rhs) {
    if (!(rhs instanceof Element)) {
      throw new TypeError('rhs must be an Element');
    }
    const out = withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, this.#bytes);
      const bPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, rhs.#bytes);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_element_t);
      const rc = exp.decaf448_element_sub(outPtr, aPtr, bPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(PRIVATE_CTOR, out);
  }

  neg() {
    const out = withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, this.#bytes);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_element_t);
      const rc = exp.decaf448_element_neg(outPtr, aPtr);
      if (rc !== DECAF448_OK) throw Decaf448Error.fromStatus(rc);
      return arena.readBytes(outPtr, ELEMENT_LEN);
    });
    return new Element(PRIVATE_CTOR, out);
  }

  equals(other) {
    if (!(other instanceof Element)) return false;
    return withScratch((arena, exp) => {
      const aPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, this.#bytes);
      const bPtr = arena.writeStructBytes(LAYOUTS.decaf448_element_t, other.#bytes);
      return exp.decaf448_element_equal(aPtr, bPtr) === DECAF448_OK;
    });
  }

  compare(other) {
    if (!(other instanceof Element)) {
      throw new TypeError('other must be an Element');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `Element(${this.toHex()})`;
  }
}
