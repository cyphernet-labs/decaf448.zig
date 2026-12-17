import {
  DECAF448_OK,
  DECAF448_PUBKEY_LEN,
  DECAF448_SCALAR_LEN,
  DECAF448_WIDE_SCALAR_LEN,
  LAYOUTS,
  withScratch,
} from './_wasm.js';
import { Element, Scalar } from './decaf448.js';
import { Decaf448Error, ErrorCode } from './error.js';
import {
  CUSTOM_INSPECT,
  compareBytesLex,
  ctEq,
  decodeHex,
  encodeHexLower,
  encodeHexUpper,
  requireFixedBytes,
  secretFinalizer,
  zeroize,
} from './util.js';

export const SECRET_KEY_LEN = DECAF448_SCALAR_LEN;
export const PUBLIC_KEY_LEN = DECAF448_PUBKEY_LEN;
export const TWEAK_LEN = DECAF448_SCALAR_LEN;

const PRIVATE_CTOR = Symbol('decaf448.keysCtor');

function registerSecret(target, bytes) {
  secretFinalizer?.register(target, bytes, target);
}

/**
 * Canonical 56-byte additive key tweak scalar in `[0, l - 1]`.
 */
export class Tweak {
  static LEN = TWEAK_LEN;
  static WIDE_LEN = DECAF448_WIDE_SCALAR_LEN;

  #bytes;
  #zeroized = false;

  constructor(token, validatedBytes) {
    if (token !== PRIVATE_CTOR) {
      throw new TypeError('Use Tweak.fromBytes / Tweak.fromWideBytes / Tweak.zero / Tweak.fromHex');
    }
    this.#bytes = validatedBytes;
    registerSecret(this, this.#bytes);
  }

  #requireLive() {
    if (this.#zeroized) {
      throw new Decaf448Error(ErrorCode.INVALID_TWEAK, 'Tweak has been zeroized');
    }
    return this.#bytes;
  }

  static _fromValidatedBytes(bytes) {
    return new Tweak(PRIVATE_CTOR, bytes);
  }

  _borrowBytes() {
    return this.#requireLive();
  }

  static zero() {
    return new Tweak(PRIVATE_CTOR, new Uint8Array(TWEAK_LEN));
  }

  static validate(bytes) {
    requireFixedBytes(bytes, TWEAK_LEN, 'tweak');
    const rc = withScratch((arena, exp) => {
      const ptr = arena.writeStructBytes(LAYOUTS.decaf448_scalar_t, bytes);
      return exp.decaf448_scalar_validate(ptr);
    });
    if (rc !== DECAF448_OK) {
      throw new Decaf448Error(ErrorCode.INVALID_TWEAK);
    }
  }

  static fromBytes(bytes) {
    Tweak.validate(bytes);
    return new Tweak(PRIVATE_CTOR, bytes.slice());
  }

  static fromSlice(bytes) {
    return Tweak.fromBytes(bytes);
  }

  static fromWideBytes(wideBytes) {
    const s = Scalar.fromWideBytes(wideBytes);
    try {
      return Tweak.fromScalar(s);
    } finally {
      s.zeroize();
    }
  }

  static fromBytesWide(wideBytes) {
    return Tweak.fromWideBytes(wideBytes);
  }

  static fromScalar(scalar) {
    if (!(scalar instanceof Scalar)) {
      throw new TypeError('scalar must be a Scalar');
    }
    return new Tweak(PRIVATE_CTOR, scalar.toBytes());
  }

  static fromHex(hex) {
    const decoded = decodeHex(hex, TWEAK_LEN, true);
    try {
      return Tweak.fromBytes(decoded);
    } finally {
      zeroize(decoded);
    }
  }

  toScalar() {
    return Scalar._fromValidatedBytes(this.#requireLive().slice());
  }

  isZero() {
    const s = this.toScalar();
    try {
      return s.isZero();
    } finally {
      s.zeroize();
    }
  }

  toBytes() {
    return this.#requireLive().slice();
  }

  toHex() {
    return encodeHexLower(this.#requireLive());
  }

  toUpperHex() {
    return encodeHexUpper(this.#requireLive());
  }

  clone() {
    return new Tweak(PRIVATE_CTOR, this.#requireLive().slice());
  }

  equals(other) {
    if (!(other instanceof Tweak)) return false;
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
    return this.#zeroized ? 'Tweak([ZEROIZED])' : 'Tweak([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }
}

/**
 * Canonical 56-byte Decaf448 secret key scalar strictly in `[1, l - 1]`.
 */
export class SecretKey {
  static LEN = SECRET_KEY_LEN;
  static WIDE_LEN = DECAF448_WIDE_SCALAR_LEN;

  #bytes;
  #zeroized = false;

  constructor(token, validatedBytes) {
    if (token !== PRIVATE_CTOR) {
      throw new TypeError('Use SecretKey.fromBytes / SecretKey.fromWideBytes / SecretKey.fromHex');
    }
    this.#bytes = validatedBytes;
    registerSecret(this, this.#bytes);
  }

  #requireLive() {
    if (this.#zeroized) {
      throw new Decaf448Error(ErrorCode.INVALID_SECRET_KEY, 'SecretKey has been zeroized');
    }
    return this.#bytes;
  }

  static _fromValidatedBytes(bytes) {
    return new SecretKey(PRIVATE_CTOR, bytes);
  }

  _borrowBytes() {
    return this.#requireLive();
  }

  static validate(bytes) {
    requireFixedBytes(bytes, SECRET_KEY_LEN, 'secretKey');
    const rc = withScratch((arena, exp) => {
      const ptr = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, bytes);
      return exp.decaf448_seckey_validate(ptr);
    });
    if (rc !== DECAF448_OK) {
      throw new Decaf448Error(ErrorCode.INVALID_SECRET_KEY);
    }
  }

  static fromBytes(bytes) {
    SecretKey.validate(bytes);
    return new SecretKey(PRIVATE_CTOR, bytes.slice());
  }

  static fromSlice(bytes) {
    return SecretKey.fromBytes(bytes);
  }

  static fromWideBytes(wideBytes) {
    const s = Scalar.fromWideBytes(wideBytes);
    try {
      return SecretKey.fromScalar(s);
    } finally {
      s.zeroize();
    }
  }

  static fromBytesWide(wideBytes) {
    return SecretKey.fromWideBytes(wideBytes);
  }

  static fromScalar(scalar) {
    if (!(scalar instanceof Scalar)) {
      throw new TypeError('scalar must be a Scalar');
    }
    if (scalar.isZero()) {
      throw new Decaf448Error(ErrorCode.INVALID_SECRET_KEY);
    }
    return new SecretKey(PRIVATE_CTOR, scalar.toBytes());
  }

  static fromHex(hex) {
    const decoded = decodeHex(hex, SECRET_KEY_LEN, true);
    try {
      return SecretKey.fromBytes(decoded);
    } finally {
      zeroize(decoded);
    }
  }

  toScalar() {
    return Scalar._fromValidatedBytes(this.#requireLive().slice());
  }

  toBytes() {
    return this.#requireLive().slice();
  }

  toHex() {
    return encodeHexLower(this.#requireLive());
  }

  toUpperHex() {
    return encodeHexUpper(this.#requireLive());
  }

  clone() {
    return new SecretKey(PRIVATE_CTOR, this.#requireLive().slice());
  }

  publicKey() {
    const skBytes = this.#requireLive();
    const pkBytes = withScratch((arena, exp) => {
      const skPtr = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, skBytes);
      const pkPtr = arena.allocStruct(LAYOUTS.decaf448_pubkey_t);
      const rc = exp.decaf448_pubkey_from_seckey(pkPtr, skPtr);
      if (rc !== DECAF448_OK) {
        throw Decaf448Error.fromStatus(rc, false);
      }
      return arena.readBytes(pkPtr, PUBLIC_KEY_LEN);
    });
    return PublicKey._fromValidatedBytes(pkBytes);
  }

  keyPair() {
    return KeyPair.fromSecretKey(this);
  }

  keypair() {
    return this.keyPair();
  }

  tweakAdd(tweak) {
    if (!(tweak instanceof Tweak)) {
      throw new TypeError('tweak must be a Tweak');
    }
    const skBytes = this.#requireLive();
    const twBytes = tweak._borrowBytes();
    const outBytes = withScratch((arena, exp) => {
      const skPtr = arena.writeStructBytes(LAYOUTS.decaf448_seckey_t, skBytes);
      const twPtr = arena.writeStructBytes(LAYOUTS.decaf448_tweak_t, twBytes);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_seckey_t);
      const rc = exp.decaf448_seckey_tweak_add(outPtr, skPtr, twPtr);
      if (rc !== DECAF448_OK) {
        throw Decaf448Error.fromStatus(rc, false);
      }
      return arena.readBytes(outPtr, SECRET_KEY_LEN);
    });
    return new SecretKey(PRIVATE_CTOR, outBytes);
  }

  equals(other) {
    if (!(other instanceof SecretKey)) return false;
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
    return this.#zeroized ? 'SecretKey([ZEROIZED])' : 'SecretKey([REDACTED])';
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }
}

/**
 * Canonical 56-byte non-identity RFC 9496 Decaf448 public key (`P = sk * G != I`).
 */
export class PublicKey {
  static LEN = PUBLIC_KEY_LEN;

  #bytes;

  constructor(token, validatedBytes) {
    if (token !== PRIVATE_CTOR) {
      throw new TypeError('Use PublicKey.fromBytes / PublicKey.fromSecretKey / PublicKey.fromHex');
    }
    this.#bytes = validatedBytes;
  }

  static _fromValidatedBytes(bytes) {
    return new PublicKey(PRIVATE_CTOR, bytes);
  }

  _borrowBytes() {
    return this.#bytes;
  }

  static validate(bytes) {
    requireFixedBytes(bytes, PUBLIC_KEY_LEN, 'publicKey');
    const rc = withScratch((arena, exp) => {
      const ptr = arena.writeStructBytes(LAYOUTS.decaf448_pubkey_t, bytes);
      return exp.decaf448_pubkey_validate(ptr);
    });
    if (rc !== DECAF448_OK) {
      throw new Decaf448Error(ErrorCode.INVALID_PUBLIC_KEY);
    }
  }

  static fromSecretKey(secretKey) {
    if (!(secretKey instanceof SecretKey)) {
      throw new TypeError('secretKey must be a SecretKey');
    }
    return secretKey.publicKey();
  }

  static fromBytes(bytes) {
    PublicKey.validate(bytes);
    return new PublicKey(PRIVATE_CTOR, bytes.slice());
  }

  static fromSlice(bytes) {
    return PublicKey.fromBytes(bytes);
  }

  static fromHex(hex) {
    return PublicKey.fromBytes(decodeHex(hex, PUBLIC_KEY_LEN, false));
  }

  static fromElement(elem) {
    if (!(elem instanceof Element)) {
      throw new TypeError('elem must be an Element');
    }
    if (elem.isIdentity()) {
      throw new Decaf448Error(ErrorCode.INVALID_PUBLIC_KEY);
    }
    return new PublicKey(PRIVATE_CTOR, elem.toBytes());
  }

  static tryFromElement(elem) {
    return PublicKey.fromElement(elem);
  }

  toElement() {
    return Element._fromValidatedBytes(this.#bytes.slice());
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

  tweakAdd(tweak) {
    if (!(tweak instanceof Tweak)) {
      throw new TypeError('tweak must be a Tweak');
    }
    const twBytes = tweak._borrowBytes();
    const outBytes = withScratch((arena, exp) => {
      const pkPtr = arena.writeStructBytes(LAYOUTS.decaf448_pubkey_t, this.#bytes);
      const twPtr = arena.writeStructBytes(LAYOUTS.decaf448_tweak_t, twBytes);
      const outPtr = arena.allocStruct(LAYOUTS.decaf448_pubkey_t);
      const rc = exp.decaf448_pubkey_tweak_add(outPtr, pkPtr, twPtr);
      if (rc !== DECAF448_OK) {
        throw Decaf448Error.fromStatus(rc, true);
      }
      return arena.readBytes(outPtr, PUBLIC_KEY_LEN);
    });
    return new PublicKey(PRIVATE_CTOR, outBytes);
  }

  static order(a, b) {
    return orderPublicKeys(a, b);
  }

  static sort(pubkeys) {
    return sortPublicKeys(pubkeys);
  }

  equals(other) {
    if (!(other instanceof PublicKey)) return false;
    return ctEq(this.#bytes, other.#bytes);
  }

  compare(other) {
    if (!(other instanceof PublicKey)) {
      throw new TypeError('other must be a PublicKey');
    }
    return compareBytesLex(this.#bytes, other.#bytes);
  }

  toString() {
    return this.toHex();
  }

  [CUSTOM_INSPECT]() {
    return `PublicKey(${this.toHex()})`;
  }
}

/**
 * Validated Decaf448 key pair bundling a `SecretKey` with its derived `PublicKey`.
 */
export class KeyPair {
  #secret;
  #public;

  constructor(token, secret, pub) {
    if (token !== PRIVATE_CTOR) {
      throw new TypeError('Use KeyPair.fromSecretKey / KeyPair.fromBytes / KeyPair.fromWideBytes');
    }
    this.#secret = secret;
    this.#public = pub;
  }

  static fromSecretKey(secretKey) {
    if (!(secretKey instanceof SecretKey)) {
      throw new TypeError('secretKey must be a SecretKey');
    }
    const cloned = secretKey.clone();
    return new KeyPair(PRIVATE_CTOR, cloned, cloned.publicKey());
  }

  static fromBytes(bytes) {
    const sk = SecretKey.fromBytes(bytes);
    return new KeyPair(PRIVATE_CTOR, sk, sk.publicKey());
  }

  static fromSlice(bytes) {
    return KeyPair.fromBytes(bytes);
  }

  static fromWideBytes(wideBytes) {
    const sk = SecretKey.fromWideBytes(wideBytes);
    return new KeyPair(PRIVATE_CTOR, sk, sk.publicKey());
  }

  static fromBytesWide(wideBytes) {
    return KeyPair.fromWideBytes(wideBytes);
  }

  static fromHex(hex) {
    const sk = SecretKey.fromHex(hex);
    return new KeyPair(PRIVATE_CTOR, sk, sk.publicKey());
  }

  secretKey() {
    return this.#secret.clone();
  }

  publicKey() {
    return this.#public;
  }

  tweakAdd(tweak) {
    const newSk = this.#secret.tweakAdd(tweak);
    try {
      const newPk = this.#public.tweakAdd(tweak);
      return new KeyPair(PRIVATE_CTOR, newSk, newPk);
    } catch (err) {
      newSk.zeroize();
      throw err;
    }
  }

  clone() {
    return new KeyPair(PRIVATE_CTOR, this.#secret.clone(), this.#public);
  }

  equals(other) {
    if (!(other instanceof KeyPair)) return false;
    const skEq = this.#secret.equals(other.#secret);
    const pkEq = this.#public.equals(other.#public);
    return skEq && pkEq;
  }

  zeroize() {
    this.#secret.zeroize();
  }

  [Symbol.dispose]() {
    this.zeroize();
  }

  toString() {
    return `KeyPair { secretKey: ${this.#secret.toString()}, publicKey: PublicKey(${this.#public.toHex()}) }`;
  }

  [CUSTOM_INSPECT]() {
    return this.toString();
  }
}

export const Keypair = KeyPair;

/**
 * Branchlessly orders two `PublicKey` instances in ascending unsigned byte-lexicographical order.
 */
export function orderPublicKeys(a, b) {
  if (!(a instanceof PublicKey) || !(b instanceof PublicKey)) {
    throw new TypeError('a and b must be PublicKey instances');
  }
  const ab = a._borrowBytes();
  const bb = b._borrowBytes();
  let gt = 0;
  let eq = 1;
  for (let i = 0; i < PUBLIC_KEY_LEN; i++) {
    const ai = ab[i] >>> 0;
    const bi = bb[i] >>> 0;
    const aGtB = ((bi - ai) >>> 31) & 1;
    const aLtB = ((ai - bi) >>> 31) & 1;
    const neq = aGtB | aLtB;
    gt |= eq & aGtB;
    eq &= 1 ^ neq;
  }
  const mask = (-gt) & 0xff;
  const lo = new Uint8Array(PUBLIC_KEY_LEN);
  const hi = new Uint8Array(PUBLIC_KEY_LEN);
  for (let i = 0; i < PUBLIC_KEY_LEN; i++) {
    const diff = (ab[i] ^ bb[i]) & mask;
    lo[i] = ab[i] ^ diff;
    hi[i] = bb[i] ^ diff;
  }
  return [PublicKey._fromValidatedBytes(lo), PublicKey._fromValidatedBytes(hi)];
}

/**
 * Returns a new array of `PublicKey` instances sorted in ascending unsigned byte-lexicographical order.
 */
export function sortPublicKeys(pubkeys) {
  if (!Array.isArray(pubkeys)) {
    throw new TypeError('pubkeys must be an Array of PublicKey instances');
  }
  for (const pk of pubkeys) {
    if (!(pk instanceof PublicKey)) {
      throw new TypeError('all elements of pubkeys must be PublicKey instances');
    }
  }
  return [...pubkeys].sort((x, y) => x.compare(y));
}
