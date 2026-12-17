import assert from 'node:assert/strict';
import test from 'node:test';
import util from 'node:util';
import {
  Decaf448Error,
  ELEMENT_LEN,
  Element,
  ErrorCode,
  KeyPair,
  Keypair,
  PUBLIC_KEY_LEN,
  PublicKey,
  SCALAR_LEN,
  SECRET_KEY_LEN,
  Scalar,
  SecretKey,
  TWEAK_LEN,
  Tweak,
  WIDE_SCALAR_LEN,
  ctEq,
  ctIsZero,
  orderPublicKeys,
  sortPublicKeys,
  zeroize,
} from '../src/index.js';

const GROUP_ORDER_L =
  (1n << 446n) -
  13818066809895115352007386748515426880336692474882178609894547503885n;

const SCALAR_L_MINUS_1_HEX =
  'f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c' +
  'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f';
const SCALAR_L_HEX =
  'f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c' +
  'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f';

function deterministicScalarBytes(mulStep, addBias, msb) {
  const out = new Uint8Array(56);
  for (let i = 0; i < 55; i++) {
    out[i] = (i * mulStep + addBias) & 0xff;
  }
  out[55] = msb;
  return out;
}

function expectCode(fn, code) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof Decaf448Error);
    assert.equal(err.code, code);
    return true;
  });
}

test('scalar field laws, wide reduction, BigInt conversions, and zeroization', () => {
  assert.equal(SCALAR_LEN, 56);
  assert.equal(WIDE_SCALAR_LEN, 112);
  assert.equal(ELEMENT_LEN, 56);
  assert.equal(SECRET_KEY_LEN, 56);
  assert.equal(PUBLIC_KEY_LEN, 56);
  assert.equal(TWEAK_LEN, 56);
  assert.equal(Keypair, KeyPair);

  const lm1 = Scalar.fromHex(SCALAR_L_MINUS_1_HEX);
  assert.equal(lm1.toBigInt(), GROUP_ORDER_L - 1n);
  assert.equal(Scalar.fromBigInt(GROUP_ORDER_L - 1n).equals(lm1), true);

  expectCode(() => Scalar.fromHex(SCALAR_L_HEX), ErrorCode.INVALID_SCALAR);
  expectCode(() => Scalar.fromBigInt(GROUP_ORDER_L), ErrorCode.INVALID_SCALAR);
  expectCode(() => Scalar.fromBigInt(-1n), ErrorCode.INVALID_SCALAR);
  expectCode(() => Scalar.fromBytes(new Uint8Array(55)), ErrorCode.INVALID_LENGTH);

  assert.equal(Scalar.zero().isZero(), true);
  assert.equal(Scalar.one().isZero(), false);
  assert.equal(Scalar.zero().neg().equals(Scalar.zero()), true);
  assert.equal(Scalar.one().neg().equals(lm1), true);
  assert.equal(lm1.add(Scalar.one()).equals(Scalar.zero()), true);
  assert.equal(Scalar.zero().sub(Scalar.one()).equals(lm1), true);
  assert.equal(lm1.mul(lm1).equals(Scalar.one()), true);

  const a = Scalar.fromBytes(deterministicScalarBytes(37, 13, 0x2a));
  const b = Scalar.fromBytes(deterministicScalarBytes(71, 97, 0x3b));
  const c = Scalar.fromBytes(deterministicScalarBytes(19, 53, 0x15));

  assert.equal(a.mul(b.add(c)).equals(a.mul(b).add(a.mul(c))), true);
  assert.equal(a.mul(b).mul(c).equals(a.mul(b.mul(c))), true);
  assert.equal(a.add(b).sub(b).equals(a), true);

  const wideSeed = Uint8Array.from({ length: 112 }, (_, i) => (i * 73 + 29) & 0xff);
  let wideBig = 0n;
  for (let i = 111; i >= 0; i--) {
    wideBig = (wideBig << 8n) | BigInt(wideSeed[i]);
  }
  const reduced = Scalar.fromWideBytes(wideSeed);
  assert.equal(reduced.toBigInt(), wideBig % GROUP_ORDER_L);
  assert.equal(util.inspect(reduced), 'Scalar([REDACTED])');

  reduced[Symbol.dispose]();
  assert.equal(util.inspect(reduced), 'Scalar([ZEROIZED])');
  expectCode(() => reduced.toBytes(), ErrorCode.INVALID_SCALAR);
});

test('keys, KeyPair, homomorphic tweaking, cancellation, ordering, and utilities', () => {
  expectCode(() => SecretKey.fromBytes(new Uint8Array(56)), ErrorCode.INVALID_SECRET_KEY);
  expectCode(() => SecretKey.fromHex(SCALAR_L_HEX), ErrorCode.INVALID_SECRET_KEY);
  expectCode(() => PublicKey.fromBytes(new Uint8Array(56)), ErrorCode.INVALID_PUBLIC_KEY);
  expectCode(() => PublicKey.fromElement(Element.identity()), ErrorCode.INVALID_PUBLIC_KEY);

  const sk = SecretKey.fromBytes(deterministicScalarBytes(41, 17, 0x25));
  const pk = sk.publicKey();
  assert.equal(PublicKey.fromSecretKey(sk).equals(pk), true);
  assert.equal(SecretKey.fromHex(sk.toHex()).equals(sk), true);
  assert.equal(PublicKey.fromHex(pk.toUpperHex()).equals(pk), true);
  assert.equal(util.inspect(sk), 'SecretKey([REDACTED])');

  const kpA = sk.keyPair();
  const kpB = Keypair.fromWideBytes(new Uint8Array(112).fill(0x77));
  assert.equal(kpA.equals(sk.keypair()), true);
  assert.equal(kpA.secretKey().equals(sk), true);
  assert.equal(kpA.publicKey().equals(pk), true);
  assert.ok(util.inspect(kpA).includes('[REDACTED]'));

  const tw = Tweak.fromBytes(deterministicScalarBytes(67, 103, 0x19));
  assert.equal(util.inspect(tw), 'Tweak([REDACTED])');
  assert.equal(sk.tweakAdd(Tweak.zero()).equals(sk), true);
  assert.equal(pk.tweakAdd(Tweak.zero()).equals(pk), true);

  const childSk = sk.tweakAdd(tw);
  const childPk = pk.tweakAdd(tw);
  const childKp = kpA.tweakAdd(tw);
  assert.equal(childSk.publicKey().equals(childPk), true);
  assert.equal(childKp.secretKey().equals(childSk), true);
  assert.equal(childKp.publicKey().equals(childPk), true);

  const cancel = Tweak.fromScalar(sk.toScalar().neg());
  expectCode(() => sk.tweakAdd(cancel), ErrorCode.INVALID_SECRET_KEY);
  expectCode(() => pk.tweakAdd(cancel), ErrorCode.INVALID_PUBLIC_KEY);
  expectCode(() => kpA.tweakAdd(cancel), ErrorCode.INVALID_SECRET_KEY);

  const [lo1, hi1] = PublicKey.order(kpA.publicKey(), kpB.publicKey());
  const [lo2, hi2] = orderPublicKeys(kpB.publicKey(), kpA.publicKey());
  assert.equal(lo1.equals(lo2), true);
  assert.equal(hi1.equals(hi2), true);
  assert.ok(lo1.compare(hi1) <= 0);

  const g1 = PublicKey.fromElement(Element.generator());
  const g2 = PublicKey.fromElement(Element.generator().double());
  const g3 = PublicKey.fromElement(Element.generator().scalarMul(Scalar.fromInt(3)));
  const sorted = sortPublicKeys([g3, g1, g2]);
  assert.ok(sorted[0].compare(sorted[1]) <= 0 && sorted[1].compare(sorted[2]) <= 0);

  const rawBuf = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]);
  assert.equal(ctIsZero(rawBuf), false);
  assert.equal(ctEq(rawBuf, new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd])), true);
  zeroize(rawBuf);
  assert.equal(ctIsZero(rawBuf), true);

  childKp[Symbol.dispose]();
  expectCode(() => childKp.secretKey(), ErrorCode.INVALID_SECRET_KEY);
});
