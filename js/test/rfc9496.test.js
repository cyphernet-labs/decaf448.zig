import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { Decaf448Error, Element, ErrorCode, PublicKey, Scalar, decodeHex } from '../src/index.js';

function loadRfc9496Vectors() {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const fixturePath = path.resolve(testDir, '..', '..', 'tests', 'rfc9496.txt');
  const lines = fs.readFileSync(fixturePath, 'utf8').split(/\r?\n/);
  const out = { b1: [], b2: [], b3: [] };
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const [tag, hex] = trimmed.split(/\s+/);
    const bytes = decodeHex(hex, 56);
    if (tag === 'B.1') out.b1.push(bytes);
    else if (tag === 'B.2') out.b2.push(bytes);
    else if (tag === 'B.3') out.b3.push(bytes);
    else throw new Error(`Unexpected tag: ${tag}`);
  }
  return out;
}

test('RFC 9496 Appendix B.1: Multiples 0..15 of generator G', () => {
  const { b1 } = loadRfc9496Vectors();
  assert.equal(b1.length, 16);

  let acc = Element.identity();
  const g = Element.generator();
  assert.equal(acc.isIdentity(), true);
  assert.equal(g.isIdentity(), false);

  for (let k = 0; k < b1.length; k++) {
    const expected = b1[k];
    const decoded = Element.decode(expected);
    const s = Scalar.fromInt(k);
    assert.equal(acc.equals(decoded), true);
    assert.deepEqual(acc.encode(), expected);
    assert.equal(Element.scalarMulBase(s).equals(decoded), true);
    assert.equal(g.scalarMul(s).equals(decoded), true);
    assert.equal(s.mul(g).equals(decoded), true);
    if (k === 0) {
      assert.throws(() => PublicKey.fromBytes(expected), (err) => {
        assert.ok(err instanceof Decaf448Error);
        assert.equal(err.code, ErrorCode.INVALID_PUBLIC_KEY);
        return true;
      });
    } else {
      assert.equal(PublicKey.fromBytes(expected).toElement().equals(decoded), true);
    }
    acc = acc.add(g);
  }
});

test('RFC 9496 Appendix B.2: All 21 invalid encodings rejected', () => {
  const { b2 } = loadRfc9496Vectors();
  assert.equal(b2.length, 21);

  for (const bad of b2) {
    assert.throws(() => Element.validate(bad), (err) => {
      assert.ok(err instanceof Decaf448Error);
      assert.equal(err.code, ErrorCode.INVALID_ELEMENT);
      return true;
    });
    assert.throws(() => PublicKey.fromBytes(bad), (err) => {
      assert.ok(err instanceof Decaf448Error);
      assert.equal(err.code, ErrorCode.INVALID_PUBLIC_KEY);
      return true;
    });
  }
});

test('RFC 9496 Appendix B.3: Round-trip decode/encode and group arithmetic', () => {
  const { b3 } = loadRfc9496Vectors();
  assert.equal(b3.length, 7);

  for (const encoded of b3) {
    const elem = Element.fromBytes(encoded);
    assert.equal(elem.isIdentity(), false);
    assert.deepEqual(elem.encode(), encoded);
    assert.equal(Element.fromHex(elem.toHex()).equals(elem), true);
    assert.equal(elem.add(elem.neg()).equals(Element.identity()), true);
    assert.equal(elem.double().equals(elem.add(elem)), true);
  }
});
