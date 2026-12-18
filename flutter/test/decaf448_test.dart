import 'dart:typed_data';

import 'package:decaf448/decaf448.dart';
import 'package:test/test.dart';

final BigInt _groupOrderL =
    (BigInt.one << 446) -
    BigInt.parse(
      '13818066809895115352007386748515426880336692474882178609894547503885',
    );

const String _scalarLMinus1Hex =
    'f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c'
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f';
const String _scalarLHex =
    'f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c'
    'ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f';

Uint8List _deterministicScalarBytes(int mulStep, int addBias, int msb) {
  final out = Uint8List(56);
  for (var i = 0; i < 55; i++) {
    out[i] = (i * mulStep + addBias) & 0xff;
  }
  out[55] = msb & 0xff;
  return out;
}

void main() {
  test('scalar field laws, wide reduction, BigInt round-trip, and zeroize', () {
    final lm1 = Scalar.fromHex(_scalarLMinus1Hex);
    addTearDown(lm1.close);

    expect(lm1.toBigInt(), equals(_groupOrderL - BigInt.one));
    final lm1FromBig = Scalar.fromBigInt(_groupOrderL - BigInt.one);
    addTearDown(lm1FromBig.close);
    expect(lm1, equals(lm1FromBig));

    expect(
      () => Scalar.fromHex(_scalarLHex),
      throwsA(isA<InvalidScalarException>()),
    );
    expect(
      () => Scalar.fromBigInt(_groupOrderL),
      throwsA(isA<InvalidScalarException>()),
    );
    expect(
      () => Scalar.fromBigInt(BigInt.from(-1)),
      throwsA(isA<InvalidScalarException>()),
    );
    expect(
      () => Scalar.fromBytes(Uint8List(55)),
      throwsA(
        isA<InvalidLengthException>()
            .having((e) => e.expected, 'expected', 56)
            .having((e) => e.actual, 'actual', 55),
      ),
    );

    final zero = Scalar.zero();
    addTearDown(zero.close);
    final one = Scalar.one();
    addTearDown(one.close);

    expect(zero.isZero, isTrue);
    expect(one.isZero, isFalse);
    expect(-zero, equals(zero));
    expect(-one, equals(lm1));
    expect(lm1 + one, equals(zero));
    expect(zero - one, equals(lm1));
    expect(lm1 * lm1, equals(one));

    final a = Scalar.fromBytes(_deterministicScalarBytes(37, 13, 0x2a));
    addTearDown(a.close);
    final b = Scalar.fromBytes(_deterministicScalarBytes(71, 97, 0x3b));
    addTearDown(b.close);
    final c = Scalar.fromBytes(_deterministicScalarBytes(19, 53, 0x15));
    addTearDown(c.close);

    expect((a * b) + (a * c), equals(a * (b + c)));
    expect(a * (b * c), equals((a * b) * c));
    expect((a + b) - b, equals(a));

    final wideSeed = Uint8List.fromList(
      List<int>.generate(112, (i) => (i * 73 + 29) & 0xff),
    );
    var wideVal = BigInt.zero;
    for (var i = 111; i >= 0; i--) {
      wideVal = (wideVal << 8) | BigInt.from(wideSeed[i]);
    }
    final expectedReduced = wideVal % _groupOrderL;
    final reduced = Scalar.fromWideBytes(wideSeed);
    expect(reduced.toBigInt(), equals(expectedReduced));
    expect(reduced.toString(), equals('Scalar([REDACTED])'));

    reduced.dispose();
    expect(reduced.isClosed, isTrue);
    expect(reduced.toString(), equals('Scalar([ZEROIZED])'));
    expect(reduced == reduced, isFalse);
    expect(() => reduced.toBytes(), throwsA(isA<InvalidScalarException>()));
  });

  test('keys, KeyPair, homomorphic tweaking, ordering, sorting, and utilities', () {
    expect(
      () => SecretKey.fromBytes(Uint8List(56)),
      throwsA(isA<InvalidSecretKeyException>()),
    );
    expect(
      () => SecretKey.fromHex(_scalarLHex),
      throwsA(isA<InvalidSecretKeyException>()),
    );
    expect(
      () => PublicKey.fromBytes(Uint8List(56)),
      throwsA(isA<InvalidPublicKeyException>()),
    );
    expect(
      () => PublicKey.fromElement(Element.identity()),
      throwsA(isA<InvalidPublicKeyException>()),
    );

    final sk = SecretKey.fromBytes(_deterministicScalarBytes(41, 17, 0x25));
    addTearDown(sk.close);
    final pk = sk.publicKey();
    expect(pk, equals(PublicKey.fromSecretKey(sk)));

    final skRoundTrip = SecretKey.fromHex(sk.toHex());
    addTearDown(skRoundTrip.close);
    expect(sk, equals(skRoundTrip));
    expect(pk, equals(PublicKey.fromHex(pk.toUpperHex())));
    expect(sk.toString(), equals('SecretKey([REDACTED])'));

    final kpA = sk.keyPair();
    addTearDown(kpA.close);
    final kpAlias = sk.keypair();
    addTearDown(kpAlias.close);
    final kpB = Keypair.fromWideBytes(
      Uint8List.fromList(List<int>.filled(112, 0x77)),
    );
    addTearDown(kpB.close);

    expect(kpA, equals(kpAlias));
    final kpASk = kpA.secretKey();
    addTearDown(kpASk.close);
    expect(kpASk, equals(sk));
    expect(kpA.publicKey(), equals(pk));
    expect(kpA.toString(), contains('[REDACTED]'));

    final tw = Tweak.fromBytes(_deterministicScalarBytes(67, 103, 0x19));
    addTearDown(tw.close);
    expect(tw.toString(), equals('Tweak([REDACTED])'));

    final zeroTw = Tweak.zero();
    addTearDown(zeroTw.close);
    expect(zeroTw.isZero, isTrue);
    final skZeroTw = sk.tweakAdd(zeroTw);
    addTearDown(skZeroTw.close);
    expect(skZeroTw, equals(sk));
    expect(pk.tweakAdd(zeroTw), equals(pk));

    final childSk = sk.tweakAdd(tw);
    addTearDown(childSk.close);
    final childPk = pk.tweakAdd(tw);
    final childKp = kpA.tweakAdd(tw);

    expect(childSk.publicKey(), equals(childPk));
    final childKpSk = childKp.secretKey();
    addTearDown(childKpSk.close);
    expect(childKpSk, equals(childSk));
    expect(childKp.publicKey(), equals(childPk));

    final skScalar = sk.toScalar();
    addTearDown(skScalar.close);
    final negScalar = -skScalar;
    addTearDown(negScalar.close);
    final cancel = Tweak.fromScalar(negScalar);
    addTearDown(cancel.close);

    expect(
      () => sk.tweakAdd(cancel),
      throwsA(isA<InvalidSecretKeyException>()),
    );
    expect(
      () => pk.tweakAdd(cancel),
      throwsA(isA<InvalidPublicKeyException>()),
    );
    expect(
      () => kpA.tweakAdd(cancel),
      throwsA(isA<InvalidSecretKeyException>()),
    );

    final (lo1, hi1) = PublicKey.order(kpA.publicKey(), kpB.publicKey());
    final (lo2, hi2) = orderPublicKeys(kpB.publicKey(), kpA.publicKey());
    expect(lo1, equals(lo2));
    expect(hi1, equals(hi2));
    expect(lo1 <= hi1, isTrue);

    final s3 = Scalar.fromInt(3);
    addTearDown(s3.close);
    final g1 = PublicKey.fromElement(Element.generator());
    final g2 = PublicKey.fromElement(Element.generator().double());
    final g3 = PublicKey.fromElement(Element.generator() * s3);
    final sorted = sortPublicKeys([g3, g1, g2]);
    expect(sorted[0] <= sorted[1] && sorted[1] <= sorted[2], isTrue);

    final heapBuf = Uint8List.fromList([0xAA, 0xBB, 0xCC, 0xDD]);
    expect(ctIsZero(heapBuf), isFalse);
    expect(ctEq(heapBuf, Uint8List.fromList([0xAA, 0xBB, 0xCC, 0xDD])), isTrue);
    zeroize(heapBuf);
    expect(ctIsZero(heapBuf), isTrue);

    childKp.dispose();
    expect(() => childKp.secretKey(), throwsA(isA<InvalidSecretKeyException>()));
  });
}
