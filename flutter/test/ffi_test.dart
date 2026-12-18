import 'dart:ffi';
import 'dart:typed_data';

import 'package:decaf448/decaf448.dart';
import 'package:ffi/ffi.dart';
import 'package:test/test.dart';

void main() {
  test('struct layouts and constants match C ABI', () {
    expect(scalarLen, equals(56));
    expect(wideScalarLen, equals(112));
    expect(elementLen, equals(56));
    expect(secretKeyLen, equals(56));
    expect(publicKeyLen, equals(56));
    expect(tweakLen, equals(56));

    expect(decaf448Ok, equals(0));
    expect(decaf448ErrNullPtr, equals(-1));
    expect(decaf448ErrInvalidScalar, equals(-2));
    expect(decaf448ErrInvalidElement, equals(-3));
    expect(decaf448ErrInvalidKey, equals(-4));
    expect(decaf448ErrInvalidTweak, equals(-5));
    expect(decaf448ErrNotEqual, equals(-6));

    expect(Decaf448Layouts.scalarSize, equals(56));
    expect(Decaf448Layouts.wideScalarSize, equals(112));
    expect(Decaf448Layouts.elementSize, equals(56));
    expect(Decaf448Layouts.seckeySize, equals(56));
    expect(Decaf448Layouts.pubkeySize, equals(56));
    expect(Decaf448Layouts.tweakSize, equals(56));
  });

  test('all 21 C ABI functions guard NULL pointers and support aliasing', () {
    final s = calloc<Decaf448ScalarStruct>();
    final w = calloc<Decaf448WideScalarStruct>();
    final e = calloc<Decaf448ElementStruct>();
    final sk = calloc<Decaf448SeckeyStruct>();
    final pk = calloc<Decaf448PubkeyStruct>();
    final tw = calloc<Decaf448TweakStruct>();
    final derived = calloc<Decaf448PubkeyStruct>();

    try {
      sk.cast<Uint8>().value = 1;
      tw.cast<Uint8>().value = 2;

      expect(Decaf448Ffi.scalarValidate(nullptr), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.scalarReduceWide(nullptr, w), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.scalarAdd(nullptr, s, s), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.scalarSub(nullptr, s, s), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.scalarMul(nullptr, s, s), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.scalarNeg(nullptr, s), equals(decaf448ErrNullPtr));

      expect(Decaf448Ffi.elementIdentity(nullptr), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.elementGenerator(nullptr), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.elementValidate(nullptr), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.elementEqual(nullptr, e), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.elementAdd(nullptr, e, e), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.elementSub(nullptr, e, e), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.elementNeg(nullptr, e), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.elementScalarmul(nullptr, e, s), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.elementScalarmulBase(nullptr, s), equals(decaf448ErrNullPtr));

      expect(Decaf448Ffi.seckeyValidate(nullptr), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.pubkeyValidate(nullptr), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.pubkeyFromSeckey(nullptr, sk), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.seckeyTweakAdd(nullptr, sk, tw), equals(decaf448ErrNullPtr));
      expect(Decaf448Ffi.pubkeyTweakAdd(nullptr, pk, tw), equals(decaf448ErrNullPtr));
      Decaf448Ffi.zeroize(nullptr, 56);

      // In-place pointer aliasing (out == a == b).
      s.cast<Uint8>().value = 4;
      expect(Decaf448Ffi.scalarAdd(s, s, s), equals(decaf448Ok));
      expect(s.cast<Uint8>().value, equals(8));

      expect(Decaf448Ffi.pubkeyFromSeckey(pk, sk), equals(decaf448Ok));
      expect(Decaf448Ffi.seckeyTweakAdd(sk, sk, tw), equals(decaf448Ok));
      expect(Decaf448Ffi.pubkeyTweakAdd(pk, pk, tw), equals(decaf448Ok));

      expect(Decaf448Ffi.pubkeyFromSeckey(derived, sk), equals(decaf448Ok));
      expect(
        Uint8List.fromList(derived.cast<Uint8>().asTypedList(56)),
        equals(Uint8List.fromList(pk.cast<Uint8>().asTypedList(56))),
      );

      zeroizePointer(sk.cast<Void>(), 56);
      expect(
        Uint8List.fromList(sk.cast<Uint8>().asTypedList(56)),
        equals(Uint8List(56)),
      );
    } finally {
      calloc.free(s);
      calloc.free(w);
      calloc.free(e);
      calloc.free(sk);
      calloc.free(pk);
      calloc.free(tw);
      calloc.free(derived);
    }
  });
}
