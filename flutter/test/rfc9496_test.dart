import 'dart:io';
import 'dart:typed_data';

import 'package:decaf448/decaf448.dart';
import 'package:test/test.dart';

final class _Vectors {
  final List<Uint8List> b1;
  final List<Uint8List> b2;
  final List<Uint8List> b3;

  const _Vectors(this.b1, this.b2, this.b3);
}

_Vectors _loadVectors() {
  final candidates = [
    'test/fixtures/rfc9496.txt',
    '../tests/rfc9496.txt',
    'tests/rfc9496.txt',
  ];
  String? text;
  for (final path in candidates) {
    final f = File(path);
    if (f.existsSync()) {
      text = f.readAsStringSync();
      break;
    }
  }
  if (text == null) {
    throw StateError('Unable to locate rfc9496.txt test vectors');
  }

  final b1 = <Uint8List>[];
  final b2 = <Uint8List>[];
  final b3 = <Uint8List>[];

  for (final rawLine in text.split('\n')) {
    final line = rawLine.trim();
    if (line.isEmpty || line.startsWith('#')) continue;
    final parts = line.split(RegExp(r'\s+'));
    if (parts.length != 2) {
      throw StateError('Malformed vector line: $line');
    }
    final bytes = decodeHex(parts[1], expectedByteLen: 56);
    switch (parts[0]) {
      case 'B.1':
        b1.add(bytes);
      case 'B.2':
        b2.add(bytes);
      case 'B.3':
        b3.add(bytes);
      default:
        throw StateError('Unexpected RFC 9496 tag: ${parts[0]}');
    }
  }
  return _Vectors(b1, b2, b3);
}

void main() {
  test('RFC 9496 Appendix B.1 generator multiples (0..15)', () {
    final vectors = _loadVectors();
    expect(vectors.b1.length, equals(16));

    var acc = Element.identity();
    final g = Element.generator();
    expect(acc.isIdentity, isTrue);
    expect(g.isIdentity, isFalse);

    for (var k = 0; k < vectors.b1.length; k++) {
      final expected = vectors.b1[k];
      final decoded = Element.decode(expected);
      final s = Scalar.fromInt(k);
      try {
        expect(acc, equals(decoded));
        expect(acc.encode(), equals(expected));
        expect(Element.scalarMulBase(s), equals(decoded));
        expect(g * s, equals(decoded));
        expect(s.mulElement(g), equals(decoded));
      } finally {
        s.close();
      }

      if (k == 0) {
        expect(
          () => PublicKey.fromBytes(expected),
          throwsA(isA<InvalidPublicKeyException>()),
        );
      } else {
        expect(PublicKey.fromBytes(expected).toElement(), equals(decoded));
      }
      acc = acc + g;
    }
  });

  test('RFC 9496 Appendix B.2 invalid encodings rejected (21 vectors)', () {
    final vectors = _loadVectors();
    expect(vectors.b2.length, equals(21));

    for (final bad in vectors.b2) {
      expect(
        () => Element.validate(bad),
        throwsA(isA<InvalidElementException>()),
      );
      expect(
        () => PublicKey.fromBytes(bad),
        throwsA(isA<InvalidPublicKeyException>()),
      );
    }
  });

  test('RFC 9496 Appendix B.3 decode/encode round-trip and group laws (7 vectors)', () {
    final vectors = _loadVectors();
    expect(vectors.b3.length, equals(7));

    for (final encoded in vectors.b3) {
      final elem = Element.fromBytes(encoded);
      expect(elem.isIdentity, isFalse);
      expect(elem.encode(), equals(encoded));
      expect(Element.fromHex(elem.toHex()), equals(elem));
      expect(elem + (-elem), equals(Element.identity()));
      expect(elem.double(), equals(elem + elem));
    }
  });
}
