import Foundation
import Testing
@testable import Decaf448

private struct Rfc9496Vectors {
    var b1: [[UInt8]] = []
    var b2: [[UInt8]] = []
    var b3: [[UInt8]] = []
}

private func loadRfc9496Vectors() throws -> Rfc9496Vectors {
    let fixtureURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("Fixtures/rfc9496.txt")
        .resolvingSymlinksInPath()

    let content = try String(contentsOf: fixtureURL, encoding: .utf8)
    var out = Rfc9496Vectors()
    for rawLine in content.split(whereSeparator: \.isNewline) {
        let line = rawLine.trimmingCharacters(in: .whitespaces)
        if line.isEmpty || line.hasPrefix("#") { continue }
        let parts = line.split(whereSeparator: \.isWhitespace)
        #expect(parts.count == 2)
        let bytes = try decodeHex(String(parts[1]), expectedByteLength: 56)
        switch parts[0] {
        case "B.1": out.b1.append(bytes)
        case "B.2": out.b2.append(bytes)
        case "B.3": out.b3.append(bytes)
        default: Issue.record("Unexpected RFC 9496 section tag: \(parts[0])")
        }
    }
    return out
}

@Suite("RFC 9496 Official Test Vectors (B.1, B.2, B.3)")
struct Rfc9496Tests {
    @Test("RFC 9496 Appendix B.1: Multiples 0..15 of generator G")
    func appendixB1Multiples() throws {
        let vectors = try loadRfc9496Vectors()
        #expect(vectors.b1.count == 16)

        var acc = Element.identity
        let g = Element.generator
        #expect(acc.isIdentity)
        #expect(!g.isIdentity)

        for (k, expectedBytes) in vectors.b1.enumerated() {
            let decoded = try Element.decode(expectedBytes)
            let s = Scalar(UInt64(k))
            #expect(acc == decoded)
            #expect(acc.bytes == expectedBytes)
            #expect(Element.scalarMulBase(s) == decoded)
            #expect((g * s) == decoded)
            #expect((s * g) == decoded)
            if k == 0 {
                #expect(decoded.isIdentity)
                #expect(throws: Decaf448Error.invalidPublicKey) {
                    try PublicKey(bytes: expectedBytes)
                }
            } else {
                #expect(!decoded.isIdentity)
                let pk = try PublicKey(bytes: expectedBytes)
                #expect(pk.toElement() == decoded)
            }
            acc += g
        }
    }

    @Test("RFC 9496 Appendix B.2: All 21 non-canonical / non-square encodings rejected")
    func appendixB2InvalidEncodings() throws {
        let vectors = try loadRfc9496Vectors()
        #expect(vectors.b2.count == 21)

        for bad in vectors.b2 {
            #expect(throws: Decaf448Error.invalidElement) {
                try Element.validate(bad)
            }
            #expect(throws: Decaf448Error.invalidElement) {
                _ = try Element(bytes: bad)
            }
            #expect(throws: Decaf448Error.invalidPublicKey) {
                try PublicKey.validate(bad)
            }
            #expect(throws: Decaf448Error.invalidPublicKey) {
                _ = try PublicKey(bytes: bad)
            }
        }
    }

    @Test("RFC 9496 Appendix B.3: Round-trip decode/encode and group arithmetic")
    func appendixB3RoundTrip() throws {
        let vectors = try loadRfc9496Vectors()
        #expect(vectors.b3.count == 7)

        for encoded in vectors.b3 {
            let elem = try Element(bytes: encoded)
            #expect(!elem.isIdentity)
            #expect(elem.encode() == encoded)
            #expect(try Element(hex: elem.hexString()) == elem)
            #expect((elem + (-elem)) == Element.identity)
            #expect(elem.double() == (elem + elem))
        }
    }
}
