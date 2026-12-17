import Foundation
import Testing
@testable import Decaf448

private let scalarLMinus1Hex =
    "f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
private let scalarLHex =
    "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
private let scalarLPlus1Hex =
    "f44458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"

private func deterministicScalarBytes(mulStep: Int, addBias: Int, msb: UInt8) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 56)
    for i in 0..<55 {
        out[i] = UInt8(truncatingIfNeeded: i * mulStep + addBias)
    }
    out[55] = msb
    return out
}

@Suite("Decaf448 Scalar, Element, Keys, KeyPair, and Shared Utilities")
struct Decaf448Tests {
    @Test("Scalar boundary validation, field laws, and wide reduction")
    func scalarLawsAndBoundaries() throws {
        #expect(scalarLength == 56)
        #expect(wideScalarLength == 112)
        #expect(elementLength == 56)
        #expect(secretKeyLength == 56)
        #expect(publicKeyLength == 56)
        #expect(tweakLength == 56)

        let lm1 = try Scalar(hex: scalarLMinus1Hex)
        try Scalar.validate(lm1.bytes)
        #expect(throws: Decaf448Error.invalidScalar) {
            _ = try Scalar(hex: scalarLHex)
        }
        #expect(throws: Decaf448Error.invalidScalar) {
            _ = try Scalar(hex: scalarLPlus1Hex)
        }
        #expect(throws: Decaf448Error.invalidLength(expected: 56, actual: 55)) {
            _ = try Scalar(bytes: [UInt8](repeating: 0, count: 55))
        }

        #expect(Scalar.zero.isZero)
        #expect(!Scalar.one.isZero)
        #expect(-Scalar.zero == Scalar.zero)
        #expect(-Scalar.one == lm1)
        #expect((lm1 + Scalar.one) == Scalar.zero)
        #expect((Scalar.zero - Scalar.one) == lm1)
        #expect((lm1 * lm1) == Scalar.one)

        let a = try Scalar(bytes: deterministicScalarBytes(mulStep: 37, addBias: 13, msb: 0x2a))
        let b = try Scalar(bytes: deterministicScalarBytes(mulStep: 71, addBias: 97, msb: 0x3b))
        let c = try Scalar(bytes: deterministicScalarBytes(mulStep: 19, addBias: 53, msb: 0x15))

        #expect((a * (b + c)) == ((a * b) + (a * c)))
        #expect(((a * b) * c) == (a * (b * c)))
        #expect(((a + b) - b) == a)

        var wideLow = [UInt8](repeating: 0, count: 112)
        for (i, byte) in a.bytes.enumerated() {
            wideLow[i] = byte
        }
        #expect(try Scalar.fromWideBytes(wideLow) == a)
        #expect(String(reflecting: a) == "Scalar([REDACTED])")
    }

    @Test("Keys, KeyPair, homomorphic tweaking, cancellation, ordering, and utilities")
    func keysKeyPairOrderingAndUtilities() throws {
        #expect(throws: Decaf448Error.invalidSecretKey) {
            _ = try SecretKey(bytes: [UInt8](repeating: 0, count: 56))
        }
        #expect(throws: Decaf448Error.invalidSecretKey) {
            _ = try SecretKey(hex: scalarLHex)
        }
        #expect(throws: Decaf448Error.invalidPublicKey) {
            _ = try PublicKey(bytes: [UInt8](repeating: 0, count: 56))
        }
        #expect(throws: Decaf448Error.invalidPublicKey) {
            _ = try PublicKey(element: .identity)
        }

        let sk = try SecretKey(bytes: deterministicScalarBytes(mulStep: 41, addBias: 17, msb: 0x25))
        let pk = sk.publicKey
        #expect(PublicKey(secretKey: sk) == pk)
        #expect(try SecretKey(hex: sk.hexString()) == sk)
        #expect(try PublicKey(hex: pk.hexString(uppercase: true)) == pk)
        #expect(String(reflecting: sk) == "SecretKey([REDACTED])")

        let kpA = sk.keyPair
        let kpB = try Keypair.fromWideBytes([UInt8](repeating: 0x77, count: 112))
        #expect(kpA == sk.keypair)
        #expect(kpA.secretKey == sk)
        #expect(kpA.publicKey == pk)
        #expect(String(reflecting: kpA).contains("[REDACTED]"))

        let tw = try Tweak(bytes: deterministicScalarBytes(mulStep: 67, addBias: 103, msb: 0x19))
        #expect(String(reflecting: tw) == "Tweak([REDACTED])")
        #expect(!tw.isZero)
        #expect(Tweak.zero.isZero)
        #expect(try sk.tweakAdd(.zero) == sk)
        #expect(try pk.tweakAdd(.zero) == pk)

        let childSk = try sk.tweakAdd(tw)
        let childPk = try pk.tweakAdd(tw)
        let childKp = try kpA.tweakAdd(tw)
        #expect(childSk.publicKey == childPk)
        #expect(childKp.secretKey == childSk)
        #expect(childKp.publicKey == childPk)

        let cancel = Tweak(scalar: -sk.toScalar())
        #expect(throws: Decaf448Error.invalidSecretKey) {
            _ = try sk.tweakAdd(cancel)
        }
        #expect(throws: Decaf448Error.invalidPublicKey) {
            _ = try pk.tweakAdd(cancel)
        }
        #expect(throws: Decaf448Error.invalidSecretKey) {
            _ = try kpA.tweakAdd(cancel)
        }

        let (lo1, hi1) = PublicKey.order(kpA.publicKey, kpB.publicKey)
        let (lo2, hi2) = orderPublicKeys(kpB.publicKey, kpA.publicKey)
        #expect(lo1 == lo2 && hi1 == hi2)
        #expect(lo1 <= hi1)

        let g1 = try PublicKey(element: Element.generator)
        let g2 = try PublicKey(element: Element.generator.double())
        let g3 = try PublicKey(element: Element.generator * Scalar(3))
        var pks = [g3, g1, g2]
        PublicKey.sort(&pks)
        #expect(pks[0] <= pks[1] && pks[1] <= pks[2])

        var secretBuf: [UInt8] = [0xAA, 0xBB, 0xCC, 0xDD]
        #expect(!constantTimeIsZero(secretBuf))
        #expect(constantTimeEqual(secretBuf, [0xAA, 0xBB, 0xCC, 0xDD]))
        zeroize(&secretBuf)
        #expect(constantTimeIsZero(secretBuf))

        var secretData = Data([0x11, 0x22, 0x33])
        zeroize(&secretData)
        #expect(constantTimeIsZero(secretData))
    }
}
