import Foundation
import Testing
import _CDecaf448
@testable import Decaf448

@Suite("Decaf448 C ABI Layout, Null Guards, and Aliasing")
struct CAbiTests {
    @Test("C header constants and struct layouts match Zig ABI")
    func layoutAndConstants() {
        #expect(DECAF448_SCALAR_LEN == 56)
        #expect(DECAF448_WIDE_SCALAR_LEN == 112)
        #expect(DECAF448_ELEMENT_LEN == 56)
        #expect(DECAF448_PUBKEY_LEN == 56)

        #expect(DECAF448_OK.rawValue == 0)
        #expect(DECAF448_ERR_NULL_PTR.rawValue == -1)
        #expect(DECAF448_ERR_INVALID_SCALAR.rawValue == -2)
        #expect(DECAF448_ERR_INVALID_ELEMENT.rawValue == -3)
        #expect(DECAF448_ERR_INVALID_KEY.rawValue == -4)
        #expect(DECAF448_ERR_INVALID_TWEAK.rawValue == -5)
        #expect(DECAF448_ERR_NOT_EQUAL.rawValue == -6)

        #expect(MemoryLayout<decaf448_scalar_t>.size == 56)
        #expect(MemoryLayout<decaf448_scalar_t>.alignment == 1)
        #expect(MemoryLayout<decaf448_wide_scalar_t>.size == 112)
        #expect(MemoryLayout<decaf448_wide_scalar_t>.alignment == 1)
        #expect(MemoryLayout<decaf448_element_t>.size == 56)
        #expect(MemoryLayout<decaf448_element_t>.alignment == 1)
        #expect(MemoryLayout<decaf448_seckey_t>.size == 56)
        #expect(MemoryLayout<decaf448_seckey_t>.alignment == 1)
        #expect(MemoryLayout<decaf448_pubkey_t>.size == 56)
        #expect(MemoryLayout<decaf448_pubkey_t>.alignment == 1)
        #expect(MemoryLayout<decaf448_tweak_t>.size == 56)
        #expect(MemoryLayout<decaf448_tweak_t>.alignment == 1)
    }

    @Test("All 21 C ABI functions guard NULL pointers and support in-place aliasing")
    func nullGuardsAndAliasing() {
        var s = decaf448_scalar_t()
        var w = decaf448_wide_scalar_t()
        var e = decaf448_element_t()
        var sk = decaf448_seckey_t()
        sk.bytes.0 = 1
        var pk = decaf448_pubkey_t()
        var tw = decaf448_tweak_t()
        tw.bytes.0 = 2

        let ok = DECAF448_OK.rawValue
        let nullErr = DECAF448_ERR_NULL_PTR.rawValue

        #expect(decaf448_scalar_validate(nil) == nullErr)
        #expect(decaf448_scalar_reduce_wide(nil, &w) == nullErr)
        #expect(decaf448_scalar_reduce_wide(&s, nil) == nullErr)
        #expect(decaf448_scalar_add(nil, &s, &s) == nullErr)
        #expect(decaf448_scalar_sub(nil, &s, &s) == nullErr)
        #expect(decaf448_scalar_mul(nil, &s, &s) == nullErr)
        #expect(decaf448_scalar_neg(nil, &s) == nullErr)

        #expect(decaf448_element_identity(nil) == nullErr)
        #expect(decaf448_element_generator(nil) == nullErr)
        #expect(decaf448_element_validate(nil) == nullErr)
        #expect(decaf448_element_equal(nil, &e) == nullErr)
        #expect(decaf448_element_add(nil, &e, &e) == nullErr)
        #expect(decaf448_element_sub(nil, &e, &e) == nullErr)
        #expect(decaf448_element_neg(nil, &e) == nullErr)
        #expect(decaf448_element_scalarmul(nil, &e, &s) == nullErr)
        #expect(decaf448_element_scalarmul_base(nil, &s) == nullErr)

        #expect(decaf448_seckey_validate(nil) == nullErr)
        #expect(decaf448_pubkey_validate(nil) == nullErr)
        #expect(decaf448_pubkey_from_seckey(nil, &sk) == nullErr)
        #expect(decaf448_pubkey_from_seckey(&pk, nil) == nullErr)
        #expect(decaf448_seckey_tweak_add(nil, &sk, &tw) == nullErr)
        #expect(decaf448_pubkey_tweak_add(nil, &pk, &tw) == nullErr)

        decaf448_zeroize(nil, 0)
        decaf448_zeroize(nil, 56)

        // In-place pointer aliasing (`out == a == b`).
        s.bytes.0 = 3
        let sConst = s
        #expect(withUnsafePointer(to: sConst) { ptr in
            decaf448_scalar_add(&s, ptr, ptr)
        } == ok)
        #expect(s.bytes.0 == 6)

        #expect(decaf448_element_generator(&e) == ok)
        let eConst = e
        #expect(withUnsafePointer(to: eConst) { ptr in
            decaf448_element_add(&e, ptr, ptr)
        } == ok)
        #expect(decaf448_pubkey_from_seckey(&pk, &sk) == ok)
        let skConst = sk
        #expect(withUnsafePointer(to: skConst) { ptr in
            decaf448_seckey_tweak_add(&sk, ptr, &tw)
        } == ok)
        let pkConst = pk
        #expect(withUnsafePointer(to: pkConst) { ptr in
            decaf448_pubkey_tweak_add(&pk, ptr, &tw)
        } == ok)

        var derived = decaf448_pubkey_t()
        #expect(decaf448_pubkey_from_seckey(&derived, &sk) == ok)
        let eq = withUnsafeBytes(of: &pk) { a in
            withUnsafeBytes(of: &derived) { b in
                Array(a) == Array(b)
            }
        }
        #expect(eq)

        decaf448_zeroize(&sk, MemoryLayout<decaf448_seckey_t>.size)
        #expect(sk.bytes.0 == 0)
    }
}
