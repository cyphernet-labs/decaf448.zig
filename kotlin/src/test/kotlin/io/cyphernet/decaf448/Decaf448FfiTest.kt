package io.cyphernet.decaf448

import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class Decaf448FfiTest {
    @Test
    fun structLayoutsAndConstantsMatchCAbi() {
        assertEquals(56, SCALAR_LEN)
        assertEquals(112, WIDE_SCALAR_LEN)
        assertEquals(56, ELEMENT_LEN)
        assertEquals(56, SECRET_KEY_LEN)
        assertEquals(56, PUBLIC_KEY_LEN)
        assertEquals(56, TWEAK_LEN)

        assertEquals(0, DECAF448_OK)
        assertEquals(-1, DECAF448_ERR_NULL_PTR)
        assertEquals(-2, DECAF448_ERR_INVALID_SCALAR)
        assertEquals(-3, DECAF448_ERR_INVALID_ELEMENT)
        assertEquals(-4, DECAF448_ERR_INVALID_KEY)
        assertEquals(-5, DECAF448_ERR_INVALID_TWEAK)
        assertEquals(-6, DECAF448_ERR_NOT_EQUAL)

        assertEquals(56L, Decaf448Layouts.SCALAR_LAYOUT.byteSize())
        assertEquals(1L, Decaf448Layouts.SCALAR_LAYOUT.byteAlignment())
        assertEquals(112L, Decaf448Layouts.WIDE_SCALAR_LAYOUT.byteSize())
        assertEquals(1L, Decaf448Layouts.WIDE_SCALAR_LAYOUT.byteAlignment())
        assertEquals(56L, Decaf448Layouts.ELEMENT_LAYOUT.byteSize())
        assertEquals(1L, Decaf448Layouts.ELEMENT_LAYOUT.byteAlignment())
        assertEquals(56L, Decaf448Layouts.SECKEY_LAYOUT.byteSize())
        assertEquals(1L, Decaf448Layouts.SECKEY_LAYOUT.byteAlignment())
        assertEquals(56L, Decaf448Layouts.PUBKEY_LAYOUT.byteSize())
        assertEquals(1L, Decaf448Layouts.PUBKEY_LAYOUT.byteAlignment())
        assertEquals(56L, Decaf448Layouts.TWEAK_LAYOUT.byteSize())
        assertEquals(1L, Decaf448Layouts.TWEAK_LAYOUT.byteAlignment())
    }

    @Test
    fun all21CAbiFunctionsGuardNullPointersAndSupportAliasing() {
        Arena.ofConfined().use { arena ->
            val nul = MemorySegment.NULL
            val s = arena.allocate(Decaf448Layouts.SCALAR_LAYOUT).also { it.fill(0) }
            val w = arena.allocate(Decaf448Layouts.WIDE_SCALAR_LAYOUT).also { it.fill(0) }
            val e = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT).also { it.fill(0) }
            val sk = arena.allocate(Decaf448Layouts.SECKEY_LAYOUT).also {
                it.fill(0)
                it.set(ValueLayout.JAVA_BYTE, 0L, 1.toByte())
            }
            val pk = arena.allocate(Decaf448Layouts.PUBKEY_LAYOUT).also { it.fill(0) }
            val tw = arena.allocate(Decaf448Layouts.TWEAK_LAYOUT).also {
                it.fill(0)
                it.set(ValueLayout.JAVA_BYTE, 0L, 2.toByte())
            }

            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.scalarValidate(nul))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.scalarReduceWide(nul, w))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.scalarAdd(nul, s, s))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.scalarSub(nul, s, s))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.scalarMul(nul, s, s))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.scalarNeg(nul, s))

            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementIdentity(nul))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementGenerator(nul))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementValidate(nul))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementEqual(nul, e))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementAdd(nul, e, e))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementSub(nul, e, e))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementNeg(nul, e))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementScalarmul(nul, e, s))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.elementScalarmulBase(nul, s))

            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.seckeyValidate(nul))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.pubkeyValidate(nul))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.pubkeyFromSeckey(nul, sk))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.seckeyTweakAdd(nul, sk, tw))
            assertEquals(DECAF448_ERR_NULL_PTR, Decaf448Ffi.pubkeyTweakAdd(nul, pk, tw))
            Decaf448Ffi.zeroize(nul, 56L)

            // In-place pointer aliasing (`out == a == b`).
            s.set(ValueLayout.JAVA_BYTE, 0L, 4.toByte())
            assertEquals(DECAF448_OK, Decaf448Ffi.scalarAdd(s, s, s))
            assertEquals(8.toByte(), s.get(ValueLayout.JAVA_BYTE, 0L))

            assertEquals(DECAF448_OK, Decaf448Ffi.pubkeyFromSeckey(pk, sk))
            assertEquals(DECAF448_OK, Decaf448Ffi.seckeyTweakAdd(sk, sk, tw))
            assertEquals(DECAF448_OK, Decaf448Ffi.pubkeyTweakAdd(pk, pk, tw))

            val derived = arena.allocate(Decaf448Layouts.PUBKEY_LAYOUT)
            assertEquals(DECAF448_OK, Decaf448Ffi.pubkeyFromSeckey(derived, sk))
            assertContentEquals(readBytes(derived, 56), readBytes(pk, 56))

            zeroize(sk)
            assertContentEquals(ByteArray(56), readBytes(sk, 56))
        }
    }
}
