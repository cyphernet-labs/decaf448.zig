package io.cyphernet.decaf448

import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Decaf448Test {
    private val groupOrderL: BigInteger =
        BigInteger.ONE.shiftLeft(446)
            .subtract(BigInteger("13818066809895115352007386748515426880336692474882178609894547503885"))

    private val scalarLMinus1Hex =
        "f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
    private val scalarLHex =
        "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"

    private fun deterministicScalarBytes(mulStep: Int, addBias: Int, msb: Int): ByteArray {
        val out = ByteArray(56)
        for (i in 0 until 55) {
            out[i] = ((i * mulStep + addBias) and 0xff).toByte()
        }
        out[55] = msb.toByte()
        return out
    }

    @Test
    fun scalarFieldLawsWideReductionAndZeroize() {
        val lm1 = Scalar.fromHex(scalarLMinus1Hex)
        assertEquals(groupOrderL.subtract(BigInteger.ONE), lm1.toBigInteger())
        assertEquals(lm1, Scalar.fromBigInteger(groupOrderL.subtract(BigInteger.ONE)))

        assertFailsWith<Decaf448Exception.InvalidScalar> { Scalar.fromHex(scalarLHex) }
        assertFailsWith<Decaf448Exception.InvalidScalar> { Scalar.fromBigInteger(groupOrderL) }
        assertFailsWith<Decaf448Exception.InvalidScalar> { Scalar.fromBigInteger(BigInteger.valueOf(-1)) }
        assertFailsWith<Decaf448Exception.InvalidLength> { Scalar.fromBytes(ByteArray(55)) }

        assertTrue(Scalar.zero().isZero())
        assertFalse(Scalar.one().isZero())
        assertEquals(Scalar.zero(), -Scalar.zero())
        assertEquals(lm1, -Scalar.one())
        assertEquals(Scalar.zero(), lm1 + Scalar.one())
        assertEquals(lm1, Scalar.zero() - Scalar.one())
        assertEquals(Scalar.one(), lm1 * lm1)

        val a = Scalar.fromBytes(deterministicScalarBytes(37, 13, 0x2a))
        val b = Scalar.fromBytes(deterministicScalarBytes(71, 97, 0x3b))
        val c = Scalar.fromBytes(deterministicScalarBytes(19, 53, 0x15))

        assertEquals((a * b) + (a * c), a * (b + c))
        assertEquals(a * (b * c), (a * b) * c)
        assertEquals(a, (a + b) - b)

        val wideSeed = ByteArray(112) { i -> ((i * 73 + 29) and 0xff).toByte() }
        val beWide = ByteArray(113)
        for (i in 0 until 112) {
            beWide[112 - i] = wideSeed[i]
        }
        val expectedReduced = BigInteger(beWide).mod(groupOrderL)
        val reduced = Scalar.fromWideBytes(wideSeed)
        assertEquals(expectedReduced, reduced.toBigInteger())
        assertEquals("Scalar([REDACTED])", reduced.toString())

        reduced.close()
        assertEquals("Scalar([ZEROIZED])", reduced.toString())
        assertFailsWith<Decaf448Exception.InvalidScalar> { reduced.toBytes() }
    }

    @Test
    fun keysKeyPairHomomorphicTweakingOrderingAndUtilities() {
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { SecretKey.fromBytes(ByteArray(56)) }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { SecretKey.fromHex(scalarLHex) }
        assertFailsWith<Decaf448Exception.InvalidPublicKey> { PublicKey.fromBytes(ByteArray(56)) }
        assertFailsWith<Decaf448Exception.InvalidPublicKey> { PublicKey.fromElement(Element.identity()) }

        val sk = SecretKey.fromBytes(deterministicScalarBytes(41, 17, 0x25))
        val pk = sk.publicKey()
        assertEquals(pk, PublicKey.fromSecretKey(sk))
        assertEquals(sk, SecretKey.fromHex(sk.toHex()))
        assertEquals(pk, PublicKey.fromHex(pk.toUpperHex()))
        assertEquals("SecretKey([REDACTED])", sk.toString())

        val kpA = sk.keyPair()
        val kpB = Keypair.fromWideBytes(ByteArray(112) { 0x77 })
        assertEquals(kpA, sk.keypair())
        assertEquals(sk, kpA.secretKey())
        assertEquals(pk, kpA.publicKey())
        assertTrue(kpA.toString().contains("[REDACTED]"))

        val tw = Tweak.fromBytes(deterministicScalarBytes(67, 103, 0x19))
        assertEquals("Tweak([REDACTED])", tw.toString())
        assertEquals(sk, sk.tweakAdd(Tweak.zero()))
        assertEquals(pk, pk.tweakAdd(Tweak.zero()))

        val childSk = sk.tweakAdd(tw)
        val childPk = pk.tweakAdd(tw)
        val childKp = kpA.tweakAdd(tw)
        assertEquals(childPk, childSk.publicKey())
        assertEquals(childSk, childKp.secretKey())
        assertEquals(childPk, childKp.publicKey())

        val cancel = Tweak.fromScalar(-sk.toScalar())
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { sk.tweakAdd(cancel) }
        assertFailsWith<Decaf448Exception.InvalidPublicKey> { pk.tweakAdd(cancel) }
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { kpA.tweakAdd(cancel) }

        val (lo1, hi1) = PublicKey.order(kpA.publicKey(), kpB.publicKey())
        val (lo2, hi2) = orderPublicKeys(kpB.publicKey(), kpA.publicKey())
        assertEquals(lo1, lo2)
        assertEquals(hi1, hi2)
        assertTrue(lo1 <= hi1)

        val g1 = PublicKey.fromElement(Element.generator())
        val g2 = PublicKey.fromElement(Element.generator().double())
        val g3 = PublicKey.fromElement(Element.generator() * Scalar.fromLong(3))
        val sorted = sortPublicKeys(listOf(g3, g1, g2))
        assertTrue(sorted[0] <= sorted[1] && sorted[1] <= sorted[2])

        val heapBuf = byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte())
        assertFalse(ctIsZero(heapBuf))
        assertTrue(ctEq(heapBuf, byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte())))
        zeroize(heapBuf)
        assertTrue(ctIsZero(heapBuf))

        childKp.close()
        assertFailsWith<Decaf448Exception.InvalidSecretKey> { childKp.secretKey() }
    }
}
