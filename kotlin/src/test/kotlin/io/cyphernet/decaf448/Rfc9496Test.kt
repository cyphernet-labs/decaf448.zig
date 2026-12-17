package io.cyphernet.decaf448

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Rfc9496Test {
    private data class Vectors(
        val b1: List<ByteArray>,
        val b2: List<ByteArray>,
        val b3: List<ByteArray>,
    )

    private fun loadVectors(): Vectors {
        val text: String = Rfc9496Test::class.java.getResourceAsStream("/rfc9496.txt")
            ?.bufferedReader()
            ?.use { it.readText() }
            ?: listOf(
                Path.of("tests/rfc9496.txt"),
                Path.of("../tests/rfc9496.txt"),
                Path.of("src/test/resources/rfc9496.txt"),
            ).firstOrNull { Files.isRegularFile(it) }
                ?.let { Files.readString(it.toRealPath()) }
            ?: error("Unable to locate rfc9496.txt test vectors")

        val b1 = mutableListOf<ByteArray>()
        val b2 = mutableListOf<ByteArray>()
        val b3 = mutableListOf<ByteArray>()

        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split(Regex("\\s+"))
            check(parts.size == 2) { "Malformed vector line: $line" }
            val bytes = decodeHex(parts[1], expectedByteLen = 56)
            when (parts[0]) {
                "B.1" -> b1.add(bytes)
                "B.2" -> b2.add(bytes)
                "B.3" -> b3.add(bytes)
                else -> error("Unexpected RFC 9496 tag: ${parts[0]}")
            }
        }
        return Vectors(b1, b2, b3)
    }

    @Test
    fun appendixB1GeneratorMultiples() {
        val vectors = loadVectors()
        assertEquals(16, vectors.b1.size)

        var acc = Element.identity()
        val g = Element.generator()
        assertTrue(acc.isIdentity())
        assertFalse(g.isIdentity())

        for ((k, expected) in vectors.b1.withIndex()) {
            val decoded = Element.decode(expected)
            Scalar.fromLong(k.toLong()).use { s ->
                assertEquals(decoded, acc)
                assertContentEquals(expected, acc.encode())
                assertEquals(decoded, Element.scalarMulBase(s))
                assertEquals(decoded, g * s)
                assertEquals(decoded, s * g)
            }
            if (k == 0) {
                assertFailsWith<Decaf448Exception.InvalidPublicKey> {
                    PublicKey.fromBytes(expected)
                }
            } else {
                assertEquals(decoded, PublicKey.fromBytes(expected).toElement())
            }
            acc += g
        }
    }

    @Test
    fun appendixB2InvalidEncodingsRejected() {
        val vectors = loadVectors()
        assertEquals(21, vectors.b2.size)

        for (bad in vectors.b2) {
            assertFailsWith<Decaf448Exception.InvalidElement> {
                Element.validate(bad)
            }
            assertFailsWith<Decaf448Exception.InvalidPublicKey> {
                PublicKey.fromBytes(bad)
            }
        }
    }

    @Test
    fun appendixB3RoundTripDecodeEncode() {
        val vectors = loadVectors()
        assertEquals(7, vectors.b3.size)

        for (encoded in vectors.b3) {
            val elem = Element.fromBytes(encoded)
            assertFalse(elem.isIdentity())
            assertContentEquals(encoded, elem.encode())
            assertEquals(elem, Element.fromHex(elem.toHex()))
            assertEquals(Element.identity(), elem + (-elem))
            assertEquals(elem + elem, elem.double())
        }
    }
}
