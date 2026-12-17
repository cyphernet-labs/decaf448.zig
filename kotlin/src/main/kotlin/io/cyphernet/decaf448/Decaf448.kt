package io.cyphernet.decaf448

import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.math.BigInteger
import java.util.Arrays

/**
 * Canonical element of the Decaf448 scalar field `Z_l` (`[0, l - 1]`).
 *
 * Stored off-heap in a [SecretSegment] wiped via `decaf448_zeroize` on [close]/[zeroize]
 * or GC reachability, compared in constant time, and redacted in [toString].
 */
class Scalar internal constructor(
    internal val secret: SecretSegment,
) : AutoCloseable {

    val isClosed: Boolean
        get() = secret.isClosed

    fun <R> withSegment(block: (MemorySegment) -> R): R =
        secret.withSegment({ Decaf448Exception.InvalidScalar("Scalar has been zeroized") }, block)

    fun isZero(): Boolean = withSegment { seg ->
        val raw = readBytes(seg, SCALAR_LEN)
        try {
            ctIsZero(raw)
        } finally {
            zeroize(raw)
        }
    }

    fun toBytes(): ByteArray =
        secret.toBytes { Decaf448Exception.InvalidScalar("Scalar has been zeroized") }

    fun toBigInteger(): BigInteger {
        val le = toBytes()
        try {
            val be = ByteArray(SCALAR_LEN + 1)
            for (i in 0 until SCALAR_LEN) {
                be[SCALAR_LEN - i] = le[i]
            }
            return BigInteger(be)
        } finally {
            zeroize(le)
        }
    }

    fun toHex(): String {
        val raw = toBytes()
        return try {
            encodeHexLower(raw)
        } finally {
            zeroize(raw)
        }
    }

    fun toUpperHex(): String {
        val raw = toBytes()
        return try {
            encodeHexUpper(raw)
        } finally {
            zeroize(raw)
        }
    }

    fun copy(): Scalar = withSegment { seg ->
        val out = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
        out.withSegment({ Decaf448Exception.InvalidScalar() }) { dst ->
            MemorySegment.copy(seg, 0L, dst, 0L, SCALAR_LEN.toLong())
        }
        Scalar(out)
    }

    operator fun plus(rhs: Scalar): Scalar = withSegment { aSeg ->
        rhs.withSegment { bSeg ->
            val out = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
            val rc = out.withSegment({ Decaf448Exception.InvalidScalar() }) { outSeg ->
                Decaf448Ffi.scalarAdd(outSeg, aSeg, bSeg)
            }
            if (rc != DECAF448_OK) {
                out.close()
                throw Decaf448Exception.fromStatus(rc)
            }
            Scalar(out)
        }
    }

    operator fun minus(rhs: Scalar): Scalar = withSegment { aSeg ->
        rhs.withSegment { bSeg ->
            val out = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
            val rc = out.withSegment({ Decaf448Exception.InvalidScalar() }) { outSeg ->
                Decaf448Ffi.scalarSub(outSeg, aSeg, bSeg)
            }
            if (rc != DECAF448_OK) {
                out.close()
                throw Decaf448Exception.fromStatus(rc)
            }
            Scalar(out)
        }
    }

    operator fun times(rhs: Scalar): Scalar = withSegment { aSeg ->
        rhs.withSegment { bSeg ->
            val out = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
            val rc = out.withSegment({ Decaf448Exception.InvalidScalar() }) { outSeg ->
                Decaf448Ffi.scalarMul(outSeg, aSeg, bSeg)
            }
            if (rc != DECAF448_OK) {
                out.close()
                throw Decaf448Exception.fromStatus(rc)
            }
            Scalar(out)
        }
    }

    operator fun times(rhs: Element): Element = rhs.scalarMul(this)

    operator fun unaryMinus(): Scalar = withSegment { aSeg ->
        val out = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
        val rc = out.withSegment({ Decaf448Exception.InvalidScalar() }) { outSeg ->
            Decaf448Ffi.scalarNeg(outSeg, aSeg)
        }
        if (rc != DECAF448_OK) {
            out.close()
            throw Decaf448Exception.fromStatus(rc)
        }
        Scalar(out)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return !isClosed
        if (other !is Scalar || isClosed || other.isClosed) return false
        val a = toBytes()
        val b = other.toBytes()
        return try {
            ctEq(a, b)
        } finally {
            zeroize(a)
            zeroize(b)
        }
    }

    override fun hashCode(): Int {
        val raw = toBytes()
        return try {
            Arrays.hashCode(raw)
        } finally {
            zeroize(raw)
        }
    }

    fun zeroize() {
        secret.zeroize()
    }

    override fun close() {
        zeroize()
    }

    override fun toString(): String =
        if (isClosed) "Scalar([ZEROIZED])" else "Scalar([REDACTED])"

    companion object {
        const val LEN: Int = SCALAR_LEN
        const val WIDE_LEN: Int = WIDE_SCALAR_LEN

        @JvmStatic
        fun zero(): Scalar = Scalar(SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT))

        @JvmStatic
        fun one(): Scalar {
            val seg = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
            seg.withSegment({ Decaf448Exception.InvalidScalar() }) { raw ->
                raw.set(ValueLayout.JAVA_BYTE, 0L, 1.toByte())
            }
            return Scalar(seg)
        }

        @JvmStatic
        fun fromLong(value: Long): Scalar {
            if (value < 0L) throw Decaf448Exception.InvalidScalar("Negative scalar: $value")
            val buf = ByteArray(SCALAR_LEN)
            var v = value
            for (i in 0 until 8) {
                buf[i] = (v and 0xffL).toByte()
                v = v ushr 8
            }
            return try {
                fromBytes(buf)
            } finally {
                zeroize(buf)
            }
        }

        @JvmStatic
        fun fromBigInteger(value: BigInteger): Scalar {
            if (value.signum() < 0) throw Decaf448Exception.InvalidScalar()
            val be = value.toByteArray()
            val start = if (be.isNotEmpty() && be[0].toInt() == 0) 1 else 0
            val magLen = be.size - start
            if (magLen > SCALAR_LEN) {
                throw Decaf448Exception.InvalidScalar()
            }
            val le = ByteArray(SCALAR_LEN)
            for (i in 0 until magLen) {
                le[i] = be[be.size - 1 - i]
            }
            return try {
                fromBytes(le)
            } finally {
                zeroize(le)
            }
        }

        @JvmStatic
        fun validate(bytes: ByteArray) {
            requireFixedBytes(bytes, SCALAR_LEN)
            Arena.ofConfined().use { arena ->
                val staged = stageBytes(arena, Decaf448Layouts.SCALAR_LAYOUT, bytes)
                try {
                    val rc = Decaf448Ffi.scalarValidate(staged)
                    if (rc != DECAF448_OK) {
                        throw Decaf448Exception.InvalidScalar()
                    }
                } finally {
                    zeroize(staged)
                }
            }
        }

        @JvmStatic
        fun fromBytes(bytes: ByteArray): Scalar {
            requireFixedBytes(bytes, SCALAR_LEN)
            val seg = SecretSegment.copyOf(bytes, Decaf448Layouts.SCALAR_LAYOUT)
            val rc = seg.withSegment({ Decaf448Exception.InvalidScalar() }) { raw ->
                Decaf448Ffi.scalarValidate(raw)
            }
            if (rc != DECAF448_OK) {
                seg.close()
                throw Decaf448Exception.InvalidScalar()
            }
            return Scalar(seg)
        }

        @JvmStatic
        fun fromWideBytes(wideBytes: ByteArray): Scalar {
            requireFixedBytes(wideBytes, WIDE_SCALAR_LEN)
            val out = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
            Arena.ofConfined().use { arena ->
                val wideSeg = stageBytes(arena, Decaf448Layouts.WIDE_SCALAR_LAYOUT, wideBytes)
                try {
                    val rc = out.withSegment({ Decaf448Exception.InvalidScalar() }) { outSeg ->
                        Decaf448Ffi.scalarReduceWide(outSeg, wideSeg)
                    }
                    if (rc != DECAF448_OK) {
                        out.close()
                        throw Decaf448Exception.fromStatus(rc)
                    }
                } finally {
                    zeroize(wideSeg)
                }
            }
            return Scalar(out)
        }

        @JvmStatic
        fun fromBytesWide(wideBytes: ByteArray): Scalar = fromWideBytes(wideBytes)

        @JvmStatic
        fun fromHex(hex: String): Scalar {
            val decoded = decodeHex(hex, SCALAR_LEN, wipeOnError = true)
            return try {
                fromBytes(decoded)
            } finally {
                zeroize(decoded)
            }
        }
    }
}

/**
 * Canonical RFC 9496 **Decaf448** prime-order elliptic curve group element (`56` bytes).
 */
class Element internal constructor(
    internal val rawBytes: ByteArray,
) : Comparable<Element> {

    fun isIdentity(): Boolean = Arena.ofConfined().use { arena ->
        val aSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, rawBytes)
        val idSeg = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT)
        Decaf448Ffi.elementIdentity(idSeg)
        Decaf448Ffi.elementEqual(aSeg, idSeg) == DECAF448_OK
    }

    fun encode(): ByteArray = rawBytes.copyOf()

    fun toBytes(): ByteArray = rawBytes.copyOf()

    fun toHex(): String = encodeHexLower(rawBytes)

    fun toUpperHex(): String = encodeHexUpper(rawBytes)

    fun double(): Element = this + this

    fun scalarMul(scalar: Scalar): Element = Arena.ofConfined().use { arena ->
        val pSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, rawBytes)
        val outSeg = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT)
        val rc = scalar.withSegment { sSeg ->
            Decaf448Ffi.elementScalarmul(outSeg, pSeg, sSeg)
        }
        if (rc != DECAF448_OK) {
            throw Decaf448Exception.fromStatus(rc)
        }
        Element(readBytes(outSeg, ELEMENT_LEN))
    }

    operator fun plus(rhs: Element): Element = Arena.ofConfined().use { arena ->
        val aSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, rawBytes)
        val bSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, rhs.rawBytes)
        val outSeg = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT)
        val rc = Decaf448Ffi.elementAdd(outSeg, aSeg, bSeg)
        if (rc != DECAF448_OK) {
            throw Decaf448Exception.fromStatus(rc)
        }
        Element(readBytes(outSeg, ELEMENT_LEN))
    }

    operator fun minus(rhs: Element): Element = Arena.ofConfined().use { arena ->
        val aSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, rawBytes)
        val bSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, rhs.rawBytes)
        val outSeg = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT)
        val rc = Decaf448Ffi.elementSub(outSeg, aSeg, bSeg)
        if (rc != DECAF448_OK) {
            throw Decaf448Exception.fromStatus(rc)
        }
        Element(readBytes(outSeg, ELEMENT_LEN))
    }

    operator fun unaryMinus(): Element = Arena.ofConfined().use { arena ->
        val aSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, rawBytes)
        val outSeg = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT)
        val rc = Decaf448Ffi.elementNeg(outSeg, aSeg)
        if (rc != DECAF448_OK) {
            throw Decaf448Exception.fromStatus(rc)
        }
        Element(readBytes(outSeg, ELEMENT_LEN))
    }

    operator fun times(scalar: Scalar): Element = scalarMul(scalar)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Element) return false
        return Arena.ofConfined().use { arena ->
            val aSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, rawBytes)
            val bSeg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, other.rawBytes)
            Decaf448Ffi.elementEqual(aSeg, bSeg) == DECAF448_OK
        }
    }

    override fun hashCode(): Int = Arrays.hashCode(rawBytes)

    override fun compareTo(other: Element): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()

    companion object {
        const val LEN: Int = ELEMENT_LEN

        @JvmStatic
        fun identity(): Element = Arena.ofConfined().use { arena ->
            val outSeg = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT)
            val rc = Decaf448Ffi.elementIdentity(outSeg)
            check(rc == DECAF448_OK)
            Element(readBytes(outSeg, ELEMENT_LEN))
        }

        @JvmStatic
        fun generator(): Element = Arena.ofConfined().use { arena ->
            val outSeg = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT)
            val rc = Decaf448Ffi.elementGenerator(outSeg)
            check(rc == DECAF448_OK)
            Element(readBytes(outSeg, ELEMENT_LEN))
        }

        @JvmStatic
        fun validate(bytes: ByteArray) {
            requireFixedBytes(bytes, ELEMENT_LEN)
            Arena.ofConfined().use { arena ->
                val seg = stageBytes(arena, Decaf448Layouts.ELEMENT_LAYOUT, bytes)
                if (Decaf448Ffi.elementValidate(seg) != DECAF448_OK) {
                    throw Decaf448Exception.InvalidElement()
                }
            }
        }

        @JvmStatic
        fun decode(bytes: ByteArray): Element {
            validate(bytes)
            return Element(bytes.copyOf())
        }

        @JvmStatic
        fun fromBytes(bytes: ByteArray): Element = decode(bytes)

        @JvmStatic
        fun fromHex(hex: String): Element = decode(decodeHex(hex, ELEMENT_LEN, wipeOnError = false))

        @JvmStatic
        fun scalarMulBase(scalar: Scalar): Element = Arena.ofConfined().use { arena ->
            val outSeg = arena.allocate(Decaf448Layouts.ELEMENT_LAYOUT)
            val rc = scalar.withSegment { sSeg ->
                Decaf448Ffi.elementScalarmulBase(outSeg, sSeg)
            }
            if (rc != DECAF448_OK) {
                throw Decaf448Exception.fromStatus(rc)
            }
            Element(readBytes(outSeg, ELEMENT_LEN))
        }
    }
}
