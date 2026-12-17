package io.cyphernet.decaf448

import java.lang.foreign.Arena
import java.lang.foreign.MemoryLayout
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.ref.Cleaner
import java.util.concurrent.atomic.AtomicBoolean

private val SECRET_CLEANER: Cleaner = Cleaner.create()

/**
 * Off-heap secret buffer backed by an isolated `Arena.ofShared()` that wipes its
 * native bytes via `decaf448_zeroize` on deterministic [close] / [zeroize] or GC
 * reachability via [Cleaner].
 *
 * Publicly exported so downstream Kotlin libraries (`x448decaf`, `schnorr448`) can
 * manage off-heap secret structs (`SharedKey`, `ExtendedSecretKey`, `SecNonce`)
 * without duplicating Panama `Arena` + `Cleaner` lifecycle code.
 */
class SecretSegment private constructor(
    private val state: CleanupState,
    val byteSize: Long,
) : AutoCloseable {

    private class CleanupState(
        val arena: Arena,
        val segment: MemorySegment,
    ) : Runnable {
        val closed = AtomicBoolean(false)

        override fun run() {
            if (closed.compareAndSet(false, true)) {
                try {
                    Decaf448Ffi.zeroize(segment, segment.byteSize())
                } finally {
                    arena.close()
                }
            }
        }
    }

    private val cleanable: Cleaner.Cleanable = SECRET_CLEANER.register(this, state)

    val isClosed: Boolean
        get() = state.closed.get()

    fun <R> withSegment(closedError: () -> RuntimeException, block: (MemorySegment) -> R): R {
        if (state.closed.get()) {
            throw closedError()
        }
        return try {
            block(state.segment)
        } catch (ex: IllegalStateException) {
            if (state.closed.get()) {
                throw closedError()
            }
            throw ex
        }
    }

    fun toBytes(closedError: () -> RuntimeException): ByteArray =
        withSegment(closedError) { seg -> readBytes(seg, byteSize.toInt()) }

    fun zeroize() {
        cleanable.clean()
    }

    override fun close() {
        zeroize()
    }

    companion object {
        fun allocate(layout: MemoryLayout): SecretSegment =
            allocate(layout.byteSize(), maxOf(layout.byteAlignment(), 8L))

        fun allocate(byteSize: Long, byteAlignment: Long = 8L): SecretSegment {
            val arena = Arena.ofShared()
            val seg = arena.allocate(byteSize, maxOf(byteAlignment, 1L))
            seg.fill(0)
            return SecretSegment(CleanupState(arena, seg), byteSize)
        }

        fun copyOf(bytes: ByteArray, layout: MemoryLayout): SecretSegment {
            check(bytes.size.toLong() == layout.byteSize()) {
                "Expected ${layout.byteSize()} bytes for ${layout.name().orElse("struct")}, got ${bytes.size}"
            }
            val arena = Arena.ofShared()
            val seg = arena.allocate(layout.byteSize(), maxOf(layout.byteAlignment(), 8L))
            MemorySegment.copy(bytes, 0, seg, ValueLayout.JAVA_BYTE, 0L, bytes.size)
            return SecretSegment(CleanupState(arena, seg), layout.byteSize())
        }
    }
}

/**
 * Securely overwrites all bytes in `bytes` with zeros in place via `decaf448_zeroize`
 * (`Linker.Option.critical(true)`).
 */
fun zeroize(bytes: ByteArray) {
    if (bytes.isEmpty()) return
    Decaf448Ffi.zeroize(MemorySegment.ofArray(bytes), bytes.size.toLong())
}

/**
 * Securely overwrites all bytes in `segment` with zeros via `decaf448_zeroize`.
 */
fun zeroize(segment: MemorySegment) {
    if (segment.byteSize() == 0L || segment == MemorySegment.NULL) return
    Decaf448Ffi.zeroize(segment, segment.byteSize())
}

/**
 * Runs [block] inside a confined off-heap [Arena] whose allocated segments can be
 * wiped via [zeroize] before release.
 */
inline fun <R> withWipedConfinedArena(
    vararg wipeTargets: MemorySegment,
    block: (Arena) -> R,
): R = Arena.ofConfined().use { arena ->
    try {
        block(arena)
    } finally {
        for (seg in wipeTargets) {
            zeroize(seg)
        }
    }
}

/** Stages a `ByteArray` into `arena` as a native `MemorySegment` of `layout`. */
fun stageBytes(arena: Arena, layout: MemoryLayout, bytes: ByteArray): MemorySegment {
    requireFixedBytes(bytes, layout.byteSize().toInt())
    val seg = arena.allocate(layout.byteSize(), maxOf(layout.byteAlignment(), 8L))
    MemorySegment.copy(bytes, 0, seg, ValueLayout.JAVA_BYTE, 0L, bytes.size)
    return seg
}

/** Copies `byteLen` bytes out of `segment` into a fresh `ByteArray`. */
fun readBytes(segment: MemorySegment, byteLen: Int): ByteArray {
    val out = ByteArray(byteLen)
    if (byteLen > 0) {
        MemorySegment.copy(segment, ValueLayout.JAVA_BYTE, 0L, out, 0, byteLen)
    }
    return out
}

/** Verifies `bytes.size == expectedLen`, throwing [Decaf448Exception.InvalidLength] otherwise. */
fun requireFixedBytes(bytes: ByteArray, expectedLen: Int): ByteArray {
    if (bytes.size != expectedLen) {
        throw Decaf448Exception.InvalidLength(expectedLen, bytes.size)
    }
    return bytes
}

/** Compares two `ByteArray` buffers in constant time when their lengths match. */
fun ctEq(a: ByteArray, b: ByteArray): Boolean {
    if (a.size != b.size) return false
    var diff = 0
    for (i in a.indices) {
        diff = diff or (a[i].toInt() xor b[i].toInt())
    }
    return diff == 0
}

/** Checks whether all bytes in `bytes` equal zero in constant time. */
fun ctIsZero(bytes: ByteArray): Boolean {
    var acc = 0
    for (b in bytes) {
        acc = acc or (b.toInt() and 0xff)
    }
    return acc == 0
}

/** Compares two `ByteArray` buffers in unsigned lexicographical order (`<0`, `0`, `>0`). */
fun compareUnsignedLex(a: ByteArray, b: ByteArray): Int {
    val minLen = minOf(a.size, b.size)
    for (i in 0 until minLen) {
        val ua = a[i].toInt() and 0xff
        val ub = b[i].toInt() and 0xff
        if (ua != ub) {
            return ua.compareTo(ub)
        }
    }
    return a.size.compareTo(b.size)
}

private const val HEX_LOWER_CHARS = "0123456789abcdef"
private const val HEX_UPPER_CHARS = "0123456789ABCDEF"

/** Encodes `bytes` as lowercase hexadecimal. */
fun encodeHexLower(bytes: ByteArray): String = encodeHex(bytes, uppercase = false)

/** Encodes `bytes` as uppercase hexadecimal. */
fun encodeHexUpper(bytes: ByteArray): String = encodeHex(bytes, uppercase = true)

/** Encodes `bytes` as lowercase or uppercase hexadecimal. */
fun encodeHex(bytes: ByteArray, uppercase: Boolean = false): String {
    val table = if (uppercase) HEX_UPPER_CHARS else HEX_LOWER_CHARS
    val chars = CharArray(bytes.size * 2)
    for (i in bytes.indices) {
        val v = bytes[i].toInt() and 0xff
        chars[2 * i] = table[v ushr 4]
        chars[2 * i + 1] = table[v and 0x0f]
    }
    return String(chars)
}

private fun decodeNibble(ch: Char): Int = when (ch) {
    in '0'..'9' -> ch - '0'
    in 'a'..'f' -> ch - 'a' + 10
    in 'A'..'F' -> ch - 'A' + 10
    else -> -1
}

/**
 * Decodes a hexadecimal string into a `ByteArray`.
 *
 * When `expectedByteLen` is non-null, requires `hex.length == expectedByteLen * 2`;
 * when `wipeOnError` is `true`, securely wipes partially decoded secret bytes on error.
 */
fun decodeHex(
    hex: String,
    expectedByteLen: Int? = null,
    wipeOnError: Boolean = false,
): ByteArray {
    if (expectedByteLen != null) {
        if (hex.length != expectedByteLen * 2) {
            throw Decaf448Exception.InvalidHex()
        }
    } else if ((hex.length and 1) != 0) {
        throw Decaf448Exception.InvalidHex()
    }

    val outLen = expectedByteLen ?: (hex.length ushr 1)
    val out = ByteArray(outLen)
    for (i in 0 until outLen) {
        val hi = decodeNibble(hex[2 * i])
        val lo = decodeNibble(hex[2 * i + 1])
        if (hi < 0 || lo < 0) {
            if (wipeOnError) {
                zeroize(out)
            }
            throw Decaf448Exception.InvalidHex()
        }
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}
