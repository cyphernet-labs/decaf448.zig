package io.cyphernet.decaf448

import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import java.util.Arrays

/**
 * Canonical 56-byte additive key tweak scalar in `[0, l - 1]`.
 */
class Tweak internal constructor(
    internal val secret: SecretSegment,
) : AutoCloseable {

    val isClosed: Boolean
        get() = secret.isClosed

    fun <R> withSegment(block: (MemorySegment) -> R): R =
        secret.withSegment({ Decaf448Exception.InvalidTweak("Tweak has been zeroized") }, block)

    fun toScalar(): Scalar = withSegment { seg ->
        val out = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
        out.withSegment({ Decaf448Exception.InvalidScalar() }) { dst ->
            MemorySegment.copy(seg, 0L, dst, 0L, SCALAR_LEN.toLong())
        }
        Scalar(out)
    }

    fun isZero(): Boolean = toScalar().use { it.isZero() }

    fun toBytes(): ByteArray =
        secret.toBytes { Decaf448Exception.InvalidTweak("Tweak has been zeroized") }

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

    fun copy(): Tweak = withSegment { seg ->
        val out = SecretSegment.allocate(Decaf448Layouts.TWEAK_LAYOUT)
        out.withSegment({ Decaf448Exception.InvalidTweak() }) { dst ->
            MemorySegment.copy(seg, 0L, dst, 0L, TWEAK_LEN.toLong())
        }
        Tweak(out)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return !isClosed
        if (other !is Tweak || isClosed || other.isClosed) return false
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
        if (isClosed) "Tweak([ZEROIZED])" else "Tweak([REDACTED])"

    companion object {
        const val LEN: Int = TWEAK_LEN
        const val WIDE_LEN: Int = WIDE_SCALAR_LEN

        @JvmStatic
        fun zero(): Tweak = Tweak(SecretSegment.allocate(Decaf448Layouts.TWEAK_LAYOUT))

        @JvmStatic
        fun validate(bytes: ByteArray) {
            requireFixedBytes(bytes, TWEAK_LEN)
            Arena.ofConfined().use { arena ->
                val staged = stageBytes(arena, Decaf448Layouts.SCALAR_LAYOUT, bytes)
                try {
                    if (Decaf448Ffi.scalarValidate(staged) != DECAF448_OK) {
                        throw Decaf448Exception.InvalidTweak()
                    }
                } finally {
                    zeroize(staged)
                }
            }
        }

        @JvmStatic
        fun fromBytes(bytes: ByteArray): Tweak {
            validate(bytes)
            return Tweak(SecretSegment.copyOf(bytes, Decaf448Layouts.TWEAK_LAYOUT))
        }

        @JvmStatic
        fun fromWideBytes(wideBytes: ByteArray): Tweak =
            Scalar.fromWideBytes(wideBytes).use { fromScalar(it) }

        @JvmStatic
        fun fromBytesWide(wideBytes: ByteArray): Tweak = fromWideBytes(wideBytes)

        @JvmStatic
        fun fromScalar(scalar: Scalar): Tweak = scalar.withSegment { seg ->
            val out = SecretSegment.allocate(Decaf448Layouts.TWEAK_LAYOUT)
            out.withSegment({ Decaf448Exception.InvalidTweak() }) { dst ->
                MemorySegment.copy(seg, 0L, dst, 0L, TWEAK_LEN.toLong())
            }
            Tweak(out)
        }

        @JvmStatic
        fun fromHex(hex: String): Tweak {
            val decoded = decodeHex(hex, TWEAK_LEN, wipeOnError = true)
            return try {
                fromBytes(decoded)
            } finally {
                zeroize(decoded)
            }
        }
    }
}

/**
 * Canonical 56-byte Decaf448 secret key scalar strictly in `[1, l - 1]`.
 */
class SecretKey internal constructor(
    internal val secret: SecretSegment,
) : AutoCloseable {

    val isClosed: Boolean
        get() = secret.isClosed

    fun <R> withSegment(block: (MemorySegment) -> R): R =
        secret.withSegment({ Decaf448Exception.InvalidSecretKey("SecretKey has been zeroized") }, block)

    fun toScalar(): Scalar = withSegment { seg ->
        val out = SecretSegment.allocate(Decaf448Layouts.SCALAR_LAYOUT)
        out.withSegment({ Decaf448Exception.InvalidScalar() }) { dst ->
            MemorySegment.copy(seg, 0L, dst, 0L, SCALAR_LEN.toLong())
        }
        Scalar(out)
    }

    fun toBytes(): ByteArray =
        secret.toBytes { Decaf448Exception.InvalidSecretKey("SecretKey has been zeroized") }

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

    fun copy(): SecretKey = withSegment { seg ->
        val out = SecretSegment.allocate(Decaf448Layouts.SECKEY_LAYOUT)
        out.withSegment({ Decaf448Exception.InvalidSecretKey() }) { dst ->
            MemorySegment.copy(seg, 0L, dst, 0L, SECRET_KEY_LEN.toLong())
        }
        SecretKey(out)
    }

    fun publicKey(): PublicKey = withSegment { skSeg ->
        Arena.ofConfined().use { arena ->
            val pkSeg = arena.allocate(Decaf448Layouts.PUBKEY_LAYOUT)
            val rc = Decaf448Ffi.pubkeyFromSeckey(pkSeg, skSeg)
            if (rc != DECAF448_OK) {
                throw Decaf448Exception.fromStatus(rc, keyIsPublic = false)
            }
            PublicKey(readBytes(pkSeg, PUBLIC_KEY_LEN))
        }
    }

    fun keyPair(): KeyPair = KeyPair.fromSecretKey(this)

    fun keypair(): KeyPair = keyPair()

    fun tweakAdd(tweak: Tweak): SecretKey = withSegment { skSeg ->
        tweak.withSegment { twSeg ->
            val out = SecretSegment.allocate(Decaf448Layouts.SECKEY_LAYOUT)
            val rc = out.withSegment({ Decaf448Exception.InvalidSecretKey() }) { outSeg ->
                Decaf448Ffi.seckeyTweakAdd(outSeg, skSeg, twSeg)
            }
            if (rc != DECAF448_OK) {
                out.close()
                throw Decaf448Exception.fromStatus(rc, keyIsPublic = false)
            }
            SecretKey(out)
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return !isClosed
        if (other !is SecretKey || isClosed || other.isClosed) return false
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
        if (isClosed) "SecretKey([ZEROIZED])" else "SecretKey([REDACTED])"

    companion object {
        const val LEN: Int = SECRET_KEY_LEN
        const val WIDE_LEN: Int = WIDE_SCALAR_LEN

        @JvmStatic
        fun validate(bytes: ByteArray) {
            requireFixedBytes(bytes, SECRET_KEY_LEN)
            Arena.ofConfined().use { arena ->
                val staged = stageBytes(arena, Decaf448Layouts.SECKEY_LAYOUT, bytes)
                try {
                    if (Decaf448Ffi.seckeyValidate(staged) != DECAF448_OK) {
                        throw Decaf448Exception.InvalidSecretKey()
                    }
                } finally {
                    zeroize(staged)
                }
            }
        }

        @JvmStatic
        fun fromBytes(bytes: ByteArray): SecretKey {
            requireFixedBytes(bytes, SECRET_KEY_LEN)
            val seg = SecretSegment.copyOf(bytes, Decaf448Layouts.SECKEY_LAYOUT)
            val rc = seg.withSegment({ Decaf448Exception.InvalidSecretKey() }) { raw ->
                Decaf448Ffi.seckeyValidate(raw)
            }
            if (rc != DECAF448_OK) {
                seg.close()
                throw Decaf448Exception.InvalidSecretKey()
            }
            return SecretKey(seg)
        }

        @JvmStatic
        fun fromWideBytes(wideBytes: ByteArray): SecretKey =
            Scalar.fromWideBytes(wideBytes).use { fromScalar(it) }

        @JvmStatic
        fun fromBytesWide(wideBytes: ByteArray): SecretKey = fromWideBytes(wideBytes)

        @JvmStatic
        fun fromScalar(scalar: Scalar): SecretKey {
            if (scalar.isZero()) {
                throw Decaf448Exception.InvalidSecretKey()
            }
            return scalar.withSegment { seg ->
                val out = SecretSegment.allocate(Decaf448Layouts.SECKEY_LAYOUT)
                out.withSegment({ Decaf448Exception.InvalidSecretKey() }) { dst ->
                    MemorySegment.copy(seg, 0L, dst, 0L, SECRET_KEY_LEN.toLong())
                }
                SecretKey(out)
            }
        }

        @JvmStatic
        fun fromHex(hex: String): SecretKey {
            val decoded = decodeHex(hex, SECRET_KEY_LEN, wipeOnError = true)
            return try {
                fromBytes(decoded)
            } finally {
                zeroize(decoded)
            }
        }
    }
}

/**
 * Canonical 56-byte non-identity RFC 9496 Decaf448 public key (`P = sk * G != I`).
 */
class PublicKey internal constructor(
    internal val rawBytes: ByteArray,
) : Comparable<PublicKey> {

    fun toElement(): Element = Element(rawBytes.copyOf())

    fun toBytes(): ByteArray = rawBytes.copyOf()

    fun toHex(): String = encodeHexLower(rawBytes)

    fun toUpperHex(): String = encodeHexUpper(rawBytes)

    fun <R> withSegment(arena: Arena, block: (MemorySegment) -> R): R =
        block(stageBytes(arena, Decaf448Layouts.PUBKEY_LAYOUT, rawBytes))

    fun tweakAdd(tweak: Tweak): PublicKey = Arena.ofConfined().use { arena ->
        val pkSeg = stageBytes(arena, Decaf448Layouts.PUBKEY_LAYOUT, rawBytes)
        val outSeg = arena.allocate(Decaf448Layouts.PUBKEY_LAYOUT)
        val rc = tweak.withSegment { twSeg ->
            Decaf448Ffi.pubkeyTweakAdd(outSeg, pkSeg, twSeg)
        }
        if (rc != DECAF448_OK) {
            throw Decaf448Exception.fromStatus(rc, keyIsPublic = true)
        }
        PublicKey(readBytes(outSeg, PUBLIC_KEY_LEN))
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PublicKey) return false
        return ctEq(rawBytes, other.rawBytes)
    }

    override fun hashCode(): Int = Arrays.hashCode(rawBytes)

    override fun compareTo(other: PublicKey): Int = compareUnsignedLex(rawBytes, other.rawBytes)

    override fun toString(): String = toHex()

    companion object {
        const val LEN: Int = PUBLIC_KEY_LEN

        @JvmStatic
        fun validate(bytes: ByteArray) {
            requireFixedBytes(bytes, PUBLIC_KEY_LEN)
            Arena.ofConfined().use { arena ->
                val seg = stageBytes(arena, Decaf448Layouts.PUBKEY_LAYOUT, bytes)
                if (Decaf448Ffi.pubkeyValidate(seg) != DECAF448_OK) {
                    throw Decaf448Exception.InvalidPublicKey()
                }
            }
        }

        @JvmStatic
        fun fromSecretKey(secretKey: SecretKey): PublicKey = secretKey.publicKey()

        @JvmStatic
        fun fromBytes(bytes: ByteArray): PublicKey {
            validate(bytes)
            return PublicKey(bytes.copyOf())
        }

        @JvmStatic
        fun fromHex(hex: String): PublicKey =
            fromBytes(decodeHex(hex, PUBLIC_KEY_LEN, wipeOnError = false))

        @JvmStatic
        fun fromElement(element: Element): PublicKey {
            if (element.isIdentity()) {
                throw Decaf448Exception.InvalidPublicKey()
            }
            return PublicKey(element.rawBytes.copyOf())
        }

        @JvmStatic
        fun tryFromElement(element: Element): PublicKey = fromElement(element)

        @JvmStatic
        fun order(a: PublicKey, b: PublicKey): Pair<PublicKey, PublicKey> = orderPublicKeys(a, b)

        @JvmStatic
        fun sort(pubkeys: List<PublicKey>): List<PublicKey> = sortPublicKeys(pubkeys)
    }
}

/**
 * Validated Decaf448 key pair bundling an off-heap [SecretKey] with its derived [PublicKey].
 */
class KeyPair private constructor(
    private val secret: SecretKey,
    private val pub: PublicKey,
) : AutoCloseable {

    val isClosed: Boolean
        get() = secret.isClosed

    fun secretKey(): SecretKey = secret.copy()

    fun publicKey(): PublicKey = pub

    fun tweakAdd(tweak: Tweak): KeyPair {
        val newSk = secret.tweakAdd(tweak)
        return try {
            val newPk = pub.tweakAdd(tweak)
            KeyPair(newSk, newPk)
        } catch (t: Throwable) {
            newSk.close()
            throw t
        }
    }

    fun copy(): KeyPair = KeyPair(secret.copy(), pub)

    override fun equals(other: Any?): Boolean {
        if (this === other) return !isClosed
        if (other !is KeyPair || isClosed || other.isClosed) return false
        val skEq = secret == other.secret
        val pkEq = pub == other.pub
        return skEq && pkEq
    }

    override fun hashCode(): Int = 31 * secret.hashCode() + pub.hashCode()

    fun zeroize() {
        secret.zeroize()
    }

    override fun close() {
        zeroize()
    }

    override fun toString(): String =
        "KeyPair(secretKey=$secret, publicKey=PublicKey($pub))"

    companion object {
        @JvmStatic
        fun fromSecretKey(secretKey: SecretKey): KeyPair {
            val skCopy = secretKey.copy()
            return try {
                KeyPair(skCopy, skCopy.publicKey())
            } catch (t: Throwable) {
                skCopy.close()
                throw t
            }
        }

        @JvmStatic
        fun fromBytes(bytes: ByteArray): KeyPair {
            val sk = SecretKey.fromBytes(bytes)
            return KeyPair(sk, sk.publicKey())
        }

        @JvmStatic
        fun fromWideBytes(wideBytes: ByteArray): KeyPair {
            val sk = SecretKey.fromWideBytes(wideBytes)
            return KeyPair(sk, sk.publicKey())
        }

        @JvmStatic
        fun fromBytesWide(wideBytes: ByteArray): KeyPair = fromWideBytes(wideBytes)

        @JvmStatic
        fun fromHex(hex: String): KeyPair {
            val sk = SecretKey.fromHex(hex)
            return KeyPair(sk, sk.publicKey())
        }
    }
}

/** Naming alias matching `schnorr448`'s `Keypair`. */
typealias Keypair = KeyPair

/**
 * Branchlessly orders two [PublicKey] values in ascending unsigned byte-lexicographical order.
 */
fun orderPublicKeys(a: PublicKey, b: PublicKey): Pair<PublicKey, PublicKey> {
    val ab = a.rawBytes
    val bb = b.rawBytes
    var gt = 0
    var eq = 1
    for (i in 0 until PUBLIC_KEY_LEN) {
        val ai = ab[i].toInt() and 0xff
        val bi = bb[i].toInt() and 0xff
        val aGtB = (bi - ai) ushr 31
        val aLtB = (ai - bi) ushr 31
        val neq = aGtB or aLtB
        gt = gt or (eq and aGtB)
        eq = eq and (1 xor neq)
    }
    val mask = -gt
    val lo = ByteArray(PUBLIC_KEY_LEN)
    val hi = ByteArray(PUBLIC_KEY_LEN)
    for (i in 0 until PUBLIC_KEY_LEN) {
        val diff = (ab[i].toInt() xor bb[i].toInt()) and mask
        lo[i] = (ab[i].toInt() xor diff).toByte()
        hi[i] = (bb[i].toInt() xor diff).toByte()
    }
    return Pair(PublicKey(lo), PublicKey(hi))
}

/**
 * Returns a new list of [PublicKey] instances sorted in ascending unsigned byte-lexicographical order.
 */
fun sortPublicKeys(pubkeys: List<PublicKey>): List<PublicKey> = pubkeys.sorted()
