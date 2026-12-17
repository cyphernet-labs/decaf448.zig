package io.cyphernet.decaf448

/**
 * Base exception thrown by `decaf448` scalar, group element, key, tweak, and parsing operations.
 *
 * Declared `open` so downstream Decaf448 protocol packages (`x448decaf`, `schnorr448`)
 * can extend `Decaf448Exception` while preserving typed catch clauses.
 */
open class Decaf448Exception(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause) {

    /** Scalar encoding is not canonical (`>= l`). */
    class InvalidScalar(
        message: String = "non-canonical Decaf448 scalar encoding (>= l)",
    ) : Decaf448Exception(message)

    /** Group element is not a valid canonical RFC 9496 Section 5.3.1 encoding. */
    class InvalidElement(
        message: String = "invalid canonical RFC 9496 Decaf448 element encoding",
    ) : Decaf448Exception(message)

    /** Secret key is zero, non-canonical (`>= l`), or cancelled to zero under tweaking. */
    class InvalidSecretKey(
        message: String = "invalid Decaf448 secret key (zero, >= l, or tweak cancellation)",
    ) : Decaf448Exception(message)

    /** Public key is not a valid encoding, is identity, or cancelled to identity under tweaking. */
    class InvalidPublicKey(
        message: String = "invalid Decaf448 public key (invalid encoding, identity, or tweak cancellation)",
    ) : Decaf448Exception(message)

    /** Additive tweak encoding is not a canonical scalar (`>= l`). */
    class InvalidTweak(
        message: String = "non-canonical Decaf448 tweak scalar (>= l)",
    ) : Decaf448Exception(message)

    /** Input byte array had an unexpected length. */
    class InvalidLength(
        val expected: Int,
        val actual: Int,
    ) : Decaf448Exception("invalid byte length: expected $expected bytes, got $actual")

    /** Hexadecimal string had an invalid length or non-hexadecimal character. */
    class InvalidHex(
        message: String = "invalid hexadecimal string",
    ) : Decaf448Exception(message)

    companion object {
        /** Maps a non-zero `libdecaf448` C ABI status code to a typed [Decaf448Exception]. */
        @JvmStatic
        fun fromStatus(rc: Int, keyIsPublic: Boolean = false): Decaf448Exception = when (rc) {
            DECAF448_ERR_INVALID_SCALAR -> InvalidScalar()
            DECAF448_ERR_INVALID_ELEMENT -> InvalidElement()
            DECAF448_ERR_INVALID_KEY -> if (keyIsPublic) InvalidPublicKey() else InvalidSecretKey()
            DECAF448_ERR_INVALID_TWEAK -> InvalidTweak()
            else -> IllegalStateException("unexpected libdecaf448 C ABI status code: $rc").let {
                Decaf448Exception(it.message ?: "FFI error", it)
            }
        }
    }
}
