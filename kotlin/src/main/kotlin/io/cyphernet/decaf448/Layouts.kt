package io.cyphernet.decaf448

import java.lang.foreign.MemoryLayout
import java.lang.foreign.StructLayout
import java.lang.foreign.ValueLayout

/** Canonical encoded Decaf448 scalar length in bytes (`56`). */
const val SCALAR_LEN: Int = 56

/** Wide scalar input length in bytes (`112`, RFC 9496 §5.4). */
const val WIDE_SCALAR_LEN: Int = 112

/** Canonical encoded RFC 9496 Decaf448 group element length in bytes (`56`). */
const val ELEMENT_LEN: Int = 56

/** Canonical encoded Decaf448 secret key length in bytes (`56`). */
const val SECRET_KEY_LEN: Int = 56

/** Canonical encoded Decaf448 public key length in bytes (`56`). */
const val PUBLIC_KEY_LEN: Int = 56

/** Canonical encoded Decaf448 additive tweak length in bytes (`56`). */
const val TWEAK_LEN: Int = 56

/** Operation succeeded (`0`). */
const val DECAF448_OK: Int = 0

/** A required pointer argument was `NULL` (`-1`). */
const val DECAF448_ERR_NULL_PTR: Int = -1

/** Scalar is not canonical (`>= l`, `-2`). */
const val DECAF448_ERR_INVALID_SCALAR: Int = -2

/** Element is not a valid RFC 9496 Section 5.3.1 encoding (`-3`). */
const val DECAF448_ERR_INVALID_ELEMENT: Int = -3

/** Secret/public key is invalid, zero, or identity (`-4`). */
const val DECAF448_ERR_INVALID_KEY: Int = -4

/** Tweak is not a canonical scalar (`>= l`, `-5`). */
const val DECAF448_ERR_INVALID_TWEAK: Int = -5

/** Valid elements are not equal (`-6`). */
const val DECAF448_ERR_NOT_EQUAL: Int = -6

/**
 * Project Panama `MemoryLayout` definitions mirroring `include/decaf448.h`.
 *
 * Publicly exported so downstream Kotlin libraries (`x448decaf`, `schnorr448`)
 * can embed `SECKEY_LAYOUT`, `PUBKEY_LAYOUT`, `SCALAR_LAYOUT`, and `ELEMENT_LAYOUT`
 * directly inside composite protocol C structs (`schnorr448_xprv_t`, `schnorr448_musig2_secnonce_t`, etc.).
 */
object Decaf448Layouts {
    private fun byteStruct(name: String, byteLen: Long): StructLayout {
        val layout = MemoryLayout.structLayout(
            MemoryLayout.sequenceLayout(byteLen, ValueLayout.JAVA_BYTE).withName("bytes"),
        ).withName(name)
        check(layout.byteSize() == byteLen) {
            "ABI size mismatch for $name: expected $byteLen, got ${layout.byteSize()}"
        }
        check(layout.byteAlignment() == 1L) {
            "ABI alignment mismatch for $name: expected 1, got ${layout.byteAlignment()}"
        }
        check(layout.byteOffset(MemoryLayout.PathElement.groupElement("bytes")) == 0L) {
            "ABI offset mismatch for $name.bytes"
        }
        return layout
    }

    val SCALAR_LAYOUT: StructLayout = byteStruct("decaf448_scalar_t", SCALAR_LEN.toLong())
    val WIDE_SCALAR_LAYOUT: StructLayout = byteStruct("decaf448_wide_scalar_t", WIDE_SCALAR_LEN.toLong())
    val ELEMENT_LAYOUT: StructLayout = byteStruct("decaf448_element_t", ELEMENT_LEN.toLong())
    val SECKEY_LAYOUT: StructLayout = byteStruct("decaf448_seckey_t", SECRET_KEY_LEN.toLong())
    val PUBKEY_LAYOUT: StructLayout = byteStruct("decaf448_pubkey_t", PUBLIC_KEY_LEN.toLong())
    val TWEAK_LAYOUT: StructLayout = byteStruct("decaf448_tweak_t", TWEAK_LEN.toLong())
}
