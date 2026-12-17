package io.cyphernet.decaf448

import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemorySegment
import java.lang.foreign.ValueLayout
import java.lang.invoke.MethodHandle
import java.lang.invoke.MethodHandles

/**
 * Low-level Project Panama (`java.lang.foreign`) downcall bindings to all 21
 * `libdecaf448` C ABI functions declared in `include/decaf448.h`.
 */
object Decaf448Ffi {
    private val PTR = ValueLayout.ADDRESS
    private val C_INT = ValueLayout.JAVA_INT

    private fun downcall(
        symbol: String,
        descriptor: FunctionDescriptor,
        vararg options: Linker.Option,
    ): MethodHandle {
        val addr = Decaf448Native.lookup.find(symbol).orElseThrow {
            UnsatisfiedLinkError("Missing C ABI symbol `$symbol` in libdecaf448")
        }
        return Decaf448Native.linker.downcallHandle(addr, descriptor, *options)
    }

    private fun adaptSizeT(handle: MethodHandle, sizeTParamIndex: Int): MethodHandle {
        if (Decaf448Native.sizeTLayout.byteSize() == 8L) {
            return handle
        }
        val narrow = MethodHandles.explicitCastArguments(
            MethodHandles.identity(Int::class.javaPrimitiveType),
            java.lang.invoke.MethodType.methodType(Int::class.javaPrimitiveType, Long::class.javaPrimitiveType),
        )
        return MethodHandles.filterArguments(handle, sizeTParamIndex, narrow)
    }

    private val mhScalarValidate: MethodHandle =
        downcall("decaf448_scalar_validate", FunctionDescriptor.of(C_INT, PTR))
    private val mhScalarReduceWide: MethodHandle =
        downcall("decaf448_scalar_reduce_wide", FunctionDescriptor.of(C_INT, PTR, PTR))
    private val mhScalarAdd: MethodHandle =
        downcall("decaf448_scalar_add", FunctionDescriptor.of(C_INT, PTR, PTR, PTR))
    private val mhScalarSub: MethodHandle =
        downcall("decaf448_scalar_sub", FunctionDescriptor.of(C_INT, PTR, PTR, PTR))
    private val mhScalarMul: MethodHandle =
        downcall("decaf448_scalar_mul", FunctionDescriptor.of(C_INT, PTR, PTR, PTR))
    private val mhScalarNeg: MethodHandle =
        downcall("decaf448_scalar_neg", FunctionDescriptor.of(C_INT, PTR, PTR))

    private val mhElementIdentity: MethodHandle =
        downcall("decaf448_element_identity", FunctionDescriptor.of(C_INT, PTR))
    private val mhElementGenerator: MethodHandle =
        downcall("decaf448_element_generator", FunctionDescriptor.of(C_INT, PTR))
    private val mhElementValidate: MethodHandle =
        downcall("decaf448_element_validate", FunctionDescriptor.of(C_INT, PTR))
    private val mhElementEqual: MethodHandle =
        downcall("decaf448_element_equal", FunctionDescriptor.of(C_INT, PTR, PTR))
    private val mhElementAdd: MethodHandle =
        downcall("decaf448_element_add", FunctionDescriptor.of(C_INT, PTR, PTR, PTR))
    private val mhElementSub: MethodHandle =
        downcall("decaf448_element_sub", FunctionDescriptor.of(C_INT, PTR, PTR, PTR))
    private val mhElementNeg: MethodHandle =
        downcall("decaf448_element_neg", FunctionDescriptor.of(C_INT, PTR, PTR))
    private val mhElementScalarmul: MethodHandle =
        downcall("decaf448_element_scalarmul", FunctionDescriptor.of(C_INT, PTR, PTR, PTR))
    private val mhElementScalarmulBase: MethodHandle =
        downcall("decaf448_element_scalarmul_base", FunctionDescriptor.of(C_INT, PTR, PTR))

    private val mhSeckeyValidate: MethodHandle =
        downcall("decaf448_seckey_validate", FunctionDescriptor.of(C_INT, PTR))
    private val mhPubkeyValidate: MethodHandle =
        downcall("decaf448_pubkey_validate", FunctionDescriptor.of(C_INT, PTR))
    private val mhPubkeyFromSeckey: MethodHandle =
        downcall("decaf448_pubkey_from_seckey", FunctionDescriptor.of(C_INT, PTR, PTR))
    private val mhSeckeyTweakAdd: MethodHandle =
        downcall("decaf448_seckey_tweak_add", FunctionDescriptor.of(C_INT, PTR, PTR, PTR))
    private val mhPubkeyTweakAdd: MethodHandle =
        downcall("decaf448_pubkey_tweak_add", FunctionDescriptor.of(C_INT, PTR, PTR, PTR))

    private val mhZeroize: MethodHandle = adaptSizeT(
        downcall(
            "decaf448_zeroize",
            FunctionDescriptor.ofVoid(PTR, Decaf448Native.sizeTLayout),
            Linker.Option.critical(true),
        ),
        1,
    )

    fun scalarValidate(s: MemorySegment): Int = mhScalarValidate.invokeExact(s) as Int
    fun scalarReduceWide(out: MemorySegment, wide: MemorySegment): Int =
        mhScalarReduceWide.invokeExact(out, wide) as Int
    fun scalarAdd(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        mhScalarAdd.invokeExact(out, a, b) as Int
    fun scalarSub(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        mhScalarSub.invokeExact(out, a, b) as Int
    fun scalarMul(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        mhScalarMul.invokeExact(out, a, b) as Int
    fun scalarNeg(out: MemorySegment, a: MemorySegment): Int =
        mhScalarNeg.invokeExact(out, a) as Int

    fun elementIdentity(out: MemorySegment): Int = mhElementIdentity.invokeExact(out) as Int
    fun elementGenerator(out: MemorySegment): Int = mhElementGenerator.invokeExact(out) as Int
    fun elementValidate(elem: MemorySegment): Int = mhElementValidate.invokeExact(elem) as Int
    fun elementEqual(a: MemorySegment, b: MemorySegment): Int =
        mhElementEqual.invokeExact(a, b) as Int
    fun elementAdd(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        mhElementAdd.invokeExact(out, a, b) as Int
    fun elementSub(out: MemorySegment, a: MemorySegment, b: MemorySegment): Int =
        mhElementSub.invokeExact(out, a, b) as Int
    fun elementNeg(out: MemorySegment, a: MemorySegment): Int =
        mhElementNeg.invokeExact(out, a) as Int
    fun elementScalarmul(out: MemorySegment, point: MemorySegment, scalar: MemorySegment): Int =
        mhElementScalarmul.invokeExact(out, point, scalar) as Int
    fun elementScalarmulBase(out: MemorySegment, scalar: MemorySegment): Int =
        mhElementScalarmulBase.invokeExact(out, scalar) as Int

    fun seckeyValidate(sk: MemorySegment): Int = mhSeckeyValidate.invokeExact(sk) as Int
    fun pubkeyValidate(pk: MemorySegment): Int = mhPubkeyValidate.invokeExact(pk) as Int
    fun pubkeyFromSeckey(outPk: MemorySegment, sk: MemorySegment): Int =
        mhPubkeyFromSeckey.invokeExact(outPk, sk) as Int
    fun seckeyTweakAdd(outSk: MemorySegment, sk: MemorySegment, tweak: MemorySegment): Int =
        mhSeckeyTweakAdd.invokeExact(outSk, sk, tweak) as Int
    fun pubkeyTweakAdd(outPk: MemorySegment, pk: MemorySegment, tweak: MemorySegment): Int =
        mhPubkeyTweakAdd.invokeExact(outPk, pk, tweak) as Int

    fun zeroize(ptr: MemorySegment, len: Long) {
        mhZeroize.invokeExact(ptr, len)
    }
}
