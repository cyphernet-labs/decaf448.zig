//go:build decaf448_static

package decaf448

/*
#cgo CFLAGS: -I${SRCDIR}/zig/include -I${SRCDIR}/include
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/prebuilt/darwin_arm64/libdecaf448.a
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/prebuilt/darwin_amd64/libdecaf448.a
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/prebuilt/linux_amd64/libdecaf448.a
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/prebuilt/linux_arm64/libdecaf448.a
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/prebuilt/windows_amd64/libdecaf448.a
#cgo windows,arm64 LDFLAGS: ${SRCDIR}/prebuilt/windows_arm64/libdecaf448.a

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "decaf448.h"

#define DECAF_ALIGNOF(T) offsetof(struct { char c; T x; }, x)

static size_t c_sizeof_scalar(void)      { return sizeof(decaf448_scalar_t); }
static size_t c_alignof_scalar(void)     { return DECAF_ALIGNOF(decaf448_scalar_t); }
static size_t c_sizeof_wide_scalar(void) { return sizeof(decaf448_wide_scalar_t); }
static size_t c_alignof_wide_scalar(void){ return DECAF_ALIGNOF(decaf448_wide_scalar_t); }
static size_t c_sizeof_element(void)     { return sizeof(decaf448_element_t); }
static size_t c_alignof_element(void)    { return DECAF_ALIGNOF(decaf448_element_t); }
static size_t c_sizeof_seckey(void)      { return sizeof(decaf448_seckey_t); }
static size_t c_alignof_seckey(void)     { return DECAF_ALIGNOF(decaf448_seckey_t); }
static size_t c_sizeof_pubkey(void)      { return sizeof(decaf448_pubkey_t); }
static size_t c_alignof_pubkey(void)     { return DECAF_ALIGNOF(decaf448_pubkey_t); }
static size_t c_sizeof_tweak(void)       { return sizeof(decaf448_tweak_t); }
static size_t c_alignof_tweak(void)      { return DECAF_ALIGNOF(decaf448_tweak_t); }
*/
import "C"

import "unsafe"

// NativeHandle returns 0 when statically linked against prebuilt libdecaf448.a.
func NativeHandle() uintptr {
	return 0
}

func cCalloc(size uintptr) unsafe.Pointer {
	if size == 0 {
		size = 1
	}
	ptr := C.calloc(1, C.size_t(size))
	if ptr == nil {
		panic("decaf448: out of native memory in calloc")
	}
	return ptr
}

func cFree(ptr unsafe.Pointer) {
	if ptr != nil {
		C.free(ptr)
	}
}

func rawStructLayouts() [6]struct{ size, align int } {
	return [6]struct{ size, align int }{
		{int(C.c_sizeof_scalar()), int(C.c_alignof_scalar())},
		{int(C.c_sizeof_wide_scalar()), int(C.c_alignof_wide_scalar())},
		{int(C.c_sizeof_element()), int(C.c_alignof_element())},
		{int(C.c_sizeof_seckey()), int(C.c_alignof_seckey())},
		{int(C.c_sizeof_pubkey()), int(C.c_alignof_pubkey())},
		{int(C.c_sizeof_tweak()), int(C.c_alignof_tweak())},
	}
}

func rawScalarValidate(s unsafe.Pointer) int {
	return int(C.decaf448_scalar_validate((*C.decaf448_scalar_t)(s)))
}

func rawScalarReduceWide(out, wide unsafe.Pointer) int {
	return int(C.decaf448_scalar_reduce_wide((*C.decaf448_scalar_t)(out), (*C.decaf448_wide_scalar_t)(wide)))
}

func rawScalarAdd(out, a, b unsafe.Pointer) int {
	return int(C.decaf448_scalar_add((*C.decaf448_scalar_t)(out), (*C.decaf448_scalar_t)(a), (*C.decaf448_scalar_t)(b)))
}

func rawScalarSub(out, a, b unsafe.Pointer) int {
	return int(C.decaf448_scalar_sub((*C.decaf448_scalar_t)(out), (*C.decaf448_scalar_t)(a), (*C.decaf448_scalar_t)(b)))
}

func rawScalarMul(out, a, b unsafe.Pointer) int {
	return int(C.decaf448_scalar_mul((*C.decaf448_scalar_t)(out), (*C.decaf448_scalar_t)(a), (*C.decaf448_scalar_t)(b)))
}

func rawScalarNeg(out, a unsafe.Pointer) int {
	return int(C.decaf448_scalar_neg((*C.decaf448_scalar_t)(out), (*C.decaf448_scalar_t)(a)))
}

func rawElementIdentity(out unsafe.Pointer) int {
	return int(C.decaf448_element_identity((*C.decaf448_element_t)(out)))
}

func rawElementGenerator(out unsafe.Pointer) int {
	return int(C.decaf448_element_generator((*C.decaf448_element_t)(out)))
}

func rawElementValidate(elem unsafe.Pointer) int {
	return int(C.decaf448_element_validate((*C.decaf448_element_t)(elem)))
}

func rawElementEqual(a, b unsafe.Pointer) int {
	return int(C.decaf448_element_equal((*C.decaf448_element_t)(a), (*C.decaf448_element_t)(b)))
}

func rawElementAdd(out, a, b unsafe.Pointer) int {
	return int(C.decaf448_element_add((*C.decaf448_element_t)(out), (*C.decaf448_element_t)(a), (*C.decaf448_element_t)(b)))
}

func rawElementSub(out, a, b unsafe.Pointer) int {
	return int(C.decaf448_element_sub((*C.decaf448_element_t)(out), (*C.decaf448_element_t)(a), (*C.decaf448_element_t)(b)))
}

func rawElementNeg(out, a unsafe.Pointer) int {
	return int(C.decaf448_element_neg((*C.decaf448_element_t)(out), (*C.decaf448_element_t)(a)))
}

func rawElementScalarmul(out, point, scalar unsafe.Pointer) int {
	return int(C.decaf448_element_scalarmul((*C.decaf448_element_t)(out), (*C.decaf448_element_t)(point), (*C.decaf448_scalar_t)(scalar)))
}

func rawElementScalarmulBase(out, scalar unsafe.Pointer) int {
	return int(C.decaf448_element_scalarmul_base((*C.decaf448_element_t)(out), (*C.decaf448_scalar_t)(scalar)))
}

func rawSeckeyValidate(sk unsafe.Pointer) int {
	return int(C.decaf448_seckey_validate((*C.decaf448_seckey_t)(sk)))
}

func rawPubkeyValidate(pk unsafe.Pointer) int {
	return int(C.decaf448_pubkey_validate((*C.decaf448_pubkey_t)(pk)))
}

func rawPubkeyFromSeckey(outPk, sk unsafe.Pointer) int {
	return int(C.decaf448_pubkey_from_seckey((*C.decaf448_pubkey_t)(outPk), (*C.decaf448_seckey_t)(sk)))
}

func rawSeckeyTweakAdd(outSk, sk, tweak unsafe.Pointer) int {
	return int(C.decaf448_seckey_tweak_add((*C.decaf448_seckey_t)(outSk), (*C.decaf448_seckey_t)(sk), (*C.decaf448_tweak_t)(tweak)))
}

func rawPubkeyTweakAdd(outPk, pk, tweak unsafe.Pointer) int {
	return int(C.decaf448_pubkey_tweak_add((*C.decaf448_pubkey_t)(outPk), (*C.decaf448_pubkey_t)(pk), (*C.decaf448_tweak_t)(tweak)))
}

func rawZeroize(ptr unsafe.Pointer, n uintptr) {
	C.decaf448_zeroize(ptr, C.size_t(n))
}
