package decaf448

import (
	"fmt"
	"runtime"
	"unsafe"
)

// PlatformInfo describes the current host target for native library builds.
//
// Exported so downstream Go protocol libraries (x448decaf, schnorr448) can share
// OS/CPU detection and shared library naming conventions.
type PlatformInfo struct {
	TargetID  string
	ZigTriple string
	LibPrefix string
	LibSuffix string
	UsePIC    bool
}

// SharedLibName returns the OS-conventional shared library filename for baseName.
func (p PlatformInfo) SharedLibName(baseName string) string {
	return p.LibPrefix + baseName + p.LibSuffix
}

// DetectPlatform returns PlatformInfo for runtime.GOOS and runtime.GOARCH.
func DetectPlatform() (PlatformInfo, error) {
	var zigArch string
	switch runtime.GOARCH {
	case "arm64":
		zigArch = "aarch64"
	case "amd64":
		zigArch = "x86_64"
	default:
		return PlatformInfo{}, fmt.Errorf("decaf448: unsupported CPU architecture %q", runtime.GOARCH)
	}

	targetID := runtime.GOOS + "_" + runtime.GOARCH
	switch runtime.GOOS {
	case "darwin":
		return PlatformInfo{
			TargetID:  targetID,
			ZigTriple: zigArch + "-macos.14.0",
			LibPrefix: "lib",
			LibSuffix: ".dylib",
			UsePIC:    true,
		}, nil
	case "linux":
		return PlatformInfo{
			TargetID:  targetID,
			ZigTriple: zigArch + "-linux-gnu",
			LibPrefix: "lib",
			LibSuffix: ".so",
			UsePIC:    true,
		}, nil
	case "windows":
		return PlatformInfo{
			TargetID:  targetID,
			ZigTriple: zigArch + "-windows-gnu",
			LibPrefix: "",
			LibSuffix: ".dll",
			UsePIC:    false,
		}, nil
	default:
		return PlatformInfo{}, fmt.Errorf("decaf448: unsupported operating system %q", runtime.GOOS)
	}
}

// Canonical encoded byte lengths matching include/decaf448.h.
const (
	ScalarLen     = 56
	WideScalarLen = 112
	ElementLen    = 56
	SecretKeyLen  = 56
	PublicKeyLen  = 56
	TweakLen      = 56
)

// C ABI decaf448_status_t status codes matching include/decaf448.h.
const (
	StatusOK              = 0
	ErrCodeNullPtr        = -1
	ErrCodeInvalidScalar  = -2
	ErrCodeInvalidElement = -3
	ErrCodeInvalidKey     = -4
	ErrCodeInvalidTweak   = -5
	ErrCodeNotEqual       = -6
)

// StructLayout describes a verified C ABI struct layout from include/decaf448.h.
type StructLayout struct {
	Name      string
	ByteSize  int
	ByteAlign int
}

// Verified C ABI struct layouts reusable by downstream Go protocol bindings.
var (
	ScalarLayout     StructLayout
	WideScalarLayout StructLayout
	ElementLayout    StructLayout
	SecKeyLayout     StructLayout
	PubKeyLayout     StructLayout
	TweakLayout      StructLayout
)

func init() {
	raw := rawStructLayouts()
	specs := []struct {
		dst          *StructLayout
		name         string
		expectedSize int
		actual       struct{ size, align int }
	}{
		{&ScalarLayout, "decaf448_scalar_t", ScalarLen, raw[0]},
		{&WideScalarLayout, "decaf448_wide_scalar_t", WideScalarLen, raw[1]},
		{&ElementLayout, "decaf448_element_t", ElementLen, raw[2]},
		{&SecKeyLayout, "decaf448_seckey_t", SecretKeyLen, raw[3]},
		{&PubKeyLayout, "decaf448_pubkey_t", PublicKeyLen, raw[4]},
		{&TweakLayout, "decaf448_tweak_t", TweakLen, raw[5]},
	}

	for _, s := range specs {
		if s.actual.size != s.expectedSize || s.actual.align != 1 {
			panic(fmt.Sprintf(
				"decaf448 ABI mismatch for %s: expected size=%d align=1, got size=%d align=%d",
				s.name, s.expectedSize, s.actual.size, s.actual.align,
			))
		}
		*s.dst = StructLayout{
			Name:      s.name,
			ByteSize:  s.actual.size,
			ByteAlign: s.actual.align,
		}
	}
}

// Low-level C ABI wrappers over all 21 libdecaf448 exports.

func FfiScalarValidate(s unsafe.Pointer) int           { return rawScalarValidate(s) }
func FfiScalarReduceWide(out, wide unsafe.Pointer) int { return rawScalarReduceWide(out, wide) }
func FfiScalarAdd(out, a, b unsafe.Pointer) int        { return rawScalarAdd(out, a, b) }
func FfiScalarSub(out, a, b unsafe.Pointer) int        { return rawScalarSub(out, a, b) }
func FfiScalarMul(out, a, b unsafe.Pointer) int        { return rawScalarMul(out, a, b) }
func FfiScalarNeg(out, a unsafe.Pointer) int           { return rawScalarNeg(out, a) }
func FfiElementIdentity(out unsafe.Pointer) int        { return rawElementIdentity(out) }
func FfiElementGenerator(out unsafe.Pointer) int       { return rawElementGenerator(out) }
func FfiElementValidate(elem unsafe.Pointer) int       { return rawElementValidate(elem) }
func FfiElementEqual(a, b unsafe.Pointer) int          { return rawElementEqual(a, b) }
func FfiElementAdd(out, a, b unsafe.Pointer) int       { return rawElementAdd(out, a, b) }
func FfiElementSub(out, a, b unsafe.Pointer) int       { return rawElementSub(out, a, b) }
func FfiElementNeg(out, a unsafe.Pointer) int          { return rawElementNeg(out, a) }
func FfiElementScalarmul(out, point, scalar unsafe.Pointer) int {
	return rawElementScalarmul(out, point, scalar)
}
func FfiElementScalarmulBase(out, scalar unsafe.Pointer) int {
	return rawElementScalarmulBase(out, scalar)
}
func FfiSeckeyValidate(sk unsafe.Pointer) int          { return rawSeckeyValidate(sk) }
func FfiPubkeyValidate(pk unsafe.Pointer) int          { return rawPubkeyValidate(pk) }
func FfiPubkeyFromSeckey(outPk, sk unsafe.Pointer) int { return rawPubkeyFromSeckey(outPk, sk) }
func FfiSeckeyTweakAdd(outSk, sk, tweak unsafe.Pointer) int {
	return rawSeckeyTweakAdd(outSk, sk, tweak)
}
func FfiPubkeyTweakAdd(outPk, pk, tweak unsafe.Pointer) int {
	return rawPubkeyTweakAdd(outPk, pk, tweak)
}
func FfiZeroize(ptr unsafe.Pointer, n uintptr) { rawZeroize(ptr, n) }
