package decaf448

import (
	"runtime"
	"sync/atomic"
	"unsafe"
)

type secretState struct {
	ptr    unsafe.Pointer
	size   int
	closed atomic.Bool
}

func (st *secretState) wipeAndFree() {
	if st.closed.CompareAndSwap(false, true) {
		if st.ptr != nil {
			if st.size > 0 {
				FfiZeroize(st.ptr, uintptr(st.size))
			}
			cFree(st.ptr)
			st.ptr = nil
		}
	}
}

// SecretBuffer manages an off-heap C-allocated buffer for secret cryptographic
// material that is wiped via decaf448_zeroize on deterministic Zeroize/Close
// or automatically upon garbage collection via runtime.AddCleanup.
//
// Exported so downstream Go protocol packages (x448decaf, schnorr448) can store
// off-heap secrets (SharedKey, ExtendedSecretKey, SecNonce) outside the Go heap.
type SecretBuffer struct {
	state   *secretState
	cleanup runtime.Cleanup
}

// AllocSecretBuffer allocates a zeroed off-heap native secret buffer of size bytes.
func AllocSecretBuffer(size int) *SecretBuffer {
	if size < 0 {
		panic("decaf448: negative SecretBuffer size")
	}
	// Ensure libdecaf448 is initialized before registering a cleanup that calls FfiZeroize.
	_ = NativeHandle()

	ptr := cCalloc(uintptr(size))
	st := &secretState{
		ptr:  ptr,
		size: size,
	}
	sb := &SecretBuffer{state: st}
	sb.cleanup = runtime.AddCleanup(sb, (*secretState).wipeAndFree, st)
	return sb
}

// CopySecretBuffer allocates an off-heap SecretBuffer initialized with a copy of src.
func CopySecretBuffer(src []byte) *SecretBuffer {
	sb := AllocSecretBuffer(len(src))
	if len(src) > 0 {
		dst := unsafe.Slice((*byte)(sb.state.ptr), len(src))
		copy(dst, src)
	}
	runtime.KeepAlive(sb)
	return sb
}

// ByteSize returns the byte length of the off-heap buffer.
func (sb *SecretBuffer) ByteSize() int {
	if sb == nil || sb.state == nil {
		return 0
	}
	return sb.state.size
}

// IsClosed reports whether this SecretBuffer has been zeroized and released.
func (sb *SecretBuffer) IsClosed() bool {
	if sb == nil || sb.state == nil {
		return true
	}
	return sb.state.closed.Load()
}

// WithPtr invokes fn with the off-heap native pointer while keeping sb live,
// or returns closedErr if sb has already been zeroized.
func (sb *SecretBuffer) WithPtr(closedErr error, fn func(ptr unsafe.Pointer) error) error {
	if sb == nil || sb.state == nil || sb.state.closed.Load() {
		return closedErr
	}
	defer runtime.KeepAlive(sb)
	ptr := sb.state.ptr
	if ptr == nil || sb.state.closed.Load() {
		return closedErr
	}
	return fn(ptr)
}

// ToBytes returns a fresh Go []byte copy of the off-heap buffer, or closedErr if closed.
func (sb *SecretBuffer) ToBytes(closedErr error) ([]byte, error) {
	var out []byte
	err := sb.WithPtr(closedErr, func(ptr unsafe.Pointer) error {
		out = make([]byte, sb.state.size)
		if sb.state.size > 0 {
			copy(out, unsafe.Slice((*byte)(ptr), sb.state.size))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CloneTo allocates a new independent off-heap SecretBuffer with identical contents.
func (sb *SecretBuffer) CloneTo(closedErr error) (*SecretBuffer, error) {
	var out *SecretBuffer
	err := sb.WithPtr(closedErr, func(ptr unsafe.Pointer) error {
		out = AllocSecretBuffer(sb.state.size)
		if sb.state.size > 0 {
			dst := unsafe.Slice((*byte)(out.state.ptr), sb.state.size)
			src := unsafe.Slice((*byte)(ptr), sb.state.size)
			copy(dst, src)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Zeroize overwrites the off-heap secret bytes via decaf448_zeroize and frees the C buffer.
// Safe to call multiple times.
func (sb *SecretBuffer) Zeroize() {
	if sb == nil || sb.state == nil {
		return
	}
	sb.cleanup.Stop()
	sb.state.wipeAndFree()
}

// Close implements io.Closer by delegating to Zeroize.
func (sb *SecretBuffer) Close() error {
	sb.Zeroize()
	return nil
}

// Zeroize overwrites all bytes in b in place via decaf448_zeroize.
func Zeroize(b []byte) {
	if len(b) == 0 {
		return
	}
	FfiZeroize(unsafe.Pointer(&b[0]), uintptr(len(b)))
	runtime.KeepAlive(b)
}

// ZeroizePtr overwrites n bytes at ptr with zeros via decaf448_zeroize.
func ZeroizePtr(ptr unsafe.Pointer, n uintptr) {
	if ptr == nil || n == 0 {
		return
	}
	FfiZeroize(ptr, n)
}

// RequireFixedBytes verifies len(b) == expectedLen, returning InvalidLengthError otherwise.
func RequireFixedBytes(b []byte, expectedLen int) error {
	if len(b) != expectedLen {
		return InvalidLengthError(expectedLen, len(b))
	}
	return nil
}

// ConstantTimeEqual compares two byte slices in constant time when their lengths match.
func ConstantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// CtEq is an alias for ConstantTimeEqual matching other language bindings.
func CtEq(a, b []byte) bool {
	return ConstantTimeEqual(a, b)
}

// ConstantTimeIsZero reports in constant time whether every byte in b is zero.
func ConstantTimeIsZero(b []byte) bool {
	var acc byte
	for i := 0; i < len(b); i++ {
		acc |= b[i]
	}
	return acc == 0
}

// CtIsZero is an alias for ConstantTimeIsZero matching other language bindings.
func CtIsZero(b []byte) bool {
	return ConstantTimeIsZero(b)
}

// CompareUnsignedLex compares a and b in unsigned byte-lexicographical order (-1, 0, +1).
func CompareUnsignedLex(a, b []byte) int {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	for i := 0; i < minLen; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}

const (
	hexLowerChars = "0123456789abcdef"
	hexUpperChars = "0123456789ABCDEF"
)

// EncodeHexLower encodes b as lowercase hexadecimal.
func EncodeHexLower(b []byte) string {
	return EncodeHex(b, false)
}

// EncodeHexUpper encodes b as uppercase hexadecimal.
func EncodeHexUpper(b []byte) string {
	return EncodeHex(b, true)
}

// EncodeHex encodes b as lowercase or uppercase hexadecimal.
func EncodeHex(b []byte, uppercase bool) string {
	table := hexLowerChars
	if uppercase {
		table = hexUpperChars
	}
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[2*i] = table[v>>4]
		out[2*i+1] = table[v&0x0f]
	}
	return string(out)
}

func decodeNibble(ch byte) int {
	switch {
	case ch >= '0' && ch <= '9':
		return int(ch - '0')
	case ch >= 'a' && ch <= 'f':
		return int(ch - 'a' + 10)
	case ch >= 'A' && ch <= 'F':
		return int(ch - 'A' + 10)
	default:
		return -1
	}
}

// DecodeHex decodes a hexadecimal string into bytes.
//
// If expectedByteLen >= 0, requires len(hexStr) == expectedByteLen * 2;
// pass expectedByteLen < 0 to accept any even-length hex string.
// When wipeOnError is true, any partially decoded secret bytes are securely wiped on failure.
func DecodeHex(hexStr string, expectedByteLen int, wipeOnError bool) ([]byte, error) {
	if expectedByteLen >= 0 {
		if len(hexStr) != expectedByteLen*2 {
			return nil, ErrInvalidHex
		}
	} else if (len(hexStr) & 1) != 0 {
		return nil, ErrInvalidHex
	}

	outLen := len(hexStr) >> 1
	if expectedByteLen >= 0 {
		outLen = expectedByteLen
	}
	out := make([]byte, outLen)
	for i := 0; i < outLen; i++ {
		hi := decodeNibble(hexStr[2*i])
		lo := decodeNibble(hexStr[2*i+1])
		if hi < 0 || lo < 0 {
			if wipeOnError {
				Zeroize(out)
			}
			return nil, ErrInvalidHex
		}
		out[i] = byte((hi << 4) | lo)
	}
	return out, nil
}
