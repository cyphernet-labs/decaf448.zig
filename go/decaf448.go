package decaf448

import (
	"math/big"
	"runtime"
	"unsafe"
)

var errClosedScalar = NewError(CodeInvalidScalar, "Scalar has been zeroized")

// Scalar represents a canonical element of the Decaf448 scalar field Z_l ([0, l - 1]).
//
// Stored off-heap in a SecretBuffer wiped via decaf448_zeroize on Close/Zeroize
// or GC cleanup, compared in constant time, and redacted in String/GoString.
type Scalar struct {
	secret *SecretBuffer
}

// ScalarZero returns the additive identity 0 mod l.
func ScalarZero() *Scalar {
	return &Scalar{secret: AllocSecretBuffer(ScalarLen)}
}

// ScalarOne returns the multiplicative identity 1 mod l.
func ScalarOne() *Scalar {
	sb := AllocSecretBuffer(ScalarLen)
	_ = sb.WithPtr(errClosedScalar, func(ptr unsafe.Pointer) error {
		*(*byte)(ptr) = 1
		return nil
	})
	return &Scalar{secret: sb}
}

// ScalarFromUint64 constructs a canonical Scalar from an unsigned 64-bit integer.
func ScalarFromUint64(value uint64) *Scalar {
	var buf [ScalarLen]byte
	for i := 0; i < 8; i++ {
		buf[i] = byte(value & 0xff)
		value >>= 8
	}
	defer Zeroize(buf[:])
	return &Scalar{secret: CopySecretBuffer(buf[:])}
}

// ScalarFromBigInt validates and constructs a canonical Scalar from a non-negative *big.Int in [0, l - 1].
func ScalarFromBigInt(value *big.Int) (*Scalar, error) {
	if value == nil || value.Sign() < 0 {
		return nil, ErrInvalidScalar
	}
	be := value.Bytes()
	defer Zeroize(be)
	if len(be) > ScalarLen {
		return nil, ErrInvalidScalar
	}
	var le [ScalarLen]byte
	defer Zeroize(le[:])
	for i := 0; i < len(be); i++ {
		le[i] = be[len(be)-1-i]
	}
	return ScalarFromBytes(le[:])
}

// ValidateScalar validates that b is 56 bytes long and encodes a canonical scalar in [0, l - 1].
func ValidateScalar(b []byte) error {
	if err := RequireFixedBytes(b, ScalarLen); err != nil {
		return err
	}
	var staged [ScalarLen]byte
	copy(staged[:], b)
	defer Zeroize(staged[:])

	rc := FfiScalarValidate(unsafe.Pointer(&staged[0]))
	runtime.KeepAlive(&staged)
	if rc != StatusOK {
		return ErrInvalidScalar
	}
	return nil
}

// ScalarFromBytes validates and constructs a canonical Scalar from 56 little-endian bytes.
func ScalarFromBytes(b []byte) (*Scalar, error) {
	if err := RequireFixedBytes(b, ScalarLen); err != nil {
		return nil, err
	}
	sb := CopySecretBuffer(b)
	var rc int
	if err := sb.WithPtr(errClosedScalar, func(ptr unsafe.Pointer) error {
		rc = FfiScalarValidate(ptr)
		return nil
	}); err != nil {
		sb.Close()
		return nil, err
	}
	if rc != StatusOK {
		sb.Close()
		return nil, ErrInvalidScalar
	}
	return &Scalar{secret: sb}, nil
}

// ScalarFromWideBytes reduces 112 little-endian bytes modulo l in constant time (RFC 9496 Section 5.4).
func ScalarFromWideBytes(wideBytes []byte) (*Scalar, error) {
	if err := RequireFixedBytes(wideBytes, WideScalarLen); err != nil {
		return nil, err
	}
	var staged [WideScalarLen]byte
	copy(staged[:], wideBytes)
	defer Zeroize(staged[:])

	out := AllocSecretBuffer(ScalarLen)
	var rc int
	err := out.WithPtr(errClosedScalar, func(outPtr unsafe.Pointer) error {
		rc = FfiScalarReduceWide(outPtr, unsafe.Pointer(&staged[0]))
		runtime.KeepAlive(&staged)
		return nil
	})
	if err != nil {
		out.Close()
		return nil, err
	}
	if rc != StatusOK {
		out.Close()
		return nil, ErrorFromStatus(rc, false)
	}
	return &Scalar{secret: out}, nil
}

// ScalarFromBytesWide is an alias for ScalarFromWideBytes.
func ScalarFromBytesWide(wideBytes []byte) (*Scalar, error) {
	return ScalarFromWideBytes(wideBytes)
}

// ScalarFromHex decodes a 112-character hex string into a canonical Scalar.
func ScalarFromHex(hexStr string) (*Scalar, error) {
	decoded, err := DecodeHex(hexStr, ScalarLen, true)
	if err != nil {
		return nil, err
	}
	defer Zeroize(decoded)
	return ScalarFromBytes(decoded)
}

// IsClosed reports whether this Scalar has been zeroized.
func (s *Scalar) IsClosed() bool {
	if s == nil {
		return true
	}
	return s.secret.IsClosed()
}

// WithPtr invokes fn with the off-heap decaf448_scalar_t pointer, or returns ErrInvalidScalar if closed.
func (s *Scalar) WithPtr(fn func(ptr unsafe.Pointer) error) error {
	if s == nil {
		return errClosedScalar
	}
	return s.secret.WithPtr(errClosedScalar, fn)
}

// IsZero reports whether s == 0 in constant time. Panics if s has been zeroized.
func (s *Scalar) IsZero() bool {
	raw, err := s.ToBytes()
	if err != nil {
		panic(err)
	}
	defer Zeroize(raw)
	return CtIsZero(raw)
}

// ToBytes returns a fresh 56-byte little-endian slice copy, or ErrInvalidScalar if s is closed.
func (s *Scalar) ToBytes() ([]byte, error) {
	if s == nil {
		return nil, errClosedScalar
	}
	return s.secret.ToBytes(errClosedScalar)
}

// Bytes returns a fresh 56-byte little-endian slice copy. Panics if s has been zeroized.
func (s *Scalar) Bytes() []byte {
	b, err := s.ToBytes()
	if err != nil {
		panic(err)
	}
	return b
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (s *Scalar) MarshalBinary() ([]byte, error) {
	return s.ToBytes()
}

// ToBigInt converts s into an unsigned *big.Int, returning ErrInvalidScalar if s is closed.
func (s *Scalar) ToBigInt() (*big.Int, error) {
	le, err := s.ToBytes()
	if err != nil {
		return nil, err
	}
	defer Zeroize(le)

	var be [ScalarLen]byte
	defer Zeroize(be[:])
	for i := 0; i < ScalarLen; i++ {
		be[ScalarLen-1-i] = le[i]
	}
	return new(big.Int).SetBytes(be[:]), nil
}

// BigInt converts s into an unsigned *big.Int. Panics if s has been zeroized.
func (s *Scalar) BigInt() *big.Int {
	v, err := s.ToBigInt()
	if err != nil {
		panic(err)
	}
	return v
}

// ToHex encodes s as lowercase hexadecimal, returning ErrInvalidScalar if s is closed.
func (s *Scalar) ToHex() (string, error) {
	raw, err := s.ToBytes()
	if err != nil {
		return "", err
	}
	defer Zeroize(raw)
	return EncodeHexLower(raw), nil
}

// Hex encodes s as lowercase hexadecimal. Panics if s has been zeroized.
func (s *Scalar) Hex() string {
	h, err := s.ToHex()
	if err != nil {
		panic(err)
	}
	return h
}

// UpperHex encodes s as uppercase hexadecimal. Panics if s has been zeroized.
func (s *Scalar) UpperHex() string {
	raw := s.Bytes()
	defer Zeroize(raw)
	return EncodeHexUpper(raw)
}

// Clone returns an independent off-heap copy of s, or ErrInvalidScalar if s is closed.
func (s *Scalar) Clone() (*Scalar, error) {
	if s == nil {
		return nil, errClosedScalar
	}
	dup, err := s.secret.CloneTo(errClosedScalar)
	if err != nil {
		return nil, err
	}
	return &Scalar{secret: dup}, nil
}

// Add computes (s + rhs) mod l in constant time.
func (s *Scalar) Add(rhs *Scalar) *Scalar {
	out := AllocSecretBuffer(ScalarLen)
	var rc int
	err := s.WithPtr(func(aPtr unsafe.Pointer) error {
		return rhs.WithPtr(func(bPtr unsafe.Pointer) error {
			return out.WithPtr(errClosedScalar, func(outPtr unsafe.Pointer) error {
				rc = FfiScalarAdd(outPtr, aPtr, bPtr)
				return nil
			})
		})
	})
	if err != nil {
		out.Close()
		panic(err)
	}
	if rc != StatusOK {
		out.Close()
		panic(ErrorFromStatus(rc, false))
	}
	return &Scalar{secret: out}
}

// Sub computes (s - rhs) mod l in constant time.
func (s *Scalar) Sub(rhs *Scalar) *Scalar {
	out := AllocSecretBuffer(ScalarLen)
	var rc int
	err := s.WithPtr(func(aPtr unsafe.Pointer) error {
		return rhs.WithPtr(func(bPtr unsafe.Pointer) error {
			return out.WithPtr(errClosedScalar, func(outPtr unsafe.Pointer) error {
				rc = FfiScalarSub(outPtr, aPtr, bPtr)
				return nil
			})
		})
	})
	if err != nil {
		out.Close()
		panic(err)
	}
	if rc != StatusOK {
		out.Close()
		panic(ErrorFromStatus(rc, false))
	}
	return &Scalar{secret: out}
}

// Mul computes (s * rhs) mod l in constant time.
func (s *Scalar) Mul(rhs *Scalar) *Scalar {
	out := AllocSecretBuffer(ScalarLen)
	var rc int
	err := s.WithPtr(func(aPtr unsafe.Pointer) error {
		return rhs.WithPtr(func(bPtr unsafe.Pointer) error {
			return out.WithPtr(errClosedScalar, func(outPtr unsafe.Pointer) error {
				rc = FfiScalarMul(outPtr, aPtr, bPtr)
				return nil
			})
		})
	})
	if err != nil {
		out.Close()
		panic(err)
	}
	if rc != StatusOK {
		out.Close()
		panic(ErrorFromStatus(rc, false))
	}
	return &Scalar{secret: out}
}

// MulElement computes s * elem in constant time with respect to s.
func (s *Scalar) MulElement(elem Element) Element {
	return elem.ScalarMul(s)
}

// Neg computes (-s) mod l in constant time.
func (s *Scalar) Neg() *Scalar {
	out := AllocSecretBuffer(ScalarLen)
	var rc int
	err := s.WithPtr(func(aPtr unsafe.Pointer) error {
		return out.WithPtr(errClosedScalar, func(outPtr unsafe.Pointer) error {
			rc = FfiScalarNeg(outPtr, aPtr)
			return nil
		})
	})
	if err != nil {
		out.Close()
		panic(err)
	}
	if rc != StatusOK {
		out.Close()
		panic(ErrorFromStatus(rc, false))
	}
	return &Scalar{secret: out}
}

// Equal compares s and other in constant time. Closed or nil scalars never compare equal.
func (s *Scalar) Equal(other *Scalar) bool {
	if s == nil || other == nil || s.IsClosed() || other.IsClosed() {
		return false
	}
	if s == other {
		return true
	}
	a, errA := s.ToBytes()
	if errA != nil {
		return false
	}
	defer Zeroize(a)
	b, errB := other.ToBytes()
	if errB != nil {
		return false
	}
	defer Zeroize(b)
	return CtEq(a, b)
}

// Zeroize deterministically wipes this Scalar's off-heap buffer.
func (s *Scalar) Zeroize() {
	if s != nil && s.secret != nil {
		s.secret.Zeroize()
	}
}

// Close implements io.Closer by wiping this Scalar's off-heap buffer.
func (s *Scalar) Close() error {
	s.Zeroize()
	return nil
}

// String redacts live secret scalar values and marks closed scalars.
func (s *Scalar) String() string {
	if s.IsClosed() {
		return "Scalar([ZEROIZED])"
	}
	return "Scalar([REDACTED])"
}

// GoString implements fmt.GoStringer with redacted output.
func (s *Scalar) GoString() string {
	return s.String()
}

// Element represents a canonical 56-byte RFC 9496 Decaf448 prime-order group element.
//
// Its zero value (var e Element) is the valid all-zero group identity encoding.
type Element struct {
	raw [ElementLen]byte
}

// ElementIdentity returns the Decaf448 group identity element (all-zero encoding).
func ElementIdentity() Element {
	var out Element
	rc := FfiElementIdentity(unsafe.Pointer(&out.raw[0]))
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		panic(ErrorFromStatus(rc, false))
	}
	return out
}

// ElementGenerator returns the canonical RFC 9496 Section 5 Decaf448 generator G.
func ElementGenerator() Element {
	var out Element
	rc := FfiElementGenerator(unsafe.Pointer(&out.raw[0]))
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		panic(ErrorFromStatus(rc, false))
	}
	return out
}

// ValidateElement validates that b is 56 bytes long and a canonical RFC 9496 Section 5.3.1 encoding.
func ValidateElement(b []byte) error {
	if err := RequireFixedBytes(b, ElementLen); err != nil {
		return err
	}
	var staged [ElementLen]byte
	copy(staged[:], b)
	rc := FfiElementValidate(unsafe.Pointer(&staged[0]))
	runtime.KeepAlive(&staged)
	if rc != StatusOK {
		return ErrInvalidElement
	}
	return nil
}

// DecodeElement validates and decodes a canonical 56-byte RFC 9496 Decaf448 encoding.
func DecodeElement(b []byte) (Element, error) {
	if err := ValidateElement(b); err != nil {
		return Element{}, err
	}
	var out Element
	copy(out.raw[:], b)
	return out, nil
}

// ElementFromBytes is an alias for DecodeElement.
func ElementFromBytes(b []byte) (Element, error) {
	return DecodeElement(b)
}

// ElementFromHex decodes a 112-character hex string into a canonical Element.
func ElementFromHex(hexStr string) (Element, error) {
	decoded, err := DecodeHex(hexStr, ElementLen, false)
	if err != nil {
		return Element{}, err
	}
	return DecodeElement(decoded)
}

// ScalarMulBase computes scalar * G in constant time with respect to scalar.
func ScalarMulBase(scalar *Scalar) Element {
	var out Element
	var rc int
	err := scalar.WithPtr(func(sPtr unsafe.Pointer) error {
		rc = FfiElementScalarmulBase(unsafe.Pointer(&out.raw[0]), sPtr)
		runtime.KeepAlive(&out)
		return nil
	})
	if err != nil {
		panic(err)
	}
	if rc != StatusOK {
		panic(ErrorFromStatus(rc, false))
	}
	return out
}

// IsIdentity reports whether e is the group identity element in constant time.
func (e Element) IsIdentity() bool {
	id := ElementIdentity()
	return e.Equal(id)
}

// Encode returns a fresh 56-byte canonical RFC 9496 encoding slice.
func (e Element) Encode() []byte {
	out := make([]byte, ElementLen)
	copy(out, e.raw[:])
	return out
}

// Bytes is an alias for Encode.
func (e Element) Bytes() []byte {
	return e.Encode()
}

// BytesArray returns the 56-byte canonical encoding by value.
func (e Element) BytesArray() [ElementLen]byte {
	return e.raw
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (e Element) MarshalBinary() ([]byte, error) {
	return e.Encode(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (e *Element) UnmarshalBinary(data []byte) error {
	decoded, err := DecodeElement(data)
	if err != nil {
		return err
	}
	*e = decoded
	return nil
}

// Hex encodes e as lowercase hexadecimal.
func (e Element) Hex() string {
	return EncodeHexLower(e.raw[:])
}

// UpperHex encodes e as uppercase hexadecimal.
func (e Element) UpperHex() string {
	return EncodeHexUpper(e.raw[:])
}

// Double computes 2 * e in the Decaf448 group.
func (e Element) Double() Element {
	return e.Add(e)
}

// ScalarMul computes scalar * e in constant time with respect to scalar.
func (e Element) ScalarMul(scalar *Scalar) Element {
	p := e.raw
	var out Element
	var rc int
	err := scalar.WithPtr(func(sPtr unsafe.Pointer) error {
		rc = FfiElementScalarmul(unsafe.Pointer(&out.raw[0]), unsafe.Pointer(&p[0]), sPtr)
		runtime.KeepAlive(&p)
		runtime.KeepAlive(&out)
		return nil
	})
	if err != nil {
		panic(err)
	}
	if rc != StatusOK {
		panic(ErrorFromStatus(rc, false))
	}
	return out
}

// Add computes e + rhs in the Decaf448 group.
func (e Element) Add(rhs Element) Element {
	a := e.raw
	b := rhs.raw
	var out Element
	rc := FfiElementAdd(unsafe.Pointer(&out.raw[0]), unsafe.Pointer(&a[0]), unsafe.Pointer(&b[0]))
	runtime.KeepAlive(&a)
	runtime.KeepAlive(&b)
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		panic(ErrorFromStatus(rc, false))
	}
	return out
}

// Sub computes e - rhs in the Decaf448 group.
func (e Element) Sub(rhs Element) Element {
	a := e.raw
	b := rhs.raw
	var out Element
	rc := FfiElementSub(unsafe.Pointer(&out.raw[0]), unsafe.Pointer(&a[0]), unsafe.Pointer(&b[0]))
	runtime.KeepAlive(&a)
	runtime.KeepAlive(&b)
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		panic(ErrorFromStatus(rc, false))
	}
	return out
}

// Neg computes -e in the Decaf448 group.
func (e Element) Neg() Element {
	a := e.raw
	var out Element
	rc := FfiElementNeg(unsafe.Pointer(&out.raw[0]), unsafe.Pointer(&a[0]))
	runtime.KeepAlive(&a)
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		panic(ErrorFromStatus(rc, false))
	}
	return out
}

// Equal compares e and other in constant time via decaf448_element_equal (RFC 9496 Section 5.3.3).
func (e Element) Equal(other Element) bool {
	a := e.raw
	b := other.raw
	rc := FfiElementEqual(unsafe.Pointer(&a[0]), unsafe.Pointer(&b[0]))
	runtime.KeepAlive(&a)
	runtime.KeepAlive(&b)
	return rc == StatusOK
}

// Compare compares e and other in unsigned byte-lexicographical order (-1, 0, +1).
func (e Element) Compare(other Element) int {
	return CompareUnsignedLex(e.raw[:], other.raw[:])
}

// String returns the lowercase hexadecimal encoding of e.
func (e Element) String() string {
	return e.Hex()
}
