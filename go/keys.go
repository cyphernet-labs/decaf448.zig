package decaf448

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"runtime"
	"unsafe"
)

var (
	errClosedTweak     = NewError(CodeInvalidTweak, "Tweak has been zeroized")
	errClosedSecretKey = NewError(CodeInvalidSecretKey, "SecretKey has been zeroized")
)

// Tweak represents a canonical 56-byte additive key tweak scalar in [0, l - 1].
//
// Zero is a valid canonical tweak (identity operation). Stored off-heap in a
// SecretBuffer wiped on Close/Zeroize or GC cleanup, and redacted in String.
type Tweak struct {
	secret *SecretBuffer
}

// TweakZero returns the canonical identity tweak 0 mod l.
func TweakZero() *Tweak {
	return &Tweak{secret: AllocSecretBuffer(TweakLen)}
}

// ValidateTweak validates that b is 56 bytes long and encodes a canonical tweak in [0, l - 1].
func ValidateTweak(b []byte) error {
	if err := RequireFixedBytes(b, TweakLen); err != nil {
		return err
	}
	var staged [TweakLen]byte
	copy(staged[:], b)
	defer Zeroize(staged[:])

	rc := FfiScalarValidate(unsafe.Pointer(&staged[0]))
	runtime.KeepAlive(&staged)
	if rc != StatusOK {
		return ErrInvalidTweak
	}
	return nil
}

// TweakFromBytes validates and constructs a Tweak from 56 canonical little-endian bytes.
func TweakFromBytes(b []byte) (*Tweak, error) {
	if err := ValidateTweak(b); err != nil {
		return nil, err
	}
	return &Tweak{secret: CopySecretBuffer(b)}, nil
}

// TweakFromWideBytes reduces 112 uniform bytes modulo l (RFC 9496 Section 5.4) into a Tweak.
func TweakFromWideBytes(wideBytes []byte) (*Tweak, error) {
	s, err := ScalarFromWideBytes(wideBytes)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return TweakFromScalar(s)
}

// TweakFromBytesWide is an alias for TweakFromWideBytes.
func TweakFromBytesWide(wideBytes []byte) (*Tweak, error) {
	return TweakFromWideBytes(wideBytes)
}

// TweakFromScalar copies a canonical Scalar into a Tweak.
func TweakFromScalar(scalar *Scalar) (*Tweak, error) {
	if scalar == nil {
		return nil, ErrInvalidTweak
	}
	dup, err := scalar.secret.CloneTo(ErrInvalidTweak)
	if err != nil {
		return nil, err
	}
	return &Tweak{secret: dup}, nil
}

// TweakFromHex decodes a 112-character hex string into a canonical Tweak.
func TweakFromHex(hexStr string) (*Tweak, error) {
	decoded, err := DecodeHex(hexStr, TweakLen, true)
	if err != nil {
		return nil, err
	}
	defer Zeroize(decoded)
	return TweakFromBytes(decoded)
}

// IsClosed reports whether this Tweak has been zeroized.
func (t *Tweak) IsClosed() bool {
	if t == nil {
		return true
	}
	return t.secret.IsClosed()
}

// WithPtr invokes fn with the off-heap decaf448_tweak_t pointer, or returns ErrInvalidTweak if closed.
func (t *Tweak) WithPtr(fn func(ptr unsafe.Pointer) error) error {
	if t == nil {
		return errClosedTweak
	}
	return t.secret.WithPtr(errClosedTweak, fn)
}

// ToScalar returns this Tweak as an independent off-heap Scalar.
func (t *Tweak) ToScalar() (*Scalar, error) {
	if t == nil {
		return nil, errClosedTweak
	}
	dup, err := t.secret.CloneTo(errClosedTweak)
	if err != nil {
		return nil, err
	}
	return &Scalar{secret: dup}, nil
}

// IsZero reports whether t == 0 in constant time. Panics if t has been zeroized.
func (t *Tweak) IsZero() bool {
	s, err := t.ToScalar()
	if err != nil {
		panic(err)
	}
	defer s.Close()
	return s.IsZero()
}

// ToBytes returns a fresh 56-byte slice copy, or ErrInvalidTweak if t is closed.
func (t *Tweak) ToBytes() ([]byte, error) {
	if t == nil {
		return nil, errClosedTweak
	}
	return t.secret.ToBytes(errClosedTweak)
}

// Bytes returns a fresh 56-byte slice copy. Panics if t has been zeroized.
func (t *Tweak) Bytes() []byte {
	b, err := t.ToBytes()
	if err != nil {
		panic(err)
	}
	return b
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (t *Tweak) MarshalBinary() ([]byte, error) {
	return t.ToBytes()
}

// ToHex encodes t as lowercase hexadecimal, returning ErrInvalidTweak if closed.
func (t *Tweak) ToHex() (string, error) {
	raw, err := t.ToBytes()
	if err != nil {
		return "", err
	}
	defer Zeroize(raw)
	return EncodeHexLower(raw), nil
}

// Hex encodes t as lowercase hexadecimal. Panics if t has been zeroized.
func (t *Tweak) Hex() string {
	h, err := t.ToHex()
	if err != nil {
		panic(err)
	}
	return h
}

// UpperHex encodes t as uppercase hexadecimal. Panics if t has been zeroized.
func (t *Tweak) UpperHex() string {
	raw := t.Bytes()
	defer Zeroize(raw)
	return EncodeHexUpper(raw)
}

// Clone returns an independent off-heap copy of t.
func (t *Tweak) Clone() (*Tweak, error) {
	if t == nil {
		return nil, errClosedTweak
	}
	dup, err := t.secret.CloneTo(errClosedTweak)
	if err != nil {
		return nil, err
	}
	return &Tweak{secret: dup}, nil
}

// Equal compares t and other in constant time. Closed or nil tweaks never compare equal.
func (t *Tweak) Equal(other *Tweak) bool {
	if t == nil || other == nil || t.IsClosed() || other.IsClosed() {
		return false
	}
	if t == other {
		return true
	}
	a, errA := t.ToBytes()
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

// Zeroize deterministically wipes this Tweak's off-heap buffer.
func (t *Tweak) Zeroize() {
	if t != nil && t.secret != nil {
		t.secret.Zeroize()
	}
}

// Close implements io.Closer by wiping this Tweak's off-heap buffer.
func (t *Tweak) Close() error {
	t.Zeroize()
	return nil
}

// String redacts live tweak values and marks closed tweaks.
func (t *Tweak) String() string {
	if t.IsClosed() {
		return "Tweak([ZEROIZED])"
	}
	return "Tweak([REDACTED])"
}

// GoString implements fmt.GoStringer with redacted output.
func (t *Tweak) GoString() string {
	return t.String()
}

// SecretKey represents a canonical 56-byte Decaf448 secret key scalar strictly in [1, l - 1].
//
// Stored off-heap in a SecretBuffer wiped on Close/Zeroize or GC cleanup,
// compared in constant time, and redacted in String/GoString.
type SecretKey struct {
	secret *SecretBuffer
}

// ValidateSecretKey validates that b is 56 bytes long and encodes a canonical non-zero key in [1, l - 1].
func ValidateSecretKey(b []byte) error {
	if err := RequireFixedBytes(b, SecretKeyLen); err != nil {
		return err
	}
	var staged [SecretKeyLen]byte
	copy(staged[:], b)
	defer Zeroize(staged[:])

	rc := FfiSeckeyValidate(unsafe.Pointer(&staged[0]))
	runtime.KeepAlive(&staged)
	if rc != StatusOK {
		return ErrInvalidSecretKey
	}
	return nil
}

// SecretKeyFromBytes validates and constructs a SecretKey from 56 canonical little-endian bytes.
func SecretKeyFromBytes(b []byte) (*SecretKey, error) {
	if err := RequireFixedBytes(b, SecretKeyLen); err != nil {
		return nil, err
	}
	sb := CopySecretBuffer(b)
	var rc int
	if err := sb.WithPtr(errClosedSecretKey, func(ptr unsafe.Pointer) error {
		rc = FfiSeckeyValidate(ptr)
		return nil
	}); err != nil {
		sb.Close()
		return nil, err
	}
	if rc != StatusOK {
		sb.Close()
		return nil, ErrInvalidSecretKey
	}
	return &SecretKey{secret: sb}, nil
}

// SecretKeyFromWideBytes reduces 112 uniform bytes modulo l (RFC 9496 Section 5.4) into a SecretKey.
func SecretKeyFromWideBytes(wideBytes []byte) (*SecretKey, error) {
	s, err := ScalarFromWideBytes(wideBytes)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return SecretKeyFromScalar(s)
}

// SecretKeyFromBytesWide is an alias for SecretKeyFromWideBytes.
func SecretKeyFromBytesWide(wideBytes []byte) (*SecretKey, error) {
	return SecretKeyFromWideBytes(wideBytes)
}

// SecretKeyFromScalar converts a non-zero canonical Scalar into a SecretKey.
func SecretKeyFromScalar(scalar *Scalar) (*SecretKey, error) {
	if scalar == nil || scalar.IsClosed() {
		return nil, ErrInvalidSecretKey
	}
	if scalar.IsZero() {
		return nil, ErrInvalidSecretKey
	}
	dup, err := scalar.secret.CloneTo(ErrInvalidSecretKey)
	if err != nil {
		return nil, err
	}
	return &SecretKey{secret: dup}, nil
}

// SecretKeyFromHex decodes a 112-character hex string into a validated SecretKey.
func SecretKeyFromHex(hexStr string) (*SecretKey, error) {
	decoded, err := DecodeHex(hexStr, SecretKeyLen, true)
	if err != nil {
		return nil, err
	}
	defer Zeroize(decoded)
	return SecretKeyFromBytes(decoded)
}

// IsClosed reports whether this SecretKey has been zeroized.
func (sk *SecretKey) IsClosed() bool {
	if sk == nil {
		return true
	}
	return sk.secret.IsClosed()
}

// WithPtr invokes fn with the off-heap decaf448_seckey_t pointer, or returns ErrInvalidSecretKey if closed.
func (sk *SecretKey) WithPtr(fn func(ptr unsafe.Pointer) error) error {
	if sk == nil {
		return errClosedSecretKey
	}
	return sk.secret.WithPtr(errClosedSecretKey, fn)
}

// ToScalar returns this SecretKey as an independent off-heap Scalar.
func (sk *SecretKey) ToScalar() (*Scalar, error) {
	if sk == nil {
		return nil, errClosedSecretKey
	}
	dup, err := sk.secret.CloneTo(errClosedSecretKey)
	if err != nil {
		return nil, err
	}
	return &Scalar{secret: dup}, nil
}

// ToBytes returns a fresh 56-byte slice copy, or ErrInvalidSecretKey if sk is closed.
func (sk *SecretKey) ToBytes() ([]byte, error) {
	if sk == nil {
		return nil, errClosedSecretKey
	}
	return sk.secret.ToBytes(errClosedSecretKey)
}

// Bytes returns a fresh 56-byte slice copy. Panics if sk has been zeroized.
func (sk *SecretKey) Bytes() []byte {
	b, err := sk.ToBytes()
	if err != nil {
		panic(err)
	}
	return b
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (sk *SecretKey) MarshalBinary() ([]byte, error) {
	return sk.ToBytes()
}

// ToHex encodes sk as lowercase hexadecimal, returning ErrInvalidSecretKey if closed.
func (sk *SecretKey) ToHex() (string, error) {
	raw, err := sk.ToBytes()
	if err != nil {
		return "", err
	}
	defer Zeroize(raw)
	return EncodeHexLower(raw), nil
}

// Hex encodes sk as lowercase hexadecimal. Panics if sk has been zeroized.
func (sk *SecretKey) Hex() string {
	h, err := sk.ToHex()
	if err != nil {
		panic(err)
	}
	return h
}

// UpperHex encodes sk as uppercase hexadecimal. Panics if sk has been zeroized.
func (sk *SecretKey) UpperHex() string {
	raw := sk.Bytes()
	defer Zeroize(raw)
	return EncodeHexUpper(raw)
}

// Clone returns an independent off-heap copy of sk.
func (sk *SecretKey) Clone() (*SecretKey, error) {
	if sk == nil {
		return nil, errClosedSecretKey
	}
	dup, err := sk.secret.CloneTo(errClosedSecretKey)
	if err != nil {
		return nil, err
	}
	return &SecretKey{secret: dup}, nil
}

// DerivePublicKey derives the canonical PublicKey P = sk * G, returning ErrInvalidSecretKey if sk is closed.
func (sk *SecretKey) DerivePublicKey() (PublicKey, error) {
	var out PublicKey
	var rc int
	err := sk.WithPtr(func(skPtr unsafe.Pointer) error {
		rc = FfiPubkeyFromSeckey(unsafe.Pointer(&out.raw[0]), skPtr)
		runtime.KeepAlive(&out)
		return nil
	})
	if err != nil {
		return PublicKey{}, err
	}
	if rc != StatusOK {
		return PublicKey{}, ErrorFromStatus(rc, false)
	}
	return out, nil
}

// PublicKey derives the canonical PublicKey P = sk * G. Panics if sk has been zeroized.
func (sk *SecretKey) PublicKey() PublicKey {
	pk, err := sk.DerivePublicKey()
	if err != nil {
		panic(err)
	}
	return pk
}

// KeyPair bundles a cloned copy of sk with its derived PublicKey.
func (sk *SecretKey) KeyPair() (*KeyPair, error) {
	return KeyPairFromSecretKey(sk)
}

// Keypair is an alias for KeyPair matching schnorr448 conventions.
func (sk *SecretKey) Keypair() (*KeyPair, error) {
	return sk.KeyPair()
}

// TweakAdd computes the additively tweaked secret key (sk + tweak) mod l in constant time.
//
// Returns ErrInvalidSecretKey if sk is closed or if (sk + tweak) mod l cancels to 0,
// and ErrInvalidTweak if tweak is closed.
func (sk *SecretKey) TweakAdd(tweak *Tweak) (*SecretKey, error) {
	out := AllocSecretBuffer(SecretKeyLen)
	var rc int
	err := sk.WithPtr(func(skPtr unsafe.Pointer) error {
		return tweak.WithPtr(func(twPtr unsafe.Pointer) error {
			return out.WithPtr(errClosedSecretKey, func(outPtr unsafe.Pointer) error {
				rc = FfiSeckeyTweakAdd(outPtr, skPtr, twPtr)
				return nil
			})
		})
	})
	if err != nil {
		out.Close()
		return nil, err
	}
	if rc != StatusOK {
		out.Close()
		return nil, ErrorFromStatus(rc, false)
	}
	return &SecretKey{secret: out}, nil
}

// Equal compares sk and other in constant time. Closed or nil secret keys never compare equal.
func (sk *SecretKey) Equal(other *SecretKey) bool {
	if sk == nil || other == nil || sk.IsClosed() || other.IsClosed() {
		return false
	}
	if sk == other {
		return true
	}
	a, errA := sk.ToBytes()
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

// Zeroize deterministically wipes this SecretKey's off-heap buffer.
func (sk *SecretKey) Zeroize() {
	if sk != nil && sk.secret != nil {
		sk.secret.Zeroize()
	}
}

// Close implements io.Closer by wiping this SecretKey's off-heap buffer.
func (sk *SecretKey) Close() error {
	sk.Zeroize()
	return nil
}

// String redacts live secret keys and marks closed keys.
func (sk *SecretKey) String() string {
	if sk.IsClosed() {
		return "SecretKey([ZEROIZED])"
	}
	return "SecretKey([REDACTED])"
}

// GoString implements fmt.GoStringer with redacted output.
func (sk *SecretKey) GoString() string {
	return sk.String()
}

// PublicKey represents a canonical 56-byte non-identity RFC 9496 Decaf448 public key (P = sk * G != I).
type PublicKey struct {
	raw [PublicKeyLen]byte
}

// ValidatePublicKey validates that b is 56 bytes long and a canonical non-identity Decaf448 public key.
func ValidatePublicKey(b []byte) error {
	if err := RequireFixedBytes(b, PublicKeyLen); err != nil {
		return err
	}
	var staged [PublicKeyLen]byte
	copy(staged[:], b)
	rc := FfiPubkeyValidate(unsafe.Pointer(&staged[0]))
	runtime.KeepAlive(&staged)
	if rc != StatusOK {
		return ErrInvalidPublicKey
	}
	return nil
}

// PublicKeyFromSecretKey derives P = sk * G from sk.
func PublicKeyFromSecretKey(sk *SecretKey) (PublicKey, error) {
	return sk.DerivePublicKey()
}

// PublicKeyFromBytes validates and constructs a PublicKey from 56 canonical RFC 9496 bytes.
func PublicKeyFromBytes(b []byte) (PublicKey, error) {
	if err := ValidatePublicKey(b); err != nil {
		return PublicKey{}, err
	}
	var out PublicKey
	copy(out.raw[:], b)
	return out, nil
}

// PublicKeyFromHex decodes a 112-character hex string into a validated PublicKey.
func PublicKeyFromHex(hexStr string) (PublicKey, error) {
	decoded, err := DecodeHex(hexStr, PublicKeyLen, false)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKeyFromBytes(decoded)
}

// PublicKeyFromElement converts a non-identity Element into a PublicKey.
func PublicKeyFromElement(elem Element) (PublicKey, error) {
	if elem.IsIdentity() {
		return PublicKey{}, ErrInvalidPublicKey
	}
	return PublicKey{raw: elem.raw}, nil
}

// TryPublicKeyFromElement is an alias for PublicKeyFromElement.
func TryPublicKeyFromElement(elem Element) (PublicKey, error) {
	return PublicKeyFromElement(elem)
}

// ToElement returns this PublicKey as a Decaf448 group Element.
func (pk PublicKey) ToElement() Element {
	return Element{raw: pk.raw}
}

// Bytes returns a fresh 56-byte canonical RFC 9496 encoding slice.
func (pk PublicKey) Bytes() []byte {
	out := make([]byte, PublicKeyLen)
	copy(out, pk.raw[:])
	return out
}

// BytesArray returns the 56-byte canonical encoding by value.
func (pk PublicKey) BytesArray() [PublicKeyLen]byte {
	return pk.raw
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (pk PublicKey) MarshalBinary() ([]byte, error) {
	return pk.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (pk *PublicKey) UnmarshalBinary(data []byte) error {
	parsed, err := PublicKeyFromBytes(data)
	if err != nil {
		return err
	}
	*pk = parsed
	return nil
}

// Hex encodes pk as lowercase hexadecimal.
func (pk PublicKey) Hex() string {
	return EncodeHexLower(pk.raw[:])
}

// UpperHex encodes pk as uppercase hexadecimal.
func (pk PublicKey) UpperHex() string {
	return EncodeHexUpper(pk.raw[:])
}

// TweakAdd computes the additively tweaked public key pk + tweak * G, preserving homomorphism with SecretKey.TweakAdd.
//
// Returns ErrInvalidPublicKey if pk is uninitialized/identity or if pk + tweak * G cancels to the identity element.
func (pk PublicKey) TweakAdd(tweak *Tweak) (PublicKey, error) {
	in := pk.raw
	var out PublicKey
	var rc int
	err := tweak.WithPtr(func(twPtr unsafe.Pointer) error {
		rc = FfiPubkeyTweakAdd(unsafe.Pointer(&out.raw[0]), unsafe.Pointer(&in[0]), twPtr)
		runtime.KeepAlive(&in)
		runtime.KeepAlive(&out)
		return nil
	})
	if err != nil {
		return PublicKey{}, err
	}
	if rc != StatusOK {
		return PublicKey{}, ErrorFromStatus(rc, true)
	}
	return out, nil
}

// Equal compares pk and other in constant time.
func (pk PublicKey) Equal(other PublicKey) bool {
	return CtEq(pk.raw[:], other.raw[:])
}

// Compare compares pk and other in unsigned byte-lexicographical order (-1, 0, +1).
func (pk PublicKey) Compare(other PublicKey) int {
	return CompareUnsignedLex(pk.raw[:], other.raw[:])
}

// String returns the lowercase hexadecimal encoding of pk.
func (pk PublicKey) String() string {
	return pk.Hex()
}

// KeyPair bundles an off-heap SecretKey with its immutably derived PublicKey (pk = sk * G).
type KeyPair struct {
	secret *SecretKey
	pub    PublicKey
}

// Keypair is an alias for KeyPair matching schnorr448 conventions.
type Keypair = KeyPair

// KeyPairFromSecretKey constructs a KeyPair from a cloned copy of secretKey.
func KeyPairFromSecretKey(secretKey *SecretKey) (*KeyPair, error) {
	skCopy, err := secretKey.Clone()
	if err != nil {
		return nil, err
	}
	pk, err := skCopy.DerivePublicKey()
	if err != nil {
		skCopy.Close()
		return nil, err
	}
	return &KeyPair{secret: skCopy, pub: pk}, nil
}

// KeyPairFromBytes validates 56 canonical secret-key bytes and derives the paired PublicKey.
func KeyPairFromBytes(b []byte) (*KeyPair, error) {
	sk, err := SecretKeyFromBytes(b)
	if err != nil {
		return nil, err
	}
	pk, err := sk.DerivePublicKey()
	if err != nil {
		sk.Close()
		return nil, err
	}
	return &KeyPair{secret: sk, pub: pk}, nil
}

// KeyPairFromWideBytes reduces 112 uniform bytes modulo l into a KeyPair.
func KeyPairFromWideBytes(wideBytes []byte) (*KeyPair, error) {
	sk, err := SecretKeyFromWideBytes(wideBytes)
	if err != nil {
		return nil, err
	}
	pk, err := sk.DerivePublicKey()
	if err != nil {
		sk.Close()
		return nil, err
	}
	return &KeyPair{secret: sk, pub: pk}, nil
}

// KeyPairFromBytesWide is an alias for KeyPairFromWideBytes.
func KeyPairFromBytesWide(wideBytes []byte) (*KeyPair, error) {
	return KeyPairFromWideBytes(wideBytes)
}

// KeyPairFromHex decodes a 112-character hex secret key into a KeyPair.
func KeyPairFromHex(hexStr string) (*KeyPair, error) {
	sk, err := SecretKeyFromHex(hexStr)
	if err != nil {
		return nil, err
	}
	pk, err := sk.DerivePublicKey()
	if err != nil {
		sk.Close()
		return nil, err
	}
	return &KeyPair{secret: sk, pub: pk}, nil
}

// IsClosed reports whether this KeyPair's SecretKey has been zeroized.
func (kp *KeyPair) IsClosed() bool {
	if kp == nil {
		return true
	}
	return kp.secret.IsClosed()
}

// SecretKey returns an independent off-heap copy of the paired SecretKey, or ErrInvalidSecretKey if closed.
func (kp *KeyPair) SecretKey() (*SecretKey, error) {
	if kp == nil {
		return nil, errClosedSecretKey
	}
	return kp.secret.Clone()
}

// PublicKey returns the cached derived PublicKey.
func (kp *KeyPair) PublicKey() PublicKey {
	return kp.pub
}

// TweakAdd returns a new additively tweaked KeyPair (sk + tweak mod l, pk + tweak * G).
func (kp *KeyPair) TweakAdd(tweak *Tweak) (*KeyPair, error) {
	if kp == nil {
		return nil, errClosedSecretKey
	}
	newSk, err := kp.secret.TweakAdd(tweak)
	if err != nil {
		return nil, err
	}
	newPk, err := kp.pub.TweakAdd(tweak)
	if err != nil {
		newSk.Close()
		return nil, err
	}
	return &KeyPair{secret: newSk, pub: newPk}, nil
}

// Clone returns an independent off-heap copy of kp.
func (kp *KeyPair) Clone() (*KeyPair, error) {
	if kp == nil {
		return nil, errClosedSecretKey
	}
	skCopy, err := kp.secret.Clone()
	if err != nil {
		return nil, err
	}
	return &KeyPair{secret: skCopy, pub: kp.pub}, nil
}

// Equal compares kp and other in constant time across both secret and public keys without short-circuiting.
func (kp *KeyPair) Equal(other *KeyPair) bool {
	if kp == nil || other == nil || kp.IsClosed() || other.IsClosed() {
		return false
	}
	if kp == other {
		return true
	}
	skEq := kp.secret.Equal(other.secret)
	pkEq := kp.pub.Equal(other.pub)
	return skEq && pkEq
}

// Zeroize deterministically wipes the paired SecretKey.
func (kp *KeyPair) Zeroize() {
	if kp != nil && kp.secret != nil {
		kp.secret.Zeroize()
	}
}

// Close implements io.Closer by wiping the paired SecretKey.
func (kp *KeyPair) Close() error {
	kp.Zeroize()
	return nil
}

// String formats kp while redacting the embedded SecretKey.
func (kp *KeyPair) String() string {
	if kp == nil {
		return "KeyPair(<nil>)"
	}
	return fmt.Sprintf("KeyPair(secretKey=%s, publicKey=PublicKey(%s))", kp.secret.String(), kp.pub.String())
}

// GoString implements fmt.GoStringer with redacted SecretKey output.
func (kp *KeyPair) GoString() string {
	return kp.String()
}

// ctLessThan56 returns 1 iff a < b in unsigned big-endian byte-lexicographical order, 0 otherwise.
func ctLessThan56(a, b *[PublicKeyLen]byte) uint32 {
	var borrow uint64
	for i := 13; i >= 0; i-- {
		wa := uint64(binary.BigEndian.Uint32(a[i*4 : i*4+4]))
		wb := uint64(binary.BigEndian.Uint32(b[i*4 : i*4+4]))
		diff := wa - wb - borrow
		borrow = (diff >> 63) & 1
	}
	return uint32(borrow)
}

func ctCondSwap56(a, b *[PublicKeyLen]byte, swap uint32) {
	mask := byte(-int32(swap))
	for i := 0; i < PublicKeyLen; i++ {
		diff := (a[i] ^ b[i]) & mask
		a[i] ^= diff
		b[i] ^= diff
	}
}

// OrderPublicKeys branchlessly orders two PublicKey values in ascending unsigned byte-lexicographical order (lo <= hi).
func OrderPublicKeys(a, b PublicKey) (PublicKey, PublicKey) {
	lo := a.raw
	hi := b.raw
	ctCondSwap56(&lo, &hi, ctLessThan56(&hi, &lo))
	return PublicKey{raw: lo}, PublicKey{raw: hi}
}

// SortPublicKeysInPlace sorts pubkeys in place in ascending unsigned byte-lexicographical order
// in constant time using Batcher's non-recursive odd-even merge sort (compatible with BIP-0327 KeySort).
func SortPublicKeysInPlace(pubkeys []PublicKey) {
	n := len(pubkeys)
	if n < 2 {
		return
	}
	topBit := 1 << (bits.UintSize - 1 - bits.LeadingZeros(uint(n-1)))
	for p := topBit; p > 0; p >>= 1 {
		q := topBit
		r := 0
		d := p
		for {
			for i := 0; i < n-d; i++ {
				if (i & p) == r {
					swap := ctLessThan56(&pubkeys[i+d].raw, &pubkeys[i].raw)
					ctCondSwap56(&pubkeys[i].raw, &pubkeys[i+d].raw, swap)
				}
			}
			if q == p {
				break
			}
			d = q - p
			q >>= 1
			r = p
		}
	}
}

// SortPublicKeys returns a new slice of PublicKey values sorted in ascending unsigned byte-lexicographical order.
func SortPublicKeys(pubkeys []PublicKey) []PublicKey {
	out := make([]PublicKey, len(pubkeys))
	copy(out, pubkeys)
	SortPublicKeysInPlace(out)
	return out
}
