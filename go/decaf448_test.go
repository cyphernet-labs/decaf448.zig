package decaf448

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"
)

func groupOrderL() *big.Int {
	c, ok := new(big.Int).SetString("13818066809895115352007386748515426880336692474882178609894547503885", 10)
	if !ok {
		panic("invalid group order constant")
	}
	pow446 := new(big.Int).Lsh(big.NewInt(1), 446)
	return new(big.Int).Sub(pow446, c)
}

const (
	scalarLMinus1Hex = "f24458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
	scalarLHex = "f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7c" +
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"
)

func deterministicScalarBytes(mulStep, addBias int, msb byte) []byte {
	out := make([]byte, 56)
	for i := 0; i < 55; i++ {
		out[i] = byte((i*mulStep + addBias) & 0xff)
	}
	out[55] = msb
	return out
}

func TestScalarFieldLawsWideReductionAndZeroize(t *testing.T) {
	l := groupOrderL()
	lMinus1Big := new(big.Int).Sub(l, big.NewInt(1))

	lm1, err := ScalarFromHex(scalarLMinus1Hex)
	if err != nil {
		t.Fatalf("ScalarFromHex(l-1): %v", err)
	}
	defer lm1.Close()

	if lm1.BigInt().Cmp(lMinus1Big) != 0 {
		t.Fatalf("lm1.BigInt() mismatch: got %s, want %s", lm1.BigInt(), lMinus1Big)
	}
	lm1FromBig, err := ScalarFromBigInt(lMinus1Big)
	if err != nil {
		t.Fatalf("ScalarFromBigInt(l-1): %v", err)
	}
	defer lm1FromBig.Close()
	if !lm1.Equal(lm1FromBig) {
		t.Fatalf("ScalarFromBigInt(l-1) != lm1")
	}

	if _, err := ScalarFromHex(scalarLHex); !errors.Is(err, ErrInvalidScalar) {
		t.Fatalf("expected ErrInvalidScalar for l, got %v", err)
	}
	if _, err := ScalarFromBigInt(l); !errors.Is(err, ErrInvalidScalar) {
		t.Fatalf("expected ErrInvalidScalar for BigInt(l), got %v", err)
	}
	if _, err := ScalarFromBigInt(big.NewInt(-1)); !errors.Is(err, ErrInvalidScalar) {
		t.Fatalf("expected ErrInvalidScalar for BigInt(-1), got %v", err)
	}
	if _, err := ScalarFromBytes(make([]byte, 55)); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("expected ErrInvalidLength for 55 bytes, got %v", err)
	}
	var lenErr *Error
	_, shortErr := ScalarFromBytes(make([]byte, 55))
	if !errors.As(shortErr, &lenErr) || lenErr.Expected != 56 || lenErr.Actual != 55 {
		t.Fatalf("unexpected InvalidLength error details: %+v", lenErr)
	}

	z := ScalarZero()
	defer z.Close()
	one := ScalarOne()
	defer one.Close()

	if !z.IsZero() {
		t.Fatalf("ScalarZero().IsZero() == false")
	}
	if one.IsZero() {
		t.Fatalf("ScalarOne().IsZero() == true")
	}
	negZero := z.Neg()
	defer negZero.Close()
	if !z.Equal(negZero) {
		t.Fatalf("-0 != 0")
	}
	negOne := one.Neg()
	defer negOne.Close()
	if !lm1.Equal(negOne) {
		t.Fatalf("-1 != l - 1")
	}
	sumZero := lm1.Add(one)
	defer sumZero.Close()
	if !z.Equal(sumZero) {
		t.Fatalf("(l - 1) + 1 != 0")
	}
	subOne := z.Sub(one)
	defer subOne.Close()
	if !lm1.Equal(subOne) {
		t.Fatalf("0 - 1 != l - 1")
	}
	sqLm1 := lm1.Mul(lm1)
	defer sqLm1.Close()
	if !one.Equal(sqLm1) {
		t.Fatalf("(l - 1) * (l - 1) != 1")
	}

	a, err := ScalarFromBytes(deterministicScalarBytes(37, 13, 0x2a))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := ScalarFromBytes(deterministicScalarBytes(71, 97, 0x3b))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c, err := ScalarFromBytes(deterministicScalarBytes(19, 53, 0x15))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	lhsDist := a.Mul(b).Add(a.Mul(c))
	rhsDist := a.Mul(b.Add(c))
	if !lhsDist.Equal(rhsDist) {
		t.Fatalf("distributivity failed")
	}
	lhsAssoc := a.Mul(b.Mul(c))
	rhsAssoc := a.Mul(b).Mul(c)
	if !lhsAssoc.Equal(rhsAssoc) {
		t.Fatalf("associativity failed")
	}
	if !a.Equal(a.Add(b).Sub(b)) {
		t.Fatalf("(a + b) - b != a")
	}

	wideSeed := make([]byte, 112)
	beWide := make([]byte, 112)
	for i := 0; i < 112; i++ {
		wideSeed[i] = byte((i*73 + 29) & 0xff)
		beWide[111-i] = wideSeed[i]
	}
	expectedReduced := new(big.Int).Mod(new(big.Int).SetBytes(beWide), l)
	reduced, err := ScalarFromWideBytes(wideSeed)
	if err != nil {
		t.Fatalf("ScalarFromWideBytes: %v", err)
	}
	if reduced.BigInt().Cmp(expectedReduced) != 0 {
		t.Fatalf("wide reduction mismatch: got %s, want %s", reduced.BigInt(), expectedReduced)
	}
	if reduced.String() != "Scalar([REDACTED])" {
		t.Fatalf("unexpected String(): %q", reduced.String())
	}

	if err := reduced.Close(); err != nil {
		t.Fatal(err)
	}
	if !reduced.IsClosed() {
		t.Fatalf("expected reduced.IsClosed() == true")
	}
	if reduced.String() != "Scalar([ZEROIZED])" {
		t.Fatalf("unexpected zeroized String(): %q", reduced.String())
	}
	if reduced.Equal(reduced) {
		t.Fatalf("closed scalar must not compare equal to itself")
	}
	if _, err := reduced.ToBytes(); !errors.Is(err, ErrInvalidScalar) {
		t.Fatalf("expected ErrInvalidScalar from closed ToBytes(), got %v", err)
	}
}

func TestKeysKeyPairHomomorphicTweakingOrderingAndUtilities(t *testing.T) {
	if _, err := SecretKeyFromBytes(make([]byte, 56)); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey for zero sk, got %v", err)
	}
	if _, err := SecretKeyFromHex(scalarLHex); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey for sk == l, got %v", err)
	}
	if _, err := PublicKeyFromBytes(make([]byte, 56)); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey for identity pk, got %v", err)
	}
	if _, err := PublicKeyFromElement(ElementIdentity()); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey for ElementIdentity, got %v", err)
	}

	sk, err := SecretKeyFromBytes(deterministicScalarBytes(41, 17, 0x25))
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Close()

	pk := sk.PublicKey()
	pkFromFn, err := PublicKeyFromSecretKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Equal(pkFromFn) {
		t.Fatalf("PublicKeyFromSecretKey mismatch")
	}

	skRoundTrip, err := SecretKeyFromHex(sk.Hex())
	if err != nil {
		t.Fatal(err)
	}
	defer skRoundTrip.Close()
	if !sk.Equal(skRoundTrip) {
		t.Fatalf("SecretKey hex round-trip mismatch")
	}

	pkRoundTrip, err := PublicKeyFromHex(pk.UpperHex())
	if err != nil {
		t.Fatal(err)
	}
	if !pk.Equal(pkRoundTrip) {
		t.Fatalf("PublicKey uppercase hex round-trip mismatch")
	}
	if sk.String() != "SecretKey([REDACTED])" {
		t.Fatalf("unexpected SecretKey String(): %q", sk.String())
	}

	kpA, err := sk.KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer kpA.Close()
	kpAlias, err := sk.Keypair()
	if err != nil {
		t.Fatal(err)
	}
	defer kpAlias.Close()

	wide77 := bytes.Repeat([]byte{0x77}, 112)
	kpB, err := KeyPairFromBytesWide(wide77)
	if err != nil {
		t.Fatal(err)
	}
	defer kpB.Close()

	if !kpA.Equal(kpAlias) {
		t.Fatalf("KeyPair() != Keypair()")
	}
	kpASk, err := kpA.SecretKey()
	if err != nil {
		t.Fatal(err)
	}
	defer kpASk.Close()
	if !sk.Equal(kpASk) || !pk.Equal(kpA.PublicKey()) {
		t.Fatalf("KeyPair accessors mismatch")
	}
	if !strings.Contains(kpA.String(), "[REDACTED]") {
		t.Fatalf("KeyPair.String() did not redact secret key: %q", kpA.String())
	}

	tw, err := TweakFromBytes(deterministicScalarBytes(67, 103, 0x19))
	if err != nil {
		t.Fatal(err)
	}
	defer tw.Close()
	if tw.String() != "Tweak([REDACTED])" {
		t.Fatalf("unexpected Tweak.String(): %q", tw.String())
	}

	zeroTw := TweakZero()
	defer zeroTw.Close()
	if !zeroTw.IsZero() {
		t.Fatalf("TweakZero().IsZero() == false")
	}
	skUnchanged, err := sk.TweakAdd(zeroTw)
	if err != nil {
		t.Fatal(err)
	}
	defer skUnchanged.Close()
	pkUnchanged, err := pk.TweakAdd(zeroTw)
	if err != nil {
		t.Fatal(err)
	}
	if !sk.Equal(skUnchanged) || !pk.Equal(pkUnchanged) {
		t.Fatalf("zero tweak modified key")
	}

	childSk, err := sk.TweakAdd(tw)
	if err != nil {
		t.Fatal(err)
	}
	defer childSk.Close()
	childPk, err := pk.TweakAdd(tw)
	if err != nil {
		t.Fatal(err)
	}
	childKp, err := kpA.TweakAdd(tw)
	if err != nil {
		t.Fatal(err)
	}
	defer childKp.Close()

	if !childPk.Equal(childSk.PublicKey()) {
		t.Fatalf("homomorphic tweaking mismatch")
	}
	childKpSk, err := childKp.SecretKey()
	if err != nil {
		t.Fatal(err)
	}
	defer childKpSk.Close()
	if !childSk.Equal(childKpSk) || !childPk.Equal(childKp.PublicKey()) {
		t.Fatalf("KeyPair.TweakAdd mismatch")
	}

	skScalar, err := sk.ToScalar()
	if err != nil {
		t.Fatal(err)
	}
	defer skScalar.Close()
	negSkScalar := skScalar.Neg()
	defer negSkScalar.Close()
	cancelTw, err := TweakFromScalar(negSkScalar)
	if err != nil {
		t.Fatal(err)
	}
	defer cancelTw.Close()

	if _, err := sk.TweakAdd(cancelTw); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey on tweak cancellation, got %v", err)
	}
	if _, err := pk.TweakAdd(cancelTw); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey on pubkey tweak cancellation, got %v", err)
	}
	if _, err := kpA.TweakAdd(cancelTw); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey on keypair tweak cancellation, got %v", err)
	}

	lo1, hi1 := OrderPublicKeys(kpA.PublicKey(), kpB.PublicKey())
	lo2, hi2 := OrderPublicKeys(kpB.PublicKey(), kpA.PublicKey())
	if !lo1.Equal(lo2) || !hi1.Equal(hi2) || lo1.Compare(hi1) > 0 {
		t.Fatalf("OrderPublicKeys failed ordering invariant")
	}

	s3 := ScalarFromUint64(3)
	defer s3.Close()
	g1, _ := PublicKeyFromElement(ElementGenerator())
	g2, _ := PublicKeyFromElement(ElementGenerator().Double())
	g3, _ := PublicKeyFromElement(ElementGenerator().ScalarMul(s3))
	sorted := SortPublicKeys([]PublicKey{g3, g1, g2})
	if sorted[0].Compare(sorted[1]) > 0 || sorted[1].Compare(sorted[2]) > 0 {
		t.Fatalf("SortPublicKeys failed ordering invariant")
	}

	heapBuf := []byte{0xAA, 0xBB, 0xCC, 0xDD}
	if CtIsZero(heapBuf) {
		t.Fatalf("CtIsZero returned true on non-zero slice")
	}
	if !CtEq(heapBuf, []byte{0xAA, 0xBB, 0xCC, 0xDD}) {
		t.Fatalf("CtEq returned false on equal slice")
	}
	Zeroize(heapBuf)
	if !CtIsZero(heapBuf) {
		t.Fatalf("Zeroize did not clear slice")
	}

	_ = childKp.Close()
	if _, err := childKp.SecretKey(); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey after KeyPair.Close(), got %v", err)
	}
}
