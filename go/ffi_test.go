package decaf448

import (
	"bytes"
	"testing"
	"unsafe"
)

func TestStructLayoutsAndConstantsMatchCAbi(t *testing.T) {
	if ScalarLen != 56 || WideScalarLen != 112 || ElementLen != 56 || SecretKeyLen != 56 || PublicKeyLen != 56 || TweakLen != 56 {
		t.Fatalf("unexpected length constants")
	}
	if StatusOK != 0 ||
		ErrCodeNullPtr != -1 ||
		ErrCodeInvalidScalar != -2 ||
		ErrCodeInvalidElement != -3 ||
		ErrCodeInvalidKey != -4 ||
		ErrCodeInvalidTweak != -5 ||
		ErrCodeNotEqual != -6 {
		t.Fatalf("unexpected C ABI status constants")
	}

	checks := []struct {
		layout StructLayout
		size   int
	}{
		{ScalarLayout, 56},
		{WideScalarLayout, 112},
		{ElementLayout, 56},
		{SecKeyLayout, 56},
		{PubKeyLayout, 56},
		{TweakLayout, 56},
	}
	for _, c := range checks {
		if c.layout.ByteSize != c.size || c.layout.ByteAlign != 1 {
			t.Fatalf("layout mismatch for %s: %+v", c.layout.Name, c.layout)
		}
	}
}

func TestAll21CAbiFunctionsGuardNullPointersAndSupportAliasing(t *testing.T) {
	var nul unsafe.Pointer
	s := cCalloc(56)
	defer cFree(s)
	w := cCalloc(112)
	defer cFree(w)
	e := cCalloc(56)
	defer cFree(e)
	sk := cCalloc(56)
	defer cFree(sk)
	*(*byte)(sk) = 1
	pk := cCalloc(56)
	defer cFree(pk)
	tw := cCalloc(56)
	defer cFree(tw)
	*(*byte)(tw) = 2

	assertNull := func(name string, got int) {
		t.Helper()
		if got != ErrCodeNullPtr {
			t.Fatalf("%s(nil): got %d, want %d", name, got, ErrCodeNullPtr)
		}
	}

	assertNull("FfiScalarValidate", FfiScalarValidate(nul))
	assertNull("FfiScalarReduceWide", FfiScalarReduceWide(nul, w))
	assertNull("FfiScalarAdd", FfiScalarAdd(nul, s, s))
	assertNull("FfiScalarSub", FfiScalarSub(nul, s, s))
	assertNull("FfiScalarMul", FfiScalarMul(nul, s, s))
	assertNull("FfiScalarNeg", FfiScalarNeg(nul, s))

	assertNull("FfiElementIdentity", FfiElementIdentity(nul))
	assertNull("FfiElementGenerator", FfiElementGenerator(nul))
	assertNull("FfiElementValidate", FfiElementValidate(nul))
	assertNull("FfiElementEqual", FfiElementEqual(nul, e))
	assertNull("FfiElementAdd", FfiElementAdd(nul, e, e))
	assertNull("FfiElementSub", FfiElementSub(nul, e, e))
	assertNull("FfiElementNeg", FfiElementNeg(nul, e))
	assertNull("FfiElementScalarmul", FfiElementScalarmul(nul, e, s))
	assertNull("FfiElementScalarmulBase", FfiElementScalarmulBase(nul, s))

	assertNull("FfiSeckeyValidate", FfiSeckeyValidate(nul))
	assertNull("FfiPubkeyValidate", FfiPubkeyValidate(nul))
	assertNull("FfiPubkeyFromSeckey", FfiPubkeyFromSeckey(nul, sk))
	assertNull("FfiSeckeyTweakAdd", FfiSeckeyTweakAdd(nul, sk, tw))
	assertNull("FfiPubkeyTweakAdd", FfiPubkeyTweakAdd(nul, pk, tw))
	FfiZeroize(nul, 56)

	// In-place pointer aliasing (out == a == b).
	*(*byte)(s) = 4
	if rc := FfiScalarAdd(s, s, s); rc != StatusOK {
		t.Fatalf("FfiScalarAdd in-place failed: %d", rc)
	}
	if *(*byte)(s) != 8 {
		t.Fatalf("expected 8 after in-place add, got %d", *(*byte)(s))
	}

	if rc := FfiPubkeyFromSeckey(pk, sk); rc != StatusOK {
		t.Fatalf("FfiPubkeyFromSeckey: %d", rc)
	}
	if rc := FfiSeckeyTweakAdd(sk, sk, tw); rc != StatusOK {
		t.Fatalf("FfiSeckeyTweakAdd in-place: %d", rc)
	}
	if rc := FfiPubkeyTweakAdd(pk, pk, tw); rc != StatusOK {
		t.Fatalf("FfiPubkeyTweakAdd in-place: %d", rc)
	}

	derived := cCalloc(56)
	defer cFree(derived)
	if rc := FfiPubkeyFromSeckey(derived, sk); rc != StatusOK {
		t.Fatalf("FfiPubkeyFromSeckey(derived): %d", rc)
	}
	if !bytes.Equal(unsafe.Slice((*byte)(derived), 56), unsafe.Slice((*byte)(pk), 56)) {
		t.Fatalf("derived pubkey != tweaked pubkey after in-place aliasing")
	}

	ZeroizePtr(sk, 56)
	if !bytes.Equal(make([]byte, 56), unsafe.Slice((*byte)(sk), 56)) {
		t.Fatalf("ZeroizePtr failed to wipe native buffer")
	}
}
