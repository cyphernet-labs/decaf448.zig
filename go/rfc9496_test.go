package decaf448

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rfc9496Vectors struct {
	b1 [][]byte
	b2 [][]byte
	b3 [][]byte
}

func loadRfc9496Vectors(t *testing.T) rfc9496Vectors {
	t.Helper()
	candidates := []string{
		filepath.Join("testdata", "rfc9496.txt"),
		filepath.Join("..", "tests", "rfc9496.txt"),
		filepath.Join("tests", "rfc9496.txt"),
	}
	var raw []byte
	var readErr error
	for _, p := range candidates {
		raw, readErr = os.ReadFile(p)
		if readErr == nil {
			break
		}
	}
	if readErr != nil {
		t.Fatalf("unable to locate rfc9496.txt: %v", readErr)
	}

	var v rfc9496Vectors
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 2 {
			t.Fatalf("malformed vector line: %q", line)
		}
		decoded, err := DecodeHex(parts[1], 56, false)
		if err != nil {
			t.Fatalf("invalid vector hex %q: %v", parts[1], err)
		}
		switch parts[0] {
		case "B.1":
			v.b1 = append(v.b1, decoded)
		case "B.2":
			v.b2 = append(v.b2, decoded)
		case "B.3":
			v.b3 = append(v.b3, decoded)
		default:
			t.Fatalf("unexpected RFC 9496 tag: %q", parts[0])
		}
	}
	return v
}

func TestAppendixB1GeneratorMultiples(t *testing.T) {
	vectors := loadRfc9496Vectors(t)
	if len(vectors.b1) != 16 {
		t.Fatalf("expected 16 B.1 vectors, got %d", len(vectors.b1))
	}

	acc := ElementIdentity()
	g := ElementGenerator()
	if !acc.IsIdentity() {
		t.Fatalf("ElementIdentity().IsIdentity() == false")
	}
	if g.IsIdentity() {
		t.Fatalf("ElementGenerator().IsIdentity() == true")
	}

	for k, expected := range vectors.b1 {
		decoded, err := DecodeElement(expected)
		if err != nil {
			t.Fatalf("B.1[%d] DecodeElement: %v", k, err)
		}
		s := ScalarFromUint64(uint64(k))
		if !decoded.Equal(acc) {
			t.Fatalf("B.1[%d] accumulator mismatch", k)
		}
		if !bytes.Equal(expected, acc.Encode()) {
			t.Fatalf("B.1[%d] Encode() bytes mismatch", k)
		}
		if !decoded.Equal(ScalarMulBase(s)) {
			t.Fatalf("B.1[%d] ScalarMulBase mismatch", k)
		}
		if !decoded.Equal(g.ScalarMul(s)) {
			t.Fatalf("B.1[%d] g.ScalarMul(s) mismatch", k)
		}
		if !decoded.Equal(s.MulElement(g)) {
			t.Fatalf("B.1[%d] s.MulElement(g) mismatch", k)
		}
		_ = s.Close()

		if k == 0 {
			if _, err := PublicKeyFromBytes(expected); !errors.Is(err, ErrInvalidPublicKey) {
				t.Fatalf("B.1[0] identity must be rejected as PublicKey, got %v", err)
			}
		} else {
			pk, err := PublicKeyFromBytes(expected)
			if err != nil {
				t.Fatalf("B.1[%d] PublicKeyFromBytes: %v", k, err)
			}
			if !decoded.Equal(pk.ToElement()) {
				t.Fatalf("B.1[%d] pk.ToElement() mismatch", k)
			}
		}
		acc = acc.Add(g)
	}
}

func TestAppendixB2InvalidEncodingsRejected(t *testing.T) {
	vectors := loadRfc9496Vectors(t)
	if len(vectors.b2) != 21 {
		t.Fatalf("expected 21 B.2 vectors, got %d", len(vectors.b2))
	}

	for i, bad := range vectors.b2 {
		if err := ValidateElement(bad); !errors.Is(err, ErrInvalidElement) {
			t.Fatalf("B.2[%d] expected ErrInvalidElement, got %v", i, err)
		}
		if _, err := PublicKeyFromBytes(bad); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("B.2[%d] expected ErrInvalidPublicKey, got %v", i, err)
		}
	}
}

func TestAppendixB3RoundTripDecodeEncode(t *testing.T) {
	vectors := loadRfc9496Vectors(t)
	if len(vectors.b3) != 7 {
		t.Fatalf("expected 7 B.3 vectors, got %d", len(vectors.b3))
	}

	for i, encoded := range vectors.b3 {
		elem, err := ElementFromBytes(encoded)
		if err != nil {
			t.Fatalf("B.3[%d] ElementFromBytes: %v", i, err)
		}
		if elem.IsIdentity() {
			t.Fatalf("B.3[%d] unexpectedly identity", i)
		}
		if !bytes.Equal(encoded, elem.Encode()) {
			t.Fatalf("B.3[%d] round-trip Encode mismatch", i)
		}
		fromHex, err := ElementFromHex(elem.Hex())
		if err != nil || !elem.Equal(fromHex) {
			t.Fatalf("B.3[%d] hex round-trip mismatch: %v", i, err)
		}
		if !ElementIdentity().Equal(elem.Add(elem.Neg())) {
			t.Fatalf("B.3[%d] elem + (-elem) != identity", i)
		}
		if !elem.Add(elem).Equal(elem.Double()) {
			t.Fatalf("B.3[%d] elem + elem != elem.Double()", i)
		}
	}
}
