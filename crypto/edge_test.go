package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

// failingReader always returns errRead, simulating an exhausted or broken
// entropy source.
type failingReader struct{}

var errRead = errors.New("test: entropy source failed")

func (failingReader) Read([]byte) (int, error) { return 0, errRead }

// shortReader returns fewer bytes than requested and then EOF.
type shortReader struct{}

func (shortReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return 1, io.EOF
}

func TestHashHelpers(t *testing.T) {
	var zero Hash
	if !zero.IsZero() {
		t.Fatal("zero Hash reported as non-zero")
	}
	h := Sum([]byte("x"))
	if h.IsZero() {
		t.Fatal("digest of non-empty input reported as zero")
	}
	s := h.String()
	if len(s) != 2*HashSize || s != strings.ToLower(s) {
		t.Fatalf("Hash.String = %q, want %d lowercase hex chars", s, 2*HashSize)
	}
	raw, err := hex.DecodeString(s)
	if err != nil || !bytes.Equal(raw, h[:]) {
		t.Fatalf("Hash.String does not round-trip: %v", err)
	}
}

func TestKeyAndSignatureString(t *testing.T) {
	k, err := NewKeyFromSeed(bytes.Repeat([]byte{7}, SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pk := k.Public()
	sig := k.Sign([]byte("msg"))

	for name, s := range map[string]string{"PublicKey": pk.String(), "Signature": sig.String()} {
		if s != strings.ToLower(s) {
			t.Errorf("%s.String not lowercase: %q", name, s)
		}
		if _, err := hex.DecodeString(s); err != nil {
			t.Errorf("%s.String is not hex: %v", name, err)
		}
	}
	if got := len(pk.String()); got != 2*PublicKeySize {
		t.Fatalf("PublicKey.String length = %d, want %d", got, 2*PublicKeySize)
	}
	if got := len(sig.String()); got != 2*len(sig) {
		t.Fatalf("Signature.String length = %d, want %d", got, 2*len(sig))
	}
}

func TestKeyErrorUnwrapAndMessage(t *testing.T) {
	for _, e := range []*KeyError{ErrKeyNotOnCurve, ErrKeyNonCanonical, ErrKeySmallOrder} {
		if !errors.Is(e, ErrKeyNotAdmissible) {
			t.Errorf("%s does not match ErrKeyNotAdmissible", e.Code)
		}
		if !strings.Contains(e.Error(), e.Code) {
			t.Errorf("Error() %q does not contain code %q", e.Error(), e.Code)
		}
	}
	wrapped := errors.Join(errors.New("ctx"), ErrKeySmallOrder)
	if KeyErrorCode(wrapped) != "small_order" {
		t.Fatalf("KeyErrorCode through wrapping = %q", KeyErrorCode(wrapped))
	}
	if KeyErrorCode(errors.New("other")) != "" {
		t.Fatal("KeyErrorCode of foreign error must be empty")
	}
}

func TestNewKeyFromSeedRejectsWrongLength(t *testing.T) {
	for _, n := range []int{0, SeedSize - 1, SeedSize + 1} {
		if _, err := NewKeyFromSeed(make([]byte, n)); !errors.Is(err, ErrSeedSize) {
			t.Errorf("len %d: err = %v, want ErrSeedSize", n, err)
		}
	}
}

func TestPrivateKeySeedIsCopy(t *testing.T) {
	seed := bytes.Repeat([]byte{9}, SeedSize)
	k, err := NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	got := k.Seed()
	if !bytes.Equal(got, seed) {
		t.Fatal("Seed does not match the seed the key was derived from")
	}
	got[0] ^= 0xff // mutating the returned copy must not change the key
	if !bytes.Equal(k.Seed(), seed) {
		t.Fatal("mutating Seed() output changed the private key")
	}
}

func TestZeroPrivateKey(t *testing.T) {
	var k PrivateKey
	if k.Seed() != nil {
		t.Fatal("zero PrivateKey Seed must be nil")
	}
	if k.Public() != (PublicKey{}) {
		t.Fatal("zero PrivateKey Public must be the zero key")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Sign on zero PrivateKey must panic")
		}
	}()
	k.Sign([]byte("m"))
}

func TestGenerateKeyReaderErrors(t *testing.T) {
	if _, err := GenerateKey(failingReader{}); !errors.Is(err, errRead) {
		t.Fatalf("failing reader: err = %v, want propagated read error", err)
	}
	if _, err := GenerateKey(shortReader{}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short reader: err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestGenerateKeyMatchesSeed(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, SeedSize)
	k1, err := GenerateKey(bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	k2, err := NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if k1.Public() != k2.Public() {
		t.Fatal("GenerateKey from seed bytes differs from NewKeyFromSeed")
	}
}

func TestGenerateBoxKeyErrors(t *testing.T) {
	if _, _, err := GenerateBoxKey(nil); err == nil {
		t.Fatal("nil reader must be rejected")
	}
	if _, _, err := GenerateBoxKey(failingReader{}); !errors.Is(err, errRead) {
		t.Fatalf("failing reader: err = %v", err)
	}
	if _, _, err := GenerateBoxKey(shortReader{}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short reader: err = %v", err)
	}
}

func TestGenerateBoxKeyPublicConsistent(t *testing.T) {
	sk, pk, err := GenerateBoxKey(bytes.NewReader(bytes.Repeat([]byte{1}, BoxKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	if sk.Public() != pk {
		t.Fatal("returned public key does not match sk.Public()")
	}
}

func TestSealReaderErrors(t *testing.T) {
	var pk BoxPublicKey
	if _, err := Seal(nil, pk, SealContext{}, []byte("p")); err == nil {
		t.Fatal("nil reader must be rejected")
	}
	if _, err := Seal(failingReader{}, pk, SealContext{}, []byte("p")); !errors.Is(err, errRead) {
		t.Fatalf("failing reader: err = %v", err)
	}
}
