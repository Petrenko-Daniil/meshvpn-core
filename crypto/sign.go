package crypto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"

	"filippo.io/edwards25519"
	"github.com/hdevalence/ed25519consensus"
)

// Sizes of Ed25519 objects in bytes.
const (
	PublicKeySize = ed25519.PublicKeySize
	SeedSize      = ed25519.SeedSize
	SignatureSize = ed25519.SignatureSize
)

// Errors returned for malformed key or signature encodings.
var (
	ErrPublicKeySize = errors.New("crypto: public key must be 32 bytes")
	ErrSeedSize      = errors.New("crypto: private key seed must be 32 bytes")
	ErrSignatureSize = errors.New("crypto: signature must be 64 bytes")
)

// PublicKey is an Ed25519 public key in its 32-byte encoding. The encoding is
// stored as given: ZIP 215 accepts non-canonical encodings, so a PublicKey is
// not normalised and may name a small-order point. Keys declared in records
// (AddKey, node certificates, any certified role) must pass ValidatePublicKey
// (ADR-0017).
type PublicKey [PublicKeySize]byte

// Signature is a 64-byte Ed25519 signature (R || S).
type Signature [SignatureSize]byte

// PrivateKey is an Ed25519 private key. The zero value is not usable; obtain
// one from GenerateKey or NewKeyFromSeed.
type PrivateKey struct {
	key ed25519.PrivateKey
}

// PublicKeyFromBytes copies b into a PublicKey after checking its length.
func PublicKeyFromBytes(b []byte) (PublicKey, error) {
	var pk PublicKey
	if len(b) != PublicKeySize {
		return pk, ErrPublicKeySize
	}
	copy(pk[:], b)
	return pk, nil
}

// SignatureFromBytes copies b into a Signature after checking its length.
func SignatureFromBytes(b []byte) (Signature, error) {
	var s Signature
	if len(b) != SignatureSize {
		return s, ErrSignatureSize
	}
	copy(s[:], b)
	return s, nil
}

// NewKeyFromSeed derives the private key for a 32-byte RFC 8032 seed
// ("SECRET KEY" in RFC 8032 §7.1).
func NewKeyFromSeed(seed []byte) (PrivateKey, error) {
	if len(seed) != SeedSize {
		return PrivateKey{}, ErrSeedSize
	}
	return PrivateKey{key: ed25519.NewKeyFromSeed(seed)}, nil
}

// GenerateKey creates a key pair using randomness from rand.
func GenerateKey(rand io.Reader) (PrivateKey, error) {
	seed := make([]byte, SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return PrivateKey{}, err
	}
	return NewKeyFromSeed(seed)
}

// Seed returns a copy of the 32-byte seed of k.
func (k PrivateKey) Seed() []byte {
	if k.key == nil {
		return nil
	}
	return k.key.Seed()
}

// Public returns the public key of k.
func (k PrivateKey) Public() PublicKey {
	var pk PublicKey
	if k.key != nil {
		copy(pk[:], k.key[SeedSize:])
	}
	return pk
}

// Sign returns the deterministic RFC 8032 signature of msg. It panics on a
// zero PrivateKey, which is a programming error.
func (k PrivateKey) Sign(msg []byte) Signature {
	if k.key == nil {
		panic("crypto: Sign with zero PrivateKey")
	}
	var s Signature
	copy(s[:], ed25519.Sign(k.key, msg))
	return s
}

// Verify reports whether sig is a valid signature of msg by pk under the
// ZIP 215 rules. This is the only verification function the control plane
// may use: all nodes must agree on validity (CONTROL_PLANE §2).
func Verify(pk PublicKey, msg []byte, sig Signature) bool {
	return ed25519consensus.Verify(pk[:], msg, sig[:])
}

// Key admission errors (ADR-0017). Each wraps ErrKeyNotAdmissible and carries
// the error code used in spec/vectors/crypto/key_admission.json.
var (
	ErrKeyNotAdmissible = errors.New("crypto: public key not admissible")
	ErrKeyNotOnCurve    = &KeyError{Code: "not_on_curve"}
	ErrKeyNonCanonical  = &KeyError{Code: "non_canonical"}
	ErrKeySmallOrder    = &KeyError{Code: "small_order"}
)

// KeyError is a key admission failure with a stable error code.
type KeyError struct {
	Code string
}

func (e *KeyError) Error() string { return "crypto: public key not admissible: " + e.Code }

// Unwrap lets errors.Is(err, ErrKeyNotAdmissible) match every KeyError.
func (e *KeyError) Unwrap() error { return ErrKeyNotAdmissible }

// KeyErrorCode returns the vector error code for an error returned by
// ValidatePublicKey: "bad_length", "not_on_curve", "non_canonical",
// "small_order", or "" if err is nil or not a key admission error.
func KeyErrorCode(err error) string {
	if errors.Is(err, ErrPublicKeySize) {
		return "bad_length"
	}
	var ke *KeyError
	if errors.As(err, &ke) {
		return ke.Code
	}
	return ""
}

// ValidatePublicKey reports whether b is an admissible Ed25519 public key
// (ADR-0017, CONTROL_PLANE §3.5 rule 6). Checks run in this order and the
// first failure is returned: length (ErrPublicKeySize), decodes to a curve
// point (ErrKeyNotOnCurve), the encoding is canonical — re-encoding the point
// gives b back, so y < p and no "-0" (ErrKeyNonCanonical), and the point is
// not of small order, [8]P != identity (ErrKeySmallOrder).
//
// Mixed-order keys are admitted. Signature verification is unaffected: it
// stays ZIP 215 (Verify).
func ValidatePublicKey(b []byte) error {
	if len(b) != PublicKeySize {
		return ErrPublicKeySize
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		return ErrKeyNotOnCurve
	}
	if !bytes.Equal(p.Bytes(), b) {
		return ErrKeyNonCanonical
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ErrKeySmallOrder
	}
	return nil
}

// String returns the lowercase hex encoding of pk.
func (pk PublicKey) String() string { return hex.EncodeToString(pk[:]) }

// String returns the lowercase hex encoding of s.
func (s Signature) String() string { return hex.EncodeToString(s[:]) }
