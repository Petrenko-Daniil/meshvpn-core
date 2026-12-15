package crypto

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// Sealed box v2 (ADR-0020: "X25519 + HKDF-SHA256 + XChaCha20-Poly1305" with
// context-bound AAD).
//
// nacl/box anonymous boxes are NOT used: they encrypt with XSalsa20-Poly1305,
// which is not the construction the spec names. The v2 construction is:
//
//	esk           = 32 random bytes;  epk = X25519(esk, basepoint)
//	shared        = X25519(esk, recipient_pk)       // rejected if all-zero
//	key           = HKDF-SHA256(secret = shared,
//	                            salt   = epk || recipient_pk,
//	                            info   = "meshvpn/sealedbox/v2",
//	                            n      = 32)
//	nonce         = 24 zero bytes
//	aad           = L("sealedbox/" || purpose) || lp(network_id) ||
//	                lp(recipient_id) || u64be(generation)
//	box           = epk || XChaCha20-Poly1305.Seal(key, nonce, plaintext, aad)
//
// A zero nonce is safe because every box uses a fresh ephemeral key, so each
// derived key encrypts exactly one message. Binding epk and the recipient key
// into the KDF salt prevents re-targeting a box to another recipient, and AAD
// prevents cross-context replay or confusion.
// Overhead: 32 + 16 bytes.

// Sizes for X25519 sealed boxes.
const (
	BoxKeySize  = curve25519.ScalarSize
	BoxOverhead = curve25519.PointSize + chacha20poly1305.Overhead
)

const (
	sealedBoxInfo      = "meshvpn/sealedbox/v2"
	sealedBoxAADPrefix = "meshvpn/v1/sealedbox/"
)

// Errors returned by the sealed box functions.
var (
	ErrBoxKeySize   = errors.New("crypto: X25519 key must be 32 bytes")
	ErrBoxOpen      = errors.New("crypto: sealed box open failed")
	ErrBoxBadLength = fmt.Errorf("%w: invalid box length", ErrBoxOpen)
	ErrBoxLowOrder  = fmt.Errorf("%w: low-order point (zero shared secret)", ErrBoxOpen)
	ErrBoxAuth      = fmt.Errorf("%w: authentication failed", ErrBoxOpen)

	errBoxContextLength = errors.New("crypto: sealed box context field exceeds 65535 bytes")
)

// BoxPublicKey is an X25519 public key.
type BoxPublicKey [BoxKeySize]byte

// BoxPrivateKey is an X25519 private key (scalar, clamped by X25519).
type BoxPrivateKey [BoxKeySize]byte

// SealContext binds a v2 sealed box to its semantic delivery context via AAD.
type SealContext struct {
	Purpose     string
	NetworkID   []byte
	RecipientID []byte
	Generation  uint64
}

// AAD encodes c into the v2 authenticated associated data format:
//
//	L("sealedbox/" || Purpose) || lp(NetworkID) || lp(RecipientID) || u64be(Generation)
//
// where lp(b) = u16be(len(b)) || b and L(name) = lp("meshvpn/v1/" || name).
func (c SealContext) AAD() ([]byte, error) {
	label := []byte(sealedBoxAADPrefix + c.Purpose)
	if len(label) > math.MaxUint16 {
		return nil, errBoxContextLength
	}
	out := make([]byte, 0, 2+len(label)+2+len(c.NetworkID)+2+len(c.RecipientID)+8)
	var err error
	if out, err = appendLP(out, label); err != nil {
		return nil, err
	}
	if out, err = appendLP(out, c.NetworkID); err != nil {
		return nil, err
	}
	if out, err = appendLP(out, c.RecipientID); err != nil {
		return nil, err
	}
	return binary.BigEndian.AppendUint64(out, c.Generation), nil
}

func appendLP(dst, b []byte) ([]byte, error) {
	n := len(b)
	if n < 0 || n > math.MaxUint16 {
		return nil, errBoxContextLength
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(n))
	return append(dst, b...), nil
}

// GenerateBoxKey creates an X25519 key pair using randomness from rand.
func GenerateBoxKey(rand io.Reader) (BoxPrivateKey, BoxPublicKey, error) {
	if rand == nil {
		return BoxPrivateKey{}, BoxPublicKey{}, errors.New("crypto: nil random reader")
	}
	var sk BoxPrivateKey
	if _, err := io.ReadFull(rand, sk[:]); err != nil {
		return BoxPrivateKey{}, BoxPublicKey{}, err
	}
	return sk, sk.Public(), nil
}

// Public returns the X25519 public key of sk.
func (sk BoxPrivateKey) Public() BoxPublicKey {
	var pk BoxPublicKey
	p, err := curve25519.X25519(sk[:], curve25519.Basepoint)
	if err != nil { // only possible for a low-order point, not the basepoint
		panic(err)
	}
	copy(pk[:], p)
	return pk
}

func deriveKey(shared []byte, epk, rpk BoxPublicKey) ([]byte, error) {
	salt := make([]byte, 0, 2*BoxKeySize)
	salt = append(salt, epk[:]...)
	salt = append(salt, rpk[:]...)
	return DeriveKey(shared, salt, []byte(sealedBoxInfo), chacha20poly1305.KeySize)
}

func sharedSecretZero(shared []byte) bool {
	var zero [BoxKeySize]byte
	return len(shared) != BoxKeySize || subtle.ConstantTimeCompare(shared, zero[:]) == 1
}

// Seal encrypts plaintext under recipient and ctx so that only the holder of
// the corresponding private key can open it in the same context. The sender is
// anonymous.
func Seal(rand io.Reader, recipient BoxPublicKey, ctx SealContext, plaintext []byte) ([]byte, error) {
	if rand == nil {
		return nil, errors.New("crypto: nil random reader")
	}
	esk := make([]byte, BoxKeySize)
	if _, err := io.ReadFull(rand, esk); err != nil {
		return nil, err
	}
	return sealWithEphemeral(esk, recipient, ctx, plaintext)
}

func sealWithEphemeral(esk []byte, recipient BoxPublicKey, ctx SealContext, plaintext []byte) ([]byte, error) {
	if len(esk) != BoxKeySize {
		return nil, ErrBoxKeySize
	}
	aad, err := ctx.AAD()
	if err != nil {
		return nil, err
	}
	epkBytes, err := curve25519.X25519(esk, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	var epk BoxPublicKey
	copy(epk[:], epkBytes)

	shared, err := curve25519.X25519(esk, recipient[:])
	if err != nil || sharedSecretZero(shared) {
		return nil, ErrBoxLowOrder
	}
	key, err := deriveKey(shared, epk, recipient)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, BoxOverhead+len(plaintext))
	out = append(out, epk[:]...)
	var nonce [chacha20poly1305.NonceSizeX]byte
	// Zero nonce is safe: the key is single-use (fresh ephemeral X25519 key).
	return aead.Seal(out, nonce[:], plaintext, aad), nil //nolint:gosec // G407: see above
}

// Open authenticates and decrypts a v2 sealed box produced for sk under ctx.
func Open(sk BoxPrivateKey, ctx SealContext, box []byte) ([]byte, error) {
	if len(box) < BoxOverhead {
		return nil, ErrBoxBadLength
	}
	var epk BoxPublicKey
	copy(epk[:], box[:BoxKeySize])
	shared, err := curve25519.X25519(sk[:], epk[:])
	if err != nil || sharedSecretZero(shared) {
		return nil, ErrBoxLowOrder
	}
	aad, err := ctx.AAD()
	if err != nil {
		return nil, err
	}
	key, err := deriveKey(shared, epk, sk.Public())
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSizeX]byte
	pt, err := aead.Open(nil, nonce[:], box[BoxKeySize:], aad)
	if err != nil {
		return nil, ErrBoxAuth
	}
	return pt, nil
}
