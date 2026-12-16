package extsub

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Sizes in bytes.
const (
	SecretSize     = 32
	NetworkIDSize  = 32
	ResourceIDSize = 16
	ProviderIDSize = 16
	NonceSize      = chacha20poly1305.NonceSizeX // 24
	TagSize        = chacha20poly1305.Overhead   // 16
	MinWireSize    = NonceSize + TagSize         // 40
	HWIDSize       = 16                          // bytes before hex encoding
)

// MaxInt is the largest integer accepted in derivations (2^63-1).
const MaxInt = 1<<63 - 1

// MaxSeatIdx is the largest seat index (spec/oplog SeatLease.seat_idx).
const MaxSeatIdx = 65534

// Item kinds of spec/extsub §3.2.
const (
	KindSource   = "source"
	KindProfile  = "profile"
	KindSnapshot = "snapshot"
)

func lp(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b))) //nolint:gosec // G115: inputs are length-checked, far below 65536
	return append(dst, b...)
}

func u64(dst []byte, n uint64) []byte { return binary.BigEndian.AppendUint64(dst, n) }

func label(name string) []byte { return lp(nil, []byte("meshvpn/v1/"+name)) }

func checkInt(ns ...uint64) error {
	for _, n := range ns {
		if n > MaxInt {
			return fail(CodeBadInteger, "integer above 2^63-1")
		}
	}
	return nil
}

func need(size int, what string, bs ...[]byte) error {
	for _, b := range bs {
		if len(b) != size {
			return fail(CodeBadLength, what)
		}
	}
	return nil
}

func hkdf32(secret, info []byte) []byte {
	out := make([]byte, 32)
	// Empty salt: RFC 5869 substitutes 32 zero bytes. Reading 32 bytes cannot fail.
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, nil, info), out); err != nil {
		panic("extsub: hkdf: " + err.Error())
	}
	return out
}

func secretInfo(networkID []byte, g uint64) []byte {
	return u64(lp(label("extsub-secret"), networkID), g)
}

// Secret derives extsub_secret[g] from the network master secret
// (spec/extsub §3.1). It is sealed only to authorities.
func Secret(master, networkID []byte, g uint64) ([]byte, error) {
	if err := need(32, "master_secret and network_id are 32 bytes", master, networkID); err != nil {
		return nil, err
	}
	if err := checkInt(g); err != nil {
		return nil, err
	}
	return hkdf32(master, secretInfo(networkID, g)), nil
}

// ItemContext binds an item ciphertext to its network, resource, secret
// generation and kind (spec/extsub §3.2).
type ItemContext struct {
	Secret     []byte // extsub_secret[Gen], 32 bytes
	NetworkID  []byte // 32 bytes
	ResourceID []byte // 16 bytes
	Gen        uint64
	Kind       string // KindSource, KindProfile or KindSnapshot
}

func (c ItemContext) check() error {
	switch c.Kind {
	case KindSource, KindProfile, KindSnapshot:
	default:
		return fail(CodeBadValue, "unknown item kind")
	}
	if err := need(32, "secret and network_id are 32 bytes", c.Secret, c.NetworkID); err != nil {
		return err
	}
	if err := need(ResourceIDSize, "resource_id is 16 bytes", c.ResourceID); err != nil {
		return err
	}
	return checkInt(c.Gen)
}

func (c ItemContext) tail(prefix string) []byte {
	return u64(lp(lp(label(prefix+c.Kind), c.NetworkID), c.ResourceID), c.Gen)
}

func (c ItemContext) info() []byte { return c.tail("extsub-item/") }

// AAD returns L("extsub-aad/" || kind) || lp(network_id) || lp(resource_id) || u64(g).
func (c ItemContext) AAD() ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return c.tail("extsub-aad/"), nil
}

// Key returns item_key for the context.
func (c ItemContext) Key() ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	return hkdf32(c.Secret, c.info()), nil
}

// Seal encrypts plaintext under c with a random nonce read from rand and
// returns nonce || ciphertext || tag.
func Seal(rand io.Reader, c ItemContext, plaintext []byte) ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand, nonce); err != nil {
		return nil, err
	}
	return sealWithNonce(c, nonce, plaintext), nil
}

func sealWithNonce(c ItemContext, nonce, plaintext []byte) []byte {
	aead, err := chacha20poly1305.NewX(hkdf32(c.Secret, c.info()))
	if err != nil {
		panic("extsub: " + err.Error()) // key is always 32 bytes
	}
	out := make([]byte, 0, len(nonce)+len(plaintext)+TagSize)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, c.tail("extsub-aad/"))
}

// Open decrypts a wire value produced by Seal. Wires shorter than 40 bytes
// fail with bad_length, a wrong key, context or tampering with auth_failed.
func Open(c ItemContext, wire []byte) ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	if len(wire) < MinWireSize {
		return nil, fail(CodeBadLength, "item ciphertext shorter than 40 bytes")
	}
	aead, err := chacha20poly1305.NewX(hkdf32(c.Secret, c.info()))
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, wire[:NonceSize], wire[NonceSize:], c.tail("extsub-aad/"))
	if err != nil {
		return nil, fail(CodeAuthFailed, "item authentication failed")
	}
	return pt, nil
}

func providerKey(provider string, resourceID []byte) []byte {
	if provider != "" {
		return []byte(provider)
	}
	return resourceID
}

func providerMsg(provider string, resourceID []byte) []byte {
	return lp(label("ext-provider"), providerKey(provider, resourceID))
}

// ProviderDomainID returns the 16-byte provider failure-domain identifier
// (spec/extsub §3.3). An empty provider means "no label": the resource is
// its own failure domain.
func ProviderDomainID(provider string, resourceID []byte) ([]byte, error) {
	if err := need(ResourceIDSize, "resource_id is 16 bytes", resourceID); err != nil {
		return nil, err
	}
	sum := blake2b.Sum256(providerMsg(provider, resourceID))
	return sum[:ProviderIDSize], nil
}

func hwidMsg(resourceID []byte, sourceGen, seatIdx, leaseEpoch uint64) []byte {
	return u64(u64(u64(lp(label("ext-hwid"), resourceID), sourceGen), seatIdx), leaseEpoch)
}

// DefaultHWID returns the default synthetic DeviceProfile.HWID (32
// lowercase hex characters) for a seat (spec/extsub §4.2). It changes with
// source_gen so that a replaced provider sees new devices (ADR-0032 §2).
func DefaultHWID(secret, resourceID []byte, sourceGen, seatIdx, leaseEpoch uint64) (string, error) {
	if err := need(SecretSize, "secret is 32 bytes", secret); err != nil {
		return "", err
	}
	if err := need(ResourceIDSize, "resource_id is 16 bytes", resourceID); err != nil {
		return "", err
	}
	if err := checkInt(sourceGen, seatIdx, leaseEpoch); err != nil {
		return "", err
	}
	if seatIdx > MaxSeatIdx {
		return "", fail(CodeBadValue, "seat_idx above 65534")
	}
	m := hmac.New(sha256.New, secret)
	m.Write(hwidMsg(resourceID, sourceGen, seatIdx, leaseEpoch))
	return hex.EncodeToString(m.Sum(nil)[:HWIDSize]), nil
}
