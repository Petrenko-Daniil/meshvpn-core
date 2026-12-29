package crypto

import (
	"encoding/hex"
	"hash"

	"golang.org/x/crypto/blake2b"
)

// HashSize is the size of a Hash in bytes.
const HashSize = 32

// Hash is a BLAKE2b-256 digest.
type Hash [HashSize]byte

// Sum returns the BLAKE2b-256 digest of data.
func Sum(data []byte) Hash {
	return Hash(blake2b.Sum256(data))
}

// NewHasher returns a streaming BLAKE2b-256 hash.Hash.
func NewHasher() hash.Hash {
	h, err := blake2b.New256(nil)
	if err != nil {
		panic("crypto: blake2b.New256(nil): " + err.Error())
	}
	return h
}

// String returns the lowercase hex encoding of h.
func (h Hash) String() string {
	return hex.EncodeToString(h[:])
}

// IsZero reports whether h is all zero bytes.
func (h Hash) IsZero() bool {
	return h == Hash{}
}
