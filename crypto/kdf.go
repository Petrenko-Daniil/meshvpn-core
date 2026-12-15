package crypto

import (
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

// ErrKDFLength is returned when the requested output length is not in
// 1..255*32 (the HKDF-SHA256 limit).
var ErrKDFLength = errors.New("crypto: invalid HKDF output length")

// DeriveKey returns n bytes of HKDF-SHA256(secret, salt, info) (RFC 5869,
// extract then expand). An empty salt means a string of 32 zero bytes, as in
// the RFC.
func DeriveKey(secret, salt, info []byte, n int) ([]byte, error) {
	if n <= 0 || n > 255*sha256.Size {
		return nil, ErrKDFLength
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt, info), out); err != nil {
		return nil, err
	}
	return out, nil
}
