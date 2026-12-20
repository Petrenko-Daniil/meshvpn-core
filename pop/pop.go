package pop

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"meshvpn.local/core/crypto"
)

// Protocol constants from spec/proto/authority/README.md §4.4, §4.4a, §5.4.1.
const (
	// PurposeChallenge is the sealed box v2 purpose for GetBundle PoP challenges.
	PurposeChallenge = "pop-challenge"

	ChallengeIDSize  = 16
	NonceSize        = 32
	ProofSize        = 32
	ChallengeBoxSize = crypto.BoxOverhead + NonceSize // 48 + 32 = 80 bytes

	DefaultTTLSeconds uint64 = 60
	MaxTTLSeconds     uint64 = 120

	// MaxInt63 is the maximum integer permitted in L/u64 derivations (2^63 - 1).
	MaxInt63 uint64 = math.MaxInt64

	labelPrefix   = "meshvpn/v1/"
	labelPopReq   = "bundle-pop-req"
	labelPopProof = "bundle-pop"
)

// Spec error codes returned by package pop.
const (
	CodeBadLength   = "bad_length"
	CodeBadValue    = "bad_value"
	CodePopRequired = "pop_required"
	CodePopExpired  = "pop_expired"
	CodePopInvalid  = "pop_invalid"
)

// Error is a PoP validation or verification failure carrying a spec error code.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("pop: %s: %s", e.Code, e.Detail)
	}
	return "pop: " + e.Code
}

// Is allows errors.Is matching against sentinel *Error values by Code.
func (e *Error) Is(target error) bool {
	var t *Error
	return errors.As(target, &t) && t.Code == e.Code
}

// Sentinel errors for common PoP failures.
var (
	ErrBadLength   = &Error{Code: CodeBadLength}
	ErrBadValue    = &Error{Code: CodeBadValue}
	ErrPopRequired = &Error{Code: CodePopRequired}
	ErrPopExpired  = &Error{Code: CodePopExpired}
	ErrPopInvalid  = &Error{Code: CodePopInvalid}
)

func fail(code, detail string) error {
	return &Error{Code: code, Detail: detail}
}

// Code returns the stable spec error code of err, or "" if err is not a *Error.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// RequestBinding holds the GetBundleRequest fields bound into request_hash
// (§5.4.1). Omitted KnownSeq/KnownOpCount must be 0 and omitted hashes empty.
type RequestBinding struct {
	NetworkID       []byte
	AudienceKind    uint8
	AudienceID      []byte
	KnownSeq        uint64
	KnownBundleHash []byte
	KnownChainHead  []byte
	KnownOpsDigest  []byte
	KnownOpCount    uint64
}

// Entry is the server-side pending challenge record stored per ChallengeID.
type Entry struct {
	NetworkID []byte // optional in unit tests; populated and checked by Store
	DeviceID  []byte
	Nonce     [NonceSize]byte
	ExpiresAt uint64
}

// ChallengeContext returns the sealed box v2 SealContext for a PoP challenge
// (purpose = "pop-challenge", generation = expiresAt).
func ChallengeContext(networkID, deviceID []byte, expiresAt uint64) crypto.SealContext {
	return crypto.SealContext{
		Purpose:     PurposeChallenge,
		NetworkID:   networkID,
		RecipientID: deviceID,
		Generation:  expiresAt,
	}
}

// SealChallenge seals a 32-byte nonce to devicePK under purpose "pop-challenge"
// and generation expiresAt using randomness from rand.
func SealChallenge(rand io.Reader, devicePK crypto.BoxPublicKey, networkID, deviceID []byte, expiresAt uint64, nonce []byte) ([]byte, error) {
	if rand == nil {
		return nil, fail(CodeBadValue, "nil random reader")
	}
	if len(networkID) != crypto.HashSize || len(deviceID) < 1 || len(deviceID) > 64 || len(nonce) != NonceSize {
		return nil, fail(CodeBadLength, "invalid challenge seal parameter length")
	}
	if expiresAt > MaxInt63 {
		return nil, fail(CodeBadValue, "expires_at exceeds 2^63-1")
	}
	return crypto.Seal(rand, devicePK, ChallengeContext(networkID, deviceID, expiresAt), nonce)
}

// OpenChallenge decrypts an 80-byte pop-challenge box using the device's
// 32-byte X25519 private key and returns the 32-byte nonce.
func OpenChallenge(deviceSK, box, networkID, deviceID []byte, expiresAt uint64) ([]byte, error) {
	if len(deviceSK) != crypto.BoxKeySize {
		return nil, crypto.ErrBoxKeySize
	}
	if len(networkID) != crypto.HashSize || len(deviceID) < 1 || len(deviceID) > 64 {
		return nil, fail(CodeBadLength, "invalid challenge open context length")
	}
	if expiresAt > MaxInt63 {
		return nil, fail(CodeBadValue, "expires_at exceeds 2^63-1")
	}
	if len(box) != ChallengeBoxSize {
		return nil, crypto.ErrBoxBadLength
	}
	var sk crypto.BoxPrivateKey
	copy(sk[:], deviceSK)
	defer clear(sk[:])
	pt, err := crypto.Open(sk, ChallengeContext(networkID, deviceID, expiresAt), box)
	if err != nil {
		return nil, err
	}
	if len(pt) != NonceSize {
		clear(pt)
		return nil, fail(CodeBadLength, "decrypted nonce length mismatch")
	}
	return pt, nil
}

// RequestHash computes request_hash = BLAKE2b-256(L("bundle-pop-req") || ...)
// per spec/proto/authority/README.md §5.4.1.
func RequestHash(req RequestBinding) (crypto.Hash, error) {
	if len(req.NetworkID) != crypto.HashSize || len(req.AudienceID) < 1 || len(req.AudienceID) > 64 {
		return crypto.Hash{}, fail(CodeBadLength, "invalid network_id or audience_id length")
	}
	for _, h := range [][]byte{req.KnownBundleHash, req.KnownChainHead, req.KnownOpsDigest} {
		if len(h) != 0 && len(h) != crypto.HashSize {
			return crypto.Hash{}, fail(CodeBadLength, "known digest must be empty or 32 bytes")
		}
	}
	if req.KnownSeq > MaxInt63 || req.KnownOpCount > MaxInt63 {
		return crypto.Hash{}, fail(CodeBadValue, "request integer exceeds 2^63-1")
	}

	buf := make([]byte, 0, 256)
	var err error
	if buf, err = appendLabel(buf, labelPopReq); err != nil {
		return crypto.Hash{}, err
	}
	if buf, err = appendLP(buf, req.NetworkID); err != nil {
		return crypto.Hash{}, err
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(req.AudienceKind))
	if buf, err = appendLP(buf, req.AudienceID); err != nil {
		return crypto.Hash{}, err
	}
	buf = binary.BigEndian.AppendUint64(buf, req.KnownSeq)
	if buf, err = appendLP(buf, req.KnownBundleHash); err != nil {
		return crypto.Hash{}, err
	}
	if buf, err = appendLP(buf, req.KnownChainHead); err != nil {
		return crypto.Hash{}, err
	}
	if buf, err = appendLP(buf, req.KnownOpsDigest); err != nil {
		return crypto.Hash{}, err
	}
	buf = binary.BigEndian.AppendUint64(buf, req.KnownOpCount)
	return crypto.Sum(buf), nil
}

// ComputeProof computes HMAC-SHA256(nonce, L("bundle-pop") || lp(challenge_id) ||
// u64(expires_at) || request_hash) per §5.4.1.
func ComputeProof(nonce, challengeID []byte, expiresAt uint64, reqHash crypto.Hash) ([ProofSize]byte, error) {
	var out [ProofSize]byte
	if len(nonce) != NonceSize || len(challengeID) != ChallengeIDSize {
		return out, fail(CodeBadLength, "invalid nonce or challenge_id length")
	}
	if expiresAt > MaxInt63 {
		return out, fail(CodeBadValue, "expires_at exceeds 2^63-1")
	}

	msg := make([]byte, 0, 128)
	var err error
	if msg, err = appendLabel(msg, labelPopProof); err != nil {
		return out, err
	}
	if msg, err = appendLP(msg, challengeID); err != nil {
		return out, err
	}
	msg = binary.BigEndian.AppendUint64(msg, expiresAt)
	msg = append(msg, reqHash[:]...)

	mac := hmac.New(sha256.New, nonce)
	mac.Write(msg)
	copy(out[:], mac.Sum(nil))
	return out, nil
}

// BuildProofFromNonce computes RequestHash(req) and ComputeProof for a nonce
// already opened by the device (e.g., via KeyStore.Open).
func BuildProofFromNonce(nonce, challengeID []byte, expiresAt uint64, req RequestBinding) ([ProofSize]byte, error) {
	reqHash, err := RequestHash(req)
	if err != nil {
		return [ProofSize]byte{}, err
	}
	return ComputeProof(nonce, challengeID, expiresAt, reqHash)
}

// BuildProof opens box with deviceSK under (req.NetworkID, req.AudienceID,
// expiresAt) and returns the 32-byte HMAC-SHA256 proof bound to req.
func BuildProof(deviceSK, box, challengeID []byte, expiresAt uint64, req RequestBinding) ([ProofSize]byte, error) {
	nonce, err := OpenChallenge(deviceSK, box, req.NetworkID, req.AudienceID, expiresAt)
	if err != nil {
		return [ProofSize]byte{}, err
	}
	defer clear(nonce)
	return BuildProofFromNonce(nonce, challengeID, expiresAt, req)
}

// VerifyProof checks proof in constant time against nonce, challengeID,
// expiresAt, and req. Any mismatch returns ErrPopInvalid.
func VerifyProof(nonce, challengeID []byte, expiresAt uint64, req RequestBinding, proof []byte) error {
	if len(proof) != ProofSize {
		return ErrPopInvalid
	}
	want, err := BuildProofFromNonce(nonce, challengeID, expiresAt, req)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(want[:], proof) != 1 {
		return ErrPopInvalid
	}
	return nil
}

// VerifyEntry runs the authority PoP check order from
// spec/proto/authority/README.md §4.4 steps 3..6 against an already-consumed
// challenge store entry (nil if unknown or already consumed).
func VerifyEntry(entry *Entry, nowUnixSec uint64, challengeID, proof []byte, req RequestBinding) error {
	if entry == nil {
		return ErrPopInvalid
	}
	if nowUnixSec > entry.ExpiresAt {
		return ErrPopExpired
	}
	if len(entry.NetworkID) > 0 && subtle.ConstantTimeCompare(entry.NetworkID, req.NetworkID) != 1 {
		return ErrPopInvalid
	}
	if subtle.ConstantTimeCompare(entry.DeviceID, req.AudienceID) != 1 {
		return ErrPopInvalid
	}
	return VerifyProof(entry.Nonce[:], challengeID, entry.ExpiresAt, req, proof)
}

func appendLabel(dst []byte, name string) ([]byte, error) {
	return appendLP(dst, []byte(labelPrefix+name))
}

func appendLP(dst, b []byte) ([]byte, error) {
	n := len(b)
	if n < 0 || n > math.MaxUint16 {
		return nil, fail(CodeBadLength, "length-prefixed field exceeds 65535 bytes")
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(n))
	return append(dst, b...), nil
}
