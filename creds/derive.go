package creds

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strconv"

	"golang.org/x/crypto/hkdf"
)

// Fixed sizes in bytes (§5.1a).
const (
	MasterSecretSize = 32
	NetworkIDSize    = 32
	NodeIDSize       = 32
	UserIDSize       = 16
	SecretSize       = 32 // cred_secret, pseudo_secret, sub_secret, K_N
	UIDSize          = 16
	CredSize         = 32
)

// MaxInt is the largest integer accepted in derivations (2^63-1): every
// counter must fit in a signed 64-bit integer (JSON, Kotlin Long).
const MaxInt = 1<<63 - 1

const labelPrefix = "meshvpn/v1/"

// lp appends u16be(len(b)) || b. Callers only pass bounded inputs.
func lp(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b))) //nolint:gosec // G115: inputs are length-checked, far below 65536
	return append(dst, b...)
}

func appendU64(dst []byte, n uint64) []byte { return binary.BigEndian.AppendUint64(dst, n) }

func label(dst []byte, name string) []byte { return lp(dst, []byte(labelPrefix+name)) }

func checkInt(ns ...uint64) error {
	for _, n := range ns {
		if n > MaxInt {
			return ErrBadInteger
		}
	}
	return nil
}

func need(size int, bs ...[]byte) error {
	for _, b := range bs {
		if len(b) != size {
			return ErrBadLength
		}
	}
	return nil
}

func hkdf32(secret, info []byte) []byte {
	out := make([]byte, 32)
	// Empty salt: RFC 5869 substitutes 32 zero bytes. Reading 32 bytes of
	// HKDF-SHA256 output cannot fail.
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, nil, info), out); err != nil {
		panic("creds: hkdf: " + err.Error())
	}
	return out
}

func hmac256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

func infoCredSecret(networkID []byte, g uint64) []byte {
	return appendU64(lp(label(nil, "cred-secret"), networkID), g)
}

func infoPseudoSecret(networkID []byte) []byte {
	return lp(label(nil, "pseudo-secret"), networkID)
}

func infoSubSecret(networkID []byte, g uint64) []byte {
	return appendU64(lp(label(nil, "sub-secret"), networkID), g)
}

func infoNodeKey(nodeID []byte) []byte { return lp(label(nil, "node-key"), nodeID) }

func msgUID(nodeID, userID []byte) []byte { return lp(lp(label(nil, "uid"), nodeID), userID) }

func msgCred(uid []byte, d, c, cd, s uint64) []byte {
	msg := lp(label(nil, "cred"), uid)
	for _, n := range []uint64{d, c, cd, s} {
		msg = appendU64(msg, n)
	}
	return msg
}

func checkMaster(master, networkID []byte, g uint64) error {
	if err := need(MasterSecretSize, master); err != nil {
		return err
	}
	if err := need(NetworkIDSize, networkID); err != nil {
		return err
	}
	return checkInt(g)
}

// CredSecret returns cred_secret[g] = HKDF(master_secret, L("cred-secret") ||
// lp(network_id) || u64(g)). It is the root of every node key of generation g.
func CredSecret(master, networkID []byte, g uint64) ([]byte, error) {
	if err := checkMaster(master, networkID, g); err != nil {
		return nil, err
	}
	return hkdf32(master, infoCredSecret(networkID, g)), nil
}

// PseudoSecret returns pseudo_secret = HKDF(master_secret, L("pseudo-secret")
// || lp(network_id)). It maps users to per-node pseudonyms (UID) and does not
// rotate with the secret generation.
func PseudoSecret(master, networkID []byte) ([]byte, error) {
	if err := checkMaster(master, networkID, 0); err != nil {
		return nil, err
	}
	return hkdf32(master, infoPseudoSecret(networkID)), nil
}

// SubSecret returns sub_secret[g] = HKDF(master_secret, L("sub-secret") ||
// lp(network_id) || u64(g)), the root of subscription tokens.
func SubSecret(master, networkID []byte, g uint64) ([]byte, error) {
	if err := checkMaster(master, networkID, g); err != nil {
		return nil, err
	}
	return hkdf32(master, infoSubSecret(networkID, g)), nil
}

// NodeKey returns K_N[g] = HKDF(cred_secret[g], L("node-key") || lp(node_id)).
// A node receives only its own K_N and can derive nothing about other nodes.
func NodeKey(credSecret, nodeID []byte) ([]byte, error) {
	if err := need(SecretSize, credSecret); err != nil {
		return nil, err
	}
	if err := need(NodeIDSize, nodeID); err != nil {
		return nil, err
	}
	return hkdf32(credSecret, infoNodeKey(nodeID)), nil
}

// UID returns the pseudonym uid_N = HMAC(pseudo_secret, L("uid") ||
// lp(node_id) || lp(user_id))[:16] of a user on one node.
func UID(pseudoSecret, nodeID, userID []byte) ([]byte, error) {
	if err := need(SecretSize, pseudoSecret); err != nil {
		return nil, err
	}
	if err := need(NodeIDSize, nodeID); err != nil {
		return nil, err
	}
	if err := need(UserIDSize, userID); err != nil {
		return nil, err
	}
	return hmac256(pseudoSecret, msgUID(nodeID, userID))[:UIDSize], nil
}

// Cred returns cred_N = HMAC(K_N[g], L("cred") || lp(uid_N) || u64(d) ||
// u64(c) || u64(c_d) || u64(s)) for device slot d, global user credential
// generation c, per-slot rotation counter c_d and time slot s (s = 0 without
// a timer tariff) (§5.1a, ADR-0030).
func Cred(nodeKey, uid []byte, d, c, cd, s uint64) ([]byte, error) {
	if err := need(SecretSize, nodeKey); err != nil {
		return nil, err
	}
	if err := need(UIDSize, uid); err != nil {
		return nil, err
	}
	if err := checkInt(d, c, cd, s); err != nil {
		return nil, err
	}
	return hmac256(nodeKey, msgCred(uid, d, c, cd, s)), nil
}

// EngineUserKey returns the key of device slot d of a user in the engine
// (Xray email, naive user name, AWG peer label): "<uid_N hex>:<d decimal>"
// (ADR-0030).
func EngineUserKey(uid []byte, d uint64) (string, error) {
	if err := need(UIDSize, uid); err != nil {
		return "", err
	}
	if err := checkInt(d); err != nil {
		return "", err
	}
	return hex.EncodeToString(uid) + ":" + strconv.FormatUint(d, 10), nil
}
