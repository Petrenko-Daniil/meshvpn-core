package creds

import (
	"crypto/sha256"
	"encoding/base64"
)

// Ed25519PublicKeySize is the size of a node enrollment key.
const Ed25519PublicKeySize = 32

// NodeID returns node_id = SHA-256(L("node-id") || lp(pub)) for the node's
// initial Ed25519 enrollment key (ADR-0019). The id stays fixed when the
// node later rotates its key.
func NodeID(enrollmentKey []byte) ([]byte, error) {
	if err := need(Ed25519PublicKeySize, enrollmentKey); err != nil {
		return nil, err
	}
	h := sha256.Sum256(lp(label(nil, "node-id"), enrollmentKey))
	return h[:], nil
}

func checkTag(tag string) error {
	if len(tag) < 1 || len(tag) > 64 {
		return ErrBadTag
	}
	for i := 0; i < len(tag); i++ {
		ch := tag[i]
		ok := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return ErrBadTag
		}
	}
	return nil
}

func msgSS2022Server(method, tag string) ([]byte, error) {
	if _, err := SS2022KeySize(method); err != nil {
		return nil, err
	}
	if err := checkTag(tag); err != nil {
		return nil, err
	}
	return lp(label(nil, "ss2022-server/"+method), []byte(tag)), nil
}

// SS2022ServerPSK returns the inbound-wide SS-2022 identity PSK of one
// inbound: base64(HMAC(K_N[g], L("ss2022-server/<method>") || lp(tag))[:n])
// (ADR-0019). tag is the inbound tag, 1..64 chars of [A-Za-z0-9._-].
func SS2022ServerPSK(nodeKey []byte, method, tag string) (string, error) {
	if err := need(SecretSize, nodeKey); err != nil {
		return "", err
	}
	msg, err := msgSS2022Server(method, tag)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(hmac256(nodeKey, msg)[:ssMethods[method]]), nil
}

// AWGPresharedKey returns the per-peer AWG preshared key
// base64(HMAC(proto_key(cred_N, awg), L("awg-psk"))), computed from the
// unclamped awg subkey (ADR-0019).
func AWGPresharedKey(cred []byte) (string, error) {
	k, err := ProtoKey(cred, AWG, "")
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(hmac256(k, label(nil, "awg-psk"))), nil
}
