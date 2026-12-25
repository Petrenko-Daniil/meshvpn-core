package creds

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
)

// Protocol names a data-plane protocol whose credential is derived from
// cred_N (§5.1a).
type Protocol string

// Known protocols.
const (
	VLESS     Protocol = "vless"
	VMess     Protocol = "vmess"
	Trojan    Protocol = "trojan"
	Hysteria2 Protocol = "hysteria2"
	Naive     Protocol = "naive"
	SS2022    Protocol = "ss2022"
	AWG       Protocol = "awg"
)

// Protocols lists every known protocol.
var Protocols = []Protocol{VLESS, VMess, Trojan, Hysteria2, Naive, SS2022, AWG}

// SS-2022 methods and their key sizes in bytes.
var ssMethods = map[string]int{
	"2022-blake3-aes-128-gcm":       16,
	"2022-blake3-aes-256-gcm":       32,
	"2022-blake3-chacha20-poly1305": 32,
}

// SS2022KeySize returns the PSK size of an SS-2022 method, or
// ErrUnknownMethod.
func SS2022KeySize(method string) (int, error) {
	n, ok := ssMethods[method]
	if !ok {
		return 0, ErrUnknownMethod
	}
	return n, nil
}

func (p Protocol) usesUUID() bool { return p == VLESS || p == VMess }

func (p Protocol) usesPassword() bool { return p == Trojan || p == Hysteria2 || p == Naive }

// ProtoLabel returns the label name (without the "meshvpn/v1/" prefix) of
// the per-protocol subkey: "proto/<p>", or "proto/ss2022/<method>". method
// must be empty for every protocol except ss2022.
func ProtoLabel(p Protocol, method string) (string, error) {
	switch {
	case p.usesUUID() || p.usesPassword() || p == AWG:
		if method != "" {
			return "", ErrUnknownMethod
		}
		return "proto/" + string(p), nil
	case p == SS2022:
		if _, err := SS2022KeySize(method); err != nil {
			return "", err
		}
		return "proto/ss2022/" + method, nil
	default:
		return "", ErrUnknownProtocol
	}
}

// ProtoKey returns proto_key = HMAC(cred_N, lp(L(ProtoLabel(p, method)))).
// Subkeys of different protocols are independent: a leaked VLESS UUID tells
// nothing about the AWG private key.
func ProtoKey(cred []byte, p Protocol, method string) ([]byte, error) {
	if err := need(CredSize, cred); err != nil {
		return nil, err
	}
	name, err := ProtoLabel(p, method)
	if err != nil {
		return nil, err
	}
	return hmac256(cred, label(nil, name)), nil
}

// Credential is the encoded credential of one protocol. Exactly the fields
// of the protocol's encoding are set.
type Credential struct {
	Protocol Protocol
	Method   string // SS-2022 method, else ""
	ProtoKey []byte // the raw subkey

	UUID       string // vless, vmess: UUIDv4 from proto_key[:16]
	Password   string // trojan, hysteria2, naive: base64url without padding of proto_key[:24]
	PSK        string // ss2022: standard base64 of proto_key[:n]
	PrivateKey string // awg: standard base64 of the clamped X25519 private key
	PublicKey  string // awg: standard base64 of the X25519 public key
}

// Derive returns the encoded credential of protocol p (and SS-2022 method)
// for cred_N.
func Derive(cred []byte, p Protocol, method string) (Credential, error) {
	k, err := ProtoKey(cred, p, method)
	if err != nil {
		return Credential{}, err
	}
	out := Credential{Protocol: p, Method: method, ProtoKey: k}
	switch {
	case p.usesUUID():
		out.UUID = uuidV4(k[:16])
	case p.usesPassword():
		out.Password = base64.RawURLEncoding.EncodeToString(k[:24])
	case p == SS2022:
		out.PSK = base64.StdEncoding.EncodeToString(k[:ssMethods[method]])
	case p == AWG:
		priv, pub := AWGKeyPair(k)
		out.PrivateKey = base64.StdEncoding.EncodeToString(priv)
		out.PublicKey = base64.StdEncoding.EncodeToString(pub)
	}
	return out, nil
}

// uuidV4 formats 16 bytes as an RFC 9562 version 4 UUID string, overwriting
// the version and variant bits.
func uuidV4(b16 []byte) string {
	var b [16]byte
	copy(b[:], b16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// AWGPrivateKey derives and returns the clamped 32-byte X25519 private key
// for cred_N without computing the public key. It equals the decoded
// PrivateKey returned by Derive(cred, AWG, "").
func AWGPrivateKey(cred []byte) ([]byte, error) {
	k, err := ProtoKey(cred, AWG, "")
	if err != nil {
		return nil, err
	}
	return clampAWGPrivate(k), nil
}

func clampAWGPrivate(raw []byte) []byte {
	if len(raw) != 32 {
		panic("creds: AWGKeyPair needs 32 bytes")
	}
	priv := make([]byte, 32)
	copy(priv, raw)
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	return priv
}

// AWGKeyPair clamps a 32-byte value into an X25519 private key (RFC 7748)
// and returns it with its public key. raw must be 32 bytes.
func AWGKeyPair(raw []byte) (priv, pub []byte) {
	priv = clampAWGPrivate(raw)
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil { // only on a wrong length
		panic("creds: x25519: " + err.Error())
	}
	return priv, k.PublicKey().Bytes()
}
