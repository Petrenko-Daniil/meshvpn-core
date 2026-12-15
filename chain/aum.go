package chain

import (
	"bytes"
	"encoding/binary"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/crypto"
)

// Hash is an aum_hash (BLAKE2b-256 of the unsigned AUM).
type Hash = crypto.Hash

// KeyID identifies a key independently of where it is declared (ADR-0021).
type KeyID [32]byte

// Kind is the AUM kind (field 2).
type Kind = uint8

// AUM kinds.
const (
	KindGenesis      Kind = 1
	KindAddKey       Kind = 2
	KindRemoveKey    Kind = 3
	KindUpdateKey    Kind = 4
	KindUpdateParams Kind = 5
	KindCheckpoint   Kind = 6
	KindAnchorLog    Kind = 7
	KindNoOp         Kind = 8
)

// Key types (KeyDef.Type). Only Ed25519 is supported; 2 and 3 are reserved
// for WebAuthn (ADR-0007).
const (
	KeyTypeEd25519         uint8 = 1
	KeyTypeWebAuthnES256   uint8 = 2
	KeyTypeWebAuthnEd25519 uint8 = 3
)

// Key roles (KeyDef.Role).
const (
	RoleRoot     uint8 = 1
	RoleRecovery uint8 = 2
	RoleAdmin    uint8 = 3
	RoleService  uint8 = 4
)

// RevokeMode is how a key was revoked (§3.7).
type RevokeMode = uint8

// Revocation modes.
const (
	RevokeForward RevokeMode = 1
	RevokeFull    RevokeMode = 2
)

// ScopeChain is the scope that gives a key weight in the chain.
const ScopeChain = "chain:*"

// AUM is the authority update message record (§3.4). Optional fields are
// omitted when empty; unknown fields are kept and are part of the hash.
type AUM struct {
	Version    uint8        `cbor:"1,keyasint"`
	Kind       Kind         `cbor:"2,keyasint"`
	Prev       []byte       `cbor:"3,keyasint,omitempty"`
	Key        *KeyDef      `cbor:"4,keyasint,omitempty"`
	KeyID      []byte       `cbor:"5,keyasint,omitempty"`
	Update     *KeyUpdate   `cbor:"6,keyasint,omitempty"`
	Revoke     *RevokeSpec  `cbor:"7,keyasint,omitempty"`
	Params     *Params      `cbor:"8,keyasint,omitempty"`
	Checkpoint *ChainState  `cbor:"9,keyasint,omitempty"`
	Created    uint64       `cbor:"10,keyasint"`
	LogAnchor  *LogAnchor   `cbor:"11,keyasint,omitempty"`
	Signatures []Signature  `cbor:"23,keyasint,omitempty"`
	Unknown    cbor.Unknown `cbor:"-"`
}

// KeyDef declares a key (Genesis, AddKey) and is its entry in ChainState.
type KeyDef struct {
	Type     uint8        `cbor:"1,keyasint"`
	Public   []byte       `cbor:"2,keyasint"`
	Role     uint8        `cbor:"3,keyasint"`
	Weight   uint16       `cbor:"4,keyasint"`
	Scopes   []string     `cbor:"5,keyasint"`
	Label    string       `cbor:"6,keyasint,omitempty"`
	NotAfter uint64       `cbor:"7,keyasint,omitempty"`
	Unknown  cbor.Unknown `cbor:"-"`
}

// KeyUpdate replaces the weight and scopes of a key as a whole.
type KeyUpdate struct {
	Weight  uint16       `cbor:"1,keyasint"`
	Scopes  []string     `cbor:"2,keyasint"`
	Unknown cbor.Unknown `cbor:"-"`
}

// Params are the chain parameters (ChainParams).
type Params struct {
	NetworkName    string       `cbor:"1,keyasint"`
	ChainThreshold uint16       `cbor:"2,keyasint"`
	Unknown        cbor.Unknown `cbor:"-"`
}

// RevokeSpec is the payload of RemoveKey.
type RevokeSpec struct {
	Mode    RevokeMode   `cbor:"1,keyasint"`
	Unknown cbor.Unknown `cbor:"-"`
}

// LogAnchor anchors an operation-log checkpoint (§4.9).
type LogAnchor struct {
	CheckpointOp []byte       `cbor:"1,keyasint"`
	StateDigest  []byte       `cbor:"2,keyasint"`
	Unknown      cbor.Unknown `cbor:"-"`
}

// ChainState is the canonical form of the chain state; it is the payload of
// Checkpoint. The name follows CONTROL_PLANE §3.4.
type ChainState struct { //nolint:revive // spec name, State is the in-memory form
	Params    Params       `cbor:"1,keyasint"`
	Keys      []KeyDef     `cbor:"2,keyasint"`
	Revoked   []Revoked    `cbor:"3,keyasint,omitempty"`
	LogAnchor *LogAnchor   `cbor:"4,keyasint,omitempty"`
	Unknown   cbor.Unknown `cbor:"-"`
}

// Revoked is a [key_id, mode] entry of ChainState.Revoked.
type Revoked struct {
	_     struct{} `cbor:",toarray"`
	KeyID []byte
	Mode  uint64
}

// Signature is a [key_id, sig] pair of field 23.
type Signature struct {
	_     struct{} `cbor:",toarray"`
	KeyID []byte
	Sig   []byte
}

// CBOR methods keep unknown fields of nested records (see core/cbor).

// MarshalCBOR implements cbor.Marshaler.
func (k KeyDef) MarshalCBOR() ([]byte, error) { type plain KeyDef; return cbor.MarshalRecord(plain(k)) }

// UnmarshalCBOR implements cbor.Unmarshaler.
func (k *KeyDef) UnmarshalCBOR(b []byte) error {
	type plain KeyDef
	return cbor.UnmarshalRecord(b, (*plain)(k))
}

// MarshalCBOR implements cbor.Marshaler.
func (u KeyUpdate) MarshalCBOR() ([]byte, error) {
	type plain KeyUpdate
	return cbor.MarshalRecord(plain(u))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (u *KeyUpdate) UnmarshalCBOR(b []byte) error {
	type plain KeyUpdate
	return cbor.UnmarshalRecord(b, (*plain)(u))
}

// MarshalCBOR implements cbor.Marshaler.
func (p Params) MarshalCBOR() ([]byte, error) { type plain Params; return cbor.MarshalRecord(plain(p)) }

// UnmarshalCBOR implements cbor.Unmarshaler.
func (p *Params) UnmarshalCBOR(b []byte) error {
	type plain Params
	return cbor.UnmarshalRecord(b, (*plain)(p))
}

// MarshalCBOR implements cbor.Marshaler.
func (r RevokeSpec) MarshalCBOR() ([]byte, error) {
	type plain RevokeSpec
	return cbor.MarshalRecord(plain(r))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (r *RevokeSpec) UnmarshalCBOR(b []byte) error {
	type plain RevokeSpec
	return cbor.UnmarshalRecord(b, (*plain)(r))
}

// MarshalCBOR implements cbor.Marshaler.
func (a LogAnchor) MarshalCBOR() ([]byte, error) {
	type plain LogAnchor
	return cbor.MarshalRecord(plain(a))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (a *LogAnchor) UnmarshalCBOR(b []byte) error {
	type plain LogAnchor
	return cbor.UnmarshalRecord(b, (*plain)(a))
}

// MarshalCBOR implements cbor.Marshaler.
func (s ChainState) MarshalCBOR() ([]byte, error) {
	type plain ChainState
	return cbor.MarshalRecord(plain(s))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (s *ChainState) UnmarshalCBOR(b []byte) error {
	type plain ChainState
	return cbor.UnmarshalRecord(b, (*plain)(s))
}

// lp, u64 and label are the §5.1a encoding primitives.
func lp(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b))) //nolint:gosec // G115: callers pass short inputs
	return append(dst, b...)
}

func label(name string) []byte { return lp(nil, []byte("meshvpn/v1/"+name)) }

// KeyIDOf returns key_id = BLAKE2b-256(L("key-id") || u64(type) || lp(public)).
func KeyIDOf(keyType uint8, public []byte) KeyID {
	b := binary.BigEndian.AppendUint64(label("key-id"), uint64(keyType))
	return KeyID(crypto.Sum(lp(b, public)))
}

// ID returns the key_id of k.
func (k *KeyDef) ID() KeyID { return KeyIDOf(k.Type, k.Public) }

// HasScope reports whether k has scope s.
func (k *KeyDef) HasScope(s string) bool {
	return slices.Contains(k.Scopes, s)
}

// SigMsg returns the message Ed25519 signs for an AUM: L("aum") || aum_hash.
func SigMsg(h Hash) []byte { return append(label("aum"), h[:]...) }

// Encode returns the canonical CBOR of a (field 23 included).
func (a *AUM) Encode() ([]byte, error) { return cbor.Marshal(a) }

// Unsigned returns the canonical CBOR of a without field 23.
func (a *AUM) Unsigned() ([]byte, error) {
	u := *a
	u.Signatures = nil
	return cbor.Marshal(&u)
}

// Hash returns aum_hash = BLAKE2b-256(Unsigned()).
func (a *AUM) Hash() (Hash, error) {
	u, err := a.Unsigned()
	if err != nil {
		return Hash{}, err
	}
	return crypto.Sum(u), nil
}

// Sign appends the signature of key over SigMsg(a.Hash()) and keeps field
// 23 sorted by key_id. It does not normalise further.
func (a *AUM) Sign(key crypto.PrivateKey) error {
	h, err := a.Hash()
	if err != nil {
		return err
	}
	pub := key.Public()
	kid := KeyIDOf(KeyTypeEd25519, pub[:])
	sig := key.Sign(SigMsg(h))
	a.Signatures = append(a.Signatures, Signature{KeyID: kid[:], Sig: sig[:]})
	sortSignatures(a.Signatures)
	return nil
}

func sortSignatures(s []Signature) {
	slices.SortStableFunc(s, func(x, y Signature) int { return bytes.Compare(x.KeyID, y.KeyID) })
}
