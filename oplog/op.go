// Package oplog implements the config log of a MeshVPN network with one
// author (the owner key) in the final Op format (spec/oplog/README.md,
// docs/CONTROL_PLANE.md §4.3-4.7, ADR-0027).
//
// Byte layout:
//
//	unsigned = canonical CBOR of the Op without field 23
//	op_hash  = BLAKE2b-256(unsigned)
//	sig_msg  = L("op") || op_hash
//
// The state is a pure function of (chain, set of op copies, now): ops are
// validated against the keys of core/chain and merged by LWW over
// (Time, Author, op_hash) with a monotonic revoked set, so any delivery
// order and any duplicates give one state digest. The package touches no
// clock, randomness, network or filesystem: now is an argument.
package oplog

import (
	"bytes"
	"encoding/binary"
	"slices"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
)

// Hash is an op_hash.
type Hash = crypto.Hash

// Actions (OpBody.Action).
const (
	ActionPut       uint8 = 1
	ActionTombstone uint8 = 2
	ActionSetAdd    uint8 = 3
	ActionSetRemove uint8 = 4
	ActionRevoke    uint8 = 5
)

// Entity types (EntityRef.Type).
const (
	EntityNetwork          uint8 = 1
	EntityNode             uint8 = 2
	EntityTransportProfile uint8 = 3
	EntityUser             uint8 = 4
	EntityDevice           uint8 = 5
	EntityAwgLease         uint8 = 6
	EntityAuthorityList    uint8 = 12
)

// Op is a config log operation (README §2). Unknown fields are kept and are
// part of op_hash.
type Op struct {
	Version      uint8             `cbor:"1,keyasint"`
	Network      []byte            `cbor:"2,keyasint"`
	Author       SignerID          `cbor:"3,keyasint"`
	Seq          uint64            `cbor:"4,keyasint"`
	PrevByAuthor []byte            `cbor:"5,keyasint,omitempty"`
	TrustHead    []byte            `cbor:"6,keyasint"`
	Time         uint64            `cbor:"7,keyasint"`
	Delegation   cbor.RawMessage   `cbor:"8,keyasint,omitempty"`
	Body         OpBody            `cbor:"9,keyasint"`
	Deps         [][]byte          `cbor:"10,keyasint,omitempty"`
	Signatures   []chain.Signature `cbor:"23,keyasint,omitempty"`
	Unknown      cbor.Unknown      `cbor:"-"`
}

// SignerID is the author of an op: a chain key and its incarnation.
type SignerID struct {
	Key         []byte       `cbor:"1,keyasint"`
	Incarnation uint64       `cbor:"2,keyasint"`
	Unknown     cbor.Unknown `cbor:"-"`
}

// OpBody says what an op changes.
type OpBody struct {
	Entity  EntityRef                  `cbor:"1,keyasint"`
	Action  uint8                      `cbor:"2,keyasint"`
	Fields  map[uint64]cbor.RawMessage `cbor:"3,keyasint,omitempty"`
	Unknown cbor.Unknown               `cbor:"-"`
}

// EntityRef names an entity.
type EntityRef struct {
	Type    uint8        `cbor:"1,keyasint"`
	ID      []byte       `cbor:"2,keyasint"`
	Unknown cbor.Unknown `cbor:"-"`
}

// MarshalCBOR implements cbor.Marshaler.
func (s SignerID) MarshalCBOR() ([]byte, error) {
	type plain SignerID
	return cbor.MarshalRecord(plain(s))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (s *SignerID) UnmarshalCBOR(b []byte) error {
	type plain SignerID
	return cbor.UnmarshalRecord(b, (*plain)(s))
}

// MarshalCBOR implements cbor.Marshaler.
func (b OpBody) MarshalCBOR() ([]byte, error) { type plain OpBody; return cbor.MarshalRecord(plain(b)) }

// UnmarshalCBOR implements cbor.Unmarshaler.
func (b *OpBody) UnmarshalCBOR(d []byte) error {
	type plain OpBody
	return cbor.UnmarshalRecord(d, (*plain)(b))
}

// MarshalCBOR implements cbor.Marshaler.
func (e EntityRef) MarshalCBOR() ([]byte, error) {
	type plain EntityRef
	return cbor.MarshalRecord(plain(e))
}

// UnmarshalCBOR implements cbor.Unmarshaler.
func (e *EntityRef) UnmarshalCBOR(b []byte) error {
	type plain EntityRef
	return cbor.UnmarshalRecord(b, (*plain)(e))
}

// label returns L(name) of CONTROL_PLANE §5.1a.
func label(name string) []byte {
	s := "meshvpn/v1/" + name
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(s))), s...) //nolint:gosec // G115: short constant
}

// SigMsg returns the message Ed25519 signs for an op: L("op") || op_hash.
func SigMsg(h Hash) []byte { return append(label("op"), h[:]...) }

// Encode returns the canonical CBOR of op (field 23 included).
func (op *Op) Encode() ([]byte, error) { return cbor.Marshal(op) }

// Unsigned returns the canonical CBOR of op without field 23.
func (op *Op) Unsigned() ([]byte, error) {
	u := *op
	u.Signatures = nil
	return cbor.Marshal(&u)
}

// Hash returns op_hash = BLAKE2b-256(Unsigned()).
func (op *Op) Hash() (Hash, error) {
	u, err := op.Unsigned()
	if err != nil {
		return Hash{}, err
	}
	return crypto.Sum(u), nil
}

// Sign adds the signature of key over SigMsg(op.Hash()) and keeps field 23
// sorted by key_id.
func (op *Op) Sign(key crypto.PrivateKey) error {
	h, err := op.Hash()
	if err != nil {
		return err
	}
	pub := key.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	sig := key.Sign(SigMsg(h))
	op.Signatures = append(op.Signatures, chain.Signature{KeyID: kid[:], Sig: sig[:]})
	slices.SortStableFunc(op.Signatures, func(x, y chain.Signature) int { return bytes.Compare(x.KeyID, y.KeyID) })
	return nil
}

// orderKey is (Time, Author.Key, Author.Incarnation, op_hash) (README §4).
type orderKey struct {
	time uint64
	key  []byte
	inc  uint64
	hash Hash
}

func (op *Op) orderKey(h Hash) orderKey {
	return orderKey{time: op.Time, key: op.Author.Key, inc: op.Author.Incarnation, hash: h}
}

func (a orderKey) compare(b orderKey) int {
	if a.time != b.time {
		if a.time < b.time {
			return -1
		}
		return 1
	}
	if c := bytes.Compare(a.key, b.key); c != 0 {
		return c
	}
	if a.inc != b.inc {
		if a.inc < b.inc {
			return -1
		}
		return 1
	}
	return bytes.Compare(a.hash[:], b.hash[:])
}
