package chain

import (
	"bytes"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/crypto"
)

// Decode parses a signed AUM and runs the checks of §3.5 that need no chain
// state (1-4): canonical decoding, version, kind, field set, lengths,
// values, key type, key admission and the genesis role. The first failing
// check gives the error.
func Decode(raw []byte) (*AUM, error) {
	var a AUM
	if err := cbor.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	if err := checkNulls(&a); err != nil {
		return nil, err
	}
	if err := staticChecks(&a); err != nil {
		return nil, err
	}
	return &a, nil
}

func nullErr(what string) error {
	return &cbor.Error{Code: cbor.CodeNonCanonicalRecord, Offset: -1, Detail: "null in required field " + what}
}

// checkNulls rejects null in required byte-string and array fields. The
// generic record codec decodes null into a nil slice and re-encodes it as
// null, so it cannot tell null from a value there; the schema can.
func checkNulls(a *AUM) error {
	if a.Key != nil {
		if err := keyDefNulls(a.Key); err != nil {
			return err
		}
	}
	if a.Update != nil && a.Update.Scopes == nil {
		return nullErr("KeyUpdate.scopes")
	}
	if a.LogAnchor != nil {
		if err := anchorNulls(a.LogAnchor); err != nil {
			return err
		}
	}
	if cs := a.Checkpoint; cs != nil {
		if cs.Keys == nil {
			return nullErr("ChainState.keys")
		}
		for i := range cs.Keys {
			if err := keyDefNulls(&cs.Keys[i]); err != nil {
				return err
			}
		}
		for _, r := range cs.Revoked {
			if r.KeyID == nil {
				return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "revoked key_id is not a byte string"}
			}
		}
		if cs.LogAnchor != nil {
			if err := anchorNulls(cs.LogAnchor); err != nil {
				return err
			}
		}
	}
	for _, s := range a.Signatures {
		if s.KeyID == nil || s.Sig == nil {
			return &cbor.Error{Code: cbor.CodeType, Offset: -1, Detail: "signature pair must hold two byte strings"}
		}
	}
	return nil
}

func keyDefNulls(k *KeyDef) error {
	if k.Public == nil {
		return nullErr("KeyDef.public")
	}
	if k.Scopes == nil {
		return nullErr("KeyDef.scopes")
	}
	return nil
}

func anchorNulls(l *LogAnchor) error {
	if l.CheckpointOp == nil || l.StateDigest == nil {
		return nullErr("LogAnchor")
	}
	return nil
}

// field numbers of the payload fields (3-9, 11) present in a.
func presentFields(a *AUM) map[int]bool {
	return map[int]bool{
		3: a.Prev != nil, 4: a.Key != nil, 5: a.KeyID != nil, 6: a.Update != nil,
		7: a.Revoke != nil, 8: a.Params != nil, 9: a.Checkpoint != nil, 11: a.LogAnchor != nil,
	}
}

var kindFields = map[Kind][]int{
	KindGenesis:      {4, 8},
	KindAddKey:       {3, 4},
	KindRemoveKey:    {3, 5, 7},
	KindUpdateKey:    {3, 5, 6},
	KindUpdateParams: {3, 8},
	KindCheckpoint:   {3, 9},
	KindAnchorLog:    {3, 11},
	KindNoOp:         {3},
}

func scopesSorted(s []string) bool {
	for i := 1; i < len(s); i++ {
		if bytes.Compare([]byte(s[i-1]), []byte(s[i])) >= 0 {
			return false
		}
	}
	return true
}

func staticChecks(a *AUM) error {
	if a.Version != 1 {
		return ErrBadVersion
	}
	want, ok := kindFields[a.Kind]
	if !ok {
		return ErrBadKind
	}
	present := presentFields(a)
	n := 0
	for _, f := range want {
		if !present[f] {
			return ErrBadFields
		}
	}
	for _, p := range present {
		if p {
			n++
		}
	}
	if n != len(want) {
		return ErrBadFields
	}
	for _, b := range [][]byte{a.Prev, a.KeyID} {
		if b != nil && len(b) != 32 {
			return ErrBadLength
		}
	}
	if l := a.LogAnchor; l != nil && (len(l.CheckpointOp) != 32 || len(l.StateDigest) != 32) {
		return ErrBadLength
	}
	if k := a.Key; k != nil {
		if k.Type < 1 || k.Type > 3 || k.Role < 1 || k.Role > 4 || !scopesSorted(k.Scopes) {
			return ErrBadValue
		}
	}
	if a.Update != nil && !scopesSorted(a.Update.Scopes) {
		return ErrBadValue
	}
	if a.Revoke != nil && a.Revoke.Mode != RevokeForward && a.Revoke.Mode != RevokeFull {
		return ErrBadValue
	}
	if a.Params != nil && a.Params.ChainThreshold < 1 {
		return ErrBadValue
	}
	if k := a.Key; k != nil {
		if k.Type != KeyTypeEd25519 {
			return ErrUnsupportedKeyType
		}
		if crypto.ValidatePublicKey(k.Public) != nil {
			return ErrKeyNotAdmissible
		}
	}
	if a.Kind == KindGenesis && a.Key.Role != RoleRoot {
		return ErrBadGenesis
	}
	return nil
}
