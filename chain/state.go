package chain

import (
	"bytes"
	"maps"
	"slices"

	"meshvpn.local/core/cbor"
)

// State is the chain state at one AUM (§3.5): parameters, active keys,
// revoked key ids with their mode and the last log anchor. A State is
// immutable once returned by Chain.
type State struct {
	params  Params
	keys    map[KeyID]KeyDef
	revoked map[KeyID]RevokeMode
	anchor  *LogAnchor
}

func genesisState(a *AUM) *State {
	return &State{
		params:  *a.Params,
		keys:    map[KeyID]KeyDef{a.Key.ID(): *a.Key},
		revoked: map[KeyID]RevokeMode{},
	}
}

func (s *State) clone() *State {
	return &State{params: s.params, keys: maps.Clone(s.keys), revoked: maps.Clone(s.revoked), anchor: s.anchor}
}

// Params returns the chain parameters.
func (s *State) Params() Params { return s.params }

// Key returns a copy of the active key with id kid.
func (s *State) Key(kid KeyID) (KeyDef, bool) {
	k, ok := s.keys[kid]
	if !ok {
		return KeyDef{}, false
	}
	return cloneKeyDef(k), true
}

// Revoked returns the revocation mode of kid, if it is revoked.
func (s *State) Revoked(kid KeyID) (RevokeMode, bool) {
	m, ok := s.revoked[kid]
	return m, ok
}

// LogAnchor returns a copy of the last anchored log checkpoint, or nil.
func (s *State) LogAnchor() *LogAnchor { return cloneLogAnchor(s.anchor) }

func cloneUnknown(u cbor.Unknown) cbor.Unknown {
	if u == nil {
		return nil
	}
	out := make(cbor.Unknown, len(u))
	for k, v := range u {
		out[k] = bytes.Clone(v)
	}
	return out
}

func cloneKeyDef(k KeyDef) KeyDef {
	k.Public = bytes.Clone(k.Public)
	if k.Scopes != nil {
		k.Scopes = append(make([]string, 0, len(k.Scopes)), k.Scopes...)
	}
	k.Unknown = cloneUnknown(k.Unknown)
	return k
}

func cloneLogAnchor(a *LogAnchor) *LogAnchor {
	if a == nil {
		return nil
	}
	return &LogAnchor{
		CheckpointOp: bytes.Clone(a.CheckpointOp),
		StateDigest:  bytes.Clone(a.StateDigest),
		Unknown:      cloneUnknown(a.Unknown),
	}
}

// ChainWeight is the sum of weights of the active keys among kids that have
// the chain:* scope. Each key is counted once.
func (s *State) ChainWeight(kids []KeyID) uint64 {
	var w uint64
	seen := make(map[KeyID]bool, len(kids))
	for _, kid := range kids {
		k, ok := s.keys[kid]
		if !ok || seen[kid] || !k.HasScope(ScopeChain) {
			continue
		}
		seen[kid] = true
		w += uint64(k.Weight)
	}
	return w
}

// manageable reports whether the active chain:* keys reach the threshold.
func (s *State) manageable() bool {
	return s.ChainWeight(slices.Collect(maps.Keys(s.keys))) >= uint64(s.params.ChainThreshold)
}

func sortedIDs[V any](m map[KeyID]V) []KeyID {
	ids := slices.Collect(maps.Keys(m))
	slices.SortFunc(ids, func(a, b KeyID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

// ChainState returns a copy of the canonical form of s: keys and revoked
// entries in ascending key_id order.
func (s *State) ChainState() ChainState {
	cs := ChainState{Params: s.params, Keys: []KeyDef{}, LogAnchor: cloneLogAnchor(s.anchor)}
	for _, kid := range sortedIDs(s.keys) {
		cs.Keys = append(cs.Keys, cloneKeyDef(s.keys[kid]))
	}
	for _, kid := range sortedIDs(s.revoked) {
		cs.Revoked = append(cs.Revoked, Revoked{KeyID: kid[:], Mode: uint64(s.revoked[kid])})
	}
	return cs
}

// Encode returns the canonical CBOR of ChainState().
func (s *State) Encode() ([]byte, error) { return cbor.Marshal(s.ChainState()) }
