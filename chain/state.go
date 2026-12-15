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

// Key returns the active key with id kid.
func (s *State) Key(kid KeyID) (KeyDef, bool) {
	k, ok := s.keys[kid]
	return k, ok
}

// Revoked returns the revocation mode of kid, if it is revoked.
func (s *State) Revoked(kid KeyID) (RevokeMode, bool) {
	m, ok := s.revoked[kid]
	return m, ok
}

// LogAnchor returns the last anchored log checkpoint, or nil.
func (s *State) LogAnchor() *LogAnchor { return s.anchor }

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

// ChainState returns the canonical form of s: keys and revoked entries in
// ascending key_id order.
func (s *State) ChainState() ChainState {
	cs := ChainState{Params: s.params, Keys: []KeyDef{}, LogAnchor: s.anchor}
	for _, kid := range sortedIDs(s.keys) {
		cs.Keys = append(cs.Keys, s.keys[kid])
	}
	for _, kid := range sortedIDs(s.revoked) {
		cs.Revoked = append(cs.Revoked, Revoked{KeyID: kid[:], Mode: uint64(s.revoked[kid])})
	}
	return cs
}

// Encode returns the canonical CBOR of ChainState().
func (s *State) Encode() ([]byte, error) { return cbor.Marshal(s.ChainState()) }
