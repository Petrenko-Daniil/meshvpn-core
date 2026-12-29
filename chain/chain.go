package chain

import (
	"bytes"

	"meshvpn.local/core/crypto"
)

// Outcome is the result of a successful Chain.Add.
type Outcome int

// Outcomes of Add.
const (
	// Accepted: a new valid AUM was stored.
	Accepted Outcome = iota + 1
	// Merged: an AUM with this aum_hash was already stored; the signature
	// sets were merged and normalised (§3.5 check 5).
	Merged
)

// String returns "ok" or "merged", as in the vectors.
func (o Outcome) String() string {
	switch o {
	case Accepted:
		return "ok"
	case Merged:
		return "merged"
	}
	return "invalid"
}

type entry struct {
	aum    *AUM // Signatures normalised
	hash   Hash
	before *State // state the AUM is checked against
	after  *State
	kids   []Hash
}

// Chain is the set of valid AUMs of one network, organised as a tree rooted
// at Genesis. It is not safe for concurrent use.
type Chain struct {
	entries map[Hash]*entry
	genesis *entry
	pin     *TrustedCheckpoint
}

// New returns an empty chain (no Genesis yet).
func New() *Chain { return &Chain{entries: map[Hash]*entry{}} }

// Add validates one signed AUM (canonical CBOR) against the chain and
// stores it if it is valid (§3.5). Invalid AUMs are not stored; the error
// gives the first failing check (Code(err) is its vector code). Parents
// must be added before their children: an unknown Prev is ErrBadPrev.
func (c *Chain) Add(raw []byte) (Outcome, error) {
	a, err := Decode(raw)
	if err != nil {
		return 0, err
	}
	h, err := a.Hash()
	if err != nil {
		return 0, err
	}
	if e, ok := c.entries[h]; ok {
		e.aum.Signatures = normalise(e.before, h, append(e.aum.Signatures, a.Signatures...))
		return Merged, nil
	}
	var before *State
	var parent *entry
	if a.Kind == KindGenesis {
		if c.genesis != nil {
			return 0, ErrBadPrev
		}
		before = genesisState(a)
	} else {
		p, ok := c.entries[Hash(a.Prev)]
		if !ok {
			return 0, ErrBadPrev
		}
		parent, before = p, p.after
	}
	norm := normalise(before, h, a.Signatures)
	if before.ChainWeight(signers(norm)) < uint64(before.params.ChainThreshold) {
		if hasBadSignature(before, h, a.Signatures) {
			return 0, ErrBadSignature
		}
		return 0, ErrInsufficientWeight
	}
	after, err := apply(before, a)
	if err != nil {
		return 0, err
	}
	if !after.manageable() {
		return 0, ErrUnmanageable
	}
	a.Signatures = norm
	e := &entry{aum: a, hash: h, before: before, after: after}
	c.entries[h] = e
	if parent == nil {
		c.genesis = e
	} else {
		parent.kids = append(parent.kids, h)
	}
	return Accepted, nil
}

// apply runs the semantic checks of §3.5 check 8 and returns the new state.
func apply(s *State, a *AUM) (*State, error) {
	n := s.clone()
	switch a.Kind {
	case KindAddKey:
		kid := a.Key.ID()
		if _, ok := s.keys[kid]; ok {
			return nil, ErrDuplicateKey
		}
		if _, ok := s.revoked[kid]; ok {
			return nil, ErrKeyRevoked
		}
		n.keys[kid] = *a.Key
	case KindRemoveKey:
		kid, mode := KeyID(a.KeyID), a.Revoke.Mode
		prev, revoked := s.revoked[kid]
		switch _, active := s.keys[kid]; {
		case active:
			delete(n.keys, kid)
			n.revoked[kid] = mode
		case revoked && prev == RevokeForward && mode == RevokeFull:
			n.revoked[kid] = RevokeFull
		case revoked:
			return nil, ErrAlreadyRevoked
		default:
			return nil, ErrUnknownKey
		}
	case KindUpdateKey:
		kid := KeyID(a.KeyID)
		k, ok := s.keys[kid]
		if !ok {
			return nil, ErrUnknownKey
		}
		k.Weight, k.Scopes = a.Update.Weight, a.Update.Scopes
		n.keys[kid] = k
	case KindUpdateParams:
		n.params = *a.Params
	case KindCheckpoint:
		want, err := s.Encode()
		if err != nil {
			return nil, err
		}
		got, err := a.Checkpoint.MarshalCBOR()
		if err != nil || !bytes.Equal(got, want) {
			return nil, ErrBadCheckpoint
		}
	case KindAnchorLog:
		n.anchor = a.LogAnchor
	}
	return n, nil
}

func signers(sigs []Signature) []KeyID {
	out := make([]KeyID, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, KeyID(s.KeyID))
	}
	return out
}

// verifyPair checks one pair against an active key of s.
func verifyPair(s *State, h Hash, p Signature) (active, valid bool) {
	if len(p.KeyID) != len(KeyID{}) {
		return false, false
	}
	k, ok := s.keys[KeyID(p.KeyID)]
	if !ok {
		return false, false
	}
	pk, err := crypto.PublicKeyFromBytes(k.Public)
	if err != nil || len(p.Sig) != crypto.SignatureSize {
		return true, false
	}
	return true, crypto.Verify(pk, SigMsg(h), crypto.Signature(p.Sig))
}

// normalise keeps the pairs whose key is active in s and whose signature
// verifies, at most one per key_id (the smallest signature bytes), sorted by
// key_id (ADR-0017, §3.5 check 7). The result is nil if nothing is left.
func normalise(s *State, h Hash, sigs []Signature) []Signature {
	best := map[KeyID][]byte{}
	for _, p := range sigs {
		if _, ok := verifyPair(s, h, p); !ok {
			continue
		}
		kid := KeyID(p.KeyID)
		if cur, ok := best[kid]; !ok || bytes.Compare(p.Sig, cur) < 0 {
			best[kid] = p.Sig
		}
	}
	var out []Signature
	for _, kid := range sortedIDs(best) {
		out = append(out, Signature{KeyID: kid[:], Sig: bytes.Clone(best[kid])})
	}
	return out
}

func hasBadSignature(s *State, h Hash, sigs []Signature) bool {
	for _, p := range sigs {
		if active, valid := verifyPair(s, h, p); active && !valid {
			return true
		}
	}
	return false
}

// weight is the chain weight of e's signatures in its parent's state.
func (e *entry) weight() uint64 { return e.before.ChainWeight(signers(e.aum.Signatures)) }

// better reports whether child x wins over y at a fork (§3.6): larger chain
// weight, then RemoveKey, then smaller aum_hash.
func better(x, y *entry) bool {
	if wx, wy := x.weight(), y.weight(); wx != wy {
		return wx > wy
	}
	if rx, ry := x.aum.Kind == KindRemoveKey, y.aum.Kind == KindRemoveKey; rx != ry {
		return rx
	}
	return bytes.Compare(x.hash[:], y.hash[:]) < 0
}

func (c *Chain) headEntry() *entry {
	cur := c.genesis
	if c.pin != nil {
		cur = c.entries[c.pin.Head]
	}
	for cur != nil && len(cur.kids) > 0 {
		var best *entry
		for _, k := range cur.kids {
			if e := c.entries[k]; best == nil || better(e, best) {
				best = e
			}
		}
		cur = best
	}
	return cur
}

// Head follows the winning child at every fork starting at the trusted pin,
// or Genesis in the unpinned draft. ok is false before Genesis.
func (c *Chain) Head() (h Hash, ok bool) {
	e := c.headEntry()
	if e == nil {
		return Hash{}, false
	}
	return e.hash, true
}

// NetworkID returns aum_hash of Genesis. ok is false before Genesis.
func (c *Chain) NetworkID() (h Hash, ok bool) {
	if c.genesis == nil {
		return Hash{}, false
	}
	return c.genesis.hash, true
}

// State returns the chain state after AUM h.
func (c *Chain) State(h Hash) (*State, bool) {
	e, ok := c.entries[h]
	if !ok {
		return nil, false
	}
	return e.after, true
}

// Encoded returns the stored AUM h as signed canonical CBOR, with its
// merged and normalised signature set.
func (c *Chain) Encoded(h Hash) ([]byte, bool) {
	e, ok := c.entries[h]
	if !ok {
		return nil, false
	}
	b, err := e.aum.Encode()
	if err != nil { // a stored AUM was decoded from canonical CBOR
		panic("chain: re-encoding a stored AUM: " + err.Error())
	}
	return b, true
}

// Signatures returns a copy of the normalised signature set of AUM h.
func (c *Chain) Signatures(h Hash) ([]Signature, bool) {
	e, ok := c.entries[h]
	if !ok {
		return nil, false
	}
	out := make([]Signature, len(e.aum.Signatures))
	for i, s := range e.aum.Signatures {
		out[i] = Signature{KeyID: bytes.Clone(s.KeyID), Sig: bytes.Clone(s.Sig)}
	}
	return out, true
}

// SignerStatus is the answer of Chain.SignerStatus.
type SignerStatus string

// Signer statuses (§3.7).
const (
	StatusValid            SignerStatus = "valid"
	StatusRevokedFull      SignerStatus = "revoked_full"
	StatusRevokedForward   SignerStatus = "revoked_forward"
	StatusNotAuthorized    SignerStatus = "not_authorized"
	StatusUnknownTrustHead SignerStatus = "unknown_trust_head"
)

// SignerStatus implements signer_status(head, trust_head, key_id) for the
// operation log (§3.7): revoked_full if kid is revoked in full mode at the
// head; else valid if kid is active in the state at trustHead; else
// not_authorized. With a trusted pin, an otherwise valid author since
// removed forward returns revoked_forward so the caller must check exact
// op coverage. trustHead must lie on the path from Genesis to the head,
// otherwise the answer is unknown_trust_head.
func (c *Chain) SignerStatus(trustHead Hash, kid KeyID) SignerStatus {
	head := c.headEntry()
	onPath := false
	for e := head; e != nil; e = c.parent(e) {
		if e.hash == trustHead {
			onPath = true
			break
		}
	}
	if !onPath {
		return StatusUnknownTrustHead
	}
	mode := head.after.revoked[kid]
	if mode == RevokeFull {
		return StatusRevokedFull
	}
	if _, ok := c.entries[trustHead].after.keys[kid]; ok {
		if c.pin != nil && mode == RevokeForward {
			return StatusRevokedForward
		}
		return StatusValid
	}
	return StatusNotAuthorized
}

func (c *Chain) parent(e *entry) *entry {
	if e.aum.Kind == KindGenesis {
		return nil
	}
	return c.entries[Hash(e.aum.Prev)]
}
