package chain

import (
	"bytes"
	"testing"

	"meshvpn.local/core/crypto"
	"pgregory.net/rapid"
)

type testKey struct {
	priv crypto.PrivateKey
	def  KeyDef
}

func newTestKey(t testing.TB, i byte, role uint8, weight uint16, scopes ...string) testKey {
	seed := bytes.Repeat([]byte{i}, crypto.SeedSize)
	k, err := crypto.NewKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	if scopes == nil {
		scopes = []string{}
	}
	return testKey{priv: k, def: KeyDef{Type: KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}}
}

func (k testKey) id() KeyID { return k.def.ID() }

func signedAUM(t testing.TB, a *AUM, signers ...testKey) []byte {
	for _, s := range signers {
		if err := a.Sign(s.priv); err != nil {
			t.Fatal(err)
		}
	}
	b, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func withSigners(t testing.TB, raw []byte, signers ...testKey) []byte {
	a, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	a.Signatures = nil
	return signedAUM(t, a, signers...)
}

// snapshot is everything order independence must preserve.
type snapshot struct {
	head    Hash
	state   string
	stored  map[Hash]string // aum_hash -> signed bytes with merged signatures
	hasHead bool
}

func snap(t testing.TB, c *Chain) snapshot {
	s := snapshot{stored: map[Hash]string{}}
	s.head, s.hasHead = c.Head()
	if s.hasHead {
		st, _ := c.State(s.head)
		b, err := st.Encode()
		if err != nil {
			t.Fatal(err)
		}
		s.state = string(b)
	}
	for h := range c.entries {
		b, _ := c.Encoded(h)
		s.stored[h] = string(b)
	}
	return s
}

// deliverAll delivers the AUMs in the given order, round after round, until
// a round changes nothing (an AUM rejected for a missing parent, or for a
// signature set too light on its own, gets another chance, as with
// repeated sync).
func deliverAll(t testing.TB, raws [][]byte) *Chain {
	c := New()
	prev := snap(t, c)
	for range len(raws) + 1 {
		for _, r := range raws {
			_, _ = c.Add(r)
		}
		cur := snap(t, c)
		if cur.equal(prev) {
			break
		}
		prev = cur
	}
	return c
}

func (s snapshot) equal(o snapshot) bool {
	if s.head != o.head || s.hasHead != o.hasHead || s.state != o.state || len(s.stored) != len(o.stored) {
		return false
	}
	for h, b := range s.stored {
		if o.stored[h] != b {
			return false
		}
	}
	return true
}

// The resulting head, its state and every stored AUM (with merged
// signatures) do not depend on the order in which AUMs arrive.
func TestPropArrivalOrder(t *testing.T) {
	root := newTestKey(t, 1, RoleRoot, 100, ScopeChain)
	rec1 := newTestKey(t, 2, RoleRecovery, 50, ScopeChain)
	rec2 := newTestKey(t, 3, RoleRecovery, 50, ScopeChain)
	pool := []testKey{
		newTestKey(t, 4, RoleAdmin, 10, "nodes:write"),
		newTestKey(t, 5, RoleAdmin, 10, "users:write"),
		newTestKey(t, 6, RoleRecovery, 50, ScopeChain),
		newTestKey(t, 7, RoleService, 1, "billing:write"),
	}
	chainKeys := []testKey{root, rec1, rec2, pool[2]}
	params := &Params{NetworkName: "prop", ChainThreshold: 100}

	rapid.Check(t, func(rt *rapid.T) {
		var raws [][]byte
		g := signedAUM(t, &AUM{Version: 1, Kind: KindGenesis, Key: &root.def, Params: params, Created: 1}, root)
		gh := mustHash(t, g)
		a1 := signedAUM(t, &AUM{Version: 1, Kind: KindAddKey, Prev: gh[:], Key: &rec1.def, Created: 2}, root)
		h1 := mustHash(t, a1)
		a2 := signedAUM(t, &AUM{Version: 1, Kind: KindAddKey, Prev: h1[:], Key: &rec2.def, Created: 3}, root)
		raws = append(raws, g, a1, a2)
		parents := []Hash{mustHash(t, a2)}

		n := rapid.IntRange(1, 10).Draw(rt, "n")
		for i := range n {
			p := rapid.SampledFrom(parents).Draw(rt, "parent")
			a := &AUM{Version: 1, Prev: p[:], Created: uint64(10 + i)} //nolint:gosec // G115: small
			switch rapid.IntRange(0, 3).Draw(rt, "kind") {
			case 0:
				k := rapid.SampledFrom(pool).Draw(rt, "add")
				a.Kind, a.Key = KindAddKey, &k.def
			case 1:
				k := rapid.SampledFrom(append(chainKeys, pool...)).Draw(rt, "remove")
				kid := k.id()
				a.Kind, a.KeyID = KindRemoveKey, kid[:]
				a.Revoke = &RevokeSpec{Mode: rapid.SampledFrom([]RevokeMode{RevokeForward, RevokeFull}).Draw(rt, "mode")}
			case 2:
				k := rapid.SampledFrom(chainKeys).Draw(rt, "update")
				kid := k.id()
				a.Kind, a.KeyID = KindUpdateKey, kid[:]
				a.Update = &KeyUpdate{Weight: rapid.SampledFrom([]uint16{0, 50, 100}).Draw(rt, "weight"), Scopes: []string{ScopeChain}}
			default:
				a.Kind = KindNoOp
			}
			signers := rapid.SliceOfNDistinct(rapid.SampledFrom(chainKeys), 0, 3, func(k testKey) KeyID { return k.id() }).Draw(rt, "signers")
			raw := signedAUM(t, a, signers...)
			raws = append(raws, raw)
			parents = append(parents, mustHash(t, raw))
			if rapid.Bool().Draw(rt, "redeliver") {
				more := rapid.SliceOfNDistinct(rapid.SampledFrom(chainKeys), 1, 2, func(k testKey) KeyID { return k.id() }).Draw(rt, "more")
				raws = append(raws, withSigners(t, raw, more...))
			}
		}

		want := snap(t, deliverAll(t, raws))
		perm := rapid.Permutation(raws).Draw(rt, "order")
		got := snap(t, deliverAll(t, perm))
		if !got.equal(want) {
			rt.Fatalf("arrival order changed the result: head %v (stored %d), want %v (stored %d)",
				got.head, len(got.stored), want.head, len(want.stored))
		}
	})
}

func mustHash(t testing.TB, raw []byte) Hash {
	a, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	h, err := a.Hash()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestPropChainInvariants exercises all AUM kinds (including UpdateParams,
// Checkpoint and AnchorLog) and verifies manageability, revocation
// monotonicity, canonical state round-trip, signature normalisation and merge
// commutativity/idempotency, fork-choice optimality, SignerStatus, and
// non-mutation on failed Add.
func TestPropChainInvariants(t *testing.T) {
	root := newTestKey(t, 1, RoleRoot, 100, ScopeChain)
	rec1 := newTestKey(t, 2, RoleRecovery, 50, ScopeChain)
	rec2 := newTestKey(t, 3, RoleRecovery, 50, ScopeChain)
	pool := []testKey{
		newTestKey(t, 4, RoleAdmin, 10, "nodes:write"),
		newTestKey(t, 5, RoleAdmin, 10, "users:write"),
		newTestKey(t, 6, RoleRecovery, 50, ScopeChain),
		newTestKey(t, 7, RoleService, 1, "billing:write"),
	}
	chainKeys := []testKey{root, rec1, rec2, pool[2]}
	allKeys := append([]testKey{root, rec1, rec2}, pool...)
	initParams := &Params{NetworkName: "inv", ChainThreshold: 100}

	rapid.Check(t, func(rt *rapid.T) {
		var raws [][]byte
		c := New()
		// Empty chain invariants.
		if _, ok := c.Head(); ok {
			rt.Fatal("empty chain has head")
		}
		if _, ok := c.NetworkID(); ok {
			rt.Fatal("empty chain has network id")
		}
		if got := c.SignerStatus(Hash{}, root.id()); got != StatusUnknownTrustHead {
			rt.Fatalf("empty chain SignerStatus = %q, want %q", got, StatusUnknownTrustHead)
		}

		g := signedAUM(t, &AUM{Version: 1, Kind: KindGenesis, Key: &root.def, Params: initParams, Created: 1}, root)
		if out, err := c.Add(g); err != nil || out != Accepted {
			rt.Fatalf("genesis: %v %v", out, err)
		}
		gh := mustHash(t, g)
		a1 := signedAUM(t, &AUM{Version: 1, Kind: KindAddKey, Prev: gh[:], Key: &rec1.def, Created: 2}, root)
		if out, err := c.Add(a1); err != nil || out != Accepted {
			rt.Fatalf("add rec1: %v %v", out, err)
		}
		h1 := mustHash(t, a1)
		a2 := signedAUM(t, &AUM{Version: 1, Kind: KindAddKey, Prev: h1[:], Key: &rec2.def, Created: 3}, root)
		if out, err := c.Add(a2); err != nil || out != Accepted {
			rt.Fatalf("add rec2: %v %v", out, err)
		}
		raws = append(raws, g, a1, a2)
		parents := []Hash{gh, h1, mustHash(t, a2)}

		n := rapid.IntRange(1, 14).Draw(rt, "n")
		for i := range n {
			p := rapid.SampledFrom(parents).Draw(rt, "parent")
			pst, _ := c.State(p)
			a := &AUM{Version: 1, Prev: p[:], Created: uint64(10 + i)} //nolint:gosec // G115: small
			switch rapid.IntRange(0, 6).Draw(rt, "kind") {
			case 0:
				k := rapid.SampledFrom(pool).Draw(rt, "add")
				a.Kind, a.Key = KindAddKey, &k.def
			case 1:
				k := rapid.SampledFrom(allKeys).Draw(rt, "remove")
				kid := k.id()
				a.Kind, a.KeyID = KindRemoveKey, kid[:]
				a.Revoke = &RevokeSpec{Mode: rapid.SampledFrom([]RevokeMode{RevokeForward, RevokeFull}).Draw(rt, "mode")}
			case 2:
				k := rapid.SampledFrom(chainKeys).Draw(rt, "update")
				kid := k.id()
				a.Kind, a.KeyID = KindUpdateKey, kid[:]
				a.Update = &KeyUpdate{Weight: rapid.SampledFrom([]uint16{0, 50, 100}).Draw(rt, "weight"), Scopes: []string{ScopeChain}}
			case 3:
				a.Kind = KindUpdateParams
				a.Params = &Params{NetworkName: "inv", ChainThreshold: rapid.SampledFrom([]uint16{50, 100, 150}).Draw(rt, "thr")}
			case 4:
				a.Kind = KindCheckpoint
				cs := pst.ChainState()
				if rapid.IntRange(0, 3).Draw(rt, "corrupt_cp") == 0 {
					cs.Params.ChainThreshold++
				}
				a.Checkpoint = &cs
			case 5:
				a.Kind = KindAnchorLog
				cpOp := bytes.Repeat([]byte{byte(i + 1)}, 32)
				digest := bytes.Repeat([]byte{byte(i + 101)}, 32)
				a.LogAnchor = &LogAnchor{CheckpointOp: cpOp, StateDigest: digest}
			default:
				a.Kind = KindNoOp
			}
			signers := rapid.SliceOfNDistinct(rapid.SampledFrom(allKeys), 0, 4, func(k testKey) KeyID { return k.id() }).Draw(rt, "signers")
			raw := signedAUM(t, a, signers...)
			if rapid.IntRange(0, 5).Draw(rt, "bad_sig") == 0 {
				bad, err := Decode(raw)
				if err != nil {
					rt.Fatal(err)
				}
				if len(bad.Signatures) > 0 {
					bad.Signatures[0].Sig[0] ^= 0x01
					raw, err = bad.Encode()
					if err != nil {
						rt.Fatal(err)
					}
				}
			}

			before := snap(t, c)
			out, err := c.Add(raw)
			if err != nil {
				if Code(err) == "" {
					rt.Fatalf("Add error without code: %v", err)
				}
				if !snap(t, c).equal(before) {
					rt.Fatalf("failed Add (%v) mutated chain state", err)
				}
			} else if out == Accepted {
				h := mustHash(t, raw)
				parents = append(parents, h)
				raws = append(raws, raw)
			}

			// Re-deliver with another signer set to check merge idempotency/commutativity.
			if rapid.Bool().Draw(rt, "redeliver") {
				more := rapid.SliceOfNDistinct(rapid.SampledFrom(chainKeys), 0, 3, func(k testKey) KeyID { return k.id() }).Draw(rt, "more")
				raw2 := withSigners(t, raw, more...)
				if err == nil {
					h := mustHash(t, raw)
					stBefore, _ := c.State(h)
					stBytesBefore, _ := stBefore.Encode()
					o2, e2 := c.Add(raw2)
					if e2 != nil || o2 != Merged {
						rt.Fatalf("re-delivery of stored AUM returned (%v, %v), want (merged, nil)", o2, e2)
					}
					stAfter, _ := c.State(h)
					stBytesAfter, _ := stAfter.Encode()
					if !bytes.Equal(stBytesBefore, stBytesAfter) {
						rt.Fatal("re-delivery changed state")
					}
					// Idempotency: adding raw2 again changes nothing.
					sOnce := snap(t, c)
					if o3, e3 := c.Add(raw2); e3 != nil || o3 != Merged {
						rt.Fatalf("second re-delivery returned (%v, %v)", o3, e3)
					}
					if !snap(t, c).equal(sOnce) {
						rt.Fatal("signature merge is not idempotent")
					}
					// Commutativity on a fresh replay: raw2 merged with raw equals raw merged with raw2.
					raws = append(raws, raw2)
				}
			}
		}

		// Verify arrival-order independence over the accepted AUMs (including redeliveries).
		want := snap(t, deliverAll(t, raws))
		perm := rapid.Permutation(raws).Draw(rt, "order")
		got := snap(t, deliverAll(t, perm))
		if !got.equal(want) {
			rt.Fatalf("arrival order changed result: head %v vs %v", got.head, want.head)
		}

		// Verify per-entry structural invariants.
		for h, e := range c.entries {
			if !e.after.manageable() {
				rt.Fatalf("entry %x has unmanageable state", h)
			}
			// Canonical state round-trip and strict sorting.
			cs := e.after.ChainState()
			for i := 1; i < len(cs.Keys); i++ {
				a, b := cs.Keys[i-1].ID(), cs.Keys[i].ID()
				if bytes.Compare(a[:], b[:]) >= 0 {
					rt.Fatalf("ChainState.Keys not strictly sorted at %d", i)
				}
			}
			for i := 1; i < len(cs.Revoked); i++ {
				if bytes.Compare(cs.Revoked[i-1].KeyID, cs.Revoked[i].KeyID) >= 0 {
					rt.Fatalf("ChainState.Revoked not strictly sorted at %d", i)
				}
			}
			enc, err := e.after.Encode()
			if err != nil {
				rt.Fatal(err)
			}
			var decodedCS ChainState
			if err := decodedCS.UnmarshalCBOR(enc); err != nil {
				rt.Fatalf("ChainState.UnmarshalCBOR failed: %v", err)
			}
			reenc, err := decodedCS.MarshalCBOR()
			if err != nil || !bytes.Equal(reenc, enc) {
				rt.Fatalf("ChainState round-trip mismatch: %v", err)
			}
			// Normalised signatures: strictly ascending, at most one per key, all valid.
			sigs, ok := c.Signatures(h)
			if !ok {
				rt.Fatalf("missing signatures for %x", h)
			}
			for i := 1; i < len(sigs); i++ {
				if bytes.Compare(sigs[i-1].KeyID, sigs[i].KeyID) >= 0 {
					rt.Fatalf("signatures not strictly sorted for %x", h)
				}
			}
			for _, s := range sigs {
				if active, valid := verifyPair(e.before, h, s); !active || !valid {
					rt.Fatalf("stored signature for %x is not valid (active=%v valid=%v)", h, active, valid)
				}
			}
			// Mutating returned Signatures slice does not mutate stored state.
			if len(sigs) > 0 {
				saved := bytes.Clone(sigs[0].Sig)
				sigs[0].Sig[0] ^= 0xff
				sigs2, _ := c.Signatures(h)
				if !bytes.Equal(sigs2[0].Sig, saved) {
					rt.Fatal("mutating returned Signatures corrupted chain")
				}
			}
			// Revocation monotonicity relative to parent.
			if e.aum.Kind != KindGenesis {
				for kid, mode := range e.before.revoked {
					if _, active := e.after.keys[kid]; active {
						rt.Fatalf("revoked key %x became active again at %x", kid, h)
					}
					afterMode, stillRevoked := e.after.revoked[kid]
					if !stillRevoked {
						rt.Fatalf("revoked key %x left revoked set at %x", kid, h)
					}
					if mode == RevokeFull && afterMode != RevokeFull {
						rt.Fatalf("full-revoked key %x downgraded to %d at %x", kid, afterMode, h)
					}
				}
			}
		}

		// Fork-choice optimality along Genesis -> Head path.
		head, ok := c.Head()
		if !ok {
			rt.Fatal("chain with genesis has no head")
		}
		headEntry := c.entries[head]
		if len(headEntry.kids) != 0 {
			rt.Fatalf("head %x is not a leaf (%d children)", head, len(headEntry.kids))
		}
		onPath := map[Hash]bool{}
		for cur := headEntry; cur != nil; cur = c.parent(cur) {
			onPath[cur.hash] = true
			if p := c.parent(cur); p != nil {
				for _, sibHash := range p.kids {
					if sibHash == cur.hash {
						continue
					}
					sib := c.entries[sibHash]
					if better(sib, cur) {
						rt.Fatalf("sibling %x beats chosen child %x on path to head", sibHash, cur.hash)
					}
				}
			}
		}

		// SignerStatus invariants for every entry and every key.
		for th := range c.entries {
			for _, k := range allKeys {
				kid := k.id()
				gotStatus := c.SignerStatus(th, kid)
				if !onPath[th] {
					if gotStatus != StatusUnknownTrustHead {
						rt.Fatalf("off-path trust_head %x gave %q, want %q", th, gotStatus, StatusUnknownTrustHead)
					}
					continue
				}
				if m, rev := headEntry.after.revoked[kid]; rev && m == RevokeFull {
					if gotStatus != StatusRevokedFull {
						rt.Fatalf("full-revoked key gave %q, want %q", gotStatus, StatusRevokedFull)
					}
				} else if _, active := c.entries[th].after.keys[kid]; active {
					if gotStatus != StatusValid {
						rt.Fatalf("active key at trust_head gave %q, want %q", gotStatus, StatusValid)
					}
				} else if gotStatus != StatusNotAuthorized {
					rt.Fatalf("unauthorized key gave %q, want %q", gotStatus, StatusNotAuthorized)
				}
			}
		}
		// Unknown hash never lies on path.
		if got := c.SignerStatus(Hash{0xff}, root.id()); got != StatusUnknownTrustHead {
			rt.Fatalf("unknown trust_head gave %q", got)
		}
	})
}

// TestPropKeyIDAndSigMsg checks determinism and domain separation of KeyIDOf
// and SigMsg.
func TestPropKeyIDAndSigMsg(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		t1 := rapid.Uint8Range(1, 3).Draw(rt, "t1")
		t2 := rapid.Uint8Range(1, 3).Draw(rt, "t2")
		p1 := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "p1")
		p2 := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "p2")
		id1 := KeyIDOf(t1, p1)
		if id1 != KeyIDOf(t1, p1) {
			rt.Fatal("KeyIDOf is not deterministic")
		}
		if (t1 != t2 || !bytes.Equal(p1, p2)) && id1 == KeyIDOf(t2, p2) {
			rt.Fatal("KeyIDOf collided for distinct inputs")
		}
		h1 := Hash(rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "h1"))
		h2 := Hash(rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "h2"))
		m1 := SigMsg(h1)
		if !bytes.Equal(m1, SigMsg(h1)) {
			rt.Fatal("SigMsg is not deterministic")
		}
		if h1 != h2 && bytes.Equal(m1, SigMsg(h2)) {
			rt.Fatal("SigMsg collided for distinct hashes")
		}
	})
}
