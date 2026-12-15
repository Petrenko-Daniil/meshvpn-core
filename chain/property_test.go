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
