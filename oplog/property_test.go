package oplog

import (
	"bytes"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"pgregory.net/rapid"
)

type propFixture struct {
	chain *chain.Chain
	head  chain.Hash
	owner crypto.PrivateKey
	other crypto.PrivateKey // active key without scopes
}

func testKey(t testing.TB, i byte) crypto.PrivateKey {
	k, err := crypto.NewKeyFromSeed(bytes.Repeat([]byte{i}, crypto.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyDef(k crypto.PrivateKey, role uint8, weight uint16, scopes ...string) *chain.KeyDef {
	pub := k.Public()
	if scopes == nil {
		scopes = []string{}
	}
	return &chain.KeyDef{Type: chain.KeyTypeEd25519, Public: pub[:], Role: role, Weight: weight, Scopes: scopes}
}

func newPropFixture(t testing.TB) *propFixture {
	root, owner, other := testKey(t, 1), testKey(t, 2), testKey(t, 3)
	c := chain.New()
	add := func(a *chain.AUM) chain.Hash {
		if err := a.Sign(root); err != nil {
			t.Fatal(err)
		}
		raw, _ := a.Encode()
		if out, err := c.Add(raw); err != nil || out != chain.Accepted {
			t.Fatalf("chain: %v %v", out, err)
		}
		h, _ := a.Hash()
		return h
	}
	g := add(&chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: keyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params: &chain.Params{NetworkName: "prop", ChainThreshold: 100}, Created: 1})
	h1 := add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: g[:], Created: 2,
		Key: keyDef(owner, chain.RoleAdmin, 10, "network:write", "nodes:revoke", "nodes:write", "users:write")})
	h2 := add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Prev: h1[:], Created: 3, Key: keyDef(other, chain.RoleAdmin, 10)})
	return &propFixture{chain: c, head: h2, owner: owner, other: other}
}

func rawValue(t *rapid.T, v any) cbor.RawMessage {
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// drawOp draws a signed op over a small entity space with colliding times,
// so that ties, tombstones, revokes and invalid ops all occur.
func (f *propFixture) drawOp(t *rapid.T, i int) []byte {
	netID, _ := f.chain.NetworkID()
	etype := rapid.SampledFrom([]uint8{EntityNode, EntityUser, EntityDevice, EntityTransportProfile}).Draw(t, "type")
	id := []byte{rapid.SampledFrom([]byte("abc")).Draw(t, "id")}
	action := rapid.SampledFrom([]uint8{ActionPut, ActionPut, ActionPut, ActionTombstone, ActionRevoke}).Draw(t, "action")
	op := &Op{Version: 1, Network: netID[:], Seq: 1, TrustHead: f.head[:],
		Time:   hlc.New(int64(rapid.IntRange(1, 4).Draw(t, "time")), 0).Uint64(),
		Author: SignerID{Incarnation: rapid.Uint64Range(0, 1).Draw(t, "inc")},
		Body:   OpBody{Entity: EntityRef{Type: etype, ID: id}, Action: action}}
	if action == ActionPut {
		op.Body.Fields = map[uint64]cbor.RawMessage{}
		for _, fid := range rapid.SliceOfNDistinct(rapid.Uint64Range(1, 4), 1, 3, rapid.ID[uint64]).Draw(t, "fields") {
			op.Body.Fields[fid] = rawValue(t, []any{i, rapid.IntRange(0, 3).Draw(t, "v")})
		}
	}
	signer := f.owner
	if rapid.IntRange(0, 9).Draw(t, "other") == 0 {
		signer = f.other // no_scope
	}
	pub := signer.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	op.Author.Key = kid[:]
	if err := op.Sign(signer); err != nil {
		t.Fatal(err)
	}
	if rapid.IntRange(0, 9).Draw(t, "corrupt") == 0 {
		op.Signatures[0].Sig[3] ^= 1 // bad_signature copy
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *propFixture) digest(t *rapid.T, raws [][]byte) Hash {
	s := NewSet()
	for _, r := range raws {
		if _, err := s.Add(r); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	return f.setDigest(t, s)
}

func (f *propFixture) setDigest(t *rapid.T, s *Set) Hash {
	d, err := NewEvaluator(f.chain, s, hlc.New(1000, 0)).State().Digest()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestPropertyAnyOrderOneDigest: permutations and duplicates of one op set
// give one digest; merging is idempotent and commutative.
func TestPropertyAnyOrderOneDigest(t *testing.T) {
	f := newPropFixture(t)
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(0, 25).Draw(t, "n")
		raws := make([][]byte, n)
		for i := range raws {
			raws[i] = f.drawOp(t, i)
		}
		want := f.digest(t, raws)

		// Any order with duplicates.
		perm := rapid.Permutation(raws).Draw(t, "perm")
		if n > 0 {
			dups := rapid.SliceOfN(rapid.IntRange(0, n-1), 0, n).Draw(t, "dups")
			for _, j := range dups {
				perm = append(perm, raws[j])
			}
		}
		if got := f.digest(t, perm); got != want {
			t.Fatalf("permutation changed the digest")
		}

		// Split into two replicas, merge both ways.
		cut := rapid.IntRange(0, n).Draw(t, "cut")
		a, b := NewSet(), NewSet()
		for i, r := range perm {
			dst := a
			if i%2 == 0 && i < 2*cut || i >= len(raws) {
				dst = b
			}
			_, _ = dst.Add(r)
		}
		ab, ba := NewSet(), NewSet()
		ab.Merge(a)
		ab.Merge(b)
		ba.Merge(b)
		ba.Merge(a)
		if f.setDigest(t, ab) != want || f.setDigest(t, ba) != want {
			t.Fatalf("merge is not commutative or loses ops")
		}
		ab.Merge(ab)
		ab.Merge(a)
		if f.setDigest(t, ab) != want {
			t.Fatalf("merge is not idempotent")
		}
	})
}

// TestPropertyRevokeMonotonic: once a valid Revoke is in the set, adding any
// further ops never brings the entity back.
func TestPropertyRevokeMonotonic(t *testing.T) {
	f := newPropFixture(t)
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, 20).Draw(t, "n")
		s := NewSet()
		for i := 0; i < n; i++ {
			_, _ = s.Add(f.drawOp(t, i))
		}
		revoked := NewEvaluator(f.chain, s, hlc.New(1000, 0)).State().Revoked
		for i := n; i < n+10; i++ {
			_, _ = s.Add(f.drawOp(t, i))
			st := NewEvaluator(f.chain, s, hlc.New(1000, 0)).State()
			for k := range revoked {
				if !st.Revoked[k] {
					t.Fatalf("entity %v left the revoked set", k)
				}
				if _, ok := st.Entities[k]; ok {
					t.Fatalf("revoked entity %v came back", k)
				}
			}
		}
	})
}
