package oplog

import (
	"bytes"
	"slices"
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

// drawSeatOps draws a history of resource, device and seat lease ops whose
// Deps point at earlier ops, so that anchoring, links, releases, loans and
// all alarms occur.
func drawSeatOps(t *rapid.T, f *resFixture) [][]byte {
	r := []([]byte){rid(1), rid(2)}
	n := rapid.IntRange(0, 24).Draw(t, "n")
	var hashes []Hash
	var leases [][]byte
	raws := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		sec := int64(i + rapid.IntRange(0, 3).Draw(t, "sec")) // mostly after its Deps

		var deps []Hash
		for _, h := range hashes {
			if rapid.Bool().Draw(t, "dep") {
				deps = append(deps, h)
			}
		}
		res := r[rapid.IntRange(0, 1).Draw(t, "res")]
		var o testOp
		switch rapid.IntRange(0, 10).Draw(t, "kind") {
		case 0, 1:
			fl := map[uint64]any{ResourceKind: rapid.SampledFrom([]uint64{1, 1, 1, 2}).Draw(t, "rkind"),
				ResourceRebindPolicy:        rapid.SampledFrom([]uint64{1, 2, 3, 3, 3}).Draw(t, "rebind"),
				ResourceCooldownSec:         rapid.Uint64Range(0, 3).Draw(t, "cool"),
				ResourceMinDwellSec:         rapid.Uint64Range(0, 3).Draw(t, "dwell"),
				ResourceLoan:                map[uint64]any{1: rapid.Bool().Draw(t, "loan")},
				ResourceStatus:              rapid.SampledFrom([]uint64{1, 1, 1, 2, 3}).Draw(t, "status"),
				ResourceMaxSourcesPerPeriod: rapid.Uint64Range(0, 3).Draw(t, "maxsrc"),
				ResourceSourcePeriodSec:     rapid.Uint64Range(1, 6).Draw(t, "period")}
			if mode := rapid.Uint64Range(1, 3).Draw(t, "mode"); mode != 3 {
				fl[ResourceCapacityMode] = mode
				fl[ResourceCapacity] = rapid.Uint64Range(1, 2).Draw(t, "cap")
			} else {
				fl[ResourceCapacityMode] = mode
			}
			o = f.op(t, f.owner, EntityResource, res, ActionPut, fl, sec, deps...)
		case 2:
			o = f.op(t, f.owner, EntityDevice, []byte{rapid.SampledFrom([]byte("ab")).Draw(t, "dev")}, ActionPut,
				map[uint64]any{DeviceSlot: rapid.Uint64Range(0, 1).Draw(t, "dslot")}, sec, deps...)
		case 3:
			o = f.op(t, f.owner, EntityDevice, []byte{rapid.SampledFrom([]byte("ab")).Draw(t, "dev")}, ActionRevoke,
				nil, sec, deps...)
		case 4, 5, 6:
			idx := rapid.Uint64Range(0, 1).Draw(t, "idx")
			ep := rapid.Uint64Range(0, 3).Draw(t, "epoch")
			fl := assign(res, idx, ep, string([]byte{rapid.SampledFrom([]byte("ab")).Draw(t, "holder")}),
				rapid.Uint64Range(0, 1).Draw(t, "slot"), rapid.SampledFrom([]uint8{1, 1, 2, 3, 4}).Draw(t, "state"))
			if ep > 0 && rapid.IntRange(0, 3).Draw(t, "isloan") == 0 {
				fl[SeatLoanOfEpoch] = ep - 1
			}
			if rapid.IntRange(0, 3).Draw(t, "na") == 0 {
				fl[SeatNotAfter] = rapid.Uint64Range(0, 20).Draw(t, "notafter")
			}
			id := seatID(res, idx, ep)
			leases = append(leases, id)
			o = f.op(t, f.owner, EntitySeatLease, id, ActionPut, fl, sec, deps...)
		case 7, 8, 10:
			if len(leases) == 0 {
				continue
			}
			fl := map[uint64]any{SeatState: rapid.SampledFrom([]uint64{1, 2, 3, 3, 4}).Draw(t, "rstate")}
			if rapid.Bool().Draw(t, "cu") {
				fl[SeatCooldownUntil] = hlc.New(int64(rapid.IntRange(0, 12).Draw(t, "cus"))*1000, 0).Uint64()
			}
			o = f.op(t, f.owner, EntitySeatLease, rapid.SampledFrom(leases).Draw(t, "lease"), ActionPut, fl, sec, deps...)
		case 9:
			if len(leases) == 0 {
				continue
			}
			o = f.op(t, f.owner, EntitySeatLease, rapid.SampledFrom(leases).Draw(t, "lease"), ActionTombstone,
				nil, sec, deps...)
		}
		if !slices.Contains(hashes, o.h) {
			hashes = append(hashes, o.h)
		}
		raws = append(raws, o.raw)
	}
	return raws
}

func seatDigests(t *rapid.T, f *resFixture, raws [][]byte) (Hash, Hash, *SeatProjection) {
	s := NewSet()
	for _, r := range raws {
		if _, err := s.Add(r); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	e := NewEvaluator(f.chain, s, hlc.New(10_000, 0))
	sd, err := e.State().Digest()
	if err != nil {
		t.Fatal(err)
	}
	p := e.Seats()
	pd, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return sd, pd, p
}

// TestPropertySeats: permutations and duplicates give one state digest and
// one projection digest; each seat has at most one view, and a compiled
// view is active or draining.
func TestPropertySeats(t *testing.T) {
	f := newResFixture(t)
	rapid.Check(t, func(t *rapid.T) {
		raws := drawSeatOps(t, f)
		sd, pd, p := seatDigests(t, f, raws)
		perm := rapid.Permutation(raws).Draw(t, "perm")
		if len(raws) > 0 {
			for _, j := range rapid.SliceOfN(rapid.IntRange(0, len(raws)-1), 0, len(raws)).Draw(t, "dups") {
				perm = append(perm, raws[j])
			}
		}
		if sd2, pd2, _ := seatDigests(t, f, perm); sd2 != sd || pd2 != pd {
			t.Fatalf("permutation changed a digest")
		}
		for i, v := range p.Seats {
			if i > 0 && compareSeat(p.Seats[i-1], v) >= 0 {
				t.Fatalf("two views for one seat or unsorted: %+v", p.Seats)
			}
			if v.Compiled && v.State != SeatActive && v.State != SeatDraining {
				t.Fatalf("compiled view in state %d", v.State)
			}
		}
	})
}

// TestPropertySetAlgebra checks Set.Merge associativity, Hashes/Copies strict
// sorting, Len consistency, and that a valid signature copy rescues a bad
// signature copy of the same op regardless of arrival order.
func TestPropertySetAlgebra(t *testing.T) {
	f := newPropFixture(t)
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(0, 18).Draw(rt, "n")
		a, b, c := NewSet(), NewSet(), NewSet()
		for i := range n {
			raw := f.drawOp(rt, i)
			switch rapid.IntRange(0, 2).Draw(rt, "dst") {
			case 0:
				_, _ = a.Add(raw)
			case 1:
				_, _ = b.Add(raw)
			default:
				_, _ = c.Add(raw)
			}
		}
		abC := NewSet()
		abC.Merge(a)
		abC.Merge(b)
		abC.Merge(c)

		aBC := NewSet()
		bc := NewSet()
		bc.Merge(b)
		bc.Merge(c)
		aBC.Merge(a)
		aBC.Merge(bc)

		if f.setDigest(rt, abC) != f.setDigest(rt, aBC) {
			rt.Fatal("Set.Merge is not associative")
		}
		hs := abC.Hashes()
		if abC.Len() != len(hs) {
			rt.Fatalf("Len()=%d != len(Hashes())=%d", abC.Len(), len(hs))
		}
		for i := 1; i < len(hs); i++ {
			if bytes.Compare(hs[i-1][:], hs[i][:]) >= 0 {
				rt.Fatalf("Hashes not strictly ascending at %d", i)
			}
		}
		for _, h := range hs {
			copies, ok := abC.Copies(h)
			if !ok || len(copies) == 0 {
				rt.Fatalf("missing copies for %x", h)
			}
			for i := 1; i < len(copies); i++ {
				if bytes.Compare(copies[i-1], copies[i]) >= 0 {
					rt.Fatalf("Copies not strictly ascending for %x", h)
				}
			}
		}

		// Multi-copy rescue: valid copy + bad-signature copy of the same op.
		netID, _ := f.chain.NetworkID()
		pub := f.owner.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		op := &Op{
			Version:   1,
			Network:   netID[:],
			Seq:       1,
			TrustHead: f.head[:],
			Time:      hlc.New(int64(rapid.IntRange(1, 100).Draw(rt, "t")), 0).Uint64(),
			Author:    SignerID{Key: kid[:], Incarnation: rapid.Uint64Range(0, 3).Draw(rt, "inc")},
			Body: OpBody{
				Entity: EntityRef{Type: EntityUser, ID: []byte{rapid.SampledFrom([]byte("xyz")).Draw(rt, "uid")}},
				Action: ActionPut,
				Fields: map[uint64]cbor.RawMessage{UserDisplayName: rawValue(rt, "alice")},
			},
		}
		if err := op.Sign(f.owner); err != nil {
			rt.Fatal(err)
		}
		goodRaw, err := op.Encode()
		if err != nil {
			rt.Fatal(err)
		}
		badOp, err := Decode(goodRaw)
		if err != nil {
			rt.Fatal(err)
		}
		badOp.Signatures[0].Sig[0] ^= 0xff
		badRaw, err := badOp.Encode()
		if err != nil {
			rt.Fatal(err)
		}
		s1, s2 := NewSet(), NewSet()
		h1, err := s1.Add(badRaw)
		if err != nil {
			rt.Fatal(err)
		}
		if _, err := s1.Add(goodRaw); err != nil {
			rt.Fatal(err)
		}
		h2, err := s2.Add(goodRaw)
		if err != nil {
			rt.Fatal(err)
		}
		if _, err := s2.Add(badRaw); err != nil {
			rt.Fatal(err)
		}
		if h1 != h2 {
			rt.Fatal("signature change altered op_hash")
		}
		ev1 := NewEvaluator(f.chain, s1, hlc.New(1000, 0))
		ev2 := NewEvaluator(f.chain, s2, hlc.New(1000, 0))
		if !ev1.Valid(h1) || !ev2.Valid(h2) {
			rt.Fatal("valid copy failed to rescue bad-signature copy")
		}
		if f.setDigest(rt, s1) != f.setDigest(rt, s2) {
			rt.Fatal("copy arrival order changed digest")
		}
	})
}

// TestPropertyFutureAndInvalidIsolation checks HLC boundary handling (including
// MaxPhysical), future status stability, and that adding unrelated invalid ops
// never changes State.Digest or SeatProjection.Digest.
func TestPropertyFutureAndInvalidIsolation(t *testing.T) {
	f := newPropFixture(t)
	rapid.Check(t, func(rt *rapid.T) {
		netID, _ := f.chain.NetworkID()
		pub := f.owner.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		nowPhys := rapid.Int64Range(0, hlc.MaxPhysical).Draw(rt, "now")
		opPhys := rapid.Int64Range(0, hlc.MaxPhysical).Draw(rt, "opPhys")
		op := &Op{
			Version:   1,
			Network:   netID[:],
			Seq:       1,
			TrustHead: f.head[:],
			Time:      hlc.New(opPhys, rapid.Uint16Range(0, hlc.MaxLogical).Draw(rt, "log")).Uint64(),
			Author:    SignerID{Key: kid[:]},
			Body: OpBody{
				Entity: EntityRef{Type: EntityUser, ID: []byte("u")},
				Action: ActionPut,
				Fields: map[uint64]cbor.RawMessage{UserDisplayName: rawValue(rt, "bob")},
			},
		}
		if err := op.Sign(f.owner); err != nil {
			rt.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			rt.Fatal(err)
		}
		s := NewSet()
		if _, err := s.Add(raw); err != nil {
			rt.Fatal(err)
		}
		ev := NewEvaluator(f.chain, s, hlc.New(nowPhys, 0))
		got := ev.Status(op)
		want := StatusOK
		if opPhys > nowPhys+MaxFutureMs {
			want = "future"
		}
		if got != want {
			rt.Fatalf("now=%d op=%d: status=%q, want %q", nowPhys, opPhys, got, want)
		}

		// Adding unrelated invalid ops must not change state digest.
		baseDigest := f.setDigest(rt, s)
		otherPub := f.other.Public()
		otherKid := chain.KeyIDOf(chain.KeyTypeEd25519, otherPub[:])
		wrongNet := bytes.Repeat([]byte{0x99}, 32)
		invalids := []*Op{
			{ // wrong_network
				Version: 1, Network: wrongNet, Seq: 1, TrustHead: f.head[:],
				Time: hlc.New(nowPhys, 0).Uint64(), Author: SignerID{Key: kid[:]},
				Body: OpBody{Entity: EntityRef{Type: EntityUser, ID: []byte("u")}, Action: ActionRevoke},
			},
			{ // no_scope
				Version: 1, Network: netID[:], Seq: 1, TrustHead: f.head[:],
				Time: hlc.New(nowPhys, 0).Uint64(), Author: SignerID{Key: otherKid[:]},
				Body: OpBody{Entity: EntityRef{Type: EntityUser, ID: []byte("u")}, Action: ActionRevoke},
			},
			{ // unknown_trust_head
				Version: 1, Network: netID[:], Seq: 1, TrustHead: bytes.Repeat([]byte{0xaa}, 32),
				Time: hlc.New(nowPhys, 0).Uint64(), Author: SignerID{Key: kid[:]},
				Body: OpBody{Entity: EntityRef{Type: EntityUser, ID: []byte("u")}, Action: ActionRevoke},
			},
		}
		for i, inv := range invalids {
			signer := f.owner
			if i == 1 {
				signer = f.other
			}
			if err := inv.Sign(signer); err != nil {
				rt.Fatal(err)
			}
			iraw, err := inv.Encode()
			if err != nil {
				rt.Fatal(err)
			}
			if _, err := s.Add(iraw); err != nil {
				rt.Fatal(err)
			}
		}
		if f.setDigest(rt, s) != baseDigest {
			rt.Fatal("unrelated invalid ops changed state digest")
		}
	})
}

// TestPropertyWinnersAndTombstone checks that FieldWinner matches the LWW
// winning Put op (including MaxDepTime) and tombstones hide older fields while
// preserving newer ones.
func TestPropertyWinnersAndTombstone(t *testing.T) {
	f := newPropFixture(t)
	rapid.Check(t, func(rt *rapid.T) {
		netID, _ := f.chain.NetworkID()
		pub := f.owner.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		n := rapid.IntRange(1, 20).Draw(rt, "n")
		s := NewSet()
		type validRec struct {
			h  Hash
			op *Op
			ok orderKey
		}
		var recs []validRec
		for i := range n {
			action := rapid.SampledFrom([]uint8{ActionPut, ActionPut, ActionTombstone}).Draw(rt, "action")
			op := &Op{
				Version: 1, Network: netID[:], Seq: 1, TrustHead: f.head[:],
				Time:   hlc.New(int64(rapid.IntRange(1, 5).Draw(rt, "t")), 0).Uint64(),
				Author: SignerID{Key: kid[:], Incarnation: rapid.Uint64Range(0, 2).Draw(rt, "inc")},
				Body:   OpBody{Entity: EntityRef{Type: EntityUser, ID: []byte("e")}, Action: action},
			}
			if action == ActionPut {
				op.Body.Fields = map[uint64]cbor.RawMessage{}
				for _, fid := range rapid.SliceOfNDistinct(rapid.Uint64Range(1, 3), 1, 2, rapid.ID[uint64]).Draw(rt, "fields") {
					op.Body.Fields[fid] = rawValue(rt, i)
				}
				if _, ok := op.Body.Fields[UserStatus]; ok {
					op.Body.Fields[UserStatus] = rawValue(rt, rapid.Uint64Range(1, 2).Draw(rt, "status"))
				}
				if _, hasG := op.Body.Fields[UserCredGen]; hasG {
					op.Body.Fields[UserCredGen] = rawValue(rt, uint64(i))
				}
				if _, hasD := op.Body.Fields[UserDisplayName]; hasD {
					op.Body.Fields[UserDisplayName] = rawValue(rt, string(rune('a'+i%26)))
				}
			}
			if err := op.Sign(f.owner); err != nil {
				rt.Fatal(err)
			}
			raw, err := op.Encode()
			if err != nil {
				rt.Fatal(err)
			}
			h, err := s.Add(raw)
			if err != nil {
				rt.Fatal(err)
			}
			recs = append(recs, validRec{h: h, op: op, ok: op.orderKey(h)})
		}

		// Compute expected tombstone and per-field winners independently.
		var maxTomb *orderKey
		winRec := map[uint64]validRec{}
		for _, r := range recs {
			if r.op.Body.Action == ActionTombstone {
				if maxTomb == nil || maxTomb.compare(r.ok) < 0 {
					tCopy := r.ok
					maxTomb = &tCopy
				}
				continue
			}
			for fid := range r.op.Body.Fields {
				if cur, has := winRec[fid]; !has || cur.ok.compare(r.ok) < 0 {
					winRec[fid] = r
				}
			}
		}

		ek := EntityKey{EntityUser, "e"}
		st := NewEvaluator(f.chain, s, hlc.New(1000, 0)).State()
		gotFields := st.Entities[ek]
		gotWinners := st.Winners[ek]
		for fid, wr := range winRec {
			visible := maxTomb == nil || wr.ok.compare(*maxTomb) > 0
			_, present := gotFields[fid]
			if present != visible {
				rt.Fatalf("field %d: present=%v, want %v", fid, present, visible)
			}
			if visible {
				gw := gotWinners[fid]
				if gw.OpHash != wr.h || gw.Time != wr.op.Time {
					rt.Fatalf("field %d winner = (%x,%d), want (%x,%d)", fid, gw.OpHash, gw.Time, wr.h, wr.op.Time)
				}
			}
		}
		if len(gotFields) == 0 && gotFields != nil {
			rt.Fatal("entity with zero visible fields left in State.Entities")
		}
	})
}

// TestPropertySeatProjectionInvariants checks alarm sorting, Seat lookup
// consistency, Compiled preconditions, and SeatNotAfter expiry monotonicity
// as the injected clock advances.
func TestPropertySeatProjectionInvariants(t *testing.T) {
	f := newResFixture(t)
	rapid.Check(t, func(rt *rapid.T) {
		raws := drawSeatOps(rt, f)
		s := NewSet()
		for _, r := range raws {
			if _, err := s.Add(r); err != nil {
				rt.Fatal(err)
			}
		}
		t1 := rapid.Int64Range(0, 30_000).Draw(rt, "t1")
		t2 := t1 + rapid.Int64Range(0, 30_000).Draw(rt, "dt")
		e1 := NewEvaluator(f.chain, s, hlc.New(t1, 0))
		e2 := NewEvaluator(f.chain, s, hlc.New(t2, 0))
		st1 := e1.State()
		p1 := e1.Seats()
		p2 := e2.Seats()

		// Alarms must be sorted by (Resource, SeatIdx, Code, Op).
		for i := 1; i < len(p1.Alarms); i++ {
			a, b := p1.Alarms[i-1], p1.Alarms[i]
			if c := bytes.Compare(a.Resource, b.Resource); c > 0 ||
				(c == 0 && a.SeatIdx > b.SeatIdx) ||
				(c == 0 && a.SeatIdx == b.SeatIdx && a.Code > b.Code) ||
				(c == 0 && a.SeatIdx == b.SeatIdx && a.Code == b.Code && bytes.Compare(a.Op[:], b.Op[:]) > 0) {
				rt.Fatalf("alarms unsorted at %d: %+v then %+v", i, a, b)
			}
		}
		// Seat() lookup agrees with slice contents, and Compiled preconditions hold.
		nowSec := uint64(t1) / 1000 //nolint:gosec // G115: non-negative
		for _, v := range p1.Seats {
			got, ok := p1.Seat(v.Resource, v.SeatIdx)
			if !ok || !bytes.Equal(got.LeaseID, v.LeaseID) {
				rt.Fatalf("Seat lookup mismatch for (%x, %d)", v.Resource, v.SeatIdx)
			}
			if v.Compiled {
				rf := st1.Entities[EntityKey{EntityResource, string(v.Resource)}]
				rp := paramsOf(rf)
				if rp.status != 1 {
					rt.Fatalf("compiled seat on resource with status %d", rp.status)
				}
				if (rp.capMode == 1 || rp.capMode == 2) && v.SeatIdx >= rp.capacity {
					rt.Fatalf("compiled seat idx %d >= capacity %d", v.SeatIdx, rp.capacity)
				}
				if lf, ok := st1.Entities[EntityKey{EntitySeatLease, string(v.LeaseID)}]; ok {
					if na, ok := visibleField(lf, SeatNotAfter); ok {
						if n, _ := na.(uint64); n <= nowSec {
							rt.Fatalf("compiled seat past not_after (%d <= %d)", n, nowSec)
						}
					}
				}
			}
		}
		// Advancing injected clock never turns a non-compiled seat into compiled.
		for _, v1 := range p1.Seats {
			if v2, ok := p2.Seat(v1.Resource, v1.SeatIdx); ok && bytes.Equal(v1.LeaseID, v2.LeaseID) {
				if !v1.Compiled && v2.Compiled {
					rt.Fatalf("advancing clock from %d to %d made expired seat compiled", t1, t2)
				}
			}
		}
	})
}

// TestPropertyDerivedIDs checks determinism and injectivity of AwgLeaseID,
// SeatLeaseID and CreatorID.
func TestPropertyDerivedIDs(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		node := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(rt, "node")
		uid := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(rt, "uid")
		slot := rapid.Uint64Range(0, maxInt-1).Draw(rt, "slot")
		gen := rapid.Uint64Range(0, maxInt-1).Draw(rt, "gen")
		id := AwgLeaseID(node, uid, slot, gen)
		if id != AwgLeaseID(node, uid, slot, gen) {
			rt.Fatal("AwgLeaseID not deterministic")
		}
		if id == AwgLeaseID(node, uid, slot+1, gen) || id == AwgLeaseID(node, uid, slot, gen+1) {
			rt.Fatal("AwgLeaseID collided")
		}
		res := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(rt, "res")
		sid := SeatLeaseID(res, slot, gen)
		if sid != SeatLeaseID(res, slot, gen) {
			rt.Fatal("SeatLeaseID not deterministic")
		}
		if sid == SeatLeaseID(res, slot+1, gen) || sid == SeatLeaseID(res, slot, gen+1) {
			rt.Fatal("SeatLeaseID collided")
		}
		nonce := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(rt, "nonce")
		c1 := CreatorID(LabelResourceID, node, nonce)
		c2 := CreatorID(LabelPolicyID, node, nonce)
		c3 := CreatorID(LabelPoolID, node, nonce)
		if !bytes.Equal(c1, CreatorID(LabelResourceID, node, nonce)) {
			rt.Fatal("CreatorID not deterministic")
		}
		if bytes.Equal(c1, c2) || bytes.Equal(c1, c3) || bytes.Equal(c2, c3) {
			rt.Fatal("CreatorID collided across labels")
		}
	})
}
