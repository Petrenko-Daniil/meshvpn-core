package oplog

import (
	"bytes"
	"reflect"
	"slices"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"pgregory.net/rapid"
)

// drawLinkedOps draws ops whose Deps and PrevByAuthor point at earlier ops,
// with right and wrong sequence numbers, times on both sides of the future
// window, bad signatures and a good plus a bad copy of one op.
func (f *propFixture) drawLinkedOps(t *rapid.T, n int) [][]byte {
	netID, _ := f.chain.NetworkID()
	var hashes []Hash
	var ops []*Op
	raws := make([][]byte, 0, n)
	for i := range n {
		etype := rapid.SampledFrom([]uint8{EntityNode, EntityUser, EntityDevice}).Draw(t, "type")
		action := rapid.SampledFrom([]uint8{ActionPut, ActionPut, ActionPut, ActionTombstone, ActionRevoke}).Draw(t, "action")
		signer := f.owner
		if rapid.IntRange(0, 9).Draw(t, "other") == 0 {
			signer = f.other
		}
		pub := signer.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		sec := rapid.SampledFrom([]int64{1, 2, 3, 4, 4, MaxFutureMs + 2000, MaxFutureMs + 6000}).Draw(t, "time")
		op := &Op{Version: 1, Network: netID[:], Seq: 1, TrustHead: f.head[:], Time: hlc.New(sec, 0).Uint64(),
			Author: SignerID{Key: kid[:]},
			Body: OpBody{Entity: EntityRef{Type: etype, ID: []byte{rapid.SampledFrom([]byte("abc")).Draw(t, "id")}},
				Action: action}}
		if action == ActionPut {
			op.Body.Fields = map[uint64]cbor.RawMessage{}
			for _, fid := range rapid.SliceOfNDistinct(rapid.Uint64Range(1, 4), 1, 3, rapid.ID[uint64]).Draw(t, "fields") {
				op.Body.Fields[fid] = rawValue(t, []any{i, rapid.IntRange(0, 3).Draw(t, "v")})
			}
		}
		if len(hashes) > 0 && rapid.IntRange(0, 2).Draw(t, "hasprev") == 0 {
			j := rapid.IntRange(0, len(hashes)-1).Draw(t, "prev")
			op.PrevByAuthor = bytes.Clone(hashes[j][:])
			op.Seq = ops[j].Seq + rapid.SampledFrom([]uint64{1, 1, 1, 2}).Draw(t, "step")
		}
		if len(hashes) > 0 && rapid.IntRange(0, 2).Draw(t, "hasdeps") == 0 {
			var deps []Hash
			for _, j := range rapid.SliceOfNDistinct(rapid.IntRange(0, len(hashes)-1), 1, min(3, len(hashes)),
				rapid.ID[int]).Draw(t, "deps") {
				deps = append(deps, hashes[j])
			}
			sortHashes(deps)
			for _, d := range slices.Compact(deps) {
				op.Deps = append(op.Deps, bytes.Clone(d[:]))
			}
		}
		if err := op.Sign(signer); err != nil {
			t.Fatal(err)
		}
		h, err := op.Hash()
		if err != nil {
			t.Fatal(err)
		}
		hashes, ops = append(hashes, h), append(ops, op)
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		bad := rapid.IntRange(0, 9).Draw(t, "corrupt")
		if bad <= 1 {
			c := *op
			c.Signatures = []chain.Signature{{KeyID: op.Signatures[0].KeyID, Sig: bytes.Clone(op.Signatures[0].Sig)}}
			c.Signatures[0].Sig[3] ^= 1
			badRaw, err := c.Encode()
			if err != nil {
				t.Fatal(err)
			}
			raws = append(raws, badRaw)
		}
		if bad != 0 { // bad == 0: only the bad copy exists
			raws = append(raws, raw)
		}
	}
	return raws
}

// changeChain appends one AUM that moves or forks the chain.
func changeChain(t *rapid.T, f *propFixture) {
	head, _ := f.chain.Head()
	a := &chain.AUM{Version: 1, Created: rapid.Uint64Range(10, 1000).Draw(t, "created")}
	prev := head
	if rapid.Bool().Draw(t, "fork") {
		prev = f.head // sibling of whatever was added before
	}
	a.Prev = prev[:]
	pub := rapid.SampledFrom([]byte{2, 3}).Draw(t, "victim")
	k := testKey(testingT, pub).Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, k[:])
	a.Kind, a.KeyID = chain.KindRemoveKey, kid[:]
	a.Revoke = &chain.RevokeSpec{Mode: rapid.SampledFrom([]uint8{chain.RevokeFull, chain.RevokeForward}).Draw(t, "mode")}
	if err := a.Sign(testKey(testingT, 1)); err != nil {
		t.Fatal(err)
	}
	raw, err := a.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.chain.Add(raw) // rejected AUMs are fine: the chain is unchanged
}

// replayDriver keeps a Replay over a growing set the way a store does and
// compares it with a full evaluation after every batch.
type replayDriver struct {
	c           *chain.Chain
	set         *Set
	r           *Replay
	st          *State
	warm, colds int
}

func (d *replayDriver) step(t *rapid.T, batch [][]byte, now hlc.Timestamp) {
	for _, raw := range batch {
		if _, err := d.set.Add(raw); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	var old *State
	var oldEnc []byte
	if d.st != nil {
		old = d.st
		oldEnc = encodeState(t, old)
	}
	ok := false
	if d.r != nil {
		var st *State
		if st, ok = d.r.Update(now); ok {
			d.st = st
			d.warm++
		}
	}
	if !ok {
		d.r, d.st = NewReplay(d.c, d.set, now)
		d.colds++
	}
	if want := NewEvaluator(d.c, d.set, now).State(); !reflect.DeepEqual(d.st, want) {
		t.Fatalf("incremental (%v) state differs from full replay:\n%+v\n%+v", ok, d.st, want)
	}
	if old != nil && !bytes.Equal(oldEnc, encodeState(t, old)) {
		t.Fatalf("an earlier State was mutated")
	}
}

func encodeState(t *rapid.T, s *State) []byte {
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func drive(t *rapid.T, d *replayDriver, raws [][]byte, chainChange func()) {
	order := rapid.SampledFrom([]string{"causal", "shuffled"}).Draw(t, "order")
	if order == "shuffled" && len(raws) > 0 {
		raws = rapid.Permutation(raws).Draw(t, "perm")
	}
	nows := []int64{0, 1, 3, 5, 1999, 2000, 6000, 7000}
	now := rapid.SampledFrom(nows).Draw(t, "now0")
	d.step(t, nil, hlc.New(now, 0))
	for i := 0; i < len(raws); {
		n := rapid.SampledFrom([]int{1, 1, 1, 2, 5}).Draw(t, "batch")
		j := min(i+n, len(raws))
		batch := slices.Clone(raws[i:j])
		if i > 0 && rapid.IntRange(0, 5).Draw(t, "dup") == 0 {
			batch = append(batch, raws[rapid.IntRange(0, i-1).Draw(t, "dupi")])
		}
		i = j
		if rapid.IntRange(0, 7).Draw(t, "tick") == 0 {
			now = rapid.SampledFrom(nows).Draw(t, "now")
		}
		if chainChange != nil && rapid.IntRange(0, 11).Draw(t, "chain") == 0 {
			chainChange()
		}
		d.step(t, batch, hlc.New(now, 0))
	}
}

var testingT testing.TB

// TestPropertyReplayEqualsFull: whatever the delivery order, batching, time
// and chain changes, a Replay (rebuilt when it says it cannot continue) gives
// exactly the state of a full evaluation.
func TestPropertyReplayEqualsFull(t *testing.T) {
	testingT = t
	rapid.Check(t, func(t *rapid.T) {
		f := newPropFixture(testingT)
		d := &replayDriver{c: f.chain, set: NewSet()}
		raws := f.drawLinkedOps(t, rapid.IntRange(0, 30).Draw(t, "n"))
		drive(t, d, raws, func() { changeChain(t, f) })
	})
}

// TestPropertyReplayEqualsFullSeats: the same over resource, seat and device
// histories, where content rules read the Deps.
func TestPropertyReplayEqualsFullSeats(t *testing.T) {
	f := newResFixture(t)
	rapid.Check(t, func(t *rapid.T) {
		d := &replayDriver{c: f.chain, set: NewSet()}
		drive(t, d, drawSeatOps(t, f), nil)
	})
}

// TestReplayWarmPath pins when Update continues and when it refuses.
func TestReplayWarmPath(t *testing.T) {
	c, raws, now := benchDeviceOps(t, 4)
	s := NewSet()
	add := func(raw []byte) {
		if _, err := s.Add(raw); err != nil {
			t.Fatal(err)
		}
	}
	add(raws[0])
	add(raws[2]) // its PrevByAuthor, raws[1], is missing
	r, st := NewReplay(c, s, now)
	check := func(want bool, entities int) {
		t.Helper()
		got, ok := r.Update(now)
		if ok != want {
			t.Fatalf("Update ok = %v, want %v", ok, want)
		}
		if ok && len(got.Entities) != entities {
			t.Fatalf("entities = %d, want %d", len(got.Entities), entities)
		}
	}
	check(true, 2)
	add(raws[3]) // new and unreferenced
	check(true, 3)
	if len(st.Entities) != 2 {
		t.Fatal("the first State was mutated")
	}
	add(raws[3]) // same bytes again: a no-op
	check(true, 3)
	add(raws[1]) // referenced by an evaluated op
	check(false, 0)
}
