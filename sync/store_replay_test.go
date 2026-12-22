package sync

import (
	"fmt"
	"testing"

	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// TestMemStoreKeepsReplayForAddedOps: an added op is evaluated on top of the
// last evaluation; one that an evaluated op refers to starts over. Both give
// the state of a fresh evaluation.
func TestMemStoreKeepsReplayForAddedOps(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	now := hlc.New(10_000, 0)

	raw1, h1 := f.makeOp(t, f.admin, 1, 1, nil, 10_000, "u1", "Alice")
	raw2, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 10_001, "u1", "Bob")
	raw3, h3 := f.makeOp(t, f.admin, 1, 3, h2[:], 10_002, "u2", "Carol")
	raw4, _ := f.makeOp(t, f.admin, 1, 4, h3[:], 10_003, "u3", "Dan")

	put := func(raw []byte) *oplog.Replay {
		t.Helper()
		if _, added, err := st.PutOp(raw); err != nil || !added {
			t.Fatalf("PutOp = (%v, %v)", added, err)
		}
		got, err := st.OplogStateSnapshot(now)
		if err != nil {
			t.Fatal(err)
		}
		want, wantDig := uncachedEval(t, st, now)
		assertStateEqual(t, got, want)
		if dig, err := st.StateDigest(now); err != nil || dig != wantDig {
			t.Fatalf("StateDigest = (%x, %v), want %x", dig, err, wantDig)
		}
		return st.replay
	}

	first := put(raw1)
	if put(raw2) != first {
		t.Fatal("a chained op did not continue the replay")
	}
	second := put(raw4) // raw3 is still missing
	if second != first {
		t.Fatal("an op with a missing prev did not continue the replay")
	}
	if put(raw3) == second {
		t.Fatal("an op referred to by an evaluated op must start a new replay")
	}
}

// BenchmarkMemStoreAddOneOp10k is the warm path of an authority: the store
// holds an evaluated log of 10k ops, one op arrives, the state is read.
func BenchmarkMemStoreAddOneOp10k(b *testing.B) {
	f := newTestFixture(b)
	st := f.loadStore(b)
	now := hlc.New(10_000, 0)

	var prev []byte
	seq := uint64(0)
	next := func() []byte {
		seq++
		raw, h := f.makeOp(b, f.admin, 1, seq, prev, 10_000, fmt.Sprintf("u%d", seq), "x")
		prev = h[:]
		return raw
	}
	for range 10_000 {
		if _, _, err := st.PutOp(next()); err != nil {
			b.Fatal(err)
		}
	}
	if _, err := st.OplogStateSnapshot(now); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		b.StopTimer()
		raw := next()
		b.StartTimer()
		if _, _, err := st.PutOp(raw); err != nil {
			b.Fatal(err)
		}
		if _, err := st.OplogStateSnapshot(now); err != nil {
			b.Fatal(err)
		}
	}
}
