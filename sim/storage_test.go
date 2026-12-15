package sim

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"testing"

	"meshvpn.local/core/env"
)

// TestApplyAtomicUnderCrash: several batches (and loose single writes
// between them) are applied, then the node crashes before Sync with a
// random keep probability. Every batch must survive completely or not at
// all, over many seeds, and both outcomes must occur.
func TestApplyAtomicUnderCrash(t *testing.T) {
	const batches, perBatch = 4, 6
	var whole, none int
	for seed := uint64(1); seed <= 500; seed++ {
		s := New(seed)
		ps := addProbes(s, "a")
		st := ps["a"].e.Storage
		// Durable baseline that batches delete from.
		for i := range batches {
			st.Put(fmt.Sprintf("old/%d", i), []byte("x"))
		}
		if err := st.Sync(); err != nil {
			t.Fatal(err)
		}
		for i := range batches {
			var b env.Batch
			for j := range perBatch {
				b.Put(fmt.Sprintf("b%d/%d", i, j), []byte{byte(i), byte(j)})
			}
			b.Delete(fmt.Sprintf("old/%d", i))
			if err := st.Apply(&b); err != nil {
				t.Fatal(err)
			}
			st.Put(fmt.Sprintf("loose/%d", i), []byte("y"))
		}
		// Visible before Sync.
		if got := len(st.Keys("b")); got != batches*perBatch {
			t.Fatalf("seed %d: %d batch keys visible before crash", seed, got)
		}
		s.Crash("a", s.Rand().Float64())
		s.Restart("a")
		st = ps["a"].e.Storage
		for i := range batches {
			n := len(st.Keys(fmt.Sprintf("b%d/", i)))
			_, oldLeft := st.Get(fmt.Sprintf("old/%d", i))
			switch {
			case n == perBatch && !oldLeft:
				whole++
			case n == 0 && oldLeft:
				none++
			default:
				t.Fatalf("seed %d: batch %d torn: %d of %d puts kept, delete kept=%v", seed, i, n, perBatch, !oldLeft)
			}
		}
	}
	if whole == 0 || none == 0 {
		t.Fatalf("crash model not exercised: whole=%d none=%d", whole, none)
	}
}

func TestApplySyncDurableAndStale(t *testing.T) {
	s := New(1)
	ps := addProbes(s, "a")
	st := ps["a"].e.Storage
	var b env.Batch
	b.Put("k", []byte("v"))
	b.Put("k", []byte("w")) // later op in the batch wins
	b.Put("gone", nil)
	b.Delete("gone")
	if err := st.Apply(&b); err != nil {
		t.Fatal(err)
	}
	if err := st.Apply(&env.Batch{}); err != nil {
		t.Fatal(err)
	}
	if err := st.Sync(); err != nil {
		t.Fatal(err)
	}
	s.Crash("a", 0)
	if err := st.Apply(&b); err == nil {
		t.Fatal("Apply through a stale Env succeeded")
	}
	s.Restart("a")
	st = ps["a"].e.Storage
	if v, _ := st.Get("k"); string(v) != "w" {
		t.Fatalf("k = %q", v)
	}
	if _, ok := st.Get("gone"); ok {
		t.Fatal("deleted key survived")
	}
}

func TestRandReadDeterministic(t *testing.T) {
	read := func(seed uint64) ([]byte, ed25519.PublicKey) {
		s := New(seed)
		ps := addProbes(s, "a")
		r := ps["a"].e.Rand
		buf := make([]byte, 13) // not a multiple of 8
		if n, err := r.Read(buf); n != len(buf) || err != nil {
			t.Fatalf("Read = %d, %v", n, err)
		}
		pub, _, err := ed25519.GenerateKey(r)
		if err != nil {
			t.Fatal(err)
		}
		return buf, pub
	}
	a, ka := read(5)
	b, kb := read(5)
	c, kc := read(6)
	if !bytes.Equal(a, b) || !bytes.Equal(ka, kb) {
		t.Fatal("same seed, different random bytes")
	}
	if bytes.Equal(a, c) || bytes.Equal(ka, kc) {
		t.Fatal("different seeds, same random bytes")
	}
	if bytes.Equal(a, make([]byte, len(a))) {
		t.Fatal("Read returned zeros")
	}
}
