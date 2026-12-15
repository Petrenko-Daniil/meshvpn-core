package sim

import (
	"slices"
	"testing"

	"meshvpn.local/core/env"
)

// probe is a minimal node that exposes its Env to the test.
type probe struct {
	e    env.Env
	got  []string
	boot func(e env.Env)
}

func (p *probe) Start(e env.Env) {
	p.e = e
	e.Network.Handle(func(from env.NodeID, msg []byte) {
		p.got = append(p.got, string(from)+":"+string(msg))
	})
	if p.boot != nil {
		p.boot(e)
	}
}

func addProbes(s *Sim, ids ...env.NodeID) map[env.NodeID]*probe {
	ps := map[env.NodeID]*probe{}
	for _, id := range ids {
		s.AddNode(id, func(id env.NodeID) Node {
			p := &probe{}
			ps[id] = p
			return p
		})
	}
	return ps
}

func TestTimersFireInOrderAndStop(t *testing.T) {
	s := New(1)
	var fired []int
	ps := addProbes(s, "a")
	c := ps["a"].e.Clock
	c.AfterFunc(30, func() { fired = append(fired, 30) })
	c.AfterFunc(10, func() { fired = append(fired, 10) })
	c.AfterFunc(10, func() { fired = append(fired, 11) }) // same time: FIFO
	tm := c.AfterFunc(20, func() { fired = append(fired, 20) })
	if !tm.Stop() {
		t.Fatal("Stop on pending timer returned false")
	}
	s.RunFor(100)
	if !slices.Equal(fired, []int{10, 11, 30}) {
		t.Fatalf("fired %v", fired)
	}
	if tm.Stop() {
		t.Fatal("second Stop returned true")
	}
	late := c.AfterFunc(1, func() {})
	s.RunFor(10)
	if late.Stop() {
		t.Fatal("Stop after firing returned true")
	}
}

func TestClockDriftAndStep(t *testing.T) {
	s := New(1)
	ps := addProbes(s, "a")
	s.SetClock("a", 1000, 10_000) // +1 s, gains 1%
	c := ps["a"].e.Clock
	if got := c.Now() - Epoch; got != 1000 {
		t.Fatalf("offset: %d", got)
	}
	var at int64
	c.AfterFunc(1010, func() { at = s.Now() - Epoch })
	s.RunFor(10_000)
	if at != 1000 { // 1010 local ms at 1.01x speed = 1000 global ms
		t.Fatalf("timer fired at global %d", at)
	}
	if got := c.Now() - Epoch; got != 1000+10_000+100 {
		t.Fatalf("drifted local time %d", got)
	}
	s.SetClock("a", -500, 0) // step backwards
	if got := c.Now() - s.Now(); got != -500 {
		t.Fatalf("after step: %d", got)
	}
}

func TestStorageCrashLosesUnsynced(t *testing.T) {
	s := New(1)
	ps := addProbes(s, "a")
	st := ps["a"].e.Storage
	st.Put("k1", []byte("v1"))
	st.Put("k2", []byte("v2"))
	if err := st.Sync(); err != nil {
		t.Fatal(err)
	}
	st.Put("k3", []byte("v3"))
	st.Delete("k1")
	if got := st.Keys("k"); !slices.Equal(got, []string{"k2", "k3"}) {
		t.Fatalf("keys before crash: %v", got)
	}
	s.Crash("a", 0)
	if _, ok := st.Get("k2"); ok {
		t.Fatal("stale Env still reads storage")
	}
	s.Restart("a")
	st = ps["a"].e.Storage
	if got := st.Keys(""); !slices.Equal(got, []string{"k1", "k2"}) {
		t.Fatalf("keys after crash: %v", got)
	}
	if v, _ := st.Get("k1"); string(v) != "v1" {
		t.Fatalf("k1 = %q", v)
	}
}

func TestCrashDropsTimersAndMessages(t *testing.T) {
	s := New(1)
	s.Net = NetConfig{MinDelay: 10, MaxDelay: 10}
	ps := addProbes(s, "a", "b")
	fired := false
	ps["a"].e.Clock.AfterFunc(5, func() { fired = true })
	ps["b"].e.Network.Send("a", []byte("x"))
	s.Crash("a", 0)
	s.RunFor(100)
	if fired {
		t.Fatal("timer of crashed node fired")
	}
	s.Restart("a")
	ps["a"].e.Network.Send("b", []byte("y")) // new incarnation works
	s.RunFor(100)
	if len(ps["a"].got) != 0 || !slices.Equal(ps["b"].got, []string{"a:y"}) {
		t.Fatalf("a got %v, b got %v", ps["a"].got, ps["b"].got)
	}
}

func TestPartitionAndHeal(t *testing.T) {
	s := New(1)
	ps := addProbes(s, "a", "b", "c")
	s.Partition([]env.NodeID{"a", "b"}) // c isolated
	ps["a"].e.Network.Send("b", []byte("1"))
	ps["a"].e.Network.Send("c", []byte("2"))
	s.RunFor(100)
	// In flight across a heal-then-split: dropped at delivery time.
	ps["a"].e.Network.Send("b", []byte("3"))
	s.Partition([]env.NodeID{"a"}, []env.NodeID{"b", "c"})
	s.RunFor(100)
	s.Heal()
	ps["c"].e.Network.Send("a", []byte("4"))
	s.RunFor(100)
	if !slices.Equal(ps["b"].got, []string{"a:1"}) || len(ps["c"].got) != 0 || !slices.Equal(ps["a"].got, []string{"c:4"}) {
		t.Fatalf("a=%v b=%v c=%v", ps["a"].got, ps["b"].got, ps["c"].got)
	}
}

func TestNetworkLossDupReorder(t *testing.T) {
	s := New(7)
	s.Net = NetConfig{Loss: 0.2, Dup: 0.2, MinDelay: 1, MaxDelay: 100}
	ps := addProbes(s, "a", "b")
	const n = 2000
	for i := range n {
		ps["a"].e.Network.Send("b", []byte{byte(i), byte(i >> 8)})
	}
	s.RunFor(1000)
	got := ps["b"].got
	seen := map[string]int{}
	reordered := false
	for i, m := range got {
		seen[m]++
		if i > 0 && m < got[i-1] {
			reordered = true
		}
	}
	dups := len(got) - len(seen)
	lost := n - len(seen)
	if lost < n/10 || lost > n*3/10 || dups < n/10 || !reordered {
		t.Fatalf("lost=%d dups=%d reordered=%v", lost, dups, reordered)
	}
}

func TestSameSeedSameTrace(t *testing.T) {
	run := func(seed uint64) string {
		s := New(seed)
		s.Net = NetConfig{Loss: 0.1, Dup: 0.1, MinDelay: 1, MaxDelay: 50}
		ps := addProbes(s, "a", "b")
		for i := range 100 {
			ps["a"].e.Network.Send("b", []byte{byte(i)})
			ps["b"].e.Network.Send("a", []byte{byte(i)})
		}
		s.RunFor(1000)
		return s.TraceHash()
	}
	if a, b := run(1), run(1); a != b {
		t.Fatal("same seed, different trace")
	}
	if run(1) == run(2) {
		t.Fatal("different seeds, same trace")
	}
}
