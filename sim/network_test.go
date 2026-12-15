package sim

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"meshvpn.local/core/env"
)

// arrivals records the global arrival time of every message at each node.
func arrivals(s *Sim, ps map[env.NodeID]*probe) map[env.NodeID][]int64 {
	at := map[env.NodeID][]int64{}
	for _, id := range s.Nodes() {
		ps[id].e.Network.Handle(func(_ env.NodeID, _ []byte) {
			at[id] = append(at[id], s.Now())
		})
	}
	return at
}

func TestDelayGrowsWithSize(t *testing.T) {
	s := New(1)
	ps := addProbes(s, "a", "b", "c")
	at := arrivals(s, ps)
	// 10 Mbit/s, 20–30 ms base latency on both links.
	link := NetConfig{MinDelay: 20, MaxDelay: 30, Bandwidth: 1_250_000}
	s.SetLink("a", "b", link)
	s.SetLink("a", "c", link)
	ps["a"].e.Network.Send("b", make([]byte, 100))
	ps["a"].e.Network.Send("c", make([]byte, 25<<20)) // a 25 MiB snapshot
	s.RunFor(60_000)
	small, big := at["b"], at["c"]
	if len(small) != 1 || len(big) != 1 {
		t.Fatalf("arrivals: %v %v", small, big)
	}
	ds, db := small[0]-Epoch, big[0]-Epoch
	// 100 B adds 0 ms; 25 MiB at 1.25 MB/s adds ~20971 ms.
	if ds > 30 || db < 20+20_971 || db > 30+20_971 {
		t.Fatalf("100 B took %d ms, 25 MiB took %d ms", ds, db)
	}
}

func TestAsymmetricPartition(t *testing.T) {
	s := New(1)
	ps := addProbes(s, "a", "b")
	s.Block("b", "a") // a -> b works, b -> a does not
	ps["a"].e.Network.Send("b", []byte("1"))
	ps["b"].e.Network.Send("a", []byte("2"))
	s.RunFor(100)
	if !slices.Equal(ps["b"].got, []string{"a:1"}) || len(ps["a"].got) != 0 {
		t.Fatalf("blocked: a=%v b=%v", ps["a"].got, ps["b"].got)
	}
	if !s.Connected("a", "b") || s.Connected("b", "a") {
		t.Fatal("Connected does not reflect the one-way block")
	}
	// A block placed while a message is in flight drops it at delivery.
	ps["a"].e.Network.Send("b", []byte("3"))
	s.Block("a", "b")
	s.RunFor(100)
	s.Unblock("b", "a")
	ps["b"].e.Network.Send("a", []byte("4"))
	s.RunFor(100)
	if !slices.Equal(ps["b"].got, []string{"a:1"}) || !slices.Equal(ps["a"].got, []string{"b:4"}) {
		t.Fatalf("after changes: a=%v b=%v", ps["a"].got, ps["b"].got)
	}
	s.Heal() // clears the remaining a -> b block
	ps["a"].e.Network.Send("b", []byte("5"))
	s.RunFor(100)
	if !slices.Equal(ps["b"].got, []string{"a:1", "a:5"}) {
		t.Fatalf("after heal: b=%v", ps["b"].got)
	}
}

func TestPerLinkLossIsDirectional(t *testing.T) {
	s := New(3)
	ps := addProbes(s, "a", "b")
	s.SetLink("a", "b", NetConfig{Loss: 1, MinDelay: 1, MaxDelay: 1})
	if c := s.LinkConfig("b", "a"); c != s.Net {
		t.Fatalf("reverse link not default: %+v", c)
	}
	for range 50 {
		ps["a"].e.Network.Send("b", []byte("x"))
		ps["b"].e.Network.Send("a", []byte("y"))
	}
	s.RunFor(1000)
	if len(ps["b"].got) != 0 || len(ps["a"].got) != 50 {
		t.Fatalf("a got %d, b got %d", len(ps["a"].got), len(ps["b"].got))
	}
	s.ClearLink("a", "b")
	ps["a"].e.Network.Send("b", []byte("x"))
	s.RunFor(1000)
	if len(ps["b"].got) != 1 {
		t.Fatal("ClearLink did not restore the default")
	}
}

// counterNode counts messages it received; the invariant reads it.
type counterNode struct{ got int }

func (c *counterNode) Start(e env.Env) {
	e.Network.Handle(func(env.NodeID, []byte) { c.got++ })
}

func TestInvariantAfterEveryEvent(t *testing.T) {
	s := New(9)
	s.AddNode("a", func(env.NodeID) Node { return &counterNode{} })
	s.AddNode("b", func(env.NodeID) Node { return &counterNode{} })
	var calls []uint64
	errTooMany := errors.New("b got more than 3 messages")
	s.SetInvariant(func(s *Sim) error {
		calls = append(calls, s.Processed())
		if s.Instance("b").(*counterNode).got > 3 {
			return errTooMany
		}
		return nil
	})
	s.After(5, func() {}) // a scenario event counts too
	for i := range 10 {
		s.Schedule(Epoch+int64(10*(i+1)), func() { s.send("a", "b", []byte("m")) })
	}
	s.RunFor(10_000)
	err := s.Err()
	var ie *InvariantError
	if !errors.As(err, &ie) || !errors.Is(err, errTooMany) {
		t.Fatalf("err = %v", err)
	}
	// Called after every processed event, in order, until the failure.
	want := make([]uint64, ie.Event)
	for i := range want {
		want[i] = uint64(i + 1)
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("invariant called at %v, want %v", calls, want)
	}
	if got := s.Instance("b").(*counterNode).got; got != 4 {
		t.Fatalf("run did not stop at the failing event: b got %d", got)
	}
	if ie.Seed != 9 || ie.Event != s.Processed() {
		t.Fatalf("error does not identify the run: %+v (processed %d)", ie, s.Processed())
	}
	msg := err.Error()
	if want := fmt.Sprintf("seed 9, event %d", ie.Event); !strings.Contains(msg, want) {
		t.Fatalf("message %q lacks %q", msg, want)
	}
	before := s.Processed()
	s.RunFor(10_000) // stays stopped
	if s.Processed() != before {
		t.Fatal("run continued after invariant failure")
	}
}
