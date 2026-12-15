package sim

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"meshvpn.local/core/env"
)

// The Echo demo: N nodes gossip a grow-only set (G-Set CRDT) over a lossy,
// reordering, duplicating, partitioned network while nodes crash, restart
// and their clocks drift. After the chaos stops, the network heals and
// enough virtual time passes, every node must hold the same set, and that
// set must contain every element whose write was acknowledged (synced to
// storage by its origin).
//
// This is the smallest model of what the real sync protocol must do
// (CONTROL_PLANE §8): anti-entropy over an unreliable network converging
// to one state.

// echoWorld is the test harness's shared view of a run. Nodes read the
// knobs; they never write anything but the acked set (which models the
// client that saw a write confirmed).
type echoWorld struct {
	writing bool
	acked   map[string]bool
	buggy   env.NodeID // this node ignores elements written by n0
	peers   []env.NodeID
	nodes   map[env.NodeID]*echoNode // current instance per node
}

type echoNode struct {
	w    *echoWorld
	e    env.Env
	id   env.NodeID
	set  map[string]bool
	next int
}

const echoKeyPrefix = "e/"

func (n *echoNode) Start(e env.Env) {
	n.e = e
	n.set = map[string]bool{}
	for _, k := range e.Storage.Keys(echoKeyPrefix) {
		n.set[strings.TrimPrefix(k, echoKeyPrefix)] = true
	}
	if v, ok := e.Storage.Get("next"); ok {
		n.next, _ = strconv.Atoi(string(v))
	}
	n.w.nodes[n.id] = n
	e.Network.Handle(n.onMessage)
	n.scheduleGossip()
	n.scheduleWrite()
}

func (n *echoNode) scheduleGossip() {
	n.e.Clock.AfterFunc(300+int64(n.e.Rand.IntN(400)), func() {
		n.gossip()
		n.scheduleGossip()
	})
}

func (n *echoNode) scheduleWrite() {
	n.e.Clock.AfterFunc(1000+int64(n.e.Rand.IntN(2000)), func() {
		if n.w.writing {
			n.write()
		}
		n.scheduleWrite()
	})
}

func (n *echoNode) write() {
	elem := fmt.Sprintf("%s:%d", n.id, n.next)
	n.next++
	n.add(elem)
	n.e.Storage.Put("next", []byte(strconv.Itoa(n.next)))
	// Only some writes are synced (and therefore acknowledged); the rest
	// may vanish in a crash unless gossip already spread them.
	if n.e.Rand.IntN(2) == 0 {
		if n.e.Storage.Sync() == nil {
			n.w.acked[elem] = true
		}
	}
	n.gossip()
}

func (n *echoNode) add(elem string) bool {
	if n.set[elem] {
		return false
	}
	if n.id == n.w.buggy && strings.HasPrefix(elem, "n0:") {
		return false // the injected bug
	}
	n.set[elem] = true
	n.e.Storage.Put(echoKeyPrefix+elem, nil)
	return true
}

func (n *echoNode) gossip() {
	peer := n.w.peers[n.e.Rand.IntN(len(n.w.peers))]
	if peer == n.id {
		return
	}
	n.e.Network.Send(peer, n.encode())
}

func (n *echoNode) encode() []byte {
	elems := make([]string, 0, len(n.set))
	for k := range n.set {
		elems = append(elems, k)
	}
	slices.Sort(elems)
	return []byte(strings.Join(elems, "\n"))
}

func (n *echoNode) onMessage(_ env.NodeID, msg []byte) {
	changed := false
	for elem := range bytes.SplitSeq(msg, []byte("\n")) {
		if len(elem) > 0 && n.add(string(elem)) {
			changed = true
		}
	}
	if changed && n.e.Rand.IntN(3) == 0 {
		_ = n.e.Storage.Sync()
	}
}

// echoResult is what a run produced, for determinism checks.
type echoResult struct {
	hash   string
	events uint64
	acked  int
}

// runEcho runs one Echo scenario. buggy enables the injected bug.
func runEcho(seed uint64, replay, buggy bool) (echoResult, error) {
	s := New(seed)
	if replay {
		s.KeepTrace(100_000)
	}
	r := s.Rand()

	n := 3 + r.IntN(3)
	w := &echoWorld{writing: true, acked: map[string]bool{}, nodes: map[env.NodeID]*echoNode{}}
	for i := range n {
		w.peers = append(w.peers, env.NodeID(fmt.Sprintf("n%d", i)))
	}
	if buggy {
		w.buggy = w.peers[n-1]
	}
	s.Net = NetConfig{
		Loss:      r.Float64() * 0.3,
		Dup:       r.Float64() * 0.1,
		MinDelay:  1 + r.Int64N(20),
		MaxDelay:  50 + r.Int64N(300),
		TailProb:  r.Float64() * 0.1,
		TailDelay: 2000,
	}
	for _, id := range w.peers {
		s.AddNode(id, func(id env.NodeID) Node { return &echoNode{w: w, id: id} })
		s.SetClock(id, r.Int64N(10_001)-5000, r.Int64N(4001)-2000)
	}

	// Chaos phase: random partitions, crashes, restarts, clock steps.
	const chaosEnd, settle = 30_000, 30_000
	for t := 500 + r.Int64N(4500); t < chaosEnd; t += 500 + r.Int64N(4500) {
		s.Schedule(Epoch+t, func() { chaos(s, w) })
	}
	s.RunUntil(Epoch + chaosEnd)

	// Settle phase: stop writes, heal, restart everyone, let gossip work.
	w.writing = false
	s.Heal()
	for _, id := range w.peers {
		s.Restart(id)
	}
	s.RunFor(settle)

	res := echoResult{hash: s.TraceHash(), events: s.Events(), acked: len(w.acked)}
	err := checkEcho(w)
	if err != nil && replay {
		err = fmt.Errorf("%w\ntrace tail:\n%s", err, s.TraceTail())
	}
	return res, err
}

func chaos(s *Sim, w *echoWorld) {
	r := s.Rand()
	ids := w.peers
	pick := ids[r.IntN(len(ids))]
	switch r.IntN(5) {
	case 0: // random split into two groups
		var a, b []env.NodeID
		for _, id := range ids {
			if r.IntN(2) == 0 {
				a = append(a, id)
			} else {
				b = append(b, id)
			}
		}
		s.Logf("partition %v | %v", a, b)
		s.Partition(a, b)
	case 1:
		s.Logf("heal")
		s.Heal()
	case 2:
		s.Logf("crash %s", pick)
		s.Crash(pick, r.Float64())
	case 3:
		s.Logf("restart %s", pick)
		s.Restart(pick)
	case 4:
		s.Logf("clock step %s", pick)
		s.SetClock(pick, r.Int64N(10_001)-5000, r.Int64N(4001)-2000)
	}
}

func checkEcho(w *echoWorld) error {
	ref := w.nodes[w.peers[0]]
	want := ref.encode()
	for _, id := range w.peers[1:] {
		if got := w.nodes[id].encode(); !bytes.Equal(got, want) {
			return fmt.Errorf("not converged: %s has %d elems, %s has %d", ref.id, len(ref.set), id, len(w.nodes[id].set))
		}
	}
	acked := make([]string, 0, len(w.acked))
	for e := range w.acked {
		acked = append(acked, e)
	}
	slices.Sort(acked)
	for _, e := range acked {
		if !ref.set[e] {
			return fmt.Errorf("acknowledged element %q lost", e)
		}
	}
	return nil
}

// TestEcho is the acceptance sweep: 1000 seeds by default.
func TestEcho(t *testing.T) {
	var runs, vacuous atomic.Int64
	RunSeeds(t, 1000, func(seed uint64, replay bool) error {
		res, err := runEcho(seed, replay, false)
		if replay {
			t.Logf("seed %d: %d events, %d acked writes, trace %s", seed, res.events, res.acked, res.hash)
		}
		runs.Add(1)
		if res.acked == 0 {
			vacuous.Add(1) // e.g. every node crashed before syncing anything
		}
		return err
	})
	// Guard against the scenario degenerating into one that checks nothing.
	if v, n := vacuous.Load(), runs.Load(); v*20 > n {
		t.Fatalf("%d of %d runs had no acknowledged writes", v, n)
	}
}

// TestEchoDeterministic: the same seed must produce the same trace hash;
// different seeds should not.
func TestEchoDeterministic(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		a, errA := runEcho(seed, false, false)
		b, errB := runEcho(seed, true, false) // trace retention must not change the run
		if a != b || (errA == nil) != (errB == nil) {
			t.Fatalf("seed %d: nondeterministic: %+v vs %+v", seed, a, b)
		}
		c, _ := runEcho(seed+1000, false, false)
		if a.hash == c.hash {
			t.Fatalf("seeds %d and %d gave the same trace", seed, seed+1000)
		}
	}
}

// TestEchoBuggyNodeDetected checks that the harness catches a node that
// breaks convergence, reports its seed, and that the seed replays to the
// same failure and trace.
func TestEchoBuggyNodeDetected(t *testing.T) {
	scenario := func(seed uint64, replay bool) error {
		_, err := runEcho(seed, replay, true)
		return err
	}
	f := Sweep(1, 50, 0, scenario)
	if f == nil {
		t.Fatal("buggy node was not detected in 50 seeds")
	}
	msg := f.Error()
	if !strings.Contains(msg, fmt.Sprintf("seed %d", f.Seed)) || !strings.Contains(msg, fmt.Sprintf("%s=%d", EnvSeed, f.Seed)) {
		t.Fatalf("failure does not report a replayable seed: %s", msg)
	}
	if f1 := Sweep(1, 50, 1, scenario); f1 == nil || f1.Seed != f.Seed {
		t.Fatalf("first failing seed depends on worker count: %v vs %v", f, f1)
	}
	a, errA := runEcho(f.Seed, false, true)
	b, errB := runEcho(f.Seed, true, true)
	if errA == nil || errB == nil || a != b {
		t.Fatalf("seed %d does not replay: %v / %v, %+v vs %+v", f.Seed, errA, errB, a, b)
	}
	t.Logf("detected as expected: %v", f.Err)
}
