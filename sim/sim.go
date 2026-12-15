// Package sim is a deterministic discrete-event simulator for code written
// against meshvpn.local/core/env (ADR-0002, verification layer 3, in the
// style of FoundationDB and TigerBeetle simulation testing).
//
// Everything runs on one goroutine in virtual time. All randomness — the
// network's losses and delays, node RNGs, scenario choices — derives from
// a single seed, so a seed fully determines a run. Every observable step
// is folded into a trace hash: equal seeds must give equal hashes, which
// is how nondeterminism (map iteration, wall clock, goroutines) in the
// code under test is caught.
//
// The simulator models:
//   - a lossy network with delay distribution, reordering (through random
//     delays), duplication and partitions;
//   - node crash and restart, with loss of unsynced storage writes;
//   - per-node clock offset, drift and steps.
package sim

import (
	"container/heap"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"math/rand/v2"
	"slices"
	"strings"

	"meshvpn.local/core/env"
)

// Epoch is the virtual Unix time (ms) at which every simulation starts.
// A fixed, realistic value keeps code that formats or compares absolute
// times honest. 2027-01-01T00:00:00Z.
const Epoch int64 = 1798761600000

// Node is the code under test. Start is called when the node boots, both
// initially and after every restart, with a fresh Env whose Storage holds
// what survived the crash. Start must register handlers and timers and
// return; it must not block or start goroutines.
type Node interface {
	Start(e env.Env)
}

// Factory creates a fresh Node instance for every (re)start.
type Factory func(id env.NodeID) Node

// Sim is one simulation run. It is not safe for concurrent use; run
// independent simulations in parallel instead.
type Sim struct {
	seed  uint64
	rng   *rand.Rand
	now   int64 // virtual global time, Unix ms
	seq   uint64
	queue eventQueue

	Net NetConfig

	nodes   map[env.NodeID]*nodeState
	order   []env.NodeID // sorted; never iterate the map
	groups  map[env.NodeID]int
	links   map[link]NetConfig // lookups only, never iterated
	blocked map[link]bool      // lookups only, never iterated

	processed uint64 // events whose callback ran
	invariant func(*Sim) error
	err       *InvariantError

	trace *tracer
}

type nodeState struct {
	id          env.NodeID
	factory     Factory
	up          bool
	incarnation uint64
	instance    Node // the Node of the current (or last) incarnation
	handler     env.Handler
	store       *memStorage
	rng         *rand.Rand
	clockOffset int64 // ms added to global time
	driftPPM    int64 // local clock runs (1e6+driftPPM)/1e6 as fast
	driftBase   int64 // global time at which the drift was last anchored
}

// New creates a simulation with the given seed and default network
// settings (no loss, 1–50 ms delay).
func New(seed uint64) *Sim {
	return &Sim{
		seed:  seed,
		rng:   rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), //nolint:gosec // reproducibility requires a seeded PRNG
		now:   Epoch,
		Net:   DefaultNet(),
		nodes: map[env.NodeID]*nodeState{},
		trace: newTracer(),
	}
}

// Seed returns the seed of this run.
func (s *Sim) Seed() uint64 { return s.seed }

// Now returns the global virtual time (Unix ms).
func (s *Sim) Now() int64 { return s.now }

// Rand returns the simulation's own RNG for scenario decisions. Using it
// keeps the scenario reproducible from the seed.
func (s *Sim) Rand() *rand.Rand { return s.rng }

// Nodes returns the IDs of all nodes in ascending order.
func (s *Sim) Nodes() []env.NodeID { return slices.Clone(s.order) }

// AddNode registers a node and boots it at the current virtual time.
func (s *Sim) AddNode(id env.NodeID, f Factory) {
	if _, dup := s.nodes[id]; dup {
		panic("sim: duplicate node " + string(id))
	}
	n := &nodeState{id: id, factory: f, store: newMemStorage(), driftBase: s.now}
	s.nodes[id] = n
	i, _ := slices.BinarySearch(s.order, id)
	s.order = slices.Insert(s.order, i, id)
	s.boot(n)
}

func (s *Sim) node(id env.NodeID) *nodeState {
	n, ok := s.nodes[id]
	if !ok {
		panic("sim: unknown node " + string(id))
	}
	return n
}

func (s *Sim) boot(n *nodeState) {
	n.up = true
	n.incarnation++
	n.handler = nil
	n.rng = rand.New(rand.NewPCG(s.rng.Uint64(), s.rng.Uint64())) //nolint:gosec // reproducibility requires a seeded PRNG
	s.trace.record(s.now, evBoot, n.id, "", n.incarnation, nil)
	inc := n.incarnation
	e := env.Env{
		Clock:   &nodeClock{s: s, n: n, inc: inc},
		Network: &nodeNet{s: s, n: n, inc: inc},
		Storage: &nodeStorage{s: s, n: n, inc: inc},
		Rand:    nodeRand{n.rng},
	}
	n.instance = n.factory(n.id)
	n.instance.Start(e)
}

// Instance returns the Node created for id's current incarnation (or the
// last one, if the node is down), for invariants and final checks to
// inspect with a type assertion. Read only: mutating a node from outside
// bypasses the simulator.
func (s *Sim) Instance(id env.NodeID) Node { return s.node(id).instance }

// Up reports whether the node is running.
func (s *Sim) Up(id env.NodeID) bool { return s.node(id).up }

// Crash stops the node immediately: its timers and in-flight deliveries
// to it are discarded, and each unsynced storage write is lost with
// probability 1-keepUnsynced (0 loses all of them).
func (s *Sim) Crash(id env.NodeID, keepUnsynced float64) {
	n := s.node(id)
	if !n.up {
		return
	}
	n.up = false
	n.handler = nil
	n.store.crash(s.rng, keepUnsynced)
	s.trace.record(s.now, evCrash, id, "", n.incarnation, nil)
}

// Restart boots a crashed node with what is left of its storage. It is a
// no-op for a running node.
func (s *Sim) Restart(id env.NodeID) {
	n := s.node(id)
	if n.up {
		return
	}
	s.boot(n)
}

// SetClock steps a node's clock so that it reads global time + offset
// (ms) right now, and from now on runs with the given drift in parts per
// million (+1000 means the local clock gains 1 ms per second). A step
// may move the local clock backwards, as a real NTP step can.
func (s *Sim) SetClock(id env.NodeID, offset, driftPPM int64) {
	n := s.node(id)
	n.clockOffset = offset
	n.driftPPM = driftPPM
	n.driftBase = s.now
	s.trace.record(s.now, evClock, id, "", 0, binary.AppendVarint(binary.AppendVarint(nil, offset), driftPPM))
}

func (n *nodeState) localNow(global int64) int64 {
	return global + n.clockOffset + (global-n.driftBase)*n.driftPPM/1_000_000
}

// localToGlobal converts a local-clock delay into a global delay.
func (n *nodeState) localToGlobal(d int64) int64 {
	if d <= 0 {
		return 0
	}
	g := (d*1_000_000 + 1_000_000 + n.driftPPM - 1) / (1_000_000 + n.driftPPM)
	return max(g, 0)
}

// Schedule runs f at global virtual time at (or now, if at is in the
// past). Use it for scenario actions: partitions, crashes, checks.
func (s *Sim) Schedule(at int64, f func()) {
	s.push(&event{at: max(at, s.now), fn: f})
}

// After runs f after d ms of global virtual time.
func (s *Sim) After(d int64, f func()) { s.Schedule(s.now+d, f) }

// InvariantError reports the first invariant violation of a run.
type InvariantError struct {
	Seed  uint64
	Event uint64 // 1-based index of the processed event after which it failed
	At    int64  // virtual global time, Unix ms
	Err   error
}

func (e *InvariantError) Error() string {
	return fmt.Sprintf("invariant violated: seed %d, event %d, t=%d ms: %v", e.Seed, e.Event, e.At-Epoch, e.Err)
}

func (e *InvariantError) Unwrap() error { return e.Err }

// SetInvariant installs a check that runs after every processed event
// (timer, delivery, scenario action). It may read node state through
// Instance, Up and similar accessors but must not change anything or
// draw from Rand. The first error stops the run: RunUntil returns
// without processing more events (now and in later calls) and Err
// reports the seed and event index. nil removes the check.
func (s *Sim) SetInvariant(check func(*Sim) error) { s.invariant = check }

// Err returns the invariant violation that stopped the run, or nil.
func (s *Sim) Err() error {
	if s.err == nil {
		return nil
	}
	return s.err
}

// Processed returns how many events have run so far.
func (s *Sim) Processed() uint64 { return s.processed }

// RunUntil processes events in time order until the queue is empty or the
// next event is later than until; then virtual time is set to until. If
// an invariant fails it stops right after the failing event and leaves
// virtual time there.
func (s *Sim) RunUntil(until int64) {
	if s.err != nil {
		return
	}
	for s.queue.Len() > 0 && s.queue[0].at <= until {
		ev := heap.Pop(&s.queue).(*event)
		if ev.canceled {
			continue
		}
		s.now = ev.at
		if ev.node != nil && (!ev.node.up || ev.node.incarnation != ev.inc) {
			continue // the node crashed after this was scheduled
		}
		ev.fn()
		s.processed++
		if s.invariant != nil {
			if err := s.invariant(s); err != nil {
				s.err = &InvariantError{Seed: s.seed, Event: s.processed, At: s.now, Err: err}
				s.trace.record(s.now, evNote, "", "", s.processed, []byte("invariant: "+err.Error()))
				return
			}
		}
	}
	s.now = max(s.now, until)
}

// RunFor runs for d ms of global virtual time.
func (s *Sim) RunFor(d int64) { s.RunUntil(s.now + d) }

// TraceHash returns the hex SHA-256 of every recorded event so far.
func (s *Sim) TraceHash() string { return s.trace.sum() }

// Events returns how many events have been recorded in the trace.
func (s *Sim) Events() uint64 { return s.trace.count }

// KeepTrace makes the simulator remember the last n trace events in
// human-readable form (see TraceTail). It costs time; enable it when
// replaying a failing seed.
func (s *Sim) KeepTrace(n int) { s.trace.keep = n }

// TraceTail returns the remembered trace events, oldest first.
func (s *Sim) TraceTail() string { return strings.Join(s.trace.tail, "\n") }

// Logf records a free-form scenario note in the trace.
func (s *Sim) Logf(format string, args ...any) {
	s.trace.record(s.now, evNote, "", "", 0, []byte(fmt.Sprintf(format, args...)))
}

func (s *Sim) push(ev *event) {
	s.seq++
	ev.seq = s.seq
	heap.Push(&s.queue, ev)
}

// event is one scheduled callback. Node-scoped events are skipped if the
// node crashed (or restarted) since they were scheduled.
type event struct {
	at       int64
	seq      uint64
	fn       func()
	node     *nodeState
	inc      uint64
	canceled bool
	index    int
}

type eventQueue []*event

func (q eventQueue) Len() int { return len(q) }
func (q eventQueue) Less(i, j int) bool {
	if q[i].at != q[j].at {
		return q[i].at < q[j].at
	}
	return q[i].seq < q[j].seq
}
func (q eventQueue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index, q[j].index = i, j
}
func (q *eventQueue) Push(x any) {
	ev := x.(*event)
	ev.index = len(*q)
	*q = append(*q, ev)
}
func (q *eventQueue) Pop() any {
	old := *q
	ev := old[len(old)-1]
	old[len(old)-1] = nil
	*q = old[:len(old)-1]
	ev.index = -1 // marks a fired (or skipped) event for timer.Stop
	return ev
}

// Trace event kinds.
const (
	evBoot byte = iota + 1
	evCrash
	evClock
	evTimer
	evSend
	evDrop
	evDeliver
	evPartition
	evNote
	evSync
)

var evNames = [...]string{"", "boot", "crash", "clock", "timer", "send", "drop", "deliver", "partition", "note", "sync"}

type tracer struct {
	h     hash.Hash
	buf   []byte
	count uint64
	keep  int
	tail  []string
}

func newTracer() *tracer { return &tracer{h: sha256.New()} }

func (t *tracer) record(at int64, kind byte, a, b env.NodeID, x uint64, payload []byte) {
	t.count++
	b0 := t.buf[:0]
	b0 = binary.AppendVarint(b0, at)
	b0 = append(b0, kind)
	b0 = binary.AppendUvarint(b0, uint64(len(a)))
	b0 = append(b0, a...)
	b0 = binary.AppendUvarint(b0, uint64(len(b)))
	b0 = append(b0, b...)
	b0 = binary.BigEndian.AppendUint64(b0, x)
	b0 = binary.AppendUvarint(b0, uint64(len(payload)))
	t.buf = b0
	t.h.Write(b0)
	t.h.Write(payload)
	if t.keep > 0 {
		line := fmt.Sprintf("t=%d %s %s %s x=%d len=%d", at-Epoch, evNames[kind], a, b, x, len(payload))
		if kind == evNote {
			line = fmt.Sprintf("t=%d note %s", at-Epoch, payload)
		}
		t.tail = append(t.tail, line)
		if len(t.tail) > t.keep {
			t.tail = t.tail[len(t.tail)-t.keep:]
		}
	}
}

func (t *tracer) sum() string { return hex.EncodeToString(t.h.Sum(nil)) }
