package sim

import (
	"encoding/binary"
	"math/rand/v2"

	"meshvpn.local/core/env"
)

// The env implementations handed to a node are bound to one incarnation:
// after a crash, calls through a stale Env are ignored, so a node that
// keeps references across restarts cannot affect the new instance.

type nodeClock struct {
	s   *Sim
	n   *nodeState
	inc uint64
}

func (c *nodeClock) Now() int64 { return c.n.localNow(c.s.now) }

func (c *nodeClock) AfterFunc(delay int64, f func()) env.Timer {
	ev := &event{node: c.n, inc: c.inc}
	if c.n.up && c.n.incarnation == c.inc {
		s, id := c.s, c.n.id
		ev.at = s.now + c.n.localToGlobal(delay)
		ev.fn = func() {
			s.trace.record(s.now, evTimer, id, "", ev.seq, nil)
			f()
		}
		s.push(ev)
	} else {
		ev.canceled = true
	}
	return (*timer)(ev)
}

type timer event

func (t *timer) Stop() bool {
	if t.canceled || t.fn == nil {
		return false
	}
	fired := t.index < 0
	t.canceled = true
	return !fired
}

type nodeNet struct {
	s   *Sim
	n   *nodeState
	inc uint64
}

func (nn *nodeNet) Self() env.NodeID { return nn.n.id }

func (nn *nodeNet) Send(to env.NodeID, msg []byte) {
	if !nn.n.up || nn.n.incarnation != nn.inc {
		return
	}
	nn.s.send(nn.n.id, to, msg)
}

func (nn *nodeNet) Handle(h env.Handler) {
	if !nn.n.up || nn.n.incarnation != nn.inc {
		return
	}
	nn.n.handler = h
}

type nodeStorage struct {
	s   *Sim
	n   *nodeState
	inc uint64
}

func (ns *nodeStorage) live() bool { return ns.n.up && ns.n.incarnation == ns.inc }

func (ns *nodeStorage) Get(key string) ([]byte, bool) {
	if !ns.live() {
		return nil, false
	}
	return ns.n.store.get(key)
}

func (ns *nodeStorage) Put(key string, val []byte) {
	if ns.live() {
		ns.n.store.put(key, val, false)
	}
}

func (ns *nodeStorage) Delete(key string) {
	if ns.live() {
		ns.n.store.put(key, nil, true)
	}
}

func (ns *nodeStorage) Keys(prefix string) []string {
	if !ns.live() {
		return nil
	}
	return ns.n.store.keys(prefix)
}

func (ns *nodeStorage) Apply(b *env.Batch) error {
	if !ns.live() {
		return errStale
	}
	if b != nil {
		ns.n.store.applyBatch(b.Ops)
	}
	return nil
}

func (ns *nodeStorage) Sync() error {
	if !ns.live() {
		return errStale
	}
	ns.n.store.sync()
	ns.s.trace.record(ns.s.now, evSync, ns.n.id, "", 0, nil)
	return nil
}

type staleError struct{}

func (staleError) Error() string { return "sim: storage used after node crash" }

var errStale error = staleError{}

// nodeRand adapts the node's seeded PRNG to env.Rand.
type nodeRand struct{ r *rand.Rand }

func (nr nodeRand) Uint64() uint64 { return nr.r.Uint64() }
func (nr nodeRand) IntN(n int) int { return nr.r.IntN(n) }

// Read fills p 8 bytes per Uint64 draw (little-endian); the unused tail
// of the last draw is discarded, so the stream is a pure function of the
// sequence of calls.
func (nr nodeRand) Read(p []byte) (int, error) {
	for i := 0; i < len(p); i += 8 {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], nr.r.Uint64())
		copy(p[i:], b[:])
	}
	return len(p), nil
}
