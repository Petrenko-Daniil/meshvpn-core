package sim

import (
	"math/rand/v2"
	"slices"
	"strings"

	"meshvpn.local/core/env"
)

// memStorage is an in-memory KV store with a durable layer and a list of
// unsynced writes on top. Reads see both; a crash keeps a random subset
// of the unsynced write units (applied in order), modelling a filesystem
// that may or may not have flushed each write. A unit is one Put/Delete
// or one whole Apply batch (all writes of a batch share a unit number),
// modelling a transactional store such as SQLite: a batch is never torn.
type memStorage struct {
	durable map[string][]byte
	pending []write
	units   uint64 // last unit number handed out
}

type write struct {
	key  string
	val  []byte
	del  bool
	unit uint64
}

func newMemStorage() *memStorage { return &memStorage{durable: map[string][]byte{}} }

func (m *memStorage) get(key string) ([]byte, bool) {
	for i := len(m.pending) - 1; i >= 0; i-- {
		if w := m.pending[i]; w.key == key {
			if w.del {
				return nil, false
			}
			return slices.Clone(w.val), true
		}
	}
	v, ok := m.durable[key]
	if !ok {
		return nil, false
	}
	return slices.Clone(v), true
}

func (m *memStorage) put(key string, val []byte, del bool) {
	m.units++
	m.pending = append(m.pending, write{key: key, val: slices.Clone(val), del: del, unit: m.units})
}

// applyBatch queues all ops as a single unit.
func (m *memStorage) applyBatch(ops []env.Op) {
	if len(ops) == 0 {
		return
	}
	m.units++
	for _, op := range ops {
		w := write{key: op.Key, del: op.Delete, unit: m.units}
		if !op.Delete {
			w.val = slices.Clone(op.Val)
		}
		m.pending = append(m.pending, w)
	}
}

func (m *memStorage) apply(w write) {
	if w.del {
		delete(m.durable, w.key)
	} else {
		if w.val == nil {
			w.val = []byte{}
		}
		m.durable[w.key] = w.val
	}
}

func (m *memStorage) sync() {
	for _, w := range m.pending {
		m.apply(w)
	}
	m.pending = m.pending[:0]
}

// crash decides once per unit (one RNG draw per unit, as before batches
// existed, so single-write runs keep their traces) whether it survives.
func (m *memStorage) crash(rng *rand.Rand, keep float64) {
	var unit uint64
	kept := false
	for _, w := range m.pending {
		if w.unit != unit {
			unit = w.unit
			kept = keep > 0 && rng.Float64() < keep
		}
		if kept {
			m.apply(w)
		}
	}
	m.pending = nil
}

func (m *memStorage) keys(prefix string) []string {
	live := map[string]bool{}
	for k := range m.durable {
		if strings.HasPrefix(k, prefix) {
			live[k] = true
		}
	}
	for _, w := range m.pending {
		if strings.HasPrefix(w.key, prefix) {
			live[w.key] = !w.del
		}
	}
	out := make([]string, 0, len(live))
	for k, ok := range live {
		if ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}
