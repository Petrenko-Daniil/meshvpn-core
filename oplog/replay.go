package oplog

import (
	"maps"
	"math"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
)

// Replay is an evaluation of a Set that can be continued when ops are added
// to it, at the cost of the added ops only. After every successful Update the
// State equals NewEvaluator(c, s, now).State().
//
// It keeps the verdict of every op and the merge accumulator. An op's verdict
// depends on the head and pin, now (future ops and expiry), its own copies
// and the ops named by Deps and PrevByAuthor. Old verdicts stand as long as
// the head and pin are the same, now stays on the same side of every time
// boundary, and no added op is a copy of an evaluated op or is named by one.
// Otherwise Update refuses and the caller starts a new Replay.
//
// A Replay reads its chain and set; it is not safe for concurrent use with
// them.
type Replay struct {
	ev    *Evaluator
	acc   map[EntityKey]*entityAcc
	state *State
	// refs holds every hash named by Deps or PrevByAuthor of an evaluated op.
	refs map[Hash]bool
	// seen is the number of set.added entries already evaluated.
	seen int
	// Inside [lo, hi] neither future nor key-expiry checks can change.
	lo, hi hlc.Timestamp
}

// NewReplay evaluates s in full and returns the Replay with its State. The
// State and those returned by Update are never modified afterwards; callers
// must not modify them either.
func NewReplay(c *chain.Chain, s *Set, now hlc.Timestamp) (*Replay, *State) {
	r := &Replay{
		ev:   NewEvaluator(c, s, now),
		acc:  map[EntityKey]*entityAcc{},
		refs: map[Hash]bool{},
		seen: len(s.added),
		hi:   math.MaxUint64,
	}
	for _, h := range s.Hashes() {
		if r.ev.Valid(h) {
			r.ev.fold(r.acc, h)
		}
		r.note(h)
	}
	r.state = r.ev.materialize(r.acc)
	return r, r.state
}

// note records what a later change could invalidate about the evaluated op h.
func (r *Replay) note(h Hash) {
	op := r.ev.set.ops[h][0].op // copies differ only in field 23
	if op.PrevByAuthor != nil {
		r.refs[Hash(op.PrevByAuthor)] = true
	}
	for _, d := range op.Deps {
		r.refs[Hash(d)] = true
	}
	threshold := hlc.FromUint64(op.Time).Physical() - MaxFutureMs
	if threshold > 0 {
		r.boundary(hlc.New(threshold, 0))
	}
	if r.ev.pinned {
		if st, ok := r.ev.chain.State(chain.Hash(op.TrustHead)); ok {
			k, _ := st.Key(chain.KeyID(op.Author.Key))
			if k.NotAfter != 0 && k.NotAfter < math.MaxUint64 {
				r.boundary(hlc.FromUint64(k.NotAfter + 1))
			}
		}
	}
}

// boundary keeps the side of the transition containing the evaluation time.
func (r *Replay) boundary(first hlc.Timestamp) {
	if r.ev.now >= first {
		r.lo = max(r.lo, first)
	} else {
		r.hi = min(r.hi, first-1)
	}
}

// Update evaluates the ops added to the set since the previous call and
// returns the State at now. It returns false, and changes nothing, when that
// would not be equivalent to a full evaluation; the Replay must then be
// replaced with NewReplay.
func (r *Replay) Update(now hlc.Timestamp) (*State, bool) {
	e := r.ev
	if head, _ := e.chain.Head(); head != e.head {
		return nil, false
	}
	if pin, ok := e.chain.PinnedHead(); pin != e.pin || ok != e.pinned {
		return nil, false
	}
	if now < r.lo || now > r.hi {
		return nil, false
	}
	added := e.set.added[r.seen:]
	for _, h := range added {
		// e.valid holds exactly the ops evaluated so far.
		if _, evaluated := e.valid[h]; evaluated || r.refs[h] {
			return nil, false
		}
	}
	if len(added) == 0 {
		return r.state, true
	}

	// An added op may depend on another added one; Valid follows Deps, so
	// the order of this loop does not matter. done skips second copies.
	e.now = now
	r.seen = len(e.set.added)
	done := make(map[Hash]bool, len(added))
	touched := map[EntityKey]bool{}
	for _, h := range added {
		if done[h] {
			continue
		}
		done[h] = true
		if e.Valid(h) {
			touched[e.fold(r.acc, h)] = true
		}
	}
	for h := range done {
		r.note(h)
	}
	if len(touched) == 0 {
		return r.state, true
	}

	next := &State{
		Network:  r.state.Network,
		Entities: maps.Clone(r.state.Entities),
		Revoked:  maps.Clone(r.state.Revoked),
		Winners:  maps.Clone(r.state.Winners),
	}
	for k := range touched {
		delete(next.Entities, k)
		delete(next.Winners, k)
		r.acc[k].publish(next, k)
	}
	r.state = next
	return next, true
}
