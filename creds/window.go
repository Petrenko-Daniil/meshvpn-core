package creds

import (
	"cmp"
	"math"
	"slices"
)

// Acceptance window (§5.2, §5.1a, ADR-0030). A node accepts a credential
// tuple (g, c, c_d, s) — secret generation, global user credential
// generation, per-slot rotation counter, time slot — of one device slot
// (uid_N, d) while each part is current or inside its grace period. All times are Unix seconds and are
// passed in: the package never reads the clock.

// WindowState is what a node knows about one device slot at time Now. Every field
// must be non-negative.
type WindowState struct {
	Now int64

	// Interval is the rotation period of a timer tariff, 0 for event-only
	// rotation (then s is always 0). SoftExpiry is how long a subscription
	// may stay stale; the window keeps W = max(2, ceil(SoftExpiry/Interval))
	// past slots.
	Interval   int64
	SoftExpiry int64

	// G is the current secret generation; G-1 stays valid while
	// Now < GRotatedAt + GGrace.
	G          uint64
	GRotatedAt int64
	GGrace     int64

	// C is the current credential generation of the user; C-1 stays valid
	// while Now < CChangedAt + CGrace.
	C          uint64
	CChangedAt int64
	CGrace     int64

	// CD is the current rotation counter c_d of the device slot
	// (Device.slot_gen); CD-1 stays valid while Now < CDChangedAt + CDGrace.
	CD          uint64
	CDChangedAt int64
	CDGrace     int64
}

// Tuple is a credential coordinate (g, c, c_d, s).
type Tuple struct {
	G, C, CD, S uint64
}

// Reason is the outcome of Accept: ReasonOK, or the first failing check in
// the order secret generation, credential generation, slot generation, time
// slot.
type Reason string

// Accept outcomes, as in spec/vectors/creds/window.json.
const (
	ReasonOK        Reason = "ok"
	ReasonSecretGen Reason = "secret_gen"
	ReasonCredGen   Reason = "cred_gen"
	ReasonSlotGen   Reason = "slot_gen"
	ReasonSlot      Reason = "slot"
)

func (st WindowState) check() error {
	for _, v := range []int64{st.Now, st.Interval, st.SoftExpiry, st.GRotatedAt, st.GGrace, st.CChangedAt, st.CGrace, st.CDChangedAt, st.CDGrace} {
		if v < 0 {
			return ErrBadInteger
		}
	}
	return checkInt(st.G, st.C, st.CD)
}

// Zero grace revokes immediately, even when the writer clock is ahead.
// Subtract to avoid overflow on a positive grace interval.
func within(now, at, grace int64) bool { return grace > 0 && (now < at || now-at < grace) }

func (st WindowState) prevGenOpen() bool {
	return st.G >= 1 && within(st.Now, st.GRotatedAt, st.GGrace)
}

func (st WindowState) prevCredOpen() bool {
	return st.C >= 1 && within(st.Now, st.CChangedAt, st.CGrace)
}

func (st WindowState) prevSlotGenOpen() bool {
	return st.CD >= 1 && within(st.Now, st.CDChangedAt, st.CDGrace)
}

// MaxTimerWindow is the largest W = max(2, ceil(soft_expiry/interval)) that
// InstalledSet enumerates (spec/creds §2): 30 days of one-hour slots fit.
const MaxTimerWindow = 1024

// TimerWindow returns W for a timer tariff; interval must not be zero.
func TimerWindow(interval, softExpiry uint64) uint64 {
	w := softExpiry / interval
	if softExpiry%interval != 0 {
		w++
	}
	return max(w, 2)
}

// slotRange returns the accepted slots [lo, hi] of a timer tariff.
func (st WindowState) slotRange() (lo, hi uint64) {
	iv := uint64(st.Interval)     //nolint:gosec // G115: checked non-negative
	now := uint64(st.Now)         //nolint:gosec // G115: checked non-negative
	soft := uint64(st.SoftExpiry) //nolint:gosec // G115: checked non-negative
	nowSlot := now / iv
	w := TimerWindow(iv, soft)
	if nowSlot > w {
		lo = nowSlot - w
	}
	return lo, nowSlot + 1
}

// Accept reports whether a node accepts tuple t. It returns ErrBadInteger
// for a state with negative or oversized fields.
func Accept(st WindowState, t Tuple) (Reason, error) {
	if err := st.check(); err != nil {
		return "", err
	}
	if t.G != st.G && (!st.prevGenOpen() || t.G != st.G-1) {
		return ReasonSecretGen, nil
	}
	if t.C != st.C && (!st.prevCredOpen() || t.C != st.C-1) {
		return ReasonCredGen, nil
	}
	if t.CD != st.CD && (!st.prevSlotGenOpen() || t.CD != st.CD-1) {
		return ReasonSlotGen, nil
	}
	if st.Interval == 0 {
		if t.S == 0 {
			return ReasonOK, nil
		}
		return ReasonSlot, nil
	}
	lo, hi := st.slotRange()
	if lo <= t.S && t.S <= hi {
		return ReasonOK, nil
	}
	return ReasonSlot, nil
}

// WindowSet is what a node pre-installs into the engine for one device
// slot and protocol.
type WindowSet struct {
	// Tuples are sorted by (g, c, c_d, s). For protocols other than AWG they are
	// exactly the tuples Accept accepts.
	Tuples []Tuple
	// NextChangeAt is the earliest time > Now at which the set changes
	// without new operations; valid only if HasNext.
	NextChangeAt int64
	HasNext      bool
}

func knownProtocol(p Protocol) bool { return slices.Contains(Protocols, p) }

// InstalledSet returns the tuples a node installs for one device slot and
// protocol p: G x C x C_d x S. AWG keeps one peer per (uid_N, d, c_d) whose
// tunnel IP depends only on (uid_N, d, c_d), so for AWG G = {g}, C = {c}, and
// S = {0} (ADR-0030): only c_d_grace yields a second peer, and g_grace /
// c_grace / timer slot boundaries never change the AWG set.
func InstalledSet(st WindowState, p Protocol) (WindowSet, error) {
	if !knownProtocol(p) {
		return WindowSet{}, ErrUnknownProtocol
	}
	if err := st.check(); err != nil {
		return WindowSet{}, err
	}
	// Bound the enumeration below before allocating anything.
	if p != AWG && st.Interval != 0 && TimerWindow(uint64(st.Interval), uint64(st.SoftExpiry)) > MaxTimerWindow { //nolint:gosec // G115: checked non-negative
		return WindowSet{}, ErrBadInteger
	}
	var out WindowSet
	note := func(at int64) {
		if !out.HasNext || at < out.NextChangeAt {
			out.NextChangeAt, out.HasNext = at, true
		}
	}
	gens := []uint64{st.G}
	if p != AWG && st.prevGenOpen() {
		gens = append(gens, st.G-1)
		note(satAdd(st.GRotatedAt, st.GGrace))
	}
	credGens := []uint64{st.C}
	if p != AWG && st.prevCredOpen() {
		credGens = append(credGens, st.C-1)
		note(satAdd(st.CChangedAt, st.CGrace))
	}
	slotGens := []uint64{st.CD}
	if st.prevSlotGenOpen() {
		slotGens = append(slotGens, st.CD-1)
		note(satAdd(st.CDChangedAt, st.CDGrace))
	}
	lo, hi := uint64(0), uint64(0)
	if st.Interval != 0 && p != AWG {
		lo, hi = st.slotRange()
		// (now_slot+1)*interval: the start of the next slot, > Now.
		note(satAdd(st.Now-st.Now%st.Interval, st.Interval))
	}
	for _, g := range gens {
		for _, c := range credGens {
			for _, cd := range slotGens {
				for s := lo; s <= hi; s++ {
					out.Tuples = append(out.Tuples, Tuple{g, c, cd, s})
				}
			}
		}
	}
	slices.SortFunc(out.Tuples, compareTuples)
	return out, nil
}

// satAdd adds non-negative a and b, saturating at the int64 maximum.
func satAdd(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func compareTuples(a, b Tuple) int {
	if r := cmp.Compare(a.G, b.G); r != 0 {
		return r
	}
	if r := cmp.Compare(a.C, b.C); r != 0 {
		return r
	}
	if r := cmp.Compare(a.CD, b.CD); r != 0 {
		return r
	}
	return cmp.Compare(a.S, b.S)
}
