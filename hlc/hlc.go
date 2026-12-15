// Package hlc implements the hybrid logical clock of docs/CONTROL_PLANE.md §1
// and §4.5: 48 bits of physical Unix milliseconds plus a 16-bit logical
// counter, packed into a totally ordered uint64.
//
// Two rules differ from the textbook HLC (Kulkarni et al., 2014):
//
//   - A remote timestamp more than MaxFuture ahead of the local physical clock
//     is reported as deferred and does not advance the local clock. Otherwise a
//     single op dated "+10 years" would drag the whole network's clocks forward.
//   - When the logical counter would overflow, the clock moves to the next
//     HLC millisecond (physical part +1, counter 0) instead of wrapping the
//     counter. It never waits for the wall clock: the physical part of an HLC
//     may run ahead of wall time, as it already does after observing a remote
//     from the near future. A clock that waited instead could be frozen for
//     up to MaxFuture by one remote (now+MaxFuture−1, 65535).
//
// How far the clock can run ahead of wall time: an accepted remote has
// physical part at most now+MaxFuture, so Observe moves the clock to at most
// now+MaxFuture+1 ms. Beyond that the clock advances by 1 ms only per 65 536
// further events, or when the wall clock steps backwards. WithAheadAlarm
// reports when the lead exceeds a threshold.
//
// Now and Observe read the time source exactly once and never block apart from
// the mutex, which is held only for that constant-time update.
//
// The clock reads time only through an injected func() int64, so it runs
// unchanged under the simulator.
package hlc

import (
	"fmt"
	"sync"
)

const (
	logicalBits = 16
	// MaxLogical is the largest logical counter value.
	MaxLogical = 1<<logicalBits - 1
	// MaxPhysical is the largest physical time (Unix ms) that fits in 48 bits.
	MaxPhysical = 1<<48 - 1
	// DefaultMaxFuture is Δ from CONTROL_PLANE §4.5, in milliseconds.
	DefaultMaxFuture = int64(5 * 60 * 1000)
)

// Timestamp is an HLC value: physical milliseconds in the high 48 bits and the
// logical counter in the low 16 bits. Comparing the uint64 values compares the
// timestamps.
type Timestamp uint64

// New packs physical milliseconds and a logical counter. It panics if physical
// does not fit in 48 bits.
func New(physical int64, logical uint16) Timestamp {
	if physical < 0 || physical > MaxPhysical {
		panic(fmt.Sprintf("hlc: physical time %d out of 48-bit range", physical))
	}
	return Timestamp(uint64(physical)<<logicalBits | uint64(logical))
}

// Physical returns the physical part in Unix milliseconds.
func (t Timestamp) Physical() int64 { return int64(uint64(t) >> logicalBits) }

// Logical returns the logical counter.
func (t Timestamp) Logical() uint16 { return uint16(t & MaxLogical) }

// Uint64 returns the wire encoding of t.
func (t Timestamp) Uint64() uint64 { return uint64(t) }

// FromUint64 decodes a wire-encoded timestamp. Every uint64 is valid.
func FromUint64(v uint64) Timestamp { return Timestamp(v) }

// Compare returns -1, 0 or +1 as t is less than, equal to or greater than u.
func (t Timestamp) Compare(u Timestamp) int {
	switch {
	case t < u:
		return -1
	case t > u:
		return 1
	}
	return 0
}

// Less reports whether t orders before u.
func (t Timestamp) Less(u Timestamp) bool { return t < u }

func (t Timestamp) String() string {
	return fmt.Sprintf("%d.%d", t.Physical(), t.Logical())
}

// Option configures a Clock.
type Option func(*Clock)

// WithMaxFuture sets how far (ms) a remote timestamp may be ahead of the local
// physical clock before it is deferred. Default DefaultMaxFuture.
func WithMaxFuture(ms int64) Option { return func(c *Clock) { c.maxFuture = ms } }

// WithAheadAlarm calls alarm(ahead) after any Now or Observe that leaves the
// clock more than thresholdMs ahead of the time source, where ahead is
// Last().Physical() minus the time read during that call. alarm runs after the
// clock's mutex is released, so it may call back into the clock. A sensible
// threshold is MaxFuture+1: an accepted remote alone cannot exceed it.
func WithAheadAlarm(thresholdMs int64, alarm func(ahead int64)) Option {
	return func(c *Clock) { c.aheadThreshold, c.alarm = thresholdMs, alarm }
}

// WithStart initialises the clock to a previously persisted timestamp, so a
// restarted node never issues a timestamp below one it issued before.
func WithStart(t Timestamp) Option { return func(c *Clock) { c.last = t } }

// Clock is a hybrid logical clock. It is safe for concurrent use.
type Clock struct {
	mu             sync.Mutex
	now            func() int64
	maxFuture      int64
	aheadThreshold int64
	alarm          func(ahead int64)
	last           Timestamp
}

// NewClock returns a clock reading Unix milliseconds from now.
func NewClock(now func() int64, opts ...Option) *Clock {
	c := &Clock{
		now:       now,
		maxFuture: DefaultMaxFuture,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Last returns the most recent timestamp issued or adopted by the clock.
func (c *Clock) Last() Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

func (c *Clock) physical() int64 {
	pt := c.now()
	if pt < 0 || pt > MaxPhysical {
		panic(fmt.Sprintf("hlc: time source returned %d, outside 48-bit range", pt))
	}
	return pt
}

// Now returns a timestamp for a local event, strictly greater than every
// timestamp the clock returned or observed before.
//
// Now never waits for the wall clock; see the package comment.
func (c *Clock) Now() Timestamp {
	c.mu.Lock()
	pt := c.physical()
	lp := c.last.Physical()
	if pt > lp {
		c.last = New(pt, 0)
	} else {
		c.last = next(lp, uint32(c.last.Logical())+1)
	}
	t := c.last
	c.mu.Unlock()
	c.checkAhead(t, pt)
	return t
}

// Observe merges a remote timestamp into the clock (HLC receive rule).
//
// If remote is more than MaxFuture ahead of the local physical clock it is
// deferred: the clock state is left untouched and Observe returns
// (Last(), true). The caller stores the op and re-observes it later.
//
// Otherwise Observe returns (t, false) with t greater than both remote and
// every earlier timestamp of this clock. Like Now, it never waits for the
// wall clock.
func (c *Clock) Observe(remote Timestamp) (Timestamp, bool) {
	c.mu.Lock()
	pt := c.physical()
	rp, lp := remote.Physical(), c.last.Physical()
	if rp-pt > c.maxFuture {
		t := c.last
		c.mu.Unlock()
		return t, true
	}
	m := max(pt, lp, rp)
	var logical uint32
	switch {
	case m == lp && m == rp:
		logical = uint32(max(c.last.Logical(), remote.Logical())) + 1
	case m == lp:
		logical = uint32(c.last.Logical()) + 1
	case m == rp:
		logical = uint32(remote.Logical()) + 1
	default:
		logical = 0
	}
	c.last = next(m, logical)
	t := c.last
	c.mu.Unlock()
	c.checkAhead(t, pt)
	return t, false
}

// next returns (phys, logical), or, if logical overflowed, the first timestamp
// of the next HLC millisecond, (phys+1, 0). It never consults the wall clock.
// New panics if phys+1 leaves the 48-bit range, which is unreachable in
// practice: from today it needs about 2^64 events.
func next(phys int64, logical uint32) Timestamp {
	if logical <= MaxLogical {
		return New(phys, uint16(logical))
	}
	return New(phys+1, 0)
}

// checkAhead fires the alarm if t is too far ahead of the wall time pt. Called
// without mu held.
func (c *Clock) checkAhead(t Timestamp, pt int64) {
	if c.alarm != nil {
		if ahead := t.Physical() - pt; ahead > c.aheadThreshold {
			c.alarm(ahead)
		}
	}
}
