package hlc

import (
	"testing"

	"pgregory.net/rapid"
)

// fakeTime is a manually driven Unix-ms time source.
type fakeTime struct{ ms int64 }

func (f *fakeTime) now() int64 { return f.ms }

func TestEncoding(t *testing.T) {
	ts := New(0x123456789abc, 0xdef0)
	if ts.Uint64() != 0x123456789abcdef0 {
		t.Fatalf("encoding = %#x", ts.Uint64())
	}
	if ts.Physical() != 0x123456789abc || ts.Logical() != 0xdef0 {
		t.Fatalf("decode = %d.%d", ts.Physical(), ts.Logical())
	}
	if FromUint64(ts.Uint64()) != ts {
		t.Fatal("round trip")
	}
	if New(5, 0xffff).Compare(New(6, 0)) != -1 || New(6, 0).Compare(New(5, 0xffff)) != 1 ||
		New(6, 1).Compare(New(6, 1)) != 0 {
		t.Fatal("ordering: physical must dominate logical")
	}
}

func TestNewRejectsOutOfRange(t *testing.T) {
	for _, p := range []int64{-1, MaxPhysical + 1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("New(%d) did not panic", p)
				}
			}()
			New(p, 0)
		}()
	}
}

func TestDeferredFarFuture(t *testing.T) {
	ft := &fakeTime{ms: 1_000_000}
	c := NewClock(ft.now)
	before := c.Now()
	remote := New(ft.ms+DefaultMaxFuture+1, 0)
	got, deferred := c.Observe(remote)
	if !deferred || got != before || c.Last() != before {
		t.Fatalf("far-future remote: got %v deferred=%v last=%v, want %v deferred", got, deferred, c.Last(), before)
	}
	// Exactly at the bound is accepted.
	edge := New(ft.ms+DefaultMaxFuture, 7)
	got, deferred = c.Observe(edge)
	if deferred || got != New(edge.Physical(), 8) {
		t.Fatalf("edge remote: got %v deferred=%v", got, deferred)
	}
	// Once local time catches up, the earlier deferred remote is accepted.
	ft.ms += 10
	if _, deferred := c.Observe(remote); deferred {
		t.Fatal("remote still deferred after time caught up")
	}
}

func TestOverflowBorrowsNextMillisecond(t *testing.T) {
	ft := &fakeTime{ms: 500}
	c := NewClock(ft.now)
	got, _ := c.Observe(New(500, MaxLogical-1))
	if got != New(500, MaxLogical) {
		t.Fatalf("got %v", got)
	}
	// Wall time is frozen: the clock moves to the next HLC millisecond
	// instead of waiting for the wall clock.
	if next := c.Now(); next != New(501, 0) {
		t.Fatalf("after overflow: %v, want 501.0", next)
	}
	// Wall time catches up: the clock follows it again.
	ft.ms = 600
	if next := c.Now(); next != New(600, 0) {
		t.Fatalf("after catch-up: %v, want 600.0", next)
	}
}

func TestOverflowOnObserve(t *testing.T) {
	ft := &fakeTime{ms: 10}
	c := NewClock(ft.now)
	got, deferred := c.Observe(New(10, MaxLogical))
	if deferred || got != New(11, 0) {
		t.Fatalf("got %v deferred=%v, want 11.0", got, deferred)
	}
}

func TestAheadAlarm(t *testing.T) {
	ft := &fakeTime{ms: 1_000_000}
	var alarms []int64
	var c *Clock
	c = NewClock(ft.now, WithAheadAlarm(DefaultMaxFuture, func(ahead int64) {
		c.Last() // the alarm runs without the mutex held
		alarms = append(alarms, ahead)
	}))
	c.Observe(New(ft.ms+DefaultMaxFuture-1, MaxLogical)) // lead = Δ: no alarm
	if len(alarms) != 0 {
		t.Fatalf("alarm at lead Δ: %v", alarms)
	}
	c.Observe(New(ft.ms+DefaultMaxFuture, MaxLogical)) // lead = Δ+1
	if len(alarms) != 1 || alarms[0] != DefaultMaxFuture+1 {
		t.Fatalf("alarms = %v, want [Δ+1]", alarms)
	}
}

func TestWithStart(t *testing.T) {
	ft := &fakeTime{ms: 10}
	c := NewClock(ft.now, WithStart(New(20, 3)))
	if got := c.Now(); got != New(20, 4) {
		t.Fatalf("got %v, want 20.4", got)
	}
}

// model drives a Clock with a random time source (which may also go
// backwards, as real wall clocks do) and random remote timestamps.
//
// The time source counts its reads. A call that waited for the wall clock
// would have to read it more than once (the time source is the only way the
// clock can learn that time moved), so "exactly one read per Now/Observe" is
// the property "Now and Observe never wait". The time source never advances
// by itself, so a waiting clock would also hang the test.
type model struct {
	ft       *countingTime
	clock    *Clock
	backstep int64 // total ms the wall clock has stepped backwards
	events   int64 // Now and accepted Observe calls so far
}

func newModel(t *rapid.T) *model {
	ft := &countingTime{ms: rapid.Int64Range(0, 1<<40).Draw(t, "start"), limit: -1}
	m := &model{ft: ft}
	m.clock = NewClock(ft.now)
	return m
}

// checkCall asserts that the last Now/Observe read the time source once and
// that the clock's lead over wall time stays within the bound from the package
// comment: MaxFuture+1 ms from remotes, plus backward steps of the wall clock,
// plus 1 ms per 65 536 events.
func (m *model) checkCall(t *rapid.T, what string) {
	if m.ft.reads != 1 {
		t.Fatalf("%s read the time source %d times, want 1", what, m.ft.reads)
	}
	m.ft.reads = 0
	bound := DefaultMaxFuture + 1 + m.backstep + m.events/(MaxLogical+1) + 1
	if lead := m.clock.Last().Physical() - m.ft.ms; lead > bound {
		t.Fatalf("%s: clock %v leads wall time %d by %d ms, bound %d", what, m.clock.Last(), m.ft.ms, lead, bound)
	}
}

func (m *model) step(t *rapid.T) {
	switch rapid.IntRange(0, 3).Draw(t, "op") {
	case 0: // time moves (forwards or a little backwards)
		old := m.ft.ms
		m.ft.ms = max(0, m.ft.ms+rapid.Int64Range(-2000, 2000).Draw(t, "dt"))
		m.backstep += max(0, old-m.ft.ms)
	case 1:
		prev := m.clock.Last()
		m.ft.reads = 0
		got := m.clock.Now()
		m.events++
		m.checkCall(t, "Now")
		if got <= prev {
			t.Fatalf("Now not monotonic: %v after %v", got, prev)
		}
	default:
		prev := m.clock.Last()
		// Remote physical time around local time, including far future and
		// near-overflow logical counters.
		rp := max(0, m.ft.ms+rapid.Int64Range(-DefaultMaxFuture*2, DefaultMaxFuture*2).Draw(t, "rdt"))
		rl := rapid.OneOf(rapid.Uint16(), rapid.Uint16Range(MaxLogical-3, MaxLogical)).Draw(t, "rl")
		remote := New(rp, rl)
		farFuture := rp-m.ft.ms > DefaultMaxFuture
		m.ft.reads = 0
		got, deferred := m.clock.Observe(remote)
		if !deferred {
			m.events++
		}
		m.checkCall(t, "Observe")
		if deferred != farFuture {
			t.Fatalf("deferred=%v for remote %v at local %d", deferred, remote, m.ft.ms)
		}
		if deferred {
			if got != prev || m.clock.Last() != prev {
				t.Fatalf("deferred remote changed clock: %v -> %v", prev, m.clock.Last())
			}
			return
		}
		if got <= prev {
			t.Fatalf("Observe moved clock backwards or stalled: %v after %v", got, prev)
		}
		if got <= remote {
			t.Fatalf("local %v not greater than observed remote %v", got, remote)
		}
		if got != m.clock.Last() {
			t.Fatalf("returned %v but Last is %v", got, m.clock.Last())
		}
	}
}

func TestClockProperties(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		m := newModel(t)
		n := rapid.IntRange(1, 200).Draw(t, "steps")
		for range n {
			m.step(t)
		}
	})
}

// countingTime is a time source that counts reads. If it is read more than
// limit times without being reset, it jumps far forward so that a clock stuck
// waiting for wall time is released and the test can report the failure
// instead of hanging.
type countingTime struct {
	ms    int64
	reads int
	limit int
}

func (c *countingTime) now() int64 {
	c.reads++
	if c.reads == c.limit {
		c.ms += 2 * DefaultMaxFuture
	}
	return c.ms
}

// TestSaturatedRemoteDoesNotStallClock is a regression test: one remote
// timestamp (now+Δ−1 ms, 65535), which is within MaxFuture and therefore
// accepted, must not make the clock wait for wall time to reach now+Δ.
func TestSaturatedRemoteDoesNotStallClock(t *testing.T) {
	ct := &countingTime{ms: 1_000_000, limit: 100}
	start := ct.ms
	c := NewClock(ct.now)
	remote := New(start+DefaultMaxFuture-1, MaxLogical)

	got, deferred := c.Observe(remote)
	if deferred {
		t.Fatalf("remote within MaxFuture was deferred")
	}
	if ct.reads != 1 {
		t.Fatalf("Observe read the time source %d times, want 1 (it waited for wall time)", ct.reads)
	}
	if got <= remote || got.Physical() > start+DefaultMaxFuture {
		t.Fatalf("Observe = %v, want > %v and physical <= now+Δ", got, remote)
	}

	ct.reads = 0
	next := c.Now()
	if ct.reads != 1 {
		t.Fatalf("Now read the time source %d times, want 1 (it waited for wall time)", ct.reads)
	}
	if next <= got || next.Physical() > start+DefaultMaxFuture {
		t.Fatalf("Now = %v after %v, want strictly greater and physical <= now+Δ", next, got)
	}
}
