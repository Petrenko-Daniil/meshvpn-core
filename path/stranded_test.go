package path

import (
	"testing"
	"time"
)

func stateOf(t *testing.T, e *Engine, id PathID) State {
	t.Helper()
	s, ok := e.State(id)
	if !ok {
		t.Fatalf("no path %s", id)
	}
	return s
}

// fail drops a path with two failed dials.
func fail(e *Engine, id PathID) {
	for c := range ConnID(2) {
		e.Observe(Event{DialFailed: &DialFailed{Conn: 900 + c, Path: id, Cause: "timeout"}})
	}
}

// probeDue runs the clock until Tick asks for a probe of id and returns it
// with the time that took.
func probeDue(t *testing.T, e *Engine, clk *fakeClock, id PathID, limit time.Duration) (ProbeSpec, time.Duration) {
	t.Helper()
	for d := time.Duration(0); d <= limit; d += 100 * time.Millisecond {
		for _, a := range e.Tick() {
			if a.Kind == ActProbe && a.Path == id {
				return a.Probe, d
			}
		}
		clk.Advance(100 * time.Millisecond)
	}
	t.Fatalf("no probe of %s within %s", id, limit)
	return ProbeSpec{}, 0
}

func answer(e *Engine, id PathID, spec ProbeSpec, ok bool) {
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: spec.ID, Path: id, Kind: spec.Kind, OK: ok, RTT: 100 * time.Millisecond}})
}

// With every path down, a recovering one has nothing to wait behind: one deep
// probe makes it healthy, and the other failed paths are retried at once.
func TestStrandedRecoversWithoutHoldDown(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	for range 4 { // flaps that would stretch the window to minutes
		fail(e, "A")
		fail(e, "B")
		for _, id := range []PathID{"A", "B"} {
			if got := stateOf(t, e, id); got != Failed {
				t.Fatalf("%s = %s, want failed", id, got)
			}
		}
		spec, d := probeDue(t, e, clk, "A", e.cfg.StrandedProbeInterval+e.cfg.NewTLSInterval+time.Second)
		t.Logf("failed path probed after %s", d)
		answer(e, "A", spec, true)
		if p := e.paths["B"]; p.state == Failed && p.nextProbe.After(clk.T()) {
			t.Fatalf("B still backed off for %s after A answered", p.nextProbe.Sub(clk.T()))
		}
		deep, d := probeDue(t, e, clk, "A", e.cfg.NewTLSInterval+e.cfg.ProbeInterval)
		if deep.Kind != ProbeDeep {
			t.Fatalf("probe of a recovering path is %v, want deep", deep.Kind)
		}
		answer(e, "A", deep, true)
		if got := stateOf(t, e, "A"); got != Healthy {
			t.Fatalf("A = %s %s after a deep probe, want healthy", got, d)
		}
	}
}

// With a proven path in use, the hold-down of a flapping one stays.
func TestRecoveryWindowHeldBehindProvenPath(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	fail(e, "A")
	spec, _ := probeDue(t, e, clk, "A", time.Minute)
	answer(e, "A", spec, true)
	if got := stateOf(t, e, "A"); got != Recovering {
		t.Fatalf("A = %s, want recovering", got)
	}
	// B is correlated with nothing and stays proven (rank 0).
	if e.stranded() {
		t.Fatal("stranded with a healthy verified path")
	}
	_, d := probeDue(t, e, clk, "A", e.cfg.RecoverWindow+time.Second)
	if d < e.cfg.RecoverWindow-time.Second {
		t.Fatalf("recovering path probed after %s, want the %s window", d, e.cfg.RecoverWindow)
	}
}
