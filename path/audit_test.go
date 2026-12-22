package path

import (
	"fmt"
	"testing"
	"time"
)

func TestBackwardClockJumpKeepsProbingAndFreezeDetection(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	route(e, 1, "example.com")
	opened(e, 1, "A")

	// Establish a passed deep probe before the backward clock jump so
	// lastDeepStart would mask symptoms if e.now() jumped backward.
	clk.Advance(time.Second)
	e.wantProbe(e.paths["A"], ProbeDeep, ReasonWarmCheck)
	e.Tick()
	probeOK(e, "A", ProbeDeep, 100*time.Millisecond)

	// Fail B so it has a pending backoff deadline and a route entry to expire.
	route(e, 2, "other.example")
	failPath(e, "B")
	e.Tick()
	mustState(t, e, "B", Failed)

	// Simulate an NTP step backward by 1 hour (observed on the next tick).
	clk.Advance(-time.Hour)
	e.Tick()

	// After 1.5s, B's backoff probe must fire on schedule (not wait 1 hour).
	clk.Advance(1500 * time.Millisecond)
	p := actions(e.Tick(), ActProbe)
	foundB := false
	for _, a := range p {
		if a.Path == "B" {
			foundB = true
		}
	}
	if !foundB {
		t.Fatalf("after backward clock jump, failed path B was not probed: %+v", p)
	}

	// Route entry for conn 2 (never opened) and exit pin must expire on schedule.
	// Close conn 1 first so no unanswered keepalive probe fails A while advancing
	// past routeTTL and PinTTL.
	e.Observe(Event{ConnClosed: &ConnClosed{Conn: 1, Path: "A"}})
	clk.Advance(routeTTL + time.Second)
	e.Tick()
	if _, ok := e.route[2]; ok {
		t.Fatal("stale routed entry not expired after backward clock jump")
	}
	clk.Advance(e.cfg.PinTTL)
	e.Tick()
	if _, ok := e.PinnedExit("example.com"); ok {
		t.Fatal("exit pin not expired after backward clock jump")
	}
	mustState(t, e, "A", Healthy)

	// A new connection opened after the backward jump must see accurate elapsed
	// time (not 1h+500ms false stall, and real freeze detection at 1.6s).
	route(e, 3, "")
	opened(e, 3, "A")
	sent := clk.T()
	clk.Advance(500 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 3, Path: "A", TxBytes: 100, PendingSince: sent}})
	for _, a := range actions(e.Tick(), ActProbe) {
		if a.Path == "A" && a.Probe.Kind == ProbeDeep {
			t.Fatalf("spurious deep confirm probe after 500ms post-jump: %+v", a)
		}
		if a.Path == "A" && a.Reason == ReasonKeepalive {
			probeOK(e, "A", ProbeLight, 100*time.Millisecond)
		}
	}
	clk.Advance(1200 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 3, Path: "A", TxBytes: 100, PendingSince: sent}})
	var deepA *Action
	for _, a := range actions(e.Tick(), ActProbe) {
		if a.Path == "A" && a.Probe.Kind == ProbeDeep {
			ac := a
			deepA = &ac
		}
	}
	if deepA == nil {
		t.Fatal("expected deep confirm probe for stalled post-jump connection")
	}
	probeFail(e, "A")
	mustState(t, e, "A", Failed)
}

func TestBackwardClockJumpLostProbeTimesOut(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	e.Observe(Event{DialFailed: &DialFailed{Path: "A", Cause: "rst"}})
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "A" {
		t.Fatalf("want probe of A: %+v", p)
	}
	// Jump backward 1h while the probe is in flight (observed on a tick),
	// then advance past 2*ProbeTimeout.
	clk.Advance(-time.Hour)
	e.Tick()
	clk.Advance(2*e.cfg.ProbeTimeout + 100*time.Millisecond)
	e.Tick()
	mustState(t, e, "A", Failed)
	if b := e.tls["n1"]; b != nil && b.inflight != 0 {
		t.Fatalf("leaked inflight TLS slot after backward jump: %d", b.inflight)
	}
}

func TestBackwardClockJumpPreJumpConnNotMasked(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	// Request sent before the clock jump.
	sent := clk.T()
	clk.Advance(-time.Hour)
	e.Tick()
	clk.Advance(1600 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent}})
	var deepA bool
	for _, a := range actions(e.Tick(), ActProbe) {
		if a.Path == "A" && a.Probe.Kind == ProbeDeep {
			deepA = true
		}
	}
	if !deepA {
		t.Fatal("stalled pre-jump connection did not trigger deep confirm probe")
	}
}

func TestSetPathsPrunesRemovedEntryTLSBudgets(t *testing.T) {
	clk := &fakeClock{ms: 1_800_000_000_000}
	e := New(DefaultConfig(), clk, nil)

	for i := range 20 {
		id := PathID(fmt.Sprintf("P%d", i))
		node := fmt.Sprintf("n%d", i)
		e.SetPaths([]Candidate{{Spec: spec(id, node, "reality", false), Prior: 100 * time.Millisecond}})
		p := actions(e.Tick(), ActProbe)
		if len(p) != 1 {
			t.Fatalf("iter %d: want 1 probe, got %+v", i, p)
		}
		probeOK(e, id, ProbeLight, 100*time.Millisecond)
	}

	// Replace with a single new path; within NewTLSInterval removed budgets may
	// stay to preserve rate limiting if re-added, so test both behaviors.
	e.SetPaths([]Candidate{{Spec: spec("P19", "n19", "reality", false), Prior: 100 * time.Millisecond}})
	if _, ok := e.tls["n0"]; !ok {
		// Okay if pruned immediately only when past NewTLSInterval; n0 was just probed.
		t.Fatalf("entry n0 pruned before NewTLSInterval elapsed")
	}

	clk.Advance(e.cfg.NewTLSInterval + time.Second)
	e.Tick()
	if len(e.tls) > 1 {
		t.Fatalf("e.tls retained removed entries past NewTLSInterval: len=%d", len(e.tls))
	}
}

func TestSlowDialEpisodeClearedOnFailureAndRecovery(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	route(e, 1, "")
	opened(e, 1, "A")

	// Open a slow-dial episode on A (backup B wins conn 2) and record 1 failed handshake probe.
	d := route(e, 2, "")
	if d.Path != "A" || d.Backup != "B" {
		t.Fatalf("unexpected route: %+v", d)
	}
	clk.Advance(1500 * time.Millisecond)
	e.Observe(Event{ConnOpened: &ConnOpened{Conn: 2, Path: "B", DialTime: 150 * time.Millisecond, Hedged: true}})
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "A" || p[0].Reason != ReasonDialSlow {
		t.Fatalf("want slow-dial probe: %+v", p)
	}
	probeFail(e, "A")
	mustState(t, e, "A", Healthy)

	// Path fails and recovers via probes (no non-hedged ConnOpened).
	failPath(e, "A")
	mustState(t, e, "A", Failed)
	e.Tick()
	clk.Advance(e.cfg.NewTLSInterval + time.Second)
	e.Tick()
	probeOK(e, "A", ProbeLight, 100*time.Millisecond)
	mustState(t, e, "A", Recovering)
	clk.Advance(e.cfg.RecoverWindow * 4)
	e.Tick()
	probeOK(e, "A", ProbeDeep, 100*time.Millisecond)
	mustState(t, e, "A", Healthy)

	// Slow-dial state must be cleared: hedgeDelay is no longer pinned to HedgeMin,
	// and a single slow dial does not demote A immediately.
	e.paths["A"].dialEWMA = 250 * time.Millisecond
	if got := e.hedgeDelay(e.paths["A"]); got != 750*time.Millisecond {
		t.Fatalf("hedgeDelay = %v; want 750ms (slow episode still active)", got)
	}
	if e.paths["A"].slowFails != 0 {
		t.Fatalf("slowFails = %d; want 0 after recovery", e.paths["A"].slowFails)
	}
}
