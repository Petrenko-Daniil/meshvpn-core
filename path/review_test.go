package path

import (
	"testing"
	"time"
)

// Tests for the defects claimed by the independent review of core/path v1
// (an internal review, not published). Each test reproduces the claimed
// scenario; the numbers refer to the defects listed in that review.

// newEng3: P0 (n1, 60 ms), P1 (n2, 100 ms), P2 (n3, 150 ms), none warm.
func newEng3(t *testing.T) (*Engine, *fakeClock) {
	t.Helper()
	clk := &fakeClock{ms: 1_800_000_000_000}
	e := New(DefaultConfig(), clk, nil)
	e.SetPaths([]Candidate{
		{Spec: spec("P0", "n1", "reality", false), Prior: 60 * time.Millisecond},
		{Spec: spec("P1", "n2", "xhttp", false), Prior: 100 * time.Millisecond},
		{Spec: spec("P2", "n3", "hy2", false), Prior: 150 * time.Millisecond},
	})
	return e, clk
}

func failPath(e *Engine, id PathID) {
	e.Observe(Event{DialFailed: &DialFailed{Path: id, Cause: "timeout"}})
	e.Observe(Event{DialFailed: &DialFailed{Path: id, Cause: "timeout"}})
}

// #1: with every path failed the decision must still carry a hedged backup,
// otherwise a revived non-primary path is not found until its backoff ends.
func TestReviewAllFailedKeepsHedgedBackup(t *testing.T) {
	e, _ := newEng3(t)
	verifyAll(t, e)
	for _, id := range []PathID{"P0", "P1", "P2"} {
		failPath(e, id)
	}
	d := route(e, 1, "")
	if d.Path != "P0" || d.Reason != ReasonAllFailed {
		t.Fatalf("decision %+v", d)
	}
	if d.Backup == "" || d.HedgeDelay == 0 {
		t.Fatalf("all-failed decision without a hedged backup: %+v", d)
	}
	// The backup wins the hedged dial: it is recovering now and takes over.
	e.Observe(Event{ConnOpened: &ConnOpened{Conn: 1, Path: d.Backup, DialTime: 200 * time.Millisecond, Hedged: true}})
	mustState(t, e, d.Backup, Recovering)
	if d2 := route(e, 2, ""); d2.Path != d.Backup {
		t.Fatalf("after the backup revived: %+v", d2)
	}
}

func inFlight(e *Engine, id PathID) bool {
	for _, s := range e.Status() {
		if s.Path == id {
			return s.ProbeInFlight
		}
	}
	return false
}

// #3a: a late result of a lost probe must not complete the probe that
// replaced it (nor move the path).
func TestReviewStaleProbeResultIgnored(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	e.Observe(Event{DialFailed: &DialFailed{Path: "A", Cause: "rst"}})
	p1 := actions(e.Tick(), ActProbe)
	if len(p1) != 1 || p1[0].Path != "A" {
		t.Fatalf("want probe #1 of A: %+v", p1)
	}
	clk.Advance(6100 * time.Millisecond)
	e.Tick() // probe #1 lost: A failed
	mustState(t, e, "A", Failed)
	clk.Advance(1500 * time.Millisecond)
	p2 := actions(e.Tick(), ActProbe)
	if len(p2) != 1 || p2[0].Path != "A" {
		t.Fatalf("want probe #2 of A: %+v", p2)
	}
	if p1[0].Probe.ID == p2[0].Probe.ID {
		t.Fatalf("probe ids must differ: %d", p1[0].Probe.ID)
	}
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: p1[0].Probe.ID, Path: "A", Kind: ProbeLight, OK: true, RTT: 100 * time.Millisecond}})
	mustState(t, e, "A", Failed)
	if !inFlight(e, "A") {
		t.Fatal("stale result completed the probe in flight")
	}
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: p2[0].Probe.ID, Path: "A", Kind: ProbeLight, OK: true, RTT: 100 * time.Millisecond}})
	mustState(t, e, "A", Recovering)
}

// #3b: a failure of a probe started before a connection proved the path
// alive must not fail the path again and close that connection.
func TestReviewProbeFailureOlderThanRevivalIgnored(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	failPath(e, "B") // B is warm: its probes ride the warm connection
	e.Tick()
	clk.Advance(1500 * time.Millisecond)
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "B" {
		t.Fatalf("want backoff probe of B: %+v", p)
	}
	clk.Advance(time.Second)
	opened(e, 2, "B") // a dial over B succeeded meanwhile
	mustState(t, e, "B", Recovering)
	clk.Advance(2 * time.Second)
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: p[0].Probe.ID, Path: "B", Kind: ProbeLight, Cause: "timeout"}})
	mustState(t, e, "B", Recovering)
	if c := actions(e.Tick(), ActClosePath); len(c) != 0 {
		t.Fatalf("live conn closed by a stale failure: %+v", c)
	}
}

func stallConn(e *Engine, clk *fakeClock, c ConnID, id PathID) {
	sent := clk.T()
	clk.Advance(1600 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: c, Path: id, TxBytes: 100, PendingSince: sent}})
}

func TestReviewFreezeFailureNeedsDeepProbeToRecover(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "B")
	clk.Advance(100 * time.Millisecond) // the request is newer than B's warm-check probe
	stallConn(e, clk, 1, "B")
	mustState(t, e, "B", Healthy) // the symptom alone is no verdict
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Probe.Kind != ProbeDeep {
		t.Fatalf("want deep confirm: %+v", p)
	}
	probeFail(e, "B")
	mustState(t, e, "B", Failed)
	e.Tick()
	clk.Advance(1500 * time.Millisecond)
	p = actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "B" || p[0].Probe.Kind != ProbeDeep {
		t.Fatalf("recovery probe after a freeze must be deep: %+v", p)
	}
}

func TestReviewNoConnKeepsDeepConfirm(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	stallConn(e, clk, 1, "A")
	if p := actions(e.Tick(), ActProbe); len(p) != 1 || p[0].Probe.Kind != ProbeDeep {
		t.Fatalf("want deep: %+v", p)
	}
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: inflightID(e, "A"), Path: "A", Cause: CauseNoConn}})
	clk.Advance(time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: clk.T().Add(-2600 * time.Millisecond)}})
	if p := actions(e.Tick(), ActProbe); len(p) != 1 || p[0].Probe.Kind != ProbeDeep {
		t.Fatalf("confirm of a stall degraded: %+v", p)
	}
}

func TestReviewStallOnLatencySuspectNeedsDeep(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	e.move(e.paths["A"], Suspect, ReasonLatency, "test", e.now())
	stallConn(e, clk, 1, "A")
	clk.Advance(5 * time.Second)
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Probe.Kind != ProbeDeep {
		t.Fatalf("stall on a latency-suspect path confirmed by: %+v", p)
	}
}

func TestReviewRxGapDuringKeepaliveNotLatched(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	route(e, 1, "")
	opened(e, 1, "A")
	clk.Advance(30 * time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", RxBytes: 1 << 20, LastRx: clk.T()}})
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Reason != ReasonKeepalive {
		t.Fatalf("want keepalive: %+v", p)
	}
	frozen := clk.T().Add(200 * time.Millisecond)
	clk.Advance(1700 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", RxBytes: 1 << 20, LastRx: frozen}})
	probeOK(e, "A", ProbeLight, 100*time.Millisecond) // light keepalive passes the freeze
	clk.Advance(time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", RxBytes: 1 << 20, LastRx: frozen}})
	p = actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Probe.Kind != ProbeDeep || p[0].Reason != ReasonRxGap {
		t.Fatalf("rx gap latched without a deep probe: %+v", p)
	}
}

func TestReviewStalledStickyOnFailedPathClosed(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	e.Route(ConnMeta{Conn: 1, Network: NetTCP, Class: ClassSticky, Destination: "bank.example"})
	opened(e, 1, "A")
	failPath(e, "A")
	if c := actions(e.Tick(), ActCloseConn); len(c) != 0 {
		t.Fatalf("sticky closed at once: %+v", c)
	}
	stallConn(e, clk, 1, "A")
	c := actions(e.Tick(), ActCloseConn)
	if len(c) != 1 || c[0].Conn != 1 {
		t.Fatalf("stalled sticky conn on a failed path not closed: %+v", c)
	}
}

func countTLS(acts []Action, id PathID) int {
	n := 0
	for _, a := range actions(acts, ActProbe) {
		if a.Path == id && a.Probe.NewHandshake {
			n++
		}
	}
	return n
}

func TestReviewFailedFormerPrimaryUsesTLSBudget(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e) // A's verify probe spent n1's handshake at t0
	route(e, 1, "")
	opened(e, 1, "A")
	failPath(e, "A")
	e.Tick()
	e.Observe(Event{ConnClosed: &ConnClosed{Conn: 1, Path: "A"}})
	n := 0
	ticks := int(e.cfg.NewTLSInterval/(250*time.Millisecond)) - 4 // just short of the interval
	for range ticks {
		clk.Advance(250 * time.Millisecond)
		acts := e.Tick()
		n += countTLS(acts, "A")
		for _, a := range actions(acts, ActProbe) {
			if a.Path == "A" {
				probeFail(e, "A")
			}
		}
	}
	if n > 0 {
		t.Fatalf("%d new handshakes to n1 within NewTLSInterval of the last one", n)
	}
}

func TestReviewDialFailedPathNotRepairedOverOldConn(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	e.Route(ConnMeta{Conn: 1, Network: NetTCP, Class: ClassSticky, Destination: "bank.example"})
	opened(e, 1, "A")
	failPath(e, "A")
	e.Tick()
	for range 40 {
		clk.Advance(250 * time.Millisecond)
		for _, a := range actions(e.Tick(), ActProbe) {
			if a.Path == "A" && !a.Probe.NewHandshake {
				t.Fatalf("dial-failed path probed over an old conn: %+v", a)
			}
		}
	}
}

func TestReviewSetPathsFreesTLSSlot(t *testing.T) {
	e, _ := newEng(t)
	p := actions(e.Tick(), ActProbe)
	if len(p) == 0 || p[0].Path != "A" || !p[0].Probe.NewHandshake {
		t.Fatalf("want TLS verify probe of A: %+v", p)
	}
	e.SetPaths([]Candidate{{Spec: spec("B", "n2", "xhttp", true), Prior: 150 * time.Millisecond}})
	if b := e.tls["n1"]; b != nil && b.inflight != 0 {
		t.Fatalf("leaked in-flight TLS slot: %d", b.inflight)
	}
}

func TestReviewDialFailuresForgottenAfterRecovery(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	failPath(e, "B")
	e.Tick()
	clk.Advance(1500 * time.Millisecond)
	e.Tick()
	probeOK(e, "B", ProbeLight, 150*time.Millisecond)
	mustState(t, e, "B", Recovering)
	clk.Advance(10 * time.Second)
	e.Tick()
	probeOK(e, "B", ProbeDeep, 150*time.Millisecond)
	mustState(t, e, "B", Healthy)
	e.Observe(Event{DialFailed: &DialFailed{Path: "B", Cause: "rst"}})
	mustState(t, e, "B", Suspect)
}

func TestReviewOuterRTTNotUsedAsPathCost(t *testing.T) {
	e, clk := newEng(t)
	e.SetPaths([]Candidate{
		{Spec: PathSpec{ID: "M", Hops: []Hop{{Node: "n1", Transport: "reality"}, {Node: "x1"}}, CarryUDP: true}, Prior: 140 * time.Millisecond},
		{Spec: spec("B", "n2", "xhttp", true), Prior: 100 * time.Millisecond},
	})
	opened(e, 1, "M")
	probeOK(e, "M", ProbeLight, 140*time.Millisecond)
	for range 30 {
		clk.Advance(time.Second)
		e.Observe(Event{SocketInfo: &SocketSample{Path: "M", RTT: 20 * time.Millisecond}})
	}
	if c := e.Status()[0].Cost; c < 100*time.Millisecond {
		t.Fatalf("multi-hop cost %v taken from the client→entry RTT", c)
	}
}

func TestReviewDialVerifiedPathNoPenalty(t *testing.T) {
	e, _ := newEng(t)
	opened(e, 1, "A")
	if c := e.Status()[0].Cost; c != 100*time.Millisecond {
		t.Fatalf("dial-verified A cost %v; want its prior", c)
	}
}
