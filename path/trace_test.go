package path

import (
	"strings"
	"testing"
	"time"
)

func TestDrainTraceBoundedAndResets(t *testing.T) {
	e := New(DefaultConfig(), &fakeClock{}, nil)
	for i := range traceCap + 10 {
		e.trace(TraceRecord{Kind: TraceCost, Num: map[string]float64{"i": float64(i)}})
	}
	recs, dropped := e.DrainTrace()
	if len(recs) != traceCap || dropped != 10 {
		t.Fatalf("got %d records, %d dropped; want %d, 10", len(recs), dropped, traceCap)
	}
	if recs[0].Num["i"] != 10 || recs[len(recs)-1].Num["i"] != float64(traceCap+9) {
		t.Fatalf("wrong ring order: first=%v last=%v; want 10..%d", recs[0].Num["i"], recs[len(recs)-1].Num["i"], traceCap+9)
	}
	if recs, dropped = e.DrainTrace(); len(recs) != 0 || dropped != 0 {
		t.Fatalf("second drain: %d records, %d dropped; want empty", len(recs), dropped)
	}
}

func findTrace(recs []TraceRecord, kind TraceKind, match func(TraceRecord) bool) (TraceRecord, bool) {
	for _, r := range recs {
		if r.Kind == kind && (match == nil || match(r)) {
			return r, true
		}
	}
	return TraceRecord{}, false
}

func TestTraceEmitsProbesFreezeChecksAndUpgradeCost(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	recs, _ := e.DrainTrace()
	if r, ok := findTrace(recs, TraceProbeRequested, func(r TraceRecord) bool {
		return r.Path == "A" && r.Reason == ReasonVerify && r.Num["new_handshake"] == 1
	}); !ok {
		t.Fatalf("missing probe.requested for A verify: %+v", recs)
	} else if !strings.Contains(r.Detail, string(ReasonVerify)) {
		t.Fatalf("probe.requested detail %q missing reason", r.Detail)
	}
	if _, ok := findTrace(recs, TraceProbeResult, func(r TraceRecord) bool {
		return r.Path == "A" && r.Num["ok"] == 1 && r.Num["rtt_ms"] == 100
	}); !ok {
		t.Fatalf("missing probe.result for A: %+v", recs)
	}

	// Freeze check: requested -> in-flight suppression -> deep passed -> soft backoff suppression.
	mustRoute(t, e, "A")
	opened(e, 1, "A")
	last := clk.T()
	clk.Advance(time.Second)
	idleSample(e, 1, "A", last)
	recs, _ = e.DrainTrace()
	if _, ok := findTrace(recs, TraceFreezeCheck, func(r TraceRecord) bool {
		return r.Path == "A" && r.Reason == ReasonRxGap && r.Detail == "requested"
	}); !ok {
		t.Fatalf("missing requested freeze.check: %+v", recs)
	}
	e.Tick() // probe now in flight
	_, _ = e.DrainTrace()
	clk.Advance(250 * time.Millisecond)
	idleSample(e, 1, "A", last)
	recs, _ = e.DrainTrace()
	if _, ok := findTrace(recs, TraceFreezeCheck, func(r TraceRecord) bool {
		return r.Path == "A" && strings.Contains(r.Detail, "suppressed: in flight")
	}); !ok {
		t.Fatalf("missing in-flight freeze.check suppression: %+v", recs)
	}
	probeOK(e, "A", ProbeDeep, 100*time.Millisecond)
	_, _ = e.DrainTrace()
	// New conn goes silent within the 2 s soft backoff -> suppressed: soft backoff.
	opened(e, 2, "A")
	last2 := clk.T()
	clk.Advance(time.Second)
	idleSample(e, 2, "A", last2)
	recs, _ = e.DrainTrace()
	if r, ok := findTrace(recs, TraceFreezeCheck, func(r TraceRecord) bool {
		return r.Path == "A" && r.Detail == "suppressed: soft backoff"
	}); !ok {
		t.Fatalf("missing soft-backoff freeze.check suppression: %+v", recs)
	} else if r.Num["backoff_rem_ms"] <= 0 {
		t.Fatalf("expected positive backoff_rem_ms, got %+v", r.Num)
	}

	// Upgrade evaluation emits TraceCost with primary_cost_ms, cand_cost_ms, gain_pct, held_s.
	e2, clk2 := newEng(t)
	e2.SetPaths([]Candidate{
		{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
		{Spec: spec("C", "n3", "hy2", false), Prior: 300 * time.Millisecond},
	})
	verifyAll(t, e2)
	mustRoute(t, e2, "A")
	for range 60 {
		probeOK(e2, "C", ProbeLight, 80*time.Millisecond)
	}
	_, _ = e2.DrainTrace()
	clk2.Advance(30 * time.Second)
	e2.Tick()
	recs, _ = e2.DrainTrace()
	r, ok := findTrace(recs, TraceCost, func(r TraceRecord) bool {
		return r.Path == "C" && strings.HasPrefix(r.Detail, "hold-start")
	})
	if !ok {
		t.Fatalf("missing TraceCost on upgrade evaluation: %+v", recs)
	}
	for _, k := range []string{"primary_cost_ms", "cand_cost_ms", "gain_pct", "held_s"} {
		if _, exists := r.Num[k]; !exists {
			t.Fatalf("TraceCost missing Num[%q]: %+v", k, r.Num)
		}
	}
	if r.Num["gain_pct"] < 15 {
		t.Fatalf("expected gain_pct >= 15, got %v", r.Num["gain_pct"])
	}
}

// Silent connections are sampled several times a second: a check that does
// nothing must not be traced at that rate.
func TestTraceLimitsRepeatedSuppressedFreezeChecks(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	mustRoute(t, e, "A")
	var last []time.Time
	for id := range ConnID(4) {
		opened(e, id+1, "A")
		last = append(last, clk.T())
	}
	clk.Advance(time.Second)
	suppressed, repeats := 0, 0.0
	for range 240 { // one minute at the sample interval
		for i, at := range last {
			idleSample(e, ConnID(i+1), "A", at)
		}
		recs, _ := e.DrainTrace()
		for _, r := range recs {
			if r.Kind == TraceFreezeCheck && strings.HasPrefix(r.Detail, "suppressed:") {
				suppressed++
				repeats += r.Num["repeats"]
			}
		}
		clk.Advance(250 * time.Millisecond)
	}
	// Few outcomes exist, each traced once per traceRepeat: 960 samples.
	if suppressed == 0 || suppressed > 8 {
		t.Fatalf("suppressed checks traced = %d, want 1..8", suppressed)
	}
	if repeats == 0 {
		t.Fatal("skipped repeats are not counted")
	}
}

// Unanswered application UDP asks for a deep probe with the full timeout and
// does not move the path by itself.
func TestUDPSilentAsksForAProbe(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	mustRoute(t, e, "A")
	clk.Advance(6 * time.Second)
	e.Observe(Event{UDPSilent: &UDPSilent{Path: "A", Wait: 5 * time.Second}})
	if st, _ := e.State("A"); st != Healthy {
		t.Fatalf("state = %v", st)
	}
	_, _ = e.DrainTrace()
	var probe *Action
	for _, a := range e.Tick() {
		if a.Kind == ActProbe && a.Path == "A" {
			probe = &a
		}
	}
	if probe == nil || probe.Probe.Kind != ProbeDeep || probe.Reason != ReasonUDPSilent ||
		probe.Probe.Timeout != DefaultConfig().ProbeTimeout {
		t.Fatalf("probe = %+v", probe)
	}
}

// A stalled connection on a path whose probe target still answers: the probe
// must look beyond the exit, and the path stays down until something there
// answers again.
func TestUnansweredTrafficAsksForEgress(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	sent := clk.T()
	clk.Advance(2 * time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent}})
	egressProbe := func() Action {
		t.Helper()
		for _, a := range e.Tick() {
			if a.Kind == ActProbe && a.Path == "A" {
				if !a.Probe.Egress || a.Probe.Kind != ProbeDeep {
					t.Fatalf("probe = %+v, want a deep egress probe", a)
				}
				return a
			}
		}
		t.Fatal("no probe")
		return Action{}
	}
	fail := func(a Action) {
		e.Observe(Event{ProbeResult: &ProbeResult{Probe: a.Probe.ID, Path: "A", Kind: ProbeDeep, Cause: CauseNoEgress}})
	}
	fail(egressProbe())
	mustState(t, e, "A", Healthy) // one resolver miss is not confirmation
	clk.Advance(e.cfg.ProbeInterval)
	fail(egressProbe()) // the spaced retry
	// The stall is still there: the next sample confirms the freeze.
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent}})
	mustState(t, e, "A", Failed)
	clk.Advance(e.cfg.ProbeInterval)
	again := egressProbe()
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: again.Probe.ID, Path: "A", Kind: ProbeDeep, OK: true, RTT: 100 * time.Millisecond}})
	mustState(t, e, "A", Recovering)
}

// missEgress stalls a connection on A and fails n egress probes in a row.
func missEgress(t *testing.T, n int) (*Engine, func(time.Duration), func(bool) ProbeSpec, func(uint64)) {
	t.Helper()
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	sent := clk.T()
	clk.Advance(2 * time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent}})
	// probe answers the next probe of A: the sink passes, egress as told.
	probe := func(egressOK bool) ProbeSpec {
		t.Helper()
		for _, a := range e.Tick() {
			if a.Kind != ActProbe || a.Path != "A" {
				continue
			}
			res := &ProbeResult{Probe: a.Probe.ID, Path: "A", Kind: a.Probe.Kind, OK: true, RTT: 100 * time.Millisecond}
			if a.Probe.Egress && !egressOK {
				res.OK, res.Cause = false, CauseNoEgress
			}
			e.Observe(Event{ProbeResult: res})
			return a.Probe
		}
		t.Fatal("no probe")
		return ProbeSpec{}
	}
	app := func(rx uint64) {
		e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, RxBytes: rx, LastRx: clk.T()}})
	}
	for i := range n {
		if i > 0 {
			clk.Advance(e.cfg.ProbeInterval)
		}
		probe(false)
	}
	return e, func(d time.Duration) { clk.Advance(d) }, probe, app
}

func TestSingleEgressMissKeepsPathHealthy(t *testing.T) {
	e, advance, probe, _ := missEgress(t, 1)
	mustState(t, e, "A", Healthy)
	advance(e.cfg.ProbeInterval)
	if s := probe(true); !s.Egress || s.Kind != ProbeDeep {
		t.Fatalf("retry = %+v, want a deep egress probe", s)
	}
	mustState(t, e, "A", Healthy)
}

// The sink answering must not hide a tunnel that carries nothing further.
func TestDeadEgressIsNotRevivedByProbesWithoutIt(t *testing.T) {
	e, advance, probe, _ := missEgress(t, 3)
	for range 5 {
		advance(time.Minute)
		if s := probe(false); !s.Egress {
			t.Fatalf("probe = %+v, want egress", s)
		}
		mustState(t, e, "A", Failed)
	}
}

func TestAppTrafficClearsEgressSuspicion(t *testing.T) {
	e, advance, probe, app := missEgress(t, 3)
	mustState(t, e, "A", Failed)
	app(uint64(e.cfg.DeepBytes))
	advance(time.Minute)
	if s := probe(false); s.Kind != ProbeLight {
		t.Fatalf("probe = %+v, want light", s)
	}
	mustState(t, e, "A", Recovering)
}
