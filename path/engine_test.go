package path

import (
	"strings"
	"testing"
	"time"
)

type fakeClock struct{ ms int64 }

func (c *fakeClock) Now() int64              { return c.ms }
func (c *fakeClock) Advance(d time.Duration) { c.ms += d.Milliseconds() }
func (c *fakeClock) T() time.Time            { return time.UnixMilli(c.ms) }

func spec(id PathID, node, transport string, warm bool) PathSpec {
	return PathSpec{ID: id, Hops: []Hop{{Node: node, Transport: transport}}, CarryUDP: true, Warm: warm}
}

// newEng: A (node n1, prior 100 ms) and B (node n2, prior 150 ms, warm).
func newEng(t *testing.T) (*Engine, *fakeClock) {
	t.Helper()
	clk := &fakeClock{ms: 1_800_000_000_000}
	e := New(DefaultConfig(), clk, nil)
	e.SetPaths([]Candidate{
		{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
		{Spec: spec("B", "n2", "xhttp", true), Prior: 150 * time.Millisecond},
	})
	return e, clk
}

// probeOK answers the probe in flight on id; without one it injects an
// answer to a probe the test pretends the kernel started just now.
func probeOK(e *Engine, id PathID, kind ProbeKind, rtt time.Duration) {
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: inflightID(e, id), Path: id, Kind: kind, OK: true, RTT: rtt}})
}

func probeFail(e *Engine, id PathID) {
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: inflightID(e, id), Path: id, OK: false, Cause: "timeout"}})
}

func inflightID(e *Engine, id PathID) ProbeID {
	p := e.paths[id]
	if !p.probeInFlight {
		e.probeSeq++
		active := false
		for _, c := range e.conns {
			if c.path == id {
				active = true
				break
			}
		}
		p.probeInFlight, p.probeID, p.probeStarted = true, e.probeSeq, e.now()
		p.probeTLS = !active && !p.spec.Warm
	}
	return p.probeID
}

func opened(e *Engine, c ConnID, id PathID) {
	e.Observe(Event{ConnOpened: &ConnOpened{Conn: c, Path: id, DialTime: 100 * time.Millisecond}})
}

// verifyAll answers the initial probes so both paths are verified.
func verifyAll(t *testing.T, e *Engine) {
	t.Helper()
	for range 3 {
		for _, a := range e.Tick() {
			if a.Kind == ActProbe {
				probeOK(e, a.Path, a.Probe.Kind, e.paths[a.Path].prior)
			}
		}
	}
	for _, s := range e.Status() {
		if !s.Verified {
			t.Fatalf("%s not verified", s.Path)
		}
	}
}

func route(e *Engine, c ConnID, dest string) Decision {
	return e.Route(ConnMeta{Conn: c, Network: NetTCP, Destination: dest, Class: ClassInteractive})
}

func mustRoute(t *testing.T, e *Engine, want PathID) Decision {
	t.Helper()
	d := route(e, 999, "")
	if d.Path != want {
		t.Fatalf("Route = %+v; want %s", d, want)
	}
	return d
}

func mustState(t *testing.T, e *Engine, id PathID, want State) {
	t.Helper()
	if s, _ := e.State(id); s != want {
		t.Fatalf("%s state %v; want %v", id, s, want)
	}
}

func actions(acts []Action, kind ActionKind) []Action {
	var out []Action
	for _, a := range acts {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

func TestPrimaryIsBestPriorThenHedgeBackup(t *testing.T) {
	e, _ := newEng(t)
	d := mustRoute(t, e, "A")
	if d.Backup != "B" || d.HedgeDelay != time.Second || d.Reason != ReasonPrimary {
		t.Fatalf("decision %+v", d)
	}
	opened(e, 1, "A")
	d = mustRoute(t, e, "A")
	if d.HedgeDelay != 300*time.Millisecond {
		t.Fatalf("hedge delay %v; want clamp(3×100ms)", d.HedgeDelay)
	}
}

func TestRejectWithoutUDPPath(t *testing.T) {
	e, _ := newEng(t)
	e.SetPaths([]Candidate{{Spec: PathSpec{ID: "N", Hops: []Hop{{Node: "n1", Transport: "naive"}}}}})
	d := e.Route(ConnMeta{Conn: 1, Network: NetUDP})
	if !d.Reject || d.Reason != ReasonNoPath {
		t.Fatalf("decision %+v", d)
	}
	if d := route(e, 2, ""); d.Path != "N" {
		t.Fatalf("tcp decision %+v", d)
	}
}

func TestDialFailureMovesNewConnsAtOnce(t *testing.T) {
	e, _ := newEng(t)
	verifyAll(t, e)
	mustRoute(t, e, "A")
	e.Observe(Event{DialFailed: &DialFailed{Conn: 1, Path: "A", Cause: "rst"}})
	mustState(t, e, "A", Suspect)
	d := mustRoute(t, e, "B")
	if d.Reason != ReasonBackup {
		t.Fatalf("reason %s", d.Reason)
	}
	acts := e.Tick()
	if p := actions(acts, ActProbe); len(p) != 1 || p[0].Path != "A" || p[0].Probe.Kind != ProbeLight {
		t.Fatalf("want light confirm probe of A: %+v", acts)
	}
	if len(actions(acts, ActClosePath)) != 0 {
		t.Fatal("suspect must not close conns")
	}
}

func TestFalseAlarmBackToHealthyNoSwitchBack(t *testing.T) {
	e, _ := newEng(t)
	verifyAll(t, e)
	mustRoute(t, e, "A")
	e.Observe(Event{DialFailed: &DialFailed{Path: "A", Cause: "rst"}})
	e.Tick()
	probeOK(e, "A", ProbeLight, 100*time.Millisecond)
	mustState(t, e, "A", Healthy)
	mustRoute(t, e, "B") // anti-flap: stays on B until the upgrade rule fires
}

func TestRepeatedDialFailuresFailWithoutProbe(t *testing.T) {
	e, _ := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	e.Observe(Event{DialFailed: &DialFailed{Path: "A", Cause: "rst"}})
	e.Observe(Event{DialFailed: &DialFailed{Path: "A", Cause: "rst"}})
	mustState(t, e, "A", Failed)
	acts := e.Tick()
	if c := actions(acts, ActClosePath); len(c) != 1 || c[0].Path != "A" {
		t.Fatalf("want ClosePath A: %+v", acts)
	}
}

func TestStallThenFailedProbeClosesConns(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	sent := clk.T()
	clk.Advance(time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent}})
	mustState(t, e, "A", Healthy)
	clk.Advance(600 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent}})
	mustState(t, e, "A", Healthy) // the symptom alone is no verdict
	acts := e.Tick()
	if p := actions(acts, ActProbe); len(p) != 1 || p[0].Probe.Kind != ProbeDeep || p[0].Probe.DeepBytes < 64<<10 {
		t.Fatalf("want deep confirm probe: %+v", acts)
	}
	probeFail(e, "A")
	mustState(t, e, "A", Failed)
	if c := actions(e.Tick(), ActClosePath); len(c) != 1 {
		t.Fatal("want ClosePath")
	}
}

func TestSocketStallUsesRTTFloor(t *testing.T) {
	e, _ := newEng(t)
	verifyAll(t, e)
	e.Observe(Event{SocketInfo: &SocketSample{Path: "A", Unacked: 3, LastAckAgo: 400 * time.Millisecond, RTT: 50 * time.Millisecond}})
	mustState(t, e, "A", Healthy)
	e.Observe(Event{SocketInfo: &SocketSample{Path: "A", Unacked: 3, LastAckAgo: 500 * time.Millisecond, RTT: 50 * time.Millisecond}})
	mustState(t, e, "A", Suspect)
}

func TestRxGapAsksDeepProbeOnly(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	last := clk.T()
	clk.Advance(2 * time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", RxBytes: 1 << 20, LastRx: last}})
	mustState(t, e, "A", Healthy)
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "A" || p[0].Probe.Kind != ProbeDeep || p[0].Reason != ReasonRxGap {
		t.Fatalf("want rx-gap deep probe: %+v", p)
	}
	if p[0].Probe.NewHandshake {
		t.Fatal("probe of an active path must ride its connection")
	}
}

func TestRecoveryWindowAndHoldDown(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	e.Observe(Event{DialFailed: &DialFailed{Path: "B", Cause: "rst"}})
	e.Observe(Event{DialFailed: &DialFailed{Path: "B", Cause: "rst"}})
	mustState(t, e, "B", Failed)
	e.Tick()
	clk.Advance(1500 * time.Millisecond) // backoff 1 s
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "B" || p[0].Probe.NewHandshake {
		t.Fatalf("want backoff probe of warm B riding its warm conn: %+v", p)
	}
	probeOK(e, "B", ProbeLight, 150*time.Millisecond)
	mustState(t, e, "B", Recovering)
	clk.Advance(5 * time.Second)
	if len(actions(e.Tick(), ActProbe)) != 0 {
		t.Fatal("no probe inside the recovery window")
	}
	clk.Advance(5 * time.Second)
	p = actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Probe.Kind != ProbeDeep {
		t.Fatalf("want deep stability probe: %+v", p)
	}
	// Fails again while recovering: failed, and the next window is doubled.
	probeFail(e, "B")
	mustState(t, e, "B", Failed)
	clk.Advance(2 * time.Second)
	e.Tick()
	probeOK(e, "B", ProbeLight, 150*time.Millisecond)
	mustState(t, e, "B", Recovering)
	clk.Advance(10 * time.Second)
	if len(actions(e.Tick(), ActProbe)) != 0 {
		t.Fatal("second recovery window must be 20 s")
	}
	clk.Advance(10 * time.Second)
	e.Tick()
	probeOK(e, "B", ProbeDeep, 150*time.Millisecond)
	mustState(t, e, "B", Healthy)
}

func TestLatencyRegressionSuspectsThenClears(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	for range 20 {
		clk.Advance(time.Second)
		e.Observe(Event{SocketInfo: &SocketSample{Path: "A", RTT: 100 * time.Millisecond}})
	}
	for range 10 {
		clk.Advance(time.Second)
		e.Observe(Event{SocketInfo: &SocketSample{Path: "A", RTT: 600 * time.Millisecond}})
	}
	mustState(t, e, "A", Suspect)
	if st := e.Status()[0]; st.Reason != ReasonLatency {
		t.Fatalf("reason %s", st.Reason)
	}
	mustRoute(t, e, "B")
	e.Tick()
	probeOK(e, "A", ProbeLight, 600*time.Millisecond)
	mustState(t, e, "A", Suspect) // still slow
	for range 30 {
		clk.Advance(time.Second)
		e.Observe(Event{SocketInfo: &SocketSample{Path: "A", RTT: 100 * time.Millisecond}})
	}
	clk.Advance(5 * time.Second)
	e.Tick()
	probeOK(e, "A", ProbeLight, 100*time.Millisecond)
	mustState(t, e, "A", Healthy)
}

func TestUpgradeNeedsGainHoldAndMinLife(t *testing.T) {
	e, clk := newEng(t)
	e.SetPaths([]Candidate{
		{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
		{Spec: spec("B", "n2", "xhttp", true), Prior: 150 * time.Millisecond},
		{Spec: spec("C", "n3", "hy2", false), Prior: 300 * time.Millisecond},
	})
	verifyAll(t, e)
	mustRoute(t, e, "A")
	// C measures 80 ms vs A's 100 ms: gain 20 % ≥ 15 %.
	for range 60 {
		probeOK(e, "C", ProbeLight, 80*time.Millisecond)
	}
	rtt := map[PathID]time.Duration{"A": 100 * time.Millisecond, "B": 150 * time.Millisecond, "C": 80 * time.Millisecond}
	deepAsked := false
	for i := range 21 {
		clk.Advance(30 * time.Second)
		// Feed fresh handshake samples for both paths during the hold (stale samples from before the hold start must not trigger an upgrade).
		if i >= 2 && i <= 4 {
			probeOK(e, "A", ProbeLight, rtt["A"])
			probeOK(e, "C", ProbeLight, rtt["C"])
		}
		for _, a := range actions(e.Tick(), ActProbe) {
			if a.Path == "C" && a.Reason == ReasonUpgrade {
				deepAsked = a.Probe.Kind == ProbeDeep
			}
			probeOK(e, a.Path, a.Probe.Kind, rtt[a.Path])
		}
		got := route(e, ConnID(i), "").Path
		if i < 19 && got != "A" {
			t.Fatalf("step %d: route %s before hold and min life", i, got)
		}
		if i == 20 && got != "C" {
			t.Fatalf("step %d: route %s; want C; %+v", i, got, e.Switches())
		}
	}
	if !deepAsked {
		t.Fatal("upgrade must be gated by a deep probe of the candidate")
	}
	sw := e.Switches()
	if last := sw[len(sw)-1]; last.Reason != ReasonUpgrade || last.To != "C" {
		t.Fatalf("switches %+v", sw)
	}
}

func TestSmallGainDoesNotUpgrade(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	probeOK(e, "B", ProbeLight, 90*time.Millisecond) // EWMA ~142 → still worse
	for range 100 {
		probeOK(e, "B", ProbeLight, 90*time.Millisecond) // converges to ~90: gain 10 %
	}
	for range 60 {
		clk.Advance(30 * time.Second)
		e.Tick()
	}
	mustRoute(t, e, "A")
}

// Two equal paths (same true RTT) where one is probed over kept
// connections (NewHandshake=false, 1x RTT) and the other over new connections
// (NewHandshake=true, 2x RTT) must never trigger an upgrade, nor may
// slow-dial handshake probes bias the primary's cost. A path genuinely faster
// under like-for-like probes still upgrades.
func TestEqualPathsKeptVsNewConnNeverUpgrade(t *testing.T) {
	t.Run("new-conn primary vs kept-conn warm candidate", func(t *testing.T) {
		clk := &fakeClock{ms: 1_800_000_000_000}
		e := New(DefaultConfig(), clk, nil)
		e.SetPaths([]Candidate{
			{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
			{Spec: spec("B", "n2", "hy2", true), Prior: 150 * time.Millisecond},
		})
		// A starts as primary and is probed over new handshakes (200 ms = 2x
		// true RTT); B is warm and probed over kept connections (100 ms = 1x
		// true RTT).
		mustRoute(t, e, "A")
		for _, a := range actions(e.Tick(), ActProbe) {
			if a.Path == "A" {
				probeOK(e, a.Path, a.Probe.Kind, 200*time.Millisecond)
			}
		}
		for _, a := range actions(e.Tick(), ActProbe) {
			_ = a
		}
		probeOK(e, "B", ProbeLight, 100*time.Millisecond)
		if got := e.Primary("tcp"); got != "A" {
			t.Fatalf("primary %s; want A", got)
		}
		for range 45 {
			clk.Advance(30 * time.Second)
			for _, a := range actions(e.Tick(), ActProbe) {
				rtt := 100 * time.Millisecond
				if a.Probe.NewHandshake {
					rtt = 200 * time.Millisecond
				}
				probeOK(e, a.Path, a.Probe.Kind, rtt)
			}
		}
		if got := e.Primary("tcp"); got != "A" {
			t.Fatalf("primary switched to %s; equal paths (kept vs new conn) must not upgrade (switches=%+v)", got, e.Switches())
		}
	})

	t.Run("kept-conn primary with dial-slow probes vs new-conn idle candidate", func(t *testing.T) {
		clk := &fakeClock{ms: 1_800_000_000_000}
		e := New(DefaultConfig(), clk, nil)
		e.SetPaths([]Candidate{
			{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
			{Spec: spec("B", "n2", "hy2", false), Prior: 150 * time.Millisecond},
		})
		// Both verify with NewHandshake=true at equal 200 ms.
		for _, a := range actions(e.Tick(), ActProbe) {
			probeOK(e, a.Path, a.Probe.Kind, 200*time.Millisecond)
		}
		mustRoute(t, e, "A")
		opened(e, 1, "A")
		// Over 20 minutes A gets kept-conn keepalives (100 ms) and sporadic
		// slow-dial handshake probes (400 ms); B only has its 200 ms handshake
		// measurement. A must remain primary.
		for i := range 40 {
			clk.Advance(30 * time.Second)
			if i%4 == 0 {
				slowWin(e, clk, ConnID(100+i), time.Second)
			}
			for _, a := range actions(e.Tick(), ActProbe) {
				rtt := 100 * time.Millisecond
				if a.Probe.NewHandshake {
					rtt = 200 * time.Millisecond
					if a.Reason == ReasonDialSlow {
						rtt = 400 * time.Millisecond
					}
				}
				probeOK(e, a.Path, a.Probe.Kind, rtt)
			}
		}
		if got := e.Primary("tcp"); got != "A" {
			t.Fatalf("primary switched to %s; slow-dial probes must not trigger upgrade (switches=%+v)", got, e.Switches())
		}
	})

	t.Run("genuinely faster warm kept-conn candidate upgrades active kept-conn primary", func(t *testing.T) {
		clk := &fakeClock{ms: 1_800_000_000_000}
		e := New(DefaultConfig(), clk, nil)
		e.SetPaths([]Candidate{
			{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
			{Spec: spec("B", "n2", "hy2", true), Prior: 150 * time.Millisecond},
		})
		// A starts as primary, carries a live connection (kept RTT 100 ms);
		// B is warm and genuinely faster in kept mode (70 ms: 30% gain).
		mustRoute(t, e, "A")
		for _, a := range actions(e.Tick(), ActProbe) {
			rtt := 200 * time.Millisecond
			if a.Path == "B" {
				rtt = 70 * time.Millisecond
			}
			probeOK(e, a.Path, a.Probe.Kind, rtt)
		}
		opened(e, 1, "A") // A becomes active -> keepalives run with NewHandshake=false (100 ms)
		for range 25 {
			clk.Advance(30 * time.Second)
			for _, a := range actions(e.Tick(), ActProbe) {
				rtt := 100 * time.Millisecond
				if a.Path == "B" {
					rtt = 70 * time.Millisecond
				}
				probeOK(e, a.Path, a.Probe.Kind, rtt)
			}
		}
		if got := e.Primary("tcp"); got != "B" {
			t.Fatalf("primary is %s; want like-for-like kept upgrade to genuinely faster warm B", got)
		}
	})
}

// Idle upgrade must never fire on stale handshake samples from startup
// or compare handshake setup cost while the primary carries live connections.
func TestUpgradeRejectsStaleSamples(t *testing.T) {
	t.Run("active primary never upgrades on idle candidate handshake samples", func(t *testing.T) {
		// Exact soak-run numbers: reality-vision (228.43 ms) vs xhttp-packet-up (155.64 ms).
		clk := &fakeClock{ms: 1_800_000_000_000}
		e := New(DefaultConfig(), clk, nil)
		e.SetPaths([]Candidate{
			{Spec: spec("reality", "n1", "reality", false), Prior: 100 * time.Millisecond},
			{Spec: spec("xhttp", "n1", "xhttp", false), Prior: 150 * time.Millisecond},
		})
		mustRoute(t, e, "reality")
		p := actions(e.Tick(), ActProbe)
		if len(p) != 1 || p[0].Path != "reality" {
			t.Fatalf("want verify of reality: %+v", p)
		}
		probeOK(e, "reality", ProbeLight, 228430*time.Microsecond)
		clk.Advance(e.cfg.NewTLSInterval)
		p = actions(e.Tick(), ActProbe)
		if len(p) != 1 || p[0].Path != "xhttp" {
			t.Fatalf("want verify of xhttp: %+v", p)
		}
		probeOK(e, "xhttp", ProbeLight, 155640*time.Microsecond)
		// Primary carries a live connection: kept keepalives run on reality only.
		opened(e, 1, "reality")
		_, _ = e.DrainTrace()
		for range 40 { // 20 minutes
			clk.Advance(30 * time.Second)
			for _, a := range actions(e.Tick(), ActProbe) {
				if a.Path == "xhttp" && a.Reason == ReasonUpgrade {
					t.Fatalf("unexpected upgrade deep-gate probe on idle xhttp: %+v", a)
				}
				probeOK(e, a.Path, a.Probe.Kind, 100*time.Millisecond)
			}
		}
		if got := e.Primary("tcp"); got != "reality" {
			t.Fatalf("primary switched to %s; active primary must compare mode=kept only (switches=%+v)", got, e.Switches())
		}
		recs, _ := e.DrainTrace()
		if r, ok := findTrace(recs, TraceCost, func(r TraceRecord) bool {
			return strings.Contains(r.Detail, "mode=handshake")
		}); ok {
			t.Fatalf("active primary must not evaluate mode=handshake upgrade: %+v", r)
		}
	})

	t.Run("idle paths with stale handshake samples hit stale-gate and never upgrade", func(t *testing.T) {
		clk := &fakeClock{ms: 1_800_000_000_000}
		e := New(DefaultConfig(), clk, nil)
		e.SetPaths([]Candidate{
			{Spec: spec("reality", "n1", "reality", false), Prior: 100 * time.Millisecond},
			{Spec: spec("xhttp", "n2", "xhttp", false), Prior: 150 * time.Millisecond},
		})
		mustRoute(t, e, "reality")
		for _, a := range actions(e.Tick(), ActProbe) {
			rtt := 228430 * time.Microsecond
			if a.Path == "xhttp" {
				rtt = 155640 * time.Microsecond
			}
			probeOK(e, a.Path, a.Probe.Kind, rtt)
		}
		_, _ = e.DrainTrace()
		// 20 minutes pass with zero new handshake samples on either path.
		for range 40 {
			clk.Advance(30 * time.Second)
			for _, a := range actions(e.Tick(), ActProbe) {
				if a.Path == "xhttp" && a.Reason == ReasonUpgrade {
					t.Fatalf("stale samples must not trigger deep-gate: %+v", a)
				}
				probeOK(e, a.Path, a.Probe.Kind, 155640*time.Microsecond)
			}
		}
		if got := e.Primary("tcp"); got != "reality" {
			t.Fatalf("primary switched to %s on stale handshake samples (switches=%+v)", got, e.Switches())
		}
		recs, _ := e.DrainTrace()
		r, ok := findTrace(recs, TraceCost, func(r TraceRecord) bool {
			return r.Path == "xhttp" && strings.HasPrefix(r.Detail, "stale-gate")
		})
		if !ok {
			t.Fatalf("expected stale-gate TraceCost record, got: %+v", recs)
		}
		if r.Num["cur_fresh_samples"] != 0 || r.Num["cand_fresh_samples"] != 0 || r.Num["min_samples"] != 3 {
			t.Fatalf("unexpected stale-gate counts: %+v", r.Num)
		}
	})

	t.Run("fresh samples on only one path still do not upgrade", func(t *testing.T) {
		clk := &fakeClock{ms: 1_800_000_000_000}
		e := New(DefaultConfig(), clk, nil)
		e.SetPaths([]Candidate{
			{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
			{Spec: spec("B", "n2", "xhttp", false), Prior: 150 * time.Millisecond},
		})
		mustRoute(t, e, "A")
		for _, a := range actions(e.Tick(), ActProbe) {
			rtt := 200 * time.Millisecond
			if a.Path == "B" {
				rtt = 120 * time.Millisecond
			}
			probeOK(e, a.Path, a.Probe.Kind, rtt)
		}
		// Start hold at T=0, then give >= 3 fresh samples to A and only 2 to B.
		e.Tick()
		for i := range 25 {
			clk.Advance(30 * time.Second)
			if i < 4 {
				probeOK(e, "A", ProbeLight, 200*time.Millisecond)
			}
			if i < 2 {
				probeOK(e, "B", ProbeLight, 120*time.Millisecond)
			}
			e.Tick()
		}
		if got := e.Primary("tcp"); got != "A" {
			t.Fatalf("primary switched to %s with only 2 fresh candidate samples", got)
		}
		// One more fresh sample on B reaches min_samples=3 -> deep-gate -> upgrade.
		clk.Advance(30 * time.Second)
		probeOK(e, "B", ProbeLight, 120*time.Millisecond)
		e.Tick() // selectPrimary queues deep-gate
		p := actions(e.Tick(), ActProbe)
		if len(p) != 1 || p[0].Path != "B" || p[0].Reason != ReasonUpgrade || p[0].Probe.Kind != ProbeDeep {
			t.Fatalf("want upgrade deep-gate probe of B once both paths have 3 fresh samples: %+v", p)
		}
		probeOK(e, "B", ProbeDeep, 120*time.Millisecond)
		e.Tick()
		if got := e.Primary("tcp"); got != "B" {
			t.Fatalf("primary is %s; want B after fresh samples + deep gate", got)
		}
	})
}

// Fresh consistent gain in kept mode still upgrades cleanly, and a warm
// standby refreshes its kept samples over its open connection (zero new TLS).
func TestUpgradeFreshKeptGainStillUpgrades(t *testing.T) {
	clk := &fakeClock{ms: 1_800_000_000_000}
	e := New(DefaultConfig(), clk, nil)
	e.SetPaths([]Candidate{
		{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
		{Spec: spec("B", "n2", "hy2", true), Prior: 150 * time.Millisecond},
	})
	mustRoute(t, e, "A")
	for _, a := range actions(e.Tick(), ActProbe) {
		rtt := 200 * time.Millisecond
		if a.Path == "B" {
			rtt = 70 * time.Millisecond
		}
		probeOK(e, a.Path, a.Probe.Kind, rtt)
	}
	opened(e, 1, "A")
	tlsBefore := e.Stats().NewHandshakes
	_, _ = e.DrainTrace()

	var allTrace []TraceRecord
	for range 25 { // 12.5 minutes
		clk.Advance(30 * time.Second)
		for _, a := range actions(e.Tick(), ActProbe) {
			rtt := 100 * time.Millisecond
			if a.Path == "B" {
				rtt = 70 * time.Millisecond
			}
			probeOK(e, a.Path, a.Probe.Kind, rtt)
		}
		recs, _ := e.DrainTrace()
		allTrace = append(allTrace, recs...)
	}
	if got := e.Primary("tcp"); got != "B" {
		t.Fatalf("primary is %s; want upgrade to B on fresh kept gain", got)
	}
	if got := e.Stats().NewHandshakes; got != tlsBefore {
		t.Fatalf("warm kept upgrade spent %d new TLS handshakes; want 0", got-tlsBefore)
	}
	if _, ok := findTrace(allTrace, TraceCost, func(r TraceRecord) bool {
		return r.Path == "B" && strings.HasPrefix(r.Detail, "hold-start") && strings.Contains(r.Detail, "mode=kept")
	}); !ok {
		t.Fatalf("missing mode=kept hold-start trace: %+v", allTrace)
	}
	r, ok := findTrace(allTrace, TraceCost, func(r TraceRecord) bool {
		return r.Path == "B" && strings.HasPrefix(r.Detail, "upgrade") && strings.Contains(r.Detail, "mode=kept")
	})
	if !ok {
		t.Fatalf("missing mode=kept upgrade trace: %+v", allTrace)
	}
	if r.Num["cur_fresh_samples"] < 3 || r.Num["cand_fresh_samples"] < 3 {
		t.Fatalf("expected >= 3 fresh samples for both paths at upgrade, got %+v", r.Num)
	}
}

func TestExitPinningHoldsWhileHealthyAndMovesOnFailure(t *testing.T) {
	e, clk := newEng(t)
	e.SetPaths([]Candidate{
		{Spec: spec("A1", "n1", "reality", false), Prior: 100 * time.Millisecond},
		{Spec: spec("A2", "n1", "xhttp", true), Prior: 120 * time.Millisecond},
		{Spec: spec("B", "n2", "xhttp", true), Prior: 150 * time.Millisecond},
	})
	verifyAll(t, e)
	if d := route(e, 1, "bank.example"); d.Path != "A1" {
		t.Fatalf("first %+v", d)
	}
	if ex, ok := e.PinnedExit("bank.example"); !ok || ex != "n1" {
		t.Fatalf("pin %q %v", ex, ok)
	}
	// A1 suspect: primary moves to A2 (same exit) — pin kept.
	e.Observe(Event{DialFailed: &DialFailed{Path: "A1", Cause: "rst"}})
	if d := route(e, 2, "bank.example"); d.Path != "A2" {
		t.Fatalf("after A1 suspect %+v", d)
	}
	// Make B the primary for others via A2 failure, then A2 recovers: pinned
	// destination keeps exit n1 while new destinations follow the primary.
	e.Observe(Event{DialFailed: &DialFailed{Path: "A2", Cause: "rst"}})
	if d := route(e, 3, "bank.example"); d.Path != "B" || d.Reason != ReasonExitDown {
		t.Fatalf("exit down %+v", d)
	}
	if ex, _ := e.PinnedExit("bank.example"); ex != "n2" {
		t.Fatalf("re-pinned to %s", ex)
	}
	e.Tick()
	probeOK(e, "A1", ProbeLight, 100*time.Millisecond)
	probeOK(e, "A2", ProbeLight, 100*time.Millisecond)
	if d := route(e, 4, "bank.example"); d.Path != "B" {
		t.Fatalf("pin to n2 must hold: %+v", d)
	}
	clk.Advance(31 * time.Minute)
	e.Tick()
	if d := route(e, 5, "bank.example"); exitOf(e.paths[d.Path]) != exitOf(e.paths[e.Primary("tcp")]) {
		t.Fatalf("after expiry follows primary: %+v primary %s", d, e.Primary("tcp"))
	}
}

func TestPinnedExitUsedWhenPrimaryChanges(t *testing.T) {
	e, _ := newEng(t)
	verifyAll(t, e)
	route(e, 1, "social.example") // pinned to n1 via A
	opened(e, 1, "A")
	e.Observe(Event{SocketInfo: &SocketSample{Path: "A", Unacked: 1, LastAckAgo: time.Second, RTT: 100 * time.Millisecond}})
	mustState(t, e, "A", Suspect)
	e.Tick()
	probeOK(e, "A", ProbeDeep, 100*time.Millisecond) // false alarm, but primary moved to B
	if d := route(e, 2, "social.example"); d.Path != "A" || d.Reason != ReasonExitPinned {
		t.Fatalf("pinned %+v", d)
	}
	if d := route(e, 3, "new.example"); d.Path != "B" {
		t.Fatalf("new destination follows primary: %+v", d)
	}
}

func TestStickyConnsSurviveFailedPath(t *testing.T) {
	e, _ := newEng(t)
	verifyAll(t, e)
	e.Route(ConnMeta{Conn: 1, Network: NetTCP, Class: ClassSticky, Destination: "bank.example"})
	opened(e, 1, "A")
	route(e, 2, "web.example")
	opened(e, 2, "A")
	e.Observe(Event{DialFailed: &DialFailed{Path: "A", Cause: "rst"}})
	e.Observe(Event{DialFailed: &DialFailed{Path: "A", Cause: "rst"}})
	acts := e.Tick()
	c := actions(acts, ActCloseConn)
	if len(c) != 1 || c[0].Conn != 2 || len(actions(acts, ActClosePath)) != 0 {
		t.Fatalf("want only conn 2 closed: %+v", acts)
	}
}

func TestProbeBudgetLimitsNewHandshakes(t *testing.T) {
	e, clk := newEng(t)
	e.SetPaths([]Candidate{
		{Spec: spec("A1", "n1", "reality", false), Prior: 100 * time.Millisecond},
		{Spec: spec("A2", "n1", "xhttp", false), Prior: 120 * time.Millisecond},
		{Spec: spec("A3", "n1", "hy2", false), Prior: 130 * time.Millisecond},
	})
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || !p[0].Probe.NewHandshake {
		t.Fatalf("one new TLS per entry per interval: %+v", p)
	}
	probeOK(e, p[0].Path, ProbeLight, 100*time.Millisecond)
	iv := e.cfg.NewTLSInterval
	clk.Advance(iv / 2)
	if p := actions(e.Tick(), ActProbe); len(p) != 0 {
		t.Fatalf("budget exhausted: %+v", p)
	}
	clk.Advance(iv - iv/2)
	if p := actions(e.Tick(), ActProbe); len(p) != 1 {
		t.Fatalf("budget refilled: %+v", p)
	}
	if s := e.Stats(); s.NewHandshakes != 2 || s.Probes != 2 {
		t.Fatalf("stats %+v", s)
	}
}

func TestLostProbeCountsAsFailure(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	e.Observe(Event{DialFailed: &DialFailed{Path: "B", Cause: "handshake"}})
	e.Tick()
	clk.Advance(7 * time.Second)
	e.Tick()
	mustState(t, e, "B", Failed)
}

// slowWin routes conn c, lets the backup win the hedged dial after the
// path's own dial ran for waited, and returns the decision.
func slowWin(e *Engine, clk *fakeClock, c ConnID, waited time.Duration) Decision {
	d := route(e, c, "")
	clk.Advance(waited)
	e.Observe(Event{ConnOpened: &ConnOpened{Conn: c, Path: d.Backup, DialTime: 150 * time.Millisecond, Hedged: true}})
	return d
}

// slowProbe returns the handshake probe of a slow-dial episode on id.
func slowProbe(t *testing.T, e *Engine, id PathID) Action {
	t.Helper()
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != id || p[0].Reason != ReasonDialSlow || p[0].Probe.Kind != ProbeLight || !p[0].Probe.NewHandshake {
		t.Fatalf("want a light new-handshake dial-slow probe of %s: %+v", id, p)
	}
	return p[0]
}

// One dial slower than the hedge delay does not demote the path; it
// opens a slow-dial episode (short hedge, handshake probe). A passing probe
// ends it.
func TestSingleSlowDialDoesNotDemote(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	normal := route(e, 2, "").HedgeDelay
	slowWin(e, clk, 7, time.Second)
	mustState(t, e, "A", Healthy)
	if d := route(e, 8, ""); d.Path != "A" || d.HedgeDelay != DefaultConfig().HedgeMin {
		t.Fatalf("during the episode: %+v, want A hedged after HedgeMin", d)
	}
	pr := slowProbe(t, e, "A")
	if pr.Probe.Timeout >= DefaultConfig().ProbeTimeout {
		t.Errorf("handshake probe timeout %v, want the confirm timeout", pr.Probe.Timeout)
	}
	probeOK(e, "A", ProbeLight, 100*time.Millisecond)
	mustState(t, e, "A", Healthy)
	if d := route(e, 9, ""); d.HedgeDelay != normal {
		t.Fatalf("after a passing probe the hedge delay is %v, want %v", d.HedgeDelay, normal)
	}
	if sw := e.Switches(); len(sw) != 1 {
		t.Fatalf("primary switches %+v", sw)
	}
}

// A dial the path completes itself ends the episode, and a failed probe
// that arrives after that is stale.
func TestSlowDialEpisodeEndsOnOwnDial(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	slowWin(e, clk, 7, time.Second)
	slowProbe(t, e, "A")
	opened(e, 8, "A")
	probeFail(e, "A")
	mustState(t, e, "A", Healthy)
	slowWin(e, clk, 9, time.Second) // a new episode, not a confirmation
	mustState(t, e, "A", Healthy)
}

// Blocked handshakes (a silent ClientHello drop): the probe fails and the
// next dials are slow too: suspect.
func TestSlowDialConfirmedByProbeAndDials(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	slowWin(e, clk, 7, time.Second)
	slowProbe(t, e, "A")
	probeFail(e, "A")
	mustState(t, e, "A", Healthy)
	// A dial lost to the short episode hedge within the path's usual dial
	// time is not slow.
	slowWin(e, clk, 8, 120*time.Millisecond)
	mustState(t, e, "A", Healthy)
	slowWin(e, clk, 9, 500*time.Millisecond)
	mustState(t, e, "A", Healthy)
	slowWin(e, clk, 10, 500*time.Millisecond)
	mustState(t, e, "A", Suspect)
	if got := route(e, 11, "").Path; got != "B" {
		t.Fatalf("after the confirmation new conns go to %s, want B", got)
	}
}

// Without traffic two failed handshake probes confirm.
func TestSlowDialConfirmedByTwoProbes(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	slowWin(e, clk, 7, time.Second)
	slowProbe(t, e, "A")
	probeFail(e, "A")
	mustState(t, e, "A", Healthy)
	clk.Advance(150 * time.Millisecond)
	slowProbe(t, e, "A")
	probeFail(e, "A")
	mustState(t, e, "A", Suspect)
}

// The episode ends after SlowDialWindow without a slow dial.
func TestSlowDialEpisodeExpires(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	normal := route(e, 2, "").HedgeDelay
	slowWin(e, clk, 7, time.Second)
	slowProbe(t, e, "A")
	probeFail(e, "A")
	clk.Advance(DefaultConfig().SlowDialWindow)
	e.Tick()
	if d := route(e, 8, ""); d.HedgeDelay != normal {
		t.Fatalf("after the window the hedge delay is %v, want %v", d.HedgeDelay, normal)
	}
	slowWin(e, clk, 9, time.Second)
	mustState(t, e, "A", Healthy)
}

func TestAllFailedStillRoutesLeastBad(t *testing.T) {
	e, _ := newEng(t)
	verifyAll(t, e)
	for _, id := range []PathID{"A", "B"} {
		e.Observe(Event{DialFailed: &DialFailed{Path: id, Cause: "rst"}})
		e.Observe(Event{DialFailed: &DialFailed{Path: id, Cause: "rst"}})
	}
	d := route(e, 1, "")
	if d.Reject || d.Reason != ReasonAllFailed || d.Backup == "" {
		t.Fatalf("decision %+v", d)
	}
	opened(e, 1, d.Path)
	mustState(t, e, d.Path, Recovering)
}

func TestSetPathsKeepsStateAndReplacesPrimary(t *testing.T) {
	e, _ := newEng(t)
	verifyAll(t, e)
	mustRoute(t, e, "A")
	e.Observe(Event{DialFailed: &DialFailed{Path: "B", Cause: "rst"}})
	e.SetPaths([]Candidate{
		{Spec: spec("B", "n2", "xhttp", true), Prior: 150 * time.Millisecond},
		{Spec: spec("C", "n3", "hy2", false), Prior: 50 * time.Millisecond},
	})
	mustState(t, e, "B", Suspect)
	d := mustRoute(t, e, "C")
	if sw := e.Switches(); sw[len(sw)-1].Reason != ReasonPathsChanged {
		t.Fatalf("switch %+v (decision %+v)", sw, d)
	}
}

func TestNoConnProbeResultIsNotAPathFailure(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	sent := clk.T()
	clk.Advance(1600 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent}})
	if p := actions(e.Tick(), ActProbe); len(p) != 1 {
		t.Fatal("want confirm probe")
	}
	e.Observe(Event{ProbeResult: &ProbeResult{Probe: inflightID(e, "A"), Path: "A", OK: false, Cause: CauseNoConn}})
	mustState(t, e, "A", Healthy)
}
