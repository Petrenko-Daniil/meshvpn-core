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

type pendingProbe struct {
	path  PathID
	spec  ProbeSpec
	dueAt time.Time
}

// runTotalOutage advances e and clk for dur while every probe times out after
// cfg.ProbeTimeout, returning the probe start times per path.
func runTotalOutage(e *Engine, clk *fakeClock, dur time.Duration) map[PathID][]time.Duration {
	step := e.cfg.TickInterval
	if step <= 0 {
		step = 150 * time.Millisecond
	}
	start := clk.T()
	var inflight []pendingProbe
	starts := map[PathID][]time.Duration{}
	for elapsed := time.Duration(0); elapsed <= dur; elapsed += step {
		now := clk.T()
		kept := inflight[:0]
		for _, pr := range inflight {
			if !now.Before(pr.dueAt) {
				e.Observe(Event{ProbeResult: &ProbeResult{
					Probe: pr.spec.ID,
					Path:  pr.path,
					Kind:  pr.spec.Kind,
					OK:    false,
					Cause: CauseTCPTimeout,
				}})
				continue
			}
			kept = append(kept, pr)
		}
		inflight = kept
		for _, a := range e.Tick() {
			if a.Kind == ActProbe {
				starts[a.Path] = append(starts[a.Path], now.Sub(start))
				inflight = append(inflight, pendingProbe{
					path:  a.Path,
					spec:  a.Probe,
					dueAt: now.Add(a.Probe.Timeout),
				})
			}
		}
		clk.Advance(step)
	}
	return starts
}

func newEngWithConfig(t *testing.T, cfg Config) (*Engine, *fakeClock) {
	t.Helper()
	clk := &fakeClock{ms: 1_800_000_000_000}
	e := New(cfg, clk, nil)
	e.SetPaths([]Candidate{
		{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
		{Spec: spec("B", "n2", "xhttp", true), Prior: 150 * time.Millisecond},
	})
	return e, clk
}

// Fast retries stay active during StrandedFastWindow, then double gradually up
// to StrandedProbeMax, sharply reducing probes over a simulated hour.
func TestStrandedBackoffEarlyFastThenSlowOverHour(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"default", DefaultConfig()},
		{"mobile", DefaultConfig().Mobile()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Baseline matching d6a6b78: no growth past StrandedProbeInterval.
			baseCfg := tc.cfg
			baseCfg.StrandedProbeMax = baseCfg.StrandedProbeInterval
			baseEng, baseClk := newEngWithConfig(t, baseCfg)
			verifyAll(t, baseEng)
			fail(baseEng, "A")
			fail(baseEng, "B")
			baseStarts := runTotalOutage(baseEng, baseClk, time.Hour)

			// Current config with stranded backoff.
			eng, clk := newEngWithConfig(t, tc.cfg)
			verifyAll(t, eng)
			fail(eng, "A")
			fail(eng, "B")
			starts := runTotalOutage(eng, clk, time.Hour)

			baseTotal := len(baseStarts["A"]) + len(baseStarts["B"])
			gotTotal := len(starts["A"]) + len(starts["B"])
			t.Logf("%s 1h total outage probes: before=%d (A=%d B=%d), after=%d (A=%d B=%d)",
				tc.name, baseTotal, len(baseStarts["A"]), len(baseStarts["B"]),
				gotTotal, len(starts["A"]), len(starts["B"]))

			// Fast retries during the first StrandedFastWindow (2 min).
			fastEnd := tc.cfg.StrandedFastWindow
			var fastA, fastB []time.Duration
			for _, ts := range starts["A"] {
				if ts <= fastEnd {
					fastA = append(fastA, ts)
				}
			}
			for _, ts := range starts["B"] {
				if ts <= fastEnd {
					fastB = append(fastB, ts)
				}
			}
			if len(fastB) < 15 {
				t.Fatalf("warm path B got only %d probes in first %s, want fast retries", len(fastB), fastEnd)
			}
			if len(fastA) < 10 {
				t.Fatalf("non-warm path A got only %d probes in first %s, want fast retries", len(fastA), fastEnd)
			}
			maxFastGapB := max(tc.cfg.StrandedProbeInterval, tc.cfg.ProbeTimeout) + tc.cfg.TickInterval
			for i := 1; i < len(fastB); i++ {
				if gap := fastB[i] - fastB[i-1]; gap > maxFastGapB {
					t.Fatalf("early gap on B = %s > %s at %s", gap, maxFastGapB, fastB[i])
				}
			}

			// Gradual growth after StrandedFastWindow: gaps on B must grow
			// past the fast pace and settle at StrandedProbeMax (60 s).
			var lateGapsB []time.Duration
			for i := 1; i < len(starts["B"]); i++ {
				if starts["B"][i-1] >= 10*time.Minute {
					lateGapsB = append(lateGapsB, starts["B"][i]-starts["B"][i-1])
				}
			}
			if len(lateGapsB) < 40 {
				t.Fatalf("too few late probes on B: %d", len(lateGapsB))
			}
			for _, g := range lateGapsB {
				if g < tc.cfg.StrandedProbeMax-tc.cfg.TickInterval || g > tc.cfg.StrandedProbeMax+tc.cfg.TickInterval {
					t.Fatalf("steady-state gap on B = %s, want ~%s", g, tc.cfg.StrandedProbeMax)
				}
			}

			// Verify intermediate doubling step(s) occurred between fast and cap.
			sawIntermediate := false
			for i := 1; i < len(starts["B"]); i++ {
				g := starts["B"][i] - starts["B"][i-1]
				if g > maxFastGapB+time.Second && g < tc.cfg.StrandedProbeMax-time.Second {
					sawIntermediate = true
					break
				}
			}
			if !sawIntermediate {
				t.Fatal("expected gradual doubling steps between StrandedProbeInterval and StrandedProbeMax")
			}

			// Dramatic reduction over 1 hour compared to constant 5 s probing.
			if gotTotal*4 > baseTotal {
				t.Fatalf("1h probes = %d, want < 25%% of baseline %d", gotTotal, baseTotal)
			}
			// Steady-state (last 30 min): ~30 probes per path (60/hour).
			var halfA, halfB int
			for _, ts := range starts["A"] {
				if ts >= 30*time.Minute {
					halfA++
				}
			}
			for _, ts := range starts["B"] {
				if ts >= 30*time.Minute {
					halfB++
				}
			}
			t.Logf("%s steady-state rate (last 30m × 2): A=%d/h B=%d/h total=%d/h",
				tc.name, halfA*2, halfB*2, (halfA+halfB)*2)
			if halfA > 32 || halfB > 32 {
				t.Fatalf("steady-state probes in 30m: A=%d B=%d, want <= 32 each", halfA, halfB)
			}
		})
	}
}

// Stranded backoff resets to the fast pace immediately on probe success,
// network change (SetPaths), mobile profile switch (SetMobile), dial success
// (ConnOpened), and Wake().
func TestStrandedBackoffResetsOnSignals(t *testing.T) {
	setupBackedOff := func(t *testing.T) (*Engine, *fakeClock) {
		t.Helper()
		e, clk := newEng(t)
		verifyAll(t, e)
		fail(e, "A")
		fail(e, "B")
		runTotalOutage(e, clk, 30*time.Minute)
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeMax {
			t.Fatalf("strandedInterval after 30m = %s, want %s", got, e.cfg.StrandedProbeMax)
		}
		return e, clk
	}

	t.Run("probe_success", func(t *testing.T) {
		e, clk := setupBackedOff(t)
		spec, _ := probeDue(t, e, clk, "A", e.cfg.StrandedProbeMax+e.cfg.NewTLSInterval+time.Second)
		answer(e, "A", spec, true)
		if stateOf(t, e, "A") != Recovering {
			t.Fatalf("A = %s, want recovering", stateOf(t, e, "A"))
		}
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeInterval {
			t.Fatalf("strandedInterval after probe success = %s, want %s", got, e.cfg.StrandedProbeInterval)
		}
		if p := e.paths["B"]; p.nextProbe.After(clk.T()) {
			t.Fatalf("B still backed off for %s after A answered", p.nextProbe.Sub(clk.T()))
		}
		// Even if A's recovering deep probe fails (flaky return), retries stay
		// at the fast pace for a fresh StrandedFastWindow.
		deep, _ := probeDue(t, e, clk, "A", e.cfg.NewTLSInterval+e.cfg.ProbeInterval+time.Second)
		answer(e, "A", deep, false)
		if stateOf(t, e, "A") != Failed {
			t.Fatalf("A = %s, want failed", stateOf(t, e, "A"))
		}
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeInterval {
			t.Fatalf("strandedInterval after flaky recovery = %s, want %s", got, e.cfg.StrandedProbeInterval)
		}
	})

	t.Run("network_change_setpaths", func(t *testing.T) {
		e, clk := setupBackedOff(t)
		cands := []Candidate{
			{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond},
			{Spec: spec("B", "n2", "xhttp", true), Prior: 150 * time.Millisecond},
		}
		// Exact sequence client/agent.NetworkChanged sends to core/path.
		e.SetPaths(nil)
		e.SetPaths(cands)
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeInterval {
			t.Fatalf("strandedInterval after NetworkChanged = %s, want %s", got, e.cfg.StrandedProbeInterval)
		}
		// Immediate verify probes fire right away on the new network.
		if _, d := probeDue(t, e, clk, "B", time.Second); d > e.cfg.TickInterval {
			t.Fatalf("B verify probe after NetworkChanged took %s, want immediate", d)
		}
		// If the new network is also dead, fast retries run for StrandedFastWindow.
		fail(e, "A")
		fail(e, "B")
		starts := runTotalOutage(e, clk, time.Minute)
		if len(starts["B"]) < 10 {
			t.Fatalf("only %d probes on B in first minute after NetworkChanged, want fast retries", len(starts["B"]))
		}
	})

	t.Run("mobile_profile_switch", func(t *testing.T) {
		e, clk := setupBackedOff(t)
		e.SetMobile(true)
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeInterval {
			t.Fatalf("strandedInterval after SetMobile(true) = %s, want %s", got, e.cfg.StrandedProbeInterval)
		}
		if _, d := probeDue(t, e, clk, "B", time.Second); d > e.cfg.TickInterval {
			t.Fatalf("B probe after SetMobile switch took %s, want immediate", d)
		}
		// Repeating SetMobile with the same value must not reset backoff.
		runTotalOutage(e, clk, 30*time.Minute)
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeMax {
			t.Fatalf("strandedInterval after 30m = %s, want %s", got, e.cfg.StrandedProbeMax)
		}
		e.SetMobile(true)
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeMax {
			t.Fatalf("unchanged SetMobile(true) reset strandedInterval to %s", got)
		}
	})

	t.Run("dial_success_with_need_deep", func(t *testing.T) {
		e, clk := setupBackedOff(t)
		// Simulate a path whose last failure was a data-plane/deep probe failure.
		e.paths["B"].needDeep = true
		// Advance past StrandedProbeInterval since B's last probe while still
		// far short of StrandedProbeMax (60 s).
		clk.Advance(10 * time.Second)
		opened(e, 500, "B")
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeInterval {
			t.Fatalf("strandedInterval after ConnOpened = %s, want %s", got, e.cfg.StrandedProbeInterval)
		}
		deep, d := probeDue(t, e, clk, "B", time.Second)
		if deep.Kind != ProbeDeep {
			t.Fatalf("probe kind after ConnOpened with needDeep = %v, want deep", deep.Kind)
		}
		if d > e.cfg.TickInterval {
			t.Fatalf("deep probe after ConnOpened took %s, want immediate", d)
		}
	})

	t.Run("wake", func(t *testing.T) {
		e, clk := setupBackedOff(t)
		e.Wake()
		if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeInterval {
			t.Fatalf("strandedInterval after Wake = %s, want %s", got, e.cfg.StrandedProbeInterval)
		}
		if _, d := probeDue(t, e, clk, "B", time.Second); d > e.cfg.TickInterval {
			t.Fatalf("B probe after Wake took %s, want immediate", d)
		}
	})
}

// Once a long total outage ends (with no user connections or network-change
// event), recovery to a healthy path is still bounded by StrandedProbeMax.
func TestStrandedRecoveryLatencyBoundedByCap(t *testing.T) {
	for _, extraDelay := range []time.Duration{0, 5 * time.Second, 25 * time.Second, 55 * time.Second} {
		t.Run(extraDelay.String(), func(t *testing.T) {
			e, clk := newEng(t)
			verifyAll(t, e)
			fail(e, "A")
			fail(e, "B")
			runTotalOutage(e, clk, 30*time.Minute+extraDelay)
			if got := e.strandedInterval(clk.T()); got != e.cfg.StrandedProbeMax {
				t.Fatalf("strandedInterval = %s, want %s", got, e.cfg.StrandedProbeMax)
			}
			// Outage ends now: every subsequent probe succeeds in 100 ms.
			outageEnd := clk.T()
			step := e.cfg.TickInterval
			var inflight []pendingProbe
			const rtt = 100 * time.Millisecond
			// Worst case: a probe just failed right before outageEnd, so the
			// next probe starts after StrandedProbeMax, followed by a
			// ProbeInterval (1 s) recovering deep probe.
			bound := e.cfg.StrandedProbeMax + e.cfg.ProbeTimeout + e.cfg.ProbeInterval + 2*rtt + 2*step
			recovered := false
			var latency time.Duration
			for elapsed := time.Duration(0); elapsed <= bound; elapsed += step {
				now := clk.T()
				kept := inflight[:0]
				for _, pr := range inflight {
					if !now.Before(pr.dueAt) {
						e.Observe(Event{ProbeResult: &ProbeResult{
							Probe: pr.spec.ID,
							Path:  pr.path,
							Kind:  pr.spec.Kind,
							OK:    true,
							RTT:   rtt,
						}})
						continue
					}
					kept = append(kept, pr)
				}
				inflight = kept
				for _, a := range e.Tick() {
					if a.Kind == ActProbe {
						inflight = append(inflight, pendingProbe{
							path:  a.Path,
							spec:  a.Probe,
							dueAt: now.Add(rtt),
						})
					}
				}
				if stateOf(t, e, "A") == Healthy || stateOf(t, e, "B") == Healthy {
					latency = now.Sub(outageEnd)
					recovered = true
					break
				}
				clk.Advance(step)
			}
			if !recovered {
				t.Fatalf("no path recovered within %s after outage ended", bound)
			}
			t.Logf("offset=%s: recovered to healthy in %s (cap=%s)", extraDelay, latency, e.cfg.StrandedProbeMax)
			if latency > bound {
				t.Fatalf("recovery latency %s > bound %s", latency, bound)
			}
		})
	}

	// Single path ending immediately after a probe starts (worst possible
	// phase): must still recover around StrandedProbeMax (60 s), well before
	// FailedBackoffMax (2 m).
	t.Run("single_path_worst_case", func(t *testing.T) {
		clk := &fakeClock{ms: 1_800_000_000_000}
		e := New(DefaultConfig(), clk, nil)
		e.SetPaths([]Candidate{{Spec: spec("A", "n1", "reality", false), Prior: 100 * time.Millisecond}})
		verifyAll(t, e)
		fail(e, "A")
		runTotalOutage(e, clk, 30*time.Minute)
		// Wait until a probe fires at the 60 s cap and fail it, then end outage.
		pr, _ := probeDue(t, e, clk, "A", e.cfg.StrandedProbeMax+time.Second)
		clk.Advance(e.cfg.ProbeTimeout)
		answer(e, "A", pr, false)

		outageEnd := clk.T()
		step := e.cfg.TickInterval
		const rtt = 100 * time.Millisecond
		var inflight []pendingProbe
		// First probe fires at StrandedProbeMax after the previous probe start
		// (i.e. StrandedProbeMax - ProbeTimeout after outageEnd); the
		// confirming deep probe on a non-warm path then waits NewTLSInterval.
		bound := e.cfg.StrandedProbeMax + e.cfg.NewTLSInterval + e.cfg.ProbeInterval + 2*rtt + 2*step
		recovered := false
		var firstAnswer, latency time.Duration
		for elapsed := time.Duration(0); elapsed <= bound; elapsed += step {
			now := clk.T()
			kept := inflight[:0]
			for _, p := range inflight {
				if !now.Before(p.dueAt) {
					e.Observe(Event{ProbeResult: &ProbeResult{
						Probe: p.spec.ID,
						Path:  p.path,
						Kind:  p.spec.Kind,
						OK:    true,
						RTT:   rtt,
					}})
					continue
				}
				kept = append(kept, p)
			}
			inflight = kept
			for _, a := range e.Tick() {
				if a.Kind == ActProbe {
					inflight = append(inflight, pendingProbe{path: a.Path, spec: a.Probe, dueAt: now.Add(rtt)})
				}
			}
			if firstAnswer == 0 && stateOf(t, e, "A") == Recovering {
				firstAnswer = now.Sub(outageEnd)
			}
			if stateOf(t, e, "A") == Healthy {
				latency = now.Sub(outageEnd)
				recovered = true
				break
			}
			clk.Advance(step)
		}
		if !recovered {
			t.Fatalf("single path did not recover within %s after outage ended", bound)
		}
		t.Logf("single path worst-case recovery: first answer=%s healthy=%s (cap=%s, FailedBackoffMax=%s)",
			firstAnswer, latency, e.cfg.StrandedProbeMax, e.cfg.FailedBackoffMax)
		if firstAnswer > e.cfg.StrandedProbeMax+rtt+step {
			t.Fatalf("first answer %s > cap %s", firstAnswer, e.cfg.StrandedProbeMax)
		}
		if latency > bound {
			t.Fatalf("worst-case recovery %s > bound %s", latency, bound)
		}
	})
}

// With a proven healthy path available, stranded backoff is never entered,
// failed paths keep their normal FailedBackoffMax (2 min), and Wake is a no-op.
func TestHealthyPathsUnaffectedByStrandedBackoff(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	fail(e, "A")
	// B stays healthy and verified; fail only A's probes for an hour.
	step := e.cfg.TickInterval
	start := clk.T()
	var inflight []pendingProbe
	var startsA []time.Duration
	for elapsed := time.Duration(0); elapsed <= time.Hour; elapsed += step {
		now := clk.T()
		kept := inflight[:0]
		for _, pr := range inflight {
			if !now.Before(pr.dueAt) {
				ok := pr.path == "B"
				e.Observe(Event{ProbeResult: &ProbeResult{
					Probe: pr.spec.ID,
					Path:  pr.path,
					Kind:  pr.spec.Kind,
					OK:    ok,
					RTT:   100 * time.Millisecond,
					Cause: CauseTCPTimeout,
				}})
				continue
			}
			kept = append(kept, pr)
		}
		inflight = kept
		for _, a := range e.Tick() {
			if a.Kind == ActProbe {
				if a.Path == "A" {
					startsA = append(startsA, now.Sub(start))
				}
				due := a.Probe.Timeout
				if a.Path == "B" {
					due = 100 * time.Millisecond
				}
				inflight = append(inflight, pendingProbe{path: a.Path, spec: a.Probe, dueAt: now.Add(due)})
			}
		}
		if !e.strandedSince.IsZero() {
			t.Fatalf("strandedSince set to %s while B is healthy", e.strandedSince)
		}
		clk.Advance(step)
	}
	// A should be probing at FailedBackoffMax (2m), not StrandedProbeMax (60s).
	if len(startsA) < 20 {
		t.Fatalf("too few probes of A: %d", len(startsA))
	}
	lastGap := startsA[len(startsA)-1] - startsA[len(startsA)-2]
	if lastGap < e.cfg.FailedBackoffMax-time.Second {
		t.Fatalf("failed path A gap with healthy B = %s, want >= %s", lastGap, e.cfg.FailedBackoffMax)
	}
	// Wake must not disturb a healthy engine or reset A's backoff.
	nextA := e.paths["A"].nextProbe
	e.Wake()
	if !e.paths["A"].nextProbe.Equal(nextA) {
		t.Fatalf("Wake changed A.nextProbe from %s to %s while B is healthy", nextA, e.paths["A"].nextProbe)
	}
	if stateOf(t, e, "B") != Healthy {
		t.Fatalf("B = %s, want healthy", stateOf(t, e, "B"))
	}
}
