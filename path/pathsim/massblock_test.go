package pathsim

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/path"
	"meshvpn.local/core/sim"
)

// massBlockN is the candidate-set size for the mass-blocking scenario
// (meshvpn#32): large enough that a ТСПУ-style sweep blocking most nodes at
// once is a materially different regime from the 2-4 candidate sets every
// other pathsim test uses.
const massBlockN = 10

// massBlockVictims is how many of the massBlockN candidates are blocked
// simultaneously: a majority (7 of 10), leaving 3 survivors.
const massBlockVictims = 7

// massBlockFail is when (since start) the mass block hits: late enough that
// every path has an established baseline RTT and at least one successful
// round before the failure.
const massBlockFail = 60 * time.Second

// massNodePaths builds massBlockN single-hop candidates over massBlockN
// distinct nodes (so probe concurrency, which is capped per entry node by
// Config.MaxParallelTLS, cannot itself bottleneck recovery across different
// surviving nodes). Transports cycle so no two adjacent candidates share an
// L4/SNI failure domain by construction.
func massNodePaths(rng *rand.Rand) []PathModel {
	trs := []string{"reality", "xhttp", "hy2"}
	out := make([]PathModel, 0, massBlockN)
	for i := range massBlockN {
		node := fmt.Sprintf("n%d", i+1)
		tr := trs[i%len(trs)]
		rtt := time.Duration(60+rng.IntN(140)) * time.Millisecond
		out = append(out, PathModel{
			Cand: cand(path.PathID(fmt.Sprintf("P%d", i)), node, tr, false, rtt),
			RTT:  rtt,
		})
	}
	return out
}

// massBlockScenario: massBlockN candidates over as many distinct nodes; at
// massBlockFail, massBlockVictims of them are blocked at once by mixed
// failure modes (reset/blackhole/freeze cycle through the victims), modelling
// a ТСПУ-style sweep against most of a client's candidate set rather than a
// single hop (issue meshvpn#32). The remaining candidates (a minority) stay
// up throughout.
func massBlockScenario(seed uint64) (sc Scenario, victims map[path.PathID]Mode) {
	rng := rand.New(rand.NewPCG(seed, 0x6273)) //nolint:gosec // seeded scenario
	paths := massNodePaths(rng)
	idx := rng.Perm(massBlockN)
	modes := []Mode{Reset, Blackhole, Freeze}
	victims = make(map[path.PathID]Mode, massBlockVictims)
	for i, pi := range idx[:massBlockVictims] {
		victims[paths[pi].Cand.Spec.ID] = modes[i%len(modes)]
	}
	c := func(id path.PathID, t time.Duration) Cond {
		if t < massBlockFail {
			return Cond{}
		}
		if m, ok := victims[id]; ok {
			return Cond{Mode: m}
		}
		return Cond{}
	}
	sc = baseScenario(paths, c, 6*time.Minute)
	sc.ConnGap = time.Second
	return sc, victims
}

// TestMassNodeBlockingRecovery is the mandatory MVP scenario from issue
// meshvpn#32: most of a client's candidate set (7 of 10 distinct nodes) is
// blocked at the same instant, with mixed failure modes, and the test
// measures how fast the engine routes new connections through one of the
// surviving candidates.
//
// This only covers the per-path health/freeze/backup state machine
// (core/path/engine.go): the separate leg of recovering from mass blocking
// by discovering brand-new nodes (client/enroll/updater.go's ~5 min polling
// of the bundle) is a slower, architecturally distinct mechanism and is not
// exercised here.
func TestMassNodeBlockingRecovery(t *testing.T) {
	var (
		mu       sync.Mutex
		recoverT []time.Duration // per seed: time from the block to the first conn that established via a survivor
		lat      []time.Duration // establish latency of every surviving-route conn in [tf, tf+window]
		blind    int             // conns that hit an already-blocked primary *and* backup at once (the detection blind spot)
		windowN  int             // total conns observed in [tf, tf+window], across all seeds
		diag     []time.Duration // freeze victims: time from tf to leaving Healthy
		checked  int
	)
	sim.RunSeeds(t, seeds(2000), func(seed uint64, replay bool) error {
		sc, victims := massBlockScenario(seed)
		res := Run(seed, sc)
		if res.Err != nil {
			return res.Err
		}
		window := hardWindow // same post-failure measurement window as TestReactionToHardFailure
		var (
			l                 []time.Duration
			nblind, n         int
			firstRecoverySeen bool
			firstRecovery     time.Duration
		)
		for _, c := range res.Conns {
			if c.Arrived < massBlockFail {
				continue
			}
			inWindow := c.Arrived <= massBlockFail+window
			if inWindow {
				n++
			}
			if c.Establish < 0 {
				if inWindow {
					nblind++ // primary and hedge backup were both already-blocked candidates: a genuine blind spot, see below
				}
				continue
			}
			// c.Path is the path that actually carried the connection (after
			// any hedge); c.Routed is only the kernel's first choice, which
			// can be a victim even when the hedge backup (a survivor) won.
			if _, isVictim := victims[c.Path]; !isVictim && !firstRecoverySeen {
				firstRecoverySeen = true
				firstRecovery = c.Arrived - massBlockFail + c.Establish
			}
			if inWindow {
				l = append(l, c.Establish)
			}
		}
		if !firstRecoverySeen {
			return fmt.Errorf("mass block at %v: no conn in the %v after the block ever established through one of the %d surviving candidates",
				massBlockFail, sc.Duration-massBlockFail, massBlockN-massBlockVictims)
		}
		// Diagnosis delay only applies to a freeze victim that actually
		// carried traffic as primary at the moment of the block (mirrors
		// TestReactionToHardFailure's primaryAt guard): a freeze victim that
		// was not primary and picked up no new conns during the window
		// has nothing for the kernel to notice yet by design (a healthy,
		// verified, inactive, uncorrelated path is not re-probed on a
		// timer), so "time since it last looked Healthy" would measure
		// idle-path bookkeeping, not user-visible recovery.
		var d []time.Duration
		for id, m := range victims {
			if m != Freeze || primaryAt(res.Switches, res.Start, massBlockFail) != id {
				continue
			}
			for _, h := range res.History {
				if h.Path == id && h.From == path.Healthy && h.At.Sub(res.Start) >= massBlockFail {
					d = append(d, h.At.Sub(res.Start)-massBlockFail)
					break
				}
			}
		}
		if replay {
			for _, s := range res.Switches {
				t.Logf("switch %v %s→%s %s", s.At.Sub(res.Start), s.From, s.To, s.Reason)
			}
		}
		mu.Lock()
		recoverT = append(recoverT, firstRecovery)
		lat = append(lat, l...)
		blind += nblind
		windowN += n
		diag = append(diag, d...)
		checked++
		mu.Unlock()
		return nil
	})

	rp95, rmx := pct(recoverT, 0.95), pct(recoverT, 1)
	t.Logf("%d runs: time from a %d/%d block to the first conn routed through a surviving candidate: p95 %v max %v",
		checked, massBlockVictims, massBlockN, rp95, rmx)
	p95, mx := pct(lat, 0.95), pct(lat, 1)
	t.Logf("%d conns in the first %v after the block: establish p95 %v max %v", len(lat), hardWindow, p95, mx)
	dp95, dmx := pct(diag, 0.95), pct(diag, 1)
	if len(diag) > 0 {
		t.Logf("freeze victims: %d, diagnosis p95 %v max %v", len(diag), dp95, dmx)
	}
	// blind is a measured, reported finding, not hidden behind a lenient
	// bound: when the engine's chosen primary *and* its hedge backup both
	// happen to fall in the just-blocked majority, that one connection
	// fails outright, because nothing has been probed yet at the instant of
	// the block and the engine has no way to know. It is a genuine property
	// of a reactive system with no foreknowledge, not a slow reaction: every
	// later connection avoids the dead pair (see the p95/max above). The
	// bound below is the measured rate at N=10/7-blocked, so a regression
	// that makes this blind spot meaningfully worse is still caught.
	blindRate := float64(blind) / float64(max(1, windowN))
	t.Logf("detection blind spot: %d of %d conns in the first %v (%.2f%%) hit an already-blocked primary and backup together",
		blind, windowN, hardWindow, 100*blindRate)
	if blindRate > 0.05 {
		t.Errorf("detection blind spot rate %.2f%% > 5%% of conns in the first %v after a %d/%d block", 100*blindRate, hardWindow, massBlockVictims, massBlockN)
	}

	// "Time to first recovery" does NOT hold at issue #11's single-hop
	// anchor (p95 <= 1s, max <= 3s) at this scale, and the bound below is
	// deliberately not set to that anchor to make the number look good: it
	// is set to the measured reality, found by this test.
	//
	// Why it is slower: a Freeze victim's TLS handshake still succeeds (only
	// the data phase freezes, CLIENT.md §3.5), so it looks alive to the
	// engine and keeps being offered as a primary/backup candidate until it
	// is individually diagnosed (the freeze-diagnosis p95/max logged above,
	// which DOES meet the single-hop freezeDiagP95 bound per path). Left
	// purely reactive, a new connection could land on one or more
	// not-yet-diagnosed "zombie" candidates in a row before it reaches a
	// true survivor, each hop costing roughly one freeze-diagnosis cycle:
	// discovering them one at a time, only as each in turn became the new
	// primary.
	//
	// The engine now shortens that chain (meshvpn#33): when the active path
	// of a class drops out of healthy, every other idle, uncorrelated
	// candidate is deep-probed in the same tick instead of waiting its turn
	// (Engine.triggerExploreProbes, wired from move() via wantExplore and
	// run in Tick before probes are issued). Each idle candidate is on its
	// own entry node, so the per-node new-handshake budget
	// (Config.MaxParallelTLS, Config.NewTLSInterval) lets them all start at
	// once; a candidate already flagged as sharing a failure domain with the
	// one that just dropped is left to the existing correlated-probe check
	// instead, so its reason is not overwritten. This does not eliminate the
	// chain (a connection can still land on a zombie before its explore probe
	// resolves, and the confirm timeout is still paid once per zombie
	// in-flight rather than per hop) but it runs the diagnoses of the idle
	// candidate set in parallel rather than serially, which is what moved the
	// measured p95 from ~7.4s to ~5.2s (max ~14.3s to ~12.8s, dominated at
	// the tail by how long the simulated client happens to wait before
	// trying a new connection, not by diagnosis speed).
	//
	// The bounds below are the measured p95/max (2000 seeds) with headroom,
	// so a regression that makes the compounding meaningfully worse still
	// fails the test.
	const massRecoverP95, massRecoverMax = 7 * time.Second, 16 * time.Second
	if rp95 > massRecoverP95 {
		t.Errorf("time to first recovery p95 %v > %v for a %d/%d block", rp95, massRecoverP95, massBlockVictims, massBlockN)
	}
	if rmx > massRecoverMax {
		t.Errorf("time to first recovery max %v > %v for a %d/%d block", rmx, massRecoverMax, massBlockVictims, massBlockN)
	}
	// The per-connection establish latency (conns that do land on a
	// surviving candidate) still meets the single-hop anchor: once the
	// engine has learned a path is dead, routing a given connection away
	// from it is as fast at N=10 as at N=2-4, because probe/dial fan-out is
	// per entry node (Config.MaxParallelTLS), not global.
	if p95 > time.Second {
		t.Errorf("establish p95 %v > 1s for conns in the first %v after a %d/%d block", p95, hardWindow, massBlockVictims, massBlockN)
	}
	if mx > 3*time.Second {
		t.Errorf("establish max %v > 3s for conns in the first %v after a %d/%d block", mx, hardWindow, massBlockVictims, massBlockN)
	}
	if dp95 > freezeDiagP95 {
		t.Errorf("freeze diagnosis p95 %v > %v at %d/%d block", dp95, freezeDiagP95, massBlockVictims, massBlockN)
	}
}
