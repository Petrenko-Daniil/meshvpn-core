package pathsim

import (
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/path"
	"meshvpn.local/core/sim"
)

// maxSwitchesPerHour is N of the "no flapping" invariant (CLIENT.md §5.2).
const maxSwitchesPerHour = 12

func seeds(full uint64) uint64 {
	if testing.Short() {
		return full / 10
	}
	return full
}

// raceSeeds shrinks seed counts under -short (like seeds) and by 5x under
// -race, where the heaviest simulations otherwise dominate CI time.
func raceSeeds(full uint64) uint64 {
	if testing.Short() {
		return full / 10
	}
	if raceEnabled {
		return full / 5
	}
	return full
}

func cand(id path.PathID, node, tr string, warm bool, prior time.Duration) path.Candidate {
	return candSNI(id, node, tr, "", warm, prior)
}

// candSNI is a single-hop candidate with its failure domains: the endpoint
// is the node, L4 follows the transport family.
func candSNI(id path.PathID, node, tr, sni string, warm bool, prior time.Duration) path.Candidate {
	l4 := path.NetTCP
	if tr == "hy2" {
		l4 = path.NetUDP
	}
	return path.Candidate{Spec: path.PathSpec{
		ID: id, Hops: []path.Hop{{Node: node, Transport: tr}}, CarryUDP: true, Warm: warm,
		Domain: path.Domain{Endpoint: "ep-" + node, L4: l4, Family: tr, SNI: sni},
	}, Prior: prior}
}

func dests() []Dest {
	return []Dest{
		{Name: "web.example", Class: path.ClassInteractive}, {Name: "video.example", Class: path.ClassBulk},
		{Name: "bank.example", Class: path.ClassSticky}, {Name: "social.example", Class: path.ClassSticky},
		{Name: "news.example", Class: path.ClassInteractive},
	}
}

// randomPaths builds 2–4 paths over 2–3 nodes; path 0 has the lowest RTT,
// the last one is a warm standby on another node.
func randomPaths(rng *rand.Rand) []PathModel {
	n := 2 + rng.IntN(3)
	nodes := []string{"n1", "n2", "n3"}
	trs := []string{"reality", "xhttp", "hy2"}
	out := make([]PathModel, 0, n)
	base := time.Duration(60+rng.IntN(100)) * time.Millisecond
	for i := range n {
		rtt := base + time.Duration(i)*time.Duration(20+rng.IntN(60))*time.Millisecond
		node := nodes[min(i, len(nodes)-1)]
		if i > 0 && i < n-1 && rng.IntN(2) == 0 {
			node = "n1" // second transport on the first node
		}
		if i == n-1 && node == "n1" {
			node = "n2"
		}
		out = append(out, PathModel{
			Cand: cand(path.PathID(fmt.Sprintf("P%d", i)), node, trs[i%len(trs)], i == n-1, rtt),
			RTT:  rtt,
		})
	}
	return out
}

func baseScenario(paths []PathModel, c Censor, d time.Duration) Scenario {
	// Tick, Sample and DialWait come from the kernel's DefaultConfig: the
	// cadence and dial timeout the client runs with (one
	// configuration for simulation and field).
	return Scenario{
		Config: path.DefaultConfig(), Paths: paths, Censor: c, Duration: d,
		ConnGap: 3 * time.Second, ConnLife: 15 * time.Second, Dests: dests(),
		FreezeLeak: 4 << 10,
	}
}

func realSwitches(sw []path.Switch) int {
	n := 0
	for _, s := range sw {
		if s.From != "" {
			n++
		}
	}
	return n
}

// flapScenario: one or two non-standby paths flap with periods 10 s–10 min
// (log-uniform), duty 50 %, mode reset/blackhole/freeze; the warm standby is
// stable. One hour of model time.
func flapScenario(seed uint64) (Scenario, string) {
	rng := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // seeded scenario
	paths := randomPaths(rng)
	type flap struct {
		period, phase time.Duration
		mode          Mode
	}
	flaps := map[path.PathID]flap{}
	nf := 1 + rng.IntN(max(1, len(paths)-1))
	desc := ""
	for i := range min(nf, len(paths)-1) {
		p := time.Duration(10e3*math.Pow(60, rng.Float64())) * time.Millisecond // 10 s … 600 s
		f := flap{period: p, phase: time.Duration(rng.Int64N(int64(p))), mode: Mode(1 + rng.IntN(3))}
		flaps[paths[i].Cand.Spec.ID] = f
		desc += fmt.Sprintf("%s:%v/%v ", paths[i].Cand.Spec.ID, f.period, f.mode)
	}
	c := func(id path.PathID, t time.Duration) Cond {
		f, ok := flaps[id]
		if !ok || (t+f.phase)%f.period >= f.period/2 {
			return Cond{}
		}
		return Cond{Mode: f.mode}
	}
	return baseScenario(paths, c, time.Hour), desc
}

func TestNoFlappingNoDeadEnds(t *testing.T) {
	var mu sync.Mutex
	worst, worstSeed := 0, uint64(0)
	sim.RunSeeds(t, raceSeeds(2000), func(seed uint64, replay bool) error {
		sc, desc := flapScenario(seed)
		res := Run(seed, sc)
		if res.Err != nil {
			return fmt.Errorf("%s: %w", desc, res.Err)
		}
		if res.TLS.MaxInflight > sc.Config.MaxParallelTLS {
			return fmt.Errorf("%s: %d new-handshake probes in flight to one entry > %d", desc, res.TLS.MaxInflight, sc.Config.MaxParallelTLS)
		}
		n := realSwitches(res.Switches)
		mu.Lock()
		if n > worst {
			worst, worstSeed = n, seed
		}
		mu.Unlock()
		if replay {
			for _, s := range res.Switches {
				t.Logf("switch %v %s→%s %s", s.At.Sub(res.Start), s.From, s.To, s.Reason)
			}
		}
		if n > maxSwitchesPerHour {
			return fmt.Errorf("%s: %d switches in 1 h > %d", desc, n, maxSwitchesPerHour)
		}
		return nil
	})
	t.Logf("worst: %d switches/hour (seed %d)", worst, worstSeed)
}

// hardFailScenario: the best path is blocked for good at tf ∈ [2, 5] min;
// the warm standby on another node stays up.
func hardFailScenario(seed uint64) (Scenario, time.Duration, Mode) {
	rng := rand.New(rand.NewPCG(seed, 11)) //nolint:gosec // seeded scenario
	paths := randomPaths(rng)
	tf := time.Duration(120+rng.IntN(180)) * time.Second
	mode := Mode(1 + rng.IntN(3))
	victim := paths[0].Cand.Spec.ID
	c := func(id path.PathID, t time.Duration) Cond {
		if id == victim && t >= tf {
			return Cond{Mode: mode}
		}
		return Cond{}
	}
	sc := baseScenario(paths, c, 10*time.Minute)
	sc.ConnGap = time.Second
	return sc, tf, mode
}

func primaryAt(sw []path.Switch, start time.Time, at time.Duration) path.PathID {
	var p path.PathID
	for _, s := range sw {
		if s.At.Sub(start) > at {
			break
		}
		p = s.To
	}
	return p
}

func TestReactionToHardFailure(t *testing.T) {
	var (
		mu      sync.Mutex
		lat     = map[Mode][]time.Duration{}
		early   = map[Mode][]time.Duration{} // conns arriving in [tf, tf+hardWindow]
		hang    = map[Mode][]time.Duration{} // short requests: hang until closed
		diag    []time.Duration
		failed  int
		checked int
	)
	sim.RunSeeds(t, seeds(2000), func(seed uint64, _ bool) error {
		sc, tf, mode := hardFailScenario(seed)
		res := Run(seed, sc)
		if res.Err != nil {
			return res.Err
		}
		victim := sc.Paths[0].Cand.Spec.ID
		var l []time.Duration
		nfail := 0
		var seen time.Duration = -1 // arrival of the first conn that hit the failure
		for _, c := range res.Conns {
			if c.Arrived < tf || c.Arrived > sc.Duration-sc.Config.DialTimeout-time.Second {
				continue // before the failure, or cut off by the end of the run
			}
			if c.Establish < 0 {
				nfail++
				continue
			}
			l = append(l, c.Establish)
			if c.Arrived <= tf+hardWindow {
				mu.Lock()
				early[mode] = append(early[mode], c.Establish)
				mu.Unlock()
			}
			if mode == Reset && c.Establish > time.Second {
				return fmt.Errorf("reset at %v: conn at %v established in %v > 1s", tf, c.Arrived, c.Establish)
			}
			if mode == Blackhole && c.Establish > sc.Config.HedgeMax+time.Second {
				return fmt.Errorf("blackhole at %v: conn at %v established in %v", tf, c.Arrived, c.Establish)
			}
			if c.Routed == victim && mode != Freeze {
				if seen >= 0 && c.Arrived > seen+time.Second {
					return fmt.Errorf("%v at %v: conn at %v still routed to the victim (first hit %v)", mode, tf, c.Arrived, seen)
				}
				if seen < 0 {
					seen = c.Arrived
				}
			}
		}
		if nfail > 0 {
			return fmt.Errorf("%v at %v: %d conns failed although the standby was up", mode, tf, nfail)
		}
		var d time.Duration = -1
		if mode == Freeze && primaryAt(res.Switches, res.Start, tf) == victim {
			for _, h := range res.History {
				if h.Path == victim && h.From == path.Healthy && h.At.Sub(res.Start) >= tf {
					d = h.At.Sub(res.Start) - tf
					break
				}
			}
			if d < 0 {
				return fmt.Errorf("freeze at %v never diagnosed", tf)
			}
		}
		mu.Lock()
		hang[mode] = append(hang[mode], hangTimes(res, tf, sc.Duration-10*time.Second)...)
		lat[mode] = append(lat[mode], l...)
		failed += nfail
		checked++
		if d >= 0 {
			diag = append(diag, d)
		}
		mu.Unlock()
		return nil
	})
	for _, m := range []Mode{Reset, Blackhole, Freeze} {
		p95, mx := pct(lat[m], 0.95), pct(lat[m], 1)
		t.Logf("%v: %d conns after failure, establish p95 %v max %v", m, len(lat[m]), p95, mx)
		ep95, emx := pct(early[m], 0.95), pct(early[m], 1)
		t.Logf("%v: %d conns in the first %v, establish p95 %v max %v", m, len(early[m]), hardWindow, ep95, emx)
		if m != Freeze && len(early[m]) > 0 && ep95 > time.Second {
			t.Errorf("%v: establish p95 %v > 1s right after the failure", m, ep95)
		}
		hp95, hmx := pct(hang[m], 0.95), pct(hang[m], 1)
		t.Logf("%v: %d hung short requests, hang until closed p95 %v max %v", m, len(hang[m]), hp95, hmx)
		// The freeze target is 3 s / 5 s (an earlier version had 4 s / 6 s):
		// the confirm probe starts at FreezeProbeAfter and has a short,
		// RTT-derived timeout, and the sample period is the client's.
		if hp95 > shortHangP95 || hmx > shortHangMax {
			t.Errorf("%v: short-request hang p95 %v max %v > %v/%v", m, hp95, hmx, shortHangP95, shortHangMax)
		}
	}
	p95 := pct(diag, 0.95)
	t.Logf("freeze diagnosis: %d runs, p95 %v max %v; failed conns %d in %d runs", len(diag), p95, pct(diag, 1), failed, checked)
	// A stalled request no longer makes the path suspect at once
	// when other connections of the path still receive data (a dead
	// destination looks the same, and behind a freeze new flows leak their
	// first KiB): the deep confirm probe decides, started at
	// FreezeProbeAfter with the short confirm timeout. Diagnosis is that
	// verdict (straight to failed), so the target moved from 2 s to 2.5 s;
	// the hang targets above are unchanged.
	if len(diag) > 0 && p95 > freezeDiagP95 {
		t.Errorf("freeze diagnosis p95 %v > %v", p95, freezeDiagP95)
	}
}

// freezeDiagP95 bounds the time from a freeze to the victim leaving healthy.
const freezeDiagP95 = 2500 * time.Millisecond

// hardWindow is the window right after a hard failure over which the
// establish p95 ≤ 1 s target is measured (not diluted over the run).
const hardWindow = 10 * time.Second

// Short-request targets (CLIENT.md §5.2): a request hung by a failure is
// closed (so that the application retries over another path) within p95
// shortHangP95 and at most shortHangMax of the moment it stopped progressing.
var (
	shortHangP95 = 3 * time.Second
	shortHangMax = 5 * time.Second
)

// hangTimes returns, for short requests (not bulk downloads) that hung at
// or after tf, the time from the hang to the close by the kernel. A request
// still hung at the end of the run counts as the time to the end.
func hangTimes(res Result, tf, end time.Duration) []time.Duration {
	var out []time.Duration
	for _, c := range res.Conns {
		if c.Class == path.ClassBulk || c.StuckAt < 0 || c.StuckAt > end {
			continue
		}
		start := max(c.StuckAt, tf)
		if c.ClosedAt < 0 {
			out = append(out, end+10*time.Second-start)
			continue
		}
		out = append(out, c.ClosedAt-start)
	}
	return out
}

func pct(xs []time.Duration, q float64) time.Duration {
	if len(xs) == 0 {
		return 0
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	return s[min(len(s)-1, int(q*float64(len(s))))]
}

func TestDeterministic(t *testing.T) {
	for seed := range uint64(5) {
		sc, _ := flapScenario(seed)
		a, b := Run(seed, sc), Run(seed, sc)
		if a.Hash != b.Hash {
			t.Fatalf("seed %d: %s != %s", seed, a.Hash, b.Hash)
		}
	}
}
