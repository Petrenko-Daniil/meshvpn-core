package pathsim

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/path"
	"meshvpn.local/core/sim"
)

// Correlated failures. Several paths share a failure domain (an
// entry endpoint, an endpoint with one L4 protocol, an SNI, a transport
// family) and fail together; the lab e2e "freeze-tcp" run walked sni0 → sni1
// (same address, frozen too) → hysteria2. The kernel must leave the failed
// domain in one step whenever a path outside it exists.

type domainKind int

const (
	domIP     domainKind = iota // every path to the endpoint (address block)
	domIPL4                     // every TCP path to the endpoint (per-protocol freeze)
	domSNI                      // every path with the SNI, on any endpoint
	domFamily                   // every path of the transport family (fingerprint)
)

func (d domainKind) String() string {
	return [...]string{"ip", "ip+tcp", "sni", "family"}[d]
}

type corrCase struct {
	kind     domainKind
	mode     Mode
	bulkOnly bool
	tf       time.Duration
	affected map[path.PathID]bool
	desc     string
}

func (c corrCase) key() string {
	k := fmt.Sprintf("%v/%v", c.kind, c.mode)
	if c.bulkOnly {
		k += "/bulk-only"
	}
	return k
}

// correlatedScenario builds 3–5 paths. P0 (n1, reality, sni-a) is the
// cheapest; P1 is a TCP sibling on the same endpoint with another SNI and
// only a few ms slower (the trap: the cheapest backup shares the failed
// domain); P2 is an optional hysteria2 path on n1; C is the clean path on
// n2 that shares no domain with any n1 path; X is an optional path on n3 that
// shares the SNI or the family with P0. At tf the chosen domain of P0
// fails for good.
func correlatedScenario(seed uint64) (Scenario, corrCase) {
	rng := rand.New(rand.NewPCG(seed, 13)) //nolint:gosec // seeded scenario
	ms := func(lo, hi int) time.Duration { return time.Duration(lo+rng.IntN(hi-lo+1)) * time.Millisecond }
	base := ms(60, 160)
	var paths []PathModel
	add := func(name, node, tr, sni string, warm bool, rtt time.Duration) {
		paths = append(paths, PathModel{Cand: candSNI(path.PathID(name), node, tr, sni, warm, rtt), RTT: rtt})
	}
	add("P0", "n1", "reality", "sni-a", false, base)
	add("P1", "n1", []string{"reality", "xhttp"}[rng.IntN(2)], "sni-b", false, base+ms(5, 25))
	if rng.IntN(2) == 0 {
		add("P2", "n1", "hy2", []string{"sni-a", "sni-c"}[rng.IntN(2)], false, base+ms(10, 40))
	}
	far := base + ms(40, 160)
	var free []string // families not used on n1: C is clean towards every n1 path
	for _, f := range []string{"xhttp", "hy2", "trojan"} {
		if !slices.ContainsFunc(paths, func(m PathModel) bool { return m.Cand.Spec.Domain.Family == f }) {
			free = append(free, f)
		}
	}
	add("C", "n2", free[rng.IntN(len(free))], "sni-e", rng.IntN(2) == 0, far)
	if rng.IntN(2) == 0 {
		if rng.IntN(2) == 0 {
			add("X", "n3", "reality", "sni-d", false, base+ms(20, 60)) // shares the family
		} else {
			add("X", "n3", "xhttp", "sni-a", false, base+ms(20, 60)) // shares the SNI
		}
	}

	cc := corrCase{kind: domainKind(rng.IntN(4)), tf: time.Duration(120+rng.IntN(180)) * time.Second, affected: map[path.PathID]bool{}}
	modes := map[domainKind][2]Mode{
		domIP: {Blackhole, Reset}, domIPL4: {Freeze, Blackhole},
		domSNI: {Freeze, Reset}, domFamily: {Freeze, Reset},
	}
	cc.mode = modes[cc.kind][rng.IntN(2)]
	for _, p := range paths {
		d := p.Cand.Spec.Domain
		var hit bool
		switch cc.kind {
		case domIP:
			hit = d.Endpoint == "ep-n1"
		case domIPL4:
			hit = d.Endpoint == "ep-n1" && d.L4 == path.NetTCP
		case domSNI:
			hit = d.SNI == "sni-a"
		case domFamily:
			hit = d.Family == "reality"
		}
		if hit {
			cc.affected[p.Cand.Spec.ID] = true
		}
		cc.desc += fmt.Sprintf("%s(%s/%s/%s/%v) ", p.Cand.Spec.ID, d.Endpoint, d.Family, d.SNI, p.RTT)
	}
	cc.desc += fmt.Sprintf("| %v %v at %v", cc.kind, cc.mode, cc.tf)
	c := func(id path.PathID, t time.Duration) Cond {
		if cc.affected[id] && t >= cc.tf {
			return Cond{Mode: cc.mode}
		}
		return Cond{}
	}
	sc := baseScenario(paths, c, 15*time.Minute)
	sc.ConnGap = time.Second
	sc.IdleAfter = 2 * time.Second
	if rng.IntN(10) < 3 {
		// The field e2e shape: one long download at a time and nothing else
		// that could show a stalled request.
		cc.bulkOnly = true
		sc.Dests = []Dest{{Name: "video.example", Class: path.ClassBulk}}
		sc.ConnLife = 60 * time.Second
		sc.ConnGap = 20 * time.Second
	}
	return sc, cc
}

type corrStats struct {
	escape, hangShort, hangBulk []time.Duration
	flaps                       []float64
	deep, tls                   float64 // deep probes and new handshakes per hour, summed over runs
	runs, skipped               int
	worst                       time.Duration // longest escape or hang
	worstSeed                   uint64
}

func TestCorrelatedFailureEscapesDomainInOneStep(t *testing.T) {
	var (
		mu  sync.Mutex
		all = map[string]*corrStats{}
	)
	sim.RunSeeds(t, raceSeeds(2000), func(seed uint64, replay bool) error {
		sc, cc := correlatedScenario(seed)
		res := Run(seed, sc)
		if res.Err != nil {
			return fmt.Errorf("%s: %w", cc.desc, res.Err)
		}
		if replay {
			for _, s := range res.Switches {
				t.Logf("switch %v %s→%s %s", s.At.Sub(res.Start), s.From, s.To, s.Reason)
			}
			for _, h := range res.History {
				t.Logf("path %v %s %v→%v %s %s", h.At.Sub(res.Start), h.Path, h.From, h.To, h.Reason, h.Detail)
			}
		}
		var escape time.Duration = -1
		walks := 0
		atFail := primaryKey(res.Switches, "tcp", res.Start, cc.tf)
		onset := trafficOnset(res, cc)
		measured := cc.affected[atFail] && onset >= 0
		if measured {
			for _, s := range res.Switches {
				at := s.At.Sub(res.Start)
				if s.Key != "tcp" || at < cc.tf {
					continue
				}
				if cc.affected[s.To] {
					walks++
					continue
				}
				if escape < 0 {
					escape = max(0, at-onset)
				}
			}
			if escape < 0 {
				return fmt.Errorf("%s: never left the failed domain", cc.desc)
			}
		}
		if walks > 0 {
			return fmt.Errorf("%s: %d switches into the failed domain after the failure", cc.desc, walks)
		}
		end := sc.Duration - 10*time.Second
		var short, bulk []time.Duration
		for _, c := range res.Conns {
			if c.StuckAt < 0 || c.StuckAt > end || c.StuckAt < cc.tf-sc.Sample {
				continue
			}
			h := end + 10*time.Second - c.StuckAt
			if c.ClosedAt >= 0 {
				h = c.ClosedAt - max(c.StuckAt, cc.tf)
			}
			if c.Class == path.ClassBulk {
				bulk = append(bulk, h)
			} else {
				short = append(short, h)
			}
		}
		flap := float64(realSwitches(res.Switches)) * float64(time.Hour) / float64(sc.Duration)
		mu.Lock()
		defer mu.Unlock()
		st := all[cc.key()]
		if st == nil {
			st = &corrStats{}
			all[cc.key()] = st
		}
		st.runs++
		if measured {
			st.escape = append(st.escape, escape)
		} else {
			st.skipped++
		}
		for _, h := range slices.Concat(short, bulk, []time.Duration{escape}) {
			if h > st.worst {
				st.worst, st.worstSeed = h, seed
			}
		}
		st.hangShort = append(st.hangShort, short...)
		st.hangBulk = append(st.hangBulk, bulk...)
		st.flaps = append(st.flaps, flap)
		perHour := float64(time.Hour) / float64(sc.Duration)
		st.deep += float64(res.Stats.DeepProbes) * perHour
		st.tls += float64(res.Stats.NewHandshakes) * perHour
		return nil
	})
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	t.Logf("%-26s %5s %-22s %-22s %-22s %-16s %s", "scenario", "runs", "escape p50/p95/max", "short hang p50/p95/max", "bulk hang p50/p95/max", "flaps/h mean/max", "deep/TLS per h")
	for _, k := range keys {
		st := all[k]
		meanF, maxF := 0.0, 0.0
		for _, f := range st.flaps {
			meanF += f / float64(len(st.flaps))
			maxF = max(maxF, f)
		}
		t.Logf("%-26s %5d %-22s %-22s %-22s %-16s %.0f/%.0f (worst seed %d)", k, st.runs, tri(st.escape), tri(st.hangShort), tri(st.hangBulk),
			fmt.Sprintf("%.1f/%.0f", meanF, maxF), st.deep/float64(st.runs), st.tls/float64(st.runs), st.worstSeed)
		checkTarget(t, k, "escape", st.escape, escapeP95, escapeMax)
		checkTarget(t, k, "short-request hang", st.hangShort, shortHangP95, shortHangMax)
		checkTarget(t, k, "download hang", st.hangBulk, shortHangP95, shortHangMax)
		if meanF > maxFlapsPerHour {
			t.Errorf("%s: %.1f switches/h on average > %d", k, meanF, maxFlapsPerHour)
		}
	}
}

// checkTarget enforces maxLimit unconditionally, and enforces p95Limit in full
// runs or when a reduced-seed (-short or -race) bucket has enough samples
// (len >= 21) that pct(xs, 0.95) does not collapse to max(xs).
func checkTarget(t *testing.T, scenario, metric string, xs []time.Duration, p95Limit, maxLimit time.Duration) {
	t.Helper()
	if len(xs) == 0 {
		return
	}
	if mx := pct(xs, 1); mx > maxLimit {
		t.Errorf("%s: %s max %v > %v", scenario, metric, mx, maxLimit)
	}
	if (!testing.Short() && !raceEnabled) || len(xs) >= 21 {
		if p95 := pct(xs, 0.95); p95 > p95Limit {
			t.Errorf("%s: %s p95 %v > %v", scenario, metric, p95, p95Limit)
		}
	}
}

// Targets of the correlated-failure scenarios: leaving the failed domain
// (detection to switch) within p95 escapeP95 and at most escapeMax of the
// failure, and on average at most maxFlapsPerHour primary switches.
const (
	escapeP95       = 3 * time.Second
	escapeMax       = 5 * time.Second
	maxFlapsPerHour = 6
)

// trafficOnset is when traffic first met the failure: tf if a connection
// over an affected path was live then, else the arrival of the first later
// connection routed to an affected path; -1 if none. Detection-to-switch
// is measured from it: without traffic there is nothing to detect (a
// reset path is found by the next dial).
func trafficOnset(res Result, cc corrCase) time.Duration {
	var first time.Duration = -1
	for _, c := range res.Conns {
		switch {
		case cc.mode != Reset && c.Establish >= 0 && c.Arrived <= cc.tf && cc.affected[c.Path] && (c.Ended < 0 || c.Ended > cc.tf):
			// A live connection meets a blackhole or a freeze at once; a
			// reset one just ends (the kernel cannot tell it from a normal
			// close), so a reset is met by the next dial.
			return cc.tf
		case c.Arrived >= cc.tf && cc.affected[c.Routed] && first < 0:
			first = c.Arrived
		}
	}
	return first
}

func primaryKey(sw []path.Switch, key string, start time.Time, at time.Duration) path.PathID {
	var p path.PathID
	for _, s := range sw {
		if s.At.Sub(start) > at {
			break
		}
		if s.Key == key {
			p = s.To
		}
	}
	return p
}

func tri(xs []time.Duration) string {
	if len(xs) == 0 {
		return "-"
	}
	r := func(d time.Duration) string { return d.Round(10 * time.Millisecond).String() }
	return fmt.Sprintf("%s/%s/%s", r(pct(xs, 0.5)), r(pct(xs, 0.95)), r(pct(xs, 1)))
}
