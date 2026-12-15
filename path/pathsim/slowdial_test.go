package pathsim

import (
	"fmt"
	"math"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"meshvpn.local/core/path"
	"meshvpn.local/core/sim"
)

// Sporadic slow handshakes on working paths (field runs, 3 of 22 runs with
// no censor): one dial slower than the hedge delay let the backup win, the
// primary went dial-slow → suspect and moved; the path was healthy again
// 0.2 s later but came back only through the upgrade rule (5 min). A single
// slow dial is noise, not a failure: on paths with a heavy-tailed handshake
// time and no failures at all the primary must not move.

// slowDialScenario: 2–4 working paths, an hour of ordinary traffic; every
// new handshake is slow with probability 0.5–3 %, by a Pareto-distributed
// extra delay (scale 200 ms, shape 1.1–1.6) capped below the dial timeout.
func slowDialScenario(seed uint64) (Scenario, string) {
	rng := rand.New(rand.NewPCG(seed, 29)) //nolint:gosec // seeded scenario
	paths := randomPaths(rng)
	sc := baseScenario(paths, func(path.PathID, time.Duration) Cond { return Cond{} }, time.Hour)
	sc.ConnGap = time.Duration(200+rng.IntN(1800)) * time.Millisecond
	sc.ConnLife = time.Duration(5+rng.IntN(25)) * time.Second
	if rng.IntN(3) == 0 {
		sc.IdleAfter = 2 * time.Second
	}
	prob := 0.005 + 0.025*rng.Float64()
	shape := 1.1 + 0.5*rng.Float64()
	ceiling := sc.Config.DialTimeout - 500*time.Millisecond
	sc.DialTail = func(r *rand.Rand) time.Duration {
		if r.Float64() >= prob {
			return 0
		}
		x := 200 * time.Millisecond.Seconds() / math.Pow(1-r.Float64(), 1/shape)
		return min(time.Duration(x*float64(time.Second)), ceiling)
	}
	return sc, fmt.Sprintf("%d paths, gap %v, slow %.1f%% shape %.2f", len(paths), sc.ConnGap, 100*prob, shape)
}

func TestSlowDialsDoNotSwitch(t *testing.T) {
	var (
		mu             sync.Mutex
		runs, switches int
		hedged, conns  int
		est            []time.Duration
		deep, tls      float64
		badRuns        int
		worstSeed      uint64
		worst          int
	)
	sim.RunSeeds(t, seeds(500), func(seed uint64, replay bool) error {
		sc, desc := slowDialScenario(seed)
		res := Run(seed, sc)
		if res.Err != nil {
			return fmt.Errorf("%s: %w", desc, res.Err)
		}
		if replay {
			for _, h := range res.History {
				t.Logf("path %v %s %v→%v %s %s", h.At.Sub(res.Start), h.Path, h.From, h.To, h.Reason, h.Detail)
			}
		}
		n := 0
		for _, s := range res.Switches {
			// Upgrades (an unverified first choice replaced by a verified
			// one) are not failovers; nothing else may move the primary.
			if s.From != "" && s.Reason != path.ReasonUpgrade {
				n++
			}
		}
		h := 0
		var l []time.Duration
		for _, c := range res.Conns {
			if c.Establish < 0 {
				continue
			}
			l = append(l, c.Establish)
			if c.Path != c.Routed {
				h++
			}
		}
		mu.Lock()
		defer mu.Unlock()
		runs++
		switches += n
		hedged += h
		conns += len(l)
		est = append(est, l...)
		deep += float64(res.Stats.DeepProbes)
		tls += float64(res.Stats.NewHandshakes)
		if n > 0 {
			badRuns++
		}
		if n > worst {
			worst, worstSeed = n, seed
		}
		return nil
	})
	t.Logf("slow dials: %d runs (1 h each), primary switches %d (%.3f/h), hedge wins %d of %d conns (%.0f/h), establish p50 %v p99 %v max %v, deep probes %.0f/h, new handshakes %.0f/h",
		runs, switches, float64(switches)/float64(runs), hedged, conns, float64(hedged)/float64(runs),
		pct(est, 0.5), pct(est, 0.99), pct(est, 1), deep/float64(runs), tls/float64(runs))
	if switches > 0 {
		t.Errorf("%d primary switches in %d of %d runs on working paths (worst seed %d: %d; replay with SIM_SEED)", switches, badRuns, runs, worstSeed, worst)
	}
}
