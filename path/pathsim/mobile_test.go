package pathsim

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

// A mobile network: every 20–60 s nothing passes on any path for 1–3 s
// (a cell change, a weak signal).
func mobilePauses(seed uint64, length time.Duration) Censor {
	rng := rand.New(rand.NewPCG(seed, 41)) //nolint:gosec // seeded scenario
	type pause struct{ from, to time.Duration }
	var ps []pause
	for t := 20 * time.Second; t < length; {
		t += time.Duration(rng.IntN(40_000)) * time.Millisecond
		d := time.Duration(1000+rng.IntN(2000)) * time.Millisecond
		ps = append(ps, pause{t, t + d})
		t += d + 20*time.Second
	}
	return func(_ path.PathID, t time.Duration) Cond {
		for _, p := range ps {
			if t >= p.from && t < p.to {
				return Cond{Mode: Pause, Until: p.to}
			}
		}
		return Cond{}
	}
}

func TestMobileProfileRidesOutPauses(t *testing.T) {
	var switches, drops [2]int
	const runs = 40
	for seed := range uint64(runs) {
		rng := rand.New(rand.NewPCG(seed, 43)) //nolint:gosec // seeded scenario
		paths := randomPaths(rng)
		for mobile, cfg := range []path.Config{path.DefaultConfig(), path.DefaultConfig().Mobile()} {
			sc := baseScenario(paths, mobilePauses(seed, time.Hour), time.Hour)
			sc.Config = cfg
			sc.ConnGap, sc.ConnLife = time.Second, 15*time.Second
			res := Run(seed, sc)
			if res.Err != nil {
				t.Fatalf("seed %d: %v", seed, res.Err)
			}
			for _, s := range res.Switches {
				if s.From != "" && s.Reason != path.ReasonUpgrade {
					switches[mobile]++
				}
			}
			for _, h := range res.History {
				if h.To == path.Failed {
					drops[mobile]++
				}
			}
		}
	}
	t.Logf("pauses, per hour: switches %.1f default, %.1f mobile; paths failed %.1f default, %.1f mobile",
		float64(switches[0])/runs, float64(switches[1])/runs, float64(drops[0])/runs, float64(drops[1])/runs)
	if per := float64(switches[1]) / runs; per > 1 {
		t.Errorf("mobile profile: %.1f false switches per hour > 1", per)
	}
}

// The longer waits must still close hung downloads of a real volume freeze
// soon enough for a mobile network.
func TestMobileProfileStillCatchesAFreeze(t *testing.T) {
	var hang [2][]time.Duration
	for seed := range uint64(100) {
		rng := rand.New(rand.NewPCG(seed, 47)) //nolint:gosec // seeded scenario
		paths := randomPaths(rng)
		victim := paths[0].Cand.Spec.ID
		tf := time.Duration(30+rng.IntN(60)) * time.Second
		censor := func(id path.PathID, t time.Duration) Cond {
			if id == victim && t >= tf {
				return Cond{Mode: Freeze}
			}
			return Cond{}
		}
		for mobile, cfg := range []path.Config{path.DefaultConfig(), path.DefaultConfig().Mobile()} {
			sc := baseScenario(paths, censor, tf+30*time.Second)
			sc.Config = cfg
			sc.ConnGap, sc.ConnLife = 500*time.Millisecond, 15*time.Second
			sc.Dests = []Dest{{Name: "video.example", Class: path.ClassBulk}}
			res := Run(seed, sc)
			if res.Err != nil {
				t.Fatalf("seed %d: %v", seed, res.Err)
			}
			for _, c := range res.Conns {
				// Downloads that the freeze itself hung.
				if c.Path != victim || c.StuckAt < tf-sc.Sample || c.StuckAt > tf+10*time.Second {
					continue
				}
				end := c.ClosedAt
				if end < 0 {
					end = sc.Duration
				}
				hang[mobile] = append(hang[mobile], end-max(c.StuckAt, tf))
			}
		}
	}
	for i := range hang {
		slices.Sort(hang[i])
		if len(hang[i]) == 0 {
			t.Fatal("no download hit the freeze")
		}
	}
	p := func(h []time.Duration, q int) time.Duration { return h[(len(h)-1)*q/100] }
	t.Logf("hung download closed after: default p50 %v p95 %v; mobile p50 %v p95 %v (n=%d/%d)",
		p(hang[0], 50), p(hang[0], 95), p(hang[1], 50), p(hang[1], 95), len(hang[0]), len(hang[1]))
	if got := p(hang[1], 95); got > 6*time.Second {
		t.Errorf("mobile profile: p95 %v > 6 s", got)
	}
}
