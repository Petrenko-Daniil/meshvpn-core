package pathsim

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

// The whole network is gone for a while (no signal on a highway), then back:
// new connections and a healthy path must follow within seconds, whatever
// backoff and hold-down built up meanwhile.
func TestMobileRecoveryAfterOutage(t *testing.T) {
	var service, healthy []time.Duration
	const from = time.Minute
	for seed := range uint64(100) {
		rng := rand.New(rand.NewPCG(seed, 53)) //nolint:gosec // seeded scenario
		paths := randomPaths(rng)
		to := from + time.Duration(30+rng.IntN(600))*time.Second
		censor := func(_ path.PathID, t time.Duration) Cond {
			if t >= from && t < to {
				return Cond{Mode: Blackhole}
			}
			return Cond{}
		}
		sc := baseScenario(paths, censor, to+3*time.Minute)
		sc.Config = path.DefaultConfig().Mobile()
		sc.ConnGap = time.Second
		res := Run(seed, sc)
		if res.Err != nil {
			t.Fatalf("seed %d: %v", seed, res.Err)
		}
		s := sc.Duration - to
		for _, c := range res.Conns {
			if c.Arrived >= to && c.Establish >= 0 {
				s = min(s, c.Arrived+c.Establish-to)
			}
		}
		h := sc.Duration - to
		for _, tr := range res.History {
			if at := tr.At.Sub(res.Start); at >= to && tr.To == path.Healthy {
				h = min(h, at-to)
			}
		}
		service, healthy = append(service, s), append(healthy, h)
	}
	slices.Sort(service)
	slices.Sort(healthy)
	p := func(v []time.Duration, q int) time.Duration { return v[(len(v)-1)*q/100] }
	t.Logf("after the network returns: service p50 %v p95 %v; healthy path p50 %v p95 %v",
		p(service, 50), p(service, 95), p(healthy, 50), p(healthy, 95))
	if got := p(service, 95); got > 10*time.Second {
		t.Errorf("service p95 %v > 10 s", got)
	}
	if got := p(healthy, 95); got > 15*time.Second {
		t.Errorf("healthy path p95 %v > 15 s", got)
	}
}
