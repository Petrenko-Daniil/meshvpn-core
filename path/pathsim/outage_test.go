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

// During a 1-hour total outage with no traffic (phone idle in pocket, no signal
// or white-list mode from startup so no path ever verifies), stranded backoff
// cuts probe traffic sharply compared to constant 5 s probing, and when the
// outage ends a path recovers within the cap without waiting for user traffic.
func TestMobileLongOutageBackoffAndRecovery(t *testing.T) {
	const to = time.Hour
	var beforeProbes, afterProbes uint64
	var worstRecovery time.Duration
	const runs = 10
	for seed := range uint64(runs) {
		rng := rand.New(rand.NewPCG(seed, 59)) //nolint:gosec // seeded scenario
		paths := randomPaths(rng)
		censor := func(_ path.PathID, t time.Duration) Cond {
			if t < to {
				return Cond{Mode: Blackhole}
			}
			return Cond{}
		}

		// Baseline (d6a6b78: StrandedProbeMax == StrandedProbeInterval).
		baseCfg := path.DefaultConfig().Mobile()
		baseCfg.StrandedProbeMax = baseCfg.StrandedProbeInterval
		baseSc := baseScenario(paths, censor, to)
		baseSc.Config = baseCfg
		baseSc.ConnGap = 2 * time.Hour // no background user traffic during the outage
		baseRes := Run(seed, baseSc)
		if baseRes.Err != nil {
			t.Fatalf("baseline seed %d: %v", seed, baseRes.Err)
		}
		beforeProbes += baseRes.Stats.Probes

		// With stranded backoff, run past `to` to measure unattended recovery.
		cfg := path.DefaultConfig().Mobile()
		sc := baseScenario(paths, censor, to+3*time.Minute)
		sc.Config = cfg
		sc.ConnGap = 2 * time.Hour
		var outageProbes uint64
		sc.OnProbe = func(_ path.PathID, at time.Duration, _ path.ProbeSpec, _ path.ReasonCode) {
			if at < to {
				outageProbes++
			}
		}
		res := Run(seed, sc)
		if res.Err != nil {
			t.Fatalf("seed %d: %v", seed, res.Err)
		}
		afterProbes += outageProbes

		h := sc.Duration - to
		for _, tr := range res.History {
			if at := tr.At.Sub(res.Start); at >= to && tr.To == path.Healthy {
				h = min(h, at-to)
			}
		}
		worstRecovery = max(worstRecovery, h)
	}
	avgBefore := float64(beforeProbes) / runs
	avgAfter := float64(afterProbes) / runs
	t.Logf("1h mobile blackhole (avg over %d topologies): probes/hour before=%.1f after=%.1f (%.1fx fewer); worst unattended recovery=%v",
		runs, avgBefore, avgAfter, avgBefore/avgAfter, worstRecovery)
	if avgAfter*3 > avgBefore {
		t.Errorf("after probes/h %.1f not at least 3x lower than before %.1f", avgAfter, avgBefore)
	}
	// Bounded by StrandedProbeMax (60 s) plus probe/TLS handshake & recovering deep probe.
	cfg := path.DefaultConfig().Mobile()
	bound := cfg.StrandedProbeMax + cfg.NewTLSInterval + cfg.ProbeTimeout + cfg.ProbeInterval + 5*time.Second
	if worstRecovery > bound {
		t.Errorf("worst unattended recovery %v > %v", worstRecovery, bound)
	}
}
