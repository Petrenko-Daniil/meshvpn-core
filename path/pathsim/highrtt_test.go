package pathsim

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"meshvpn.local/core/path"
)

// highRTTMobileTail models the extra time a fresh TCP + VLESS/Reality TLS
// handshake needs on a lossy ~524 ms LTE link beyond pathsim's built-in 2*RTT
// (1 RTT handshake + 1 RTT request):
//   - baseline extra 1 RTT (~524 ms) for TCP 3-way handshake + Reality cover-site
//     framing (3-4 RTT total instead of 2);
//   - 25% of fresh handshakes lose one packet and pay a TCP RTO (~1.0-1.5 s).
func highRTTMobileTail(rng *rand.Rand) time.Duration {
	extra := time.Duration(400+rng.IntN(400)) * time.Millisecond
	if rng.Float64() < 0.25 {
		extra += time.Duration(1000+rng.IntN(500)) * time.Millisecond
	}
	return extra
}

type highRTTMetrics struct {
	freshProbes      int
	freshFails       int
	freshFailedState int
	keptProbes       int
	keptFails        int
	freezeP50        time.Duration
	freezeP95        time.Duration
	freezeSamples    int
	bhActiveP50      time.Duration
	bhActiveP95      time.Duration
	bhActiveSamples  int
	bhIdleP50        time.Duration
	bhIdleP95        time.Duration
	bhIdleSamples    int
}

func measureHighRTT(t *testing.T, cfg path.Config, rtt time.Duration) highRTTMetrics {
	t.Helper()
	var m highRTTMetrics
	const runs = 200

	// 1. Healthy high-RTT lossy link: Reality path R is idle/standby (so every
	//    probe of R uses NewHandshake=true, matching the field report where
	//    Hysteria2 carried traffic over a reused QUIC session while Reality
	//    opened fresh TCP+TLS connections).
	for seed := range uint64(runs) {
		paths := []PathModel{
			{Cand: path.Candidate{Spec: path.PathSpec{ID: "H", Hops: []path.Hop{{Node: "n1", Transport: "hy2"}}, Warm: true}, Prior: 100 * time.Millisecond}, RTT: rtt},
			{Cand: path.Candidate{Spec: path.PathSpec{ID: "R", Hops: []path.Hop{{Node: "n2", Transport: "reality"}}}, Prior: 200 * time.Millisecond}, RTT: rtt},
		}
		sc := baseScenario(paths, func(path.PathID, time.Duration) Cond { return Cond{} }, 10*time.Minute)
		sc.Config = cfg
		sc.DialWait = max(cfg.DialTimeout, 6*time.Second)
		sc.ConnGap = 2 * time.Second
		sc.ConnLife = 20 * time.Second
		sc.DialTail = highRTTMobileTail
		sc.OnProbe = func(id path.PathID, _ time.Duration, spec path.ProbeSpec, _ path.ReasonCode) {
			if id == "R" && spec.NewHandshake {
				m.freshProbes++
			}
			if id == "H" && !spec.NewHandshake {
				m.keptProbes++
			}
		}
		res := Run(seed, sc)
		if res.Err != nil {
			t.Fatalf("healthy seed %d: %v", seed, res.Err)
		}
		for _, h := range res.History {
			if h.Reason != path.ReasonProbeFailed && h.Reason != path.ReasonProbeLost {
				continue
			}
			switch h.Path {
			case "R":
				m.freshFails++
				if h.To == path.Failed {
					m.freshFailedState++
				}
			case "H":
				m.keptFails++
			}
		}
	}

	// 2. Truly dead active path: volume freeze (downloads hang).
	var freezeHang []time.Duration
	for seed := range uint64(runs) {
		tf := time.Duration(30+seed*2) * time.Second
		paths := []PathModel{
			{Cand: path.Candidate{Spec: path.PathSpec{ID: "A", Hops: []path.Hop{{Node: "n1", Transport: "reality"}}}, Prior: 100 * time.Millisecond}, RTT: rtt},
			{Cand: path.Candidate{Spec: path.PathSpec{ID: "B", Hops: []path.Hop{{Node: "n2", Transport: "hy2"}}, Warm: true}, Prior: 200 * time.Millisecond}, RTT: rtt},
		}
		censor := func(id path.PathID, t time.Duration) Cond {
			if id == "A" && t >= tf {
				return Cond{Mode: Freeze}
			}
			return Cond{}
		}
		sc := baseScenario(paths, censor, tf+30*time.Second)
		sc.Config = cfg
		sc.ConnGap = 500 * time.Millisecond
		sc.ConnLife = 15 * time.Second
		sc.Dests = []Dest{{Name: "video.example", Class: path.ClassBulk}}
		res := Run(seed, sc)
		if res.Err != nil {
			t.Fatalf("freeze seed %d: %v", seed, res.Err)
		}
		for _, c := range res.Conns {
			if c.Path != "A" || c.StuckAt < tf-sc.Sample || c.StuckAt > tf+10*time.Second {
				continue
			}
			end := c.ClosedAt
			if end < 0 {
				end = sc.Duration
			}
			freezeHang = append(freezeHang, end-max(c.StuckAt, tf))
		}
	}
	slices.Sort(freezeHang)
	m.freezeSamples = len(freezeHang)
	if len(freezeHang) > 0 {
		m.freezeP50 = freezeHang[(len(freezeHang)-1)*50/100]
		m.freezeP95 = freezeHang[(len(freezeHang)-1)*95/100]
	}

	// 3. Truly dead active path: blackhole (default DialWait = cfg.DialTimeout).
	var bhActive []time.Duration
	for seed := range uint64(runs) {
		tf := 30 * time.Second
		paths := []PathModel{
			{Cand: path.Candidate{Spec: path.PathSpec{ID: "A", Hops: []path.Hop{{Node: "n1", Transport: "reality"}}}, Prior: 100 * time.Millisecond}, RTT: rtt},
			{Cand: path.Candidate{Spec: path.PathSpec{ID: "B", Hops: []path.Hop{{Node: "n2", Transport: "hy2"}}, Warm: true}, Prior: 200 * time.Millisecond}, RTT: rtt},
		}
		censor := func(id path.PathID, t time.Duration) Cond {
			if id == "A" && t >= tf {
				return Cond{Mode: Blackhole}
			}
			return Cond{}
		}
		sc := baseScenario(paths, censor, tf+30*time.Second)
		sc.Config = cfg
		sc.ConnGap = 500 * time.Millisecond
		sc.ConnLife = 10 * time.Second
		res := Run(seed, sc)
		if res.Err != nil {
			t.Fatalf("bh-active seed %d: %v", seed, res.Err)
		}
		for _, h := range res.History {
			if h.Path == "A" && h.To == path.Failed && h.At.Sub(res.Start) >= tf {
				bhActive = append(bhActive, h.At.Sub(res.Start)-tf)
				break
			}
		}
	}
	slices.Sort(bhActive)
	m.bhActiveSamples = len(bhActive)
	if len(bhActive) > 0 {
		m.bhActiveP50 = bhActive[(len(bhActive)-1)*50/100]
		m.bhActiveP95 = bhActive[(len(bhActive)-1)*95/100]
	}

	// 4. Truly dead idle path: blackhole from t=0 (never verified).
	var bhIdle []time.Duration
	for seed := range uint64(runs) {
		paths := []PathModel{
			{Cand: path.Candidate{Spec: path.PathSpec{ID: "H", Hops: []path.Hop{{Node: "n1", Transport: "hy2"}}, Warm: true}, Prior: 100 * time.Millisecond}, RTT: rtt},
			{Cand: path.Candidate{Spec: path.PathSpec{ID: "R", Hops: []path.Hop{{Node: "n2", Transport: "reality"}}}, Prior: 200 * time.Millisecond}, RTT: rtt},
		}
		censor := func(id path.PathID, _ time.Duration) Cond {
			if id == "R" {
				return Cond{Mode: Blackhole}
			}
			return Cond{}
		}
		sc := baseScenario(paths, censor, 2*time.Minute)
		sc.Config = cfg
		sc.ConnGap = 2 * time.Second
		sc.ConnLife = 20 * time.Second
		res := Run(seed, sc)
		if res.Err != nil {
			t.Fatalf("bh-idle seed %d: %v", seed, res.Err)
		}
		for _, h := range res.History {
			if h.Path == "R" && h.To == path.Failed {
				bhIdle = append(bhIdle, h.At.Sub(res.Start))
				break
			}
		}
	}
	slices.Sort(bhIdle)
	m.bhIdleSamples = len(bhIdle)
	if len(bhIdle) > 0 {
		m.bhIdleP50 = bhIdle[(len(bhIdle)-1)*50/100]
		m.bhIdleP95 = bhIdle[(len(bhIdle)-1)*95/100]
	}
	return m
}

func TestHighRTTMobileProbeBudget(t *testing.T) {
	newMobile := path.DefaultConfig().Mobile()
	// Reproduce the previous Mobile() behavior where ConfirmMin was capped by
	// ProbeTimeout = 3s and ProbeTimeout itself was unchanged.
	oldMobile := newMobile
	oldMobile.ProbeTimeout = 3 * time.Second
	oldMobile.ConfirmMin = 3 * time.Second

	for _, tc := range []struct {
		name string
		cfg  path.Config
		rtt  time.Duration
	}{
		{"old-mobile-524ms", oldMobile, 524 * time.Millisecond},
		{"new-mobile-524ms", newMobile, 524 * time.Millisecond},
		{"old-mobile-60ms", oldMobile, 60 * time.Millisecond},
		{"new-mobile-60ms", newMobile, 60 * time.Millisecond},
	} {
		m := measureHighRTT(t, tc.cfg, tc.rtt)
		t.Logf("%s: probe_timeout=%v confirm_min=%v | fresh_fails=%d/%d (failed_state=%d) kept_fails=%d/%d | freeze p50=%v p95=%v (n=%d) | bh_active p50=%v p95=%v (n=%d) | bh_idle p50=%v p95=%v (n=%d)",
			tc.name, tc.cfg.ProbeTimeout, tc.cfg.ConfirmMin,
			m.freshFails, m.freshProbes, m.freshFailedState,
			m.keptFails, m.keptProbes,
			m.freezeP50, m.freezeP95, m.freezeSamples,
			m.bhActiveP50, m.bhActiveP95, m.bhActiveSamples,
			m.bhIdleP50, m.bhIdleP95, m.bhIdleSamples)
	}
}
