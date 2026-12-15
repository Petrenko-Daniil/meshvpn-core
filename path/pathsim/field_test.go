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

// The lab e2e topology (lab/e2e/meshvpn-client.sh with
// --servers server-a,server-b): every fixture transport on two SNIs on two servers,
// priors as `meshvpn fixture-config` gives them. The second server is
// unreachable from the client's network from the start (ISP block), so its
// paths are healthy-but-unverified until their probes fail one by one under
// the new-handshake budget.

var fieldTransports = []struct {
	name, family string
	snis         bool
}{
	{"reality", "reality", true},
	{"hy2", "hy2", false},
	{"xhttp-stream", "xhttp", true},
	{"xhttp-packet", "xhttp", true},
}

// fieldPaths returns the path set of the servers (s1 reachable, s2 dead,
// s3 reachable if asked), all with RTT rtt, ids
// "<server>.<transport>[.sni<i>]", priors +20 ms per server.
func fieldPaths(rtt time.Duration, servers ...string) []PathModel {
	var out []PathModel
	for j, srv := range servers {
		for ti, tr := range fieldTransports {
			prior := time.Duration(100+50*ti+20*j) * time.Millisecond
			if !tr.snis {
				id := path.PathID(fmt.Sprintf("%s.%s", srv, tr.name))
				out = append(out, PathModel{Cand: candSNI(id, srv, tr.family, "sni-hy2", false, prior), RTT: rtt})
				continue
			}
			for si, sni := range []string{"sni-a", "sni-b"} {
				id := path.PathID(fmt.Sprintf("%s.%s.sni%d", srv, tr.name, si))
				p := prior + time.Duration(75*si)*time.Millisecond
				out = append(out, PathModel{Cand: candSNI(id, srv, tr.family, sni, false, p), RTT: rtt})
			}
		}
	}
	return out
}

func fieldServer(id path.PathID) string { return string(id[:2]) }

// sniBlockFieldScenario: at tf the SNI of the primary (sni-a) is blocked
// on every server as the lab censor does it: the ClientHello is dropped,
// no RST, so dials hang until the dial timeout; established flows live on.
func sniBlockFieldScenario(seed uint64) (Scenario, time.Duration, string) {
	rng := rand.New(rand.NewPCG(seed, 17)) //nolint:gosec // seeded scenario
	rtt := time.Duration(40+rng.IntN(120)) * time.Millisecond
	tf := time.Duration(10+rng.IntN(170)) * time.Second
	paths := fieldPaths(rtt, "s1", "s2")
	byID := map[path.PathID]path.Domain{}
	for _, p := range paths {
		byID[p.Cand.Spec.ID] = p.Cand.Spec.Domain
	}
	c := func(id path.PathID, t time.Duration) Cond {
		switch {
		case fieldServer(id) == "s2":
			return Cond{Mode: Blackhole}
		case t >= tf && byID[id].SNI == "sni-a":
			return Cond{Mode: DialBlock}
		}
		return Cond{}
	}
	sc := baseScenario(paths, c, tf+time.Minute)
	sc.ConnGap = 500 * time.Millisecond
	return sc, tf, fmt.Sprintf("rtt %v, sni-block at %v", rtt, tf)
}

// TestSNIBlockHedgeWinsWithDeadServer is a regression test: on the
// first binary with failure domains the hedged backup of the blocked primary was a path on
// the dead server (it shares the fewest failure domains with the primary,
// and nothing had verified it), so the hedge never won and every new
// connection waited for the 3 s dial timeout (field: outage 3.0–3.3 s,
// 0/10 GREEN; before failure domains the hedge won after ~0.4 s). The backup must be
// a path known to work: a connection that arrives after the block is
// established by the hedge within HedgeMax plus a handshake.
func TestSNIBlockHedgeWinsWithDeadServer(t *testing.T) {
	var (
		mu  sync.Mutex
		est []time.Duration
	)
	sim.RunSeeds(t, seeds(500), func(seed uint64, replay bool) error {
		sc, tf, desc := sniBlockFieldScenario(seed)
		res := Run(seed, sc)
		if res.Err != nil {
			return fmt.Errorf("%s: %w", desc, res.Err)
		}
		if replay {
			for _, s := range res.Switches {
				t.Logf("switch %v %s→%s %s", s.At.Sub(res.Start), s.From, s.To, s.Reason)
			}
			for _, h := range res.History {
				t.Logf("path %v %s %v→%v %s %s", h.At.Sub(res.Start), h.Path, h.From, h.To, h.Reason, h.Detail)
			}
		}
		limit := sc.Config.HedgeMax + time.Second
		var l []time.Duration
		for _, c := range res.Conns {
			if c.Arrived < tf || c.Arrived > tf+hardWindow {
				continue
			}
			if c.Establish < 0 {
				return fmt.Errorf("%s: conn at %v failed (routed %s, backup %s)", desc, c.Arrived, c.Routed, c.Decision.Backup)
			}
			if c.Establish > limit {
				return fmt.Errorf("%s: conn at %v established in %v > %v (routed %s, backup %s)",
					desc, c.Arrived, c.Establish, limit, c.Routed, c.Decision.Backup)
			}
			if fieldServer(c.Decision.Backup) == "s2" && fieldServer(c.Routed) == "s1" {
				return fmt.Errorf("%s: conn at %v hedged to the dead server (%s)", desc, c.Arrived, c.Decision.Backup)
			}
			l = append(l, c.Establish)
		}
		mu.Lock()
		est = append(est, l...)
		mu.Unlock()
		return nil
	})
	p95 := pct(est, 0.95)
	t.Logf("sni-block with a dead second server: %d conns in the first %v, establish p50 %v p95 %v max %v",
		len(est), hardWindow, pct(est, 0.5), p95, pct(est, 1))
	// The first connection after the block waits for the hedge delay
	// (≤ HedgeMax) plus the backup's handshake; the next ones go to the new
	// primary directly.
	if lim := path.DefaultConfig().HedgeMax + 250*time.Millisecond; p95 > lim {
		t.Errorf("establish p95 %v > %v right after the block", p95, lim)
	}
}

// TestIPBlockSkipsDeadServer: s1 (the primary) is blocked by address at
// tf; s2 is unreachable from the start and cheaper than s3, which works.
// No path of s2 has ever passed a check, so the first switch must not go
// there (the first switch went to the unverified path of the
// dead server and failed ~3 s later). Connections that arrive in the first
// dial timeout after the block may fail: the hedged backup of an s1 path is
// the verified path sharing the fewest domains with it, which can be the
// other-protocol path on the same (blocked) address when the only verified
// path on s3 shares the transport family and the SNI with the primary
// (on a tie the other endpoint wins, 13 → 6 failed conns; letting
// the endpoint dominate the domain count gives 0 here but fails 134 more
// under an SNI block, TestSNIBlockThirdServer).
func TestIPBlockSkipsDeadServer(t *testing.T) {
	var (
		mu     sync.Mutex
		est    []time.Duration
		failed int
	)
	sim.RunSeeds(t, seeds(500), func(seed uint64, replay bool) error {
		rng := rand.New(rand.NewPCG(seed, 19)) //nolint:gosec // seeded scenario
		rtt := time.Duration(40+rng.IntN(120)) * time.Millisecond
		tf := time.Duration(10+rng.IntN(170)) * time.Second
		desc := fmt.Sprintf("rtt %v, ip-block of s1 at %v", rtt, tf)
		c := func(id path.PathID, t time.Duration) Cond {
			switch {
			case fieldServer(id) == "s2", fieldServer(id) == "s1" && t >= tf:
				return Cond{Mode: Blackhole}
			}
			return Cond{}
		}
		sc := baseScenario(fieldPaths(rtt, "s1", "s2", "s3"), c, tf+time.Minute)
		sc.ConnGap = 500 * time.Millisecond
		res := Run(seed, sc)
		if res.Err != nil {
			return fmt.Errorf("%s: %w", desc, res.Err)
		}
		if replay {
			for _, s := range res.Switches {
				t.Logf("switch %v %s→%s %s", s.At.Sub(res.Start), s.From, s.To, s.Reason)
			}
		}
		for _, s := range res.Switches {
			if s.At.Sub(res.Start) >= tf && s.Key == "tcp" && fieldServer(s.To) == "s2" {
				return fmt.Errorf("%s: switch at %v to %s on the dead server", desc, s.At.Sub(res.Start), s.To)
			}
		}
		var l []time.Duration
		nf := 0
		for _, c := range res.Conns {
			if c.Arrived < tf || c.Arrived > tf+hardWindow {
				continue
			}
			if c.Establish < 0 {
				if c.Arrived > tf+sc.Config.DialTimeout {
					return fmt.Errorf("%s: conn at %v failed (routed %s, backup %s)", desc, c.Arrived, c.Routed, c.Decision.Backup)
				}
				nf++
				continue
			}
			if c.Arrived > tf+sc.Config.DialTimeout && fieldServer(c.Path) == "s2" {
				return fmt.Errorf("%s: conn at %v carried by the dead server", desc, c.Arrived)
			}
			l = append(l, c.Establish)
		}
		mu.Lock()
		est = append(est, l...)
		failed += nf
		mu.Unlock()
		return nil
	})
	t.Logf("ip-block with a dead and a live second server: %d conns in the first %v, establish p50 %v p95 %v max %v; %d failed in the first dial timeout",
		len(est), hardWindow, pct(est, 0.5), pct(est, 0.95), pct(est, 1), failed)
	lim := maxIPBlockFailed
	if testing.Short() {
		lim = max(1, lim/10)
	}
	if failed > lim {
		t.Errorf("%d conns failed in the first dial timeout > %d", failed, lim)
	}
}

// maxIPBlockFailed bounds the conns failed by an address block in its first
// dial timeout over 500 seeds (scaled down with -short): 6 since the slow-dial episode rule.
const maxIPBlockFailed = 10

// TestSNIBlockThirdServer: the lab sni-block (ClientHello with sni-a
// dropped on every server) with a dead s2 and a live s3. Conns fail when
// the primary and its hedged backup both carry sni-a: early in the run,
// before the budget verified the other paths, the only verified paths can
// be the sni-a Reality paths of s1 and s3 (204 of ~10 000 conns in
// 500 runs, as before the slow-dial episode rule; with the other endpoint dominating the domain
// count it was 338).
func TestSNIBlockThirdServer(t *testing.T) {
	var (
		mu     sync.Mutex
		est    []time.Duration
		failed int
	)
	sim.RunSeeds(t, seeds(500), func(seed uint64, _ bool) error {
		rng := rand.New(rand.NewPCG(seed, 19)) //nolint:gosec // seeded scenario
		rtt := time.Duration(40+rng.IntN(120)) * time.Millisecond
		tf := time.Duration(10+rng.IntN(170)) * time.Second
		desc := fmt.Sprintf("rtt %v, sni-block at %v", rtt, tf)
		paths := fieldPaths(rtt, "s1", "s2", "s3")
		sni := map[path.PathID]string{}
		for _, p := range paths {
			sni[p.Cand.Spec.ID] = p.Cand.Spec.Domain.SNI
		}
		c := func(id path.PathID, t time.Duration) Cond {
			switch {
			case fieldServer(id) == "s2":
				return Cond{Mode: Blackhole}
			case t >= tf && sni[id] == "sni-a":
				return Cond{Mode: DialBlock}
			}
			return Cond{}
		}
		sc := baseScenario(paths, c, tf+time.Minute)
		sc.ConnGap = 500 * time.Millisecond
		res := Run(seed, sc)
		if res.Err != nil {
			return fmt.Errorf("%s: %w", desc, res.Err)
		}
		var l []time.Duration
		nf := 0
		for _, c := range res.Conns {
			if c.Arrived < tf || c.Arrived > tf+hardWindow {
				continue
			}
			if c.Establish < 0 {
				nf++
				continue
			}
			l = append(l, c.Establish)
		}
		mu.Lock()
		est = append(est, l...)
		failed += nf
		mu.Unlock()
		return nil
	})
	t.Logf("sni-block with a dead and a live second server: %d conns in the first %v, establish p50 %v p95 %v max %v; %d failed",
		len(est), hardWindow, pct(est, 0.5), pct(est, 0.95), pct(est, 1), failed)
}

// ipBlockTwoServersScenario models the field ip-block runs: two
// reachable servers (s1 primary, s2 backup), where at tf every path to s1 is
// IP-blocked. Seeds vary RTT, fault time (including shortly after start),
// whether s2's first path fails its initial verify probe transiently (as
// a reality-vision path did in the field), whether s1.hy2 fails fast (Reset)
// or times out (Blackhole), and whether sporadic slow handshakes trigger a
// dial-slow episode around tf.
func ipBlockTwoServersScenario(seed uint64) (Scenario, time.Duration, string) {
	rng := rand.New(rand.NewPCG(seed, 37)) //nolint:gosec // seeded scenario
	rtt := time.Duration(40+rng.IntN(120)) * time.Millisecond
	tf := time.Duration(12+rng.IntN(48)) * time.Second
	s2RealityDown := rng.IntN(2) == 0
	hy2FastFail := rng.IntN(2) == 0
	preSlow := rng.IntN(2) == 0
	shortLife := rng.IntN(2) == 0

	paths := fieldPaths(rtt, "s1", "s2")
	for i := range paths {
		if fieldServer(paths[i].Cand.Spec.ID) == "s2" {
			paths[i].RTT += 40 * time.Millisecond
		}
	}
	c := func(id path.PathID, t time.Duration) Cond {
		if s2RealityDown && id == "s2.reality.sni0" {
			return Cond{Mode: Blackhole}
		}
		if fieldServer(id) == "s1" && t >= tf {
			if hy2FastFail && id == "s1.hy2" {
				return Cond{Mode: Reset}
			}
			return Cond{Mode: Blackhole}
		}
		if preSlow && id == "s1.reality.sni0" && t >= tf-400*time.Millisecond && t < tf {
			return Cond{ExtraRTT: 500 * time.Millisecond}
		}
		return Cond{}
	}
	sc := baseScenario(paths, c, tf+30*time.Second)
	sc.ConnGap = 350 * time.Millisecond
	if shortLife {
		sc.ConnLife = 250 * time.Millisecond
	} else {
		sc.ConnLife = 5 * time.Second
		sc.IdleAfter = time.Second
	}
	sc.Dests = []Dest{
		{Name: "api.example", Class: path.ClassInteractive},
		{Name: "web.example", Class: path.ClassInteractive},
		{Name: "news.example", Class: path.ClassInteractive},
		{Name: "video.example", Class: path.ClassBulk},
	}
	desc := fmt.Sprintf("rtt %v, ip-block s1 at %v (s2RealityDown=%v hy2Reset=%v preSlow=%v shortLife=%v)",
		rtt, tf, s2RealityDown, hy2FastFail, preSlow, shortLife)
	return sc, tf, desc
}

// TestIPBlockTwoServers is a regression test: IP block of the primary
// entry (s1) with a live second server (s2) must interrupt short requests by
// at most p95 <= 3 s and max <= 5 s over >= 500 seeds.
func TestIPBlockTwoServers(t *testing.T) {
	var (
		mu        sync.Mutex
		outages   []time.Duration
		hangs     []time.Duration
		worst     time.Duration
		worstSeed uint64
		checked   int
	)
	sim.RunSeeds(t, seeds(550), func(seed uint64, replay bool) error {
		sc, tf, desc := ipBlockTwoServersScenario(seed)
		res := Run(seed, sc)
		if res.Err != nil {
			return fmt.Errorf("%s: %w", desc, res.Err)
		}
		if replay {
			for _, s := range res.Switches {
				t.Logf("switch %v %s→%s %s", s.At.Sub(res.Start), s.From, s.To, s.Reason)
			}
			for _, h := range res.History {
				t.Logf("path %v %s %v→%v %s %s", h.At.Sub(res.Start), h.Path, h.From, h.To, h.Reason, h.Detail)
			}
		}
		if fieldServer(primaryAt(res.Switches, res.Start, tf)) != "s1" {
			return nil
		}
		// Short-request interruption: time from the first interactive request
		// at/after tf until the first interactive request completes on s2.
		var firstArr, firstOK time.Duration = -1, -1
		for _, c := range res.Conns {
			if c.Class != path.ClassInteractive || c.Arrived < tf {
				continue
			}
			if firstArr < 0 {
				firstArr = c.Arrived
			}
			if c.Establish >= 0 && c.StuckAt < 0 && fieldServer(c.Path) == "s2" {
				done := c.Arrived + c.Establish
				if firstOK < 0 || done < firstOK {
					firstOK = done
				}
			}
		}
		if firstArr < 0 {
			return nil
		}
		if firstOK < 0 {
			return fmt.Errorf("%s: no interactive request succeeded on s2 after ip-block", desc)
		}
		outage := max(0, firstOK-firstArr)
		ht := hangTimes(res, tf, sc.Duration-10*time.Second)

		mu.Lock()
		defer mu.Unlock()
		checked++
		outages = append(outages, outage)
		hangs = append(hangs, ht...)
		if outage > worst {
			worst, worstSeed = outage, seed
		}
		for _, h := range ht {
			if h > worst {
				worst, worstSeed = h, seed
			}
		}
		return nil
	})
	if checked == 0 {
		t.Fatal("no runs had s1 as primary at tf")
	}
	op50, op95, omx := pct(outages, 0.5), pct(outages, 0.95), pct(outages, 1)
	t.Logf("ip-block two servers: %d runs, short-request interruption p50 %v p95 %v max %v (worst seed %d: %v); %d hung short conns p50 %v p95 %v max %v",
		checked, op50, op95, omx, worstSeed, worst, len(hangs), pct(hangs, 0.5), pct(hangs, 0.95), pct(hangs, 1))
	if op95 > shortHangP95 || omx > shortHangMax {
		t.Errorf("short-request interruption p95 %v max %v > %v/%v (worst seed %d)", op95, omx, shortHangP95, shortHangMax, worstSeed)
	}
	if hp95, hmx := pct(hangs, 0.95), pct(hangs, 1); hp95 > shortHangP95 || hmx > shortHangMax {
		t.Errorf("hung short conns p95 %v max %v > %v/%v (worst seed %d)", hp95, hmx, shortHangP95, shortHangMax, worstSeed)
	}
}
