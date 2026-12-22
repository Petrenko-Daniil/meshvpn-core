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

// Host traffic through the TUN (torrent peers, AdGuardHome
// upstreams) opens connections to destinations that never answer, or that
// hold a request for long (long polling). Through a proxy such a connection
// opens at once and its request stays pending, which looks like the
// "request without reply" freeze symptom; on a field client it switched the tcp
// primary Reality↔Hysteria2 with no censor at all. These symptoms are the
// destinations' business: on working paths they must not cause a switch.

// noisyScenario: 2–4 working paths, an hour of ordinary traffic mixed with
// connections to dead peers (a share of 20–80 %) and long polls.
func noisyScenario(seed uint64) (Scenario, string) {
	rng := rand.New(rand.NewPCG(seed, 23)) //nolint:gosec // seeded scenario
	paths := randomPaths(rng)
	ds := dests()
	ndead := 1 + rng.IntN(4*len(ds))
	for i := range ndead {
		ds = append(ds, Dest{Name: fmt.Sprintf("198.51.100.%d", i+1), Class: path.ClassInteractive, Dead: true})
	}
	ds = append(ds, Dest{Name: "poll.example", Class: path.ClassInteractive, LongPoll: true})
	sc := baseScenario(paths, func(path.PathID, time.Duration) Cond { return Cond{} }, time.Hour)
	sc.Dests = ds
	sc.ConnGap = time.Duration(200+rng.IntN(1800)) * time.Millisecond
	sc.ConnLife = time.Duration(5+rng.IntN(25)) * time.Second
	if rng.IntN(3) == 0 {
		sc.IdleAfter = 2 * time.Second
	}
	return sc, fmt.Sprintf("%d paths, %d dead of %d dests, gap %v, life %v", len(paths), ndead, len(ds), sc.ConnGap, sc.ConnLife)
}

func TestDeadDestinationsDoNotSwitch(t *testing.T) {
	var (
		mu        sync.Mutex
		deep, tls float64
		runs      int
		worst     uint64
	)
	sim.RunSeeds(t, raceSeeds(500), func(seed uint64, replay bool) error {
		sc, desc := noisyScenario(seed)
		res := Run(seed, sc)
		if res.Err != nil {
			return fmt.Errorf("%s: %w", desc, res.Err)
		}
		if replay {
			for _, h := range res.History {
				t.Logf("path %v %s %v→%v %s %s", h.At.Sub(res.Start), h.Path, h.From, h.To, h.Reason, h.Detail)
			}
		}
		for _, s := range res.Switches {
			// Upgrades (an unverified first choice replaced by a verified
			// one) are not failovers; nothing else may move the primary.
			if s.From != "" && s.Reason != path.ReasonUpgrade {
				return fmt.Errorf("%s: primary switch at %v on working paths: %s→%s %s", desc, s.At.Sub(res.Start), s.From, s.To, s.Reason)
			}
		}
		for _, h := range res.History {
			if h.From == path.Healthy {
				return fmt.Errorf("%s: %s left healthy at %v: %s %s", desc, h.Path, h.At.Sub(res.Start), h.Reason, h.Detail)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		runs++
		deep += float64(res.Stats.DeepProbes)
		tls += float64(res.Stats.NewHandshakes)
		worst = max(worst, res.Stats.DeepProbes)
		return nil
	})
	t.Logf("dead destinations: %d runs, deep probes per hour mean %.0f max %d, new handshakes per hour mean %.0f",
		runs, deep/float64(runs), worst, tls/float64(runs))
	if mean := deep / float64(runs); mean > maxNoiseDeepPerHour {
		t.Errorf("%.0f deep probes per hour on average > %d", mean, maxNoiseDeepPerHour)
	}
}

// maxNoiseDeepPerHour bounds the confirm probes that dead destinations cost:
// 64 KiB each, so 240/h is ≈ 15 MiB/h.
const maxNoiseDeepPerHour = 240
