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

// TestFreezeAfterSoftChecks reproduces a field failure mode: a working path
// experiences dead destinations (soft checks that pass and build up
// soft-check backoff toward SoftCheckMax), and then a volume freeze hits the
// primary while bulk downloads (pure rx-gap symptoms) are running. The confirm
// probe must not be suppressed by the soft-check backoff: hung downloads must
// be closed within the 3 s p95 / 5 s max targets.
func TestFreezeAfterSoftChecks(t *testing.T) {
	var (
		mu       sync.Mutex
		bulkHang []time.Duration
		worst    time.Duration
		worstSd  uint64
		checked  int
	)
	sim.RunSeeds(t, seeds(200), func(seed uint64, replay bool) error {
		rng := rand.New(rand.NewPCG(seed, 31)) //nolint:gosec // seeded scenario
		paths := randomPaths(rng)
		victim := paths[0].Cand.Spec.ID
		// Warm up for 30–90 s with dead destinations + bulk downloads so
		// soft-check backoff has climbed toward SoftCheckMax before the freeze.
		tf := time.Duration(30+rng.IntN(60)) * time.Second
		desc := fmt.Sprintf("victim %s rtt %v, freeze at %v", victim, paths[0].RTT, tf)
		c := func(id path.PathID, t time.Duration) Cond {
			if id == victim && t >= tf {
				return Cond{Mode: Freeze}
			}
			return Cond{}
		}
		sc := baseScenario(paths, c, tf+30*time.Second)
		sc.ConnGap = 500 * time.Millisecond
		sc.ConnLife = 15 * time.Second
		sc.Dests = []Dest{
			{Name: "video.example", Class: path.ClassBulk},
			{Name: "198.51.100.1", Class: path.ClassInteractive, Dead: true},
			{Name: "198.51.100.2", Class: path.ClassInteractive, Dead: true},
		}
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
		for _, s := range res.Switches {
			if s.From != "" && s.Reason != path.ReasonUpgrade && s.At.Sub(res.Start) < tf {
				return fmt.Errorf("%s: false switch before freeze at %v: %s→%s %s", desc, s.At.Sub(res.Start), s.From, s.To, s.Reason)
			}
		}
		if primaryAt(res.Switches, res.Start, tf) != victim {
			return nil
		}
		end := sc.Duration - 10*time.Second
		var bh []time.Duration
		for _, cn := range res.Conns {
			if cn.Class != path.ClassBulk || cn.Path != victim || cn.StuckAt < 0 || cn.StuckAt > end || cn.StuckAt < tf-sc.Sample {
				continue
			}
			h := end + 10*time.Second - cn.StuckAt
			if cn.ClosedAt >= 0 {
				h = cn.ClosedAt - max(cn.StuckAt, tf)
			}
			bh = append(bh, h)
		}
		mu.Lock()
		defer mu.Unlock()
		checked++
		bulkHang = append(bulkHang, bh...)
		for _, h := range bh {
			if h > worst {
				worst, worstSd = h, seed
			}
		}
		return nil
	})
	if checked == 0 || len(bulkHang) == 0 {
		t.Fatalf("no frozen bulk downloads measured (checked=%d)", checked)
	}
	bp95, bmx := pct(bulkHang, 0.95), pct(bulkHang, 1)
	t.Logf("freeze after soft checks: %d runs, %d hung downloads, p50 %v p95 %v max %v (worst seed %d: %v)",
		checked, len(bulkHang), pct(bulkHang, 0.5), bp95, bmx, worstSd, worst)
	if bp95 > shortHangP95 || bmx > shortHangMax {
		t.Errorf("bulk hang p95 %v max %v > %v/%v (worst seed %d)", bp95, bmx, shortHangP95, shortHangMax, worstSd)
	}
}
