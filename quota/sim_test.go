package quota

import (
	"fmt"
	"testing"
)

// simRand is a small deterministic generator (SplitMix64) for synthetic
// traffic; the kernel itself never uses randomness.
type simRand uint64

func (r *simRand) next() uint64 {
	*r += 0x9e3779b97f4a7c15
	z := uint64(*r)
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// jitter returns x scaled by a factor in [0.7, 1.3).
func (r *simRand) jitter(x uint64) uint64 { return x * (700 + r.next()%600) / 1000 }

func simProfile() Profile {
	var p Profile
	for i := range p {
		hour, weekend := i%24, i >= 5*24
		switch {
		case hour < 7:
			p[i] = 2
		case hour < 18:
			p[i] = 6
		default:
			p[i] = 10 // evening peak
		}
		if weekend {
			p[i] += 2
		}
	}
	return p
}

type simScenario struct {
	name string
	// demandFactor is the unshaped demand over the period divided by the
	// quota.
	demandFactor float64
	pools        bool
	// growth makes demand ramp from 0.5× to 1.5× over the period.
	growth bool
}

type simResult struct {
	utilPermille uint64
	modeSteps    map[Mode]int
	servedHeavy  uint64 // ‰ of offered traffic served, heavy users
	servedLight  uint64 // ‰ of offered traffic served, light users
}

// runSim simulates a 30-day period with 15-minute evaluations: 40 users
// (4 heavy at 10× the base rate) and 2 nodes, weekly profile with an
// evening peak and ±30 % noise. Shaping follows the decision's limits.
func runSim(t *testing.T, sc simScenario) simResult {
	t.Helper()
	const (
		step      = int64(900)
		period    = 30 * day
		nUsers    = 40
		nHeavy    = 4
		nNodes    = 2
		histLen   = 8
		baseRate  = uint64(200_000_000) // bytes/hour for a light user at mean profile
		heavyMult = 10
	)
	prof := simProfile()
	pr := newProfile(prof)
	mean := pr.sum / HoursPerWeek
	type simConsumer struct {
		c       Consumer
		rate    uint64
		heavy   bool
		offered uint64
		served  uint64
	}
	var cs []*simConsumer
	for i := range nUsers {
		rate := baseRate
		if i < nHeavy {
			rate *= heavyMult
		}
		c := Consumer{ID: fmt.Sprintf("u%02d", i), Side: SideUsers, Beneficiary: true}
		if sc.pools {
			c.Pool = "users"
		}
		cs = append(cs, &simConsumer{c: c, rate: rate, heavy: i < nHeavy})
	}
	for i := range nNodes {
		c := Consumer{ID: fmt.Sprintf("n%d", i), Side: SideNodes}
		if sc.pools {
			c.Pool = "nodes"
		}
		cs = append(cs, &simConsumer{c: c, rate: baseRate / 2})
	}
	var meanDemandPerHour uint64
	for _, c := range cs {
		meanDemandPerHour += c.rate
	}
	quota := uint64(float64(meanDemandPerHour) * float64(period/3600) / sc.demandFactor)

	in := Input{Start: t0, End: t0 + period, QuotaBytes: quota, BucketSec: step, Profile: prof}
	if sc.pools {
		in.Pools = []Pool{
			{ID: "users", Side: SideUsers, GuaranteedPPM: 700_000, CeilPPM: 950_000, Weight: 2},
			{ID: "nodes", Side: SideNodes, GuaranteedPPM: 300_000, Weight: 1},
		}
	}
	rng := simRand(42)
	res := simResult{modeSteps: map[Mode]int{}}
	var used uint64
	for now := in.Start; now < in.End; now += step {
		// Offered traffic in this step.
		h := pr.at(now)
		growth := uint64(1000)
		if sc.growth {
			growth = 500 + uint64(1000*(now-in.Start)/period) //nolint:gosec // in [0, 1000)
		}
		offered := make([]uint64, len(cs))
		for i, c := range cs {
			offered[i] = rng.jitter(c.rate*h/mean*growth/1000) * uint64(step) / 3600
		}
		// Evaluate on history up to the previous step.
		in.Now = now
		in.ProviderUsed = used
		in.Consumers = in.Consumers[:0]
		for _, c := range cs {
			in.Consumers = append(in.Consumers, c.c)
		}
		d, err := Pace(in)
		if err != nil {
			t.Fatal(err)
		}
		in.Prev, in.PrevCandidate = d.Mode, d.Candidate
		res.modeSteps[d.Mode]++
		byID := make(map[string]ConsumerBudget, len(d.Consumers))
		for _, b := range d.Consumers {
			byID[b.ID] = b
		}
		// Serve: shaping by limit (bucket refill over the step).
		for i, c := range cs {
			b := byID[c.c.ID]
			served := offered[i]
			if b.Limit != Unlimited {
				served = min(served, mulDiv(b.Limit, uint64(step), 3600))
			}
			c.offered += offered[i]
			c.served += served
			c.c.Used += served
			used += served
			c.c.History = append(c.c.History, offered[i])
			if len(c.c.History) > histLen {
				c.c.History = c.c.History[1:]
			}
		}
	}
	var ho, hs, lo, ls uint64
	for _, c := range cs {
		if c.heavy {
			ho, hs = ho+c.offered, hs+c.served
		} else {
			lo, ls = lo+c.offered, ls+c.served
		}
	}
	res.utilPermille = used * 1000 / quota
	res.servedHeavy = hs * 1000 / ho
	res.servedLight = ls * 1000 / lo
	return res
}

func TestSimulation30Days(t *testing.T) {
	if testing.Short() {
		t.Skip("simulation")
	}
	for _, sc := range []simScenario{
		{name: "demand 1.0x quota", demandFactor: 1.0},
		{name: "demand 1.3x quota", demandFactor: 1.3},
		{name: "demand 2x quota", demandFactor: 2},
		{name: "demand 5x quota", demandFactor: 5},
		{name: "demand 1.5x, user/node pools", demandFactor: 1.5, pools: true},
		{name: "demand 1.2x, growing", demandFactor: 1.2, growth: true},
	} {
		r := runSim(t, sc)
		t.Logf("%-30s utilization %5.1f %%  served heavy %5.1f %% light %5.1f %%  steps free=%d share=%d paced=%d reserve=%d",
			sc.name, float64(r.utilPermille)/10, float64(r.servedHeavy)/10, float64(r.servedLight)/10,
			r.modeSteps[ModeFree], r.modeSteps[ModeShare], r.modeSteps[ModePaced], r.modeSteps[ModeReserve])
		if r.utilPermille < 700 || r.utilPermille > 800 {
			t.Errorf("%s: utilization %d‰ outside 70–80 %%", sc.name, r.utilPermille)
		}
		if r.servedLight < r.servedHeavy {
			t.Errorf("%s: light users served less than heavy", sc.name)
		}
	}
	// Light demand: share mode, nothing is forced; utilization follows demand.
	r := runSim(t, simScenario{name: "light", demandFactor: 0.4})
	t.Logf("%-30s utilization %5.1f %%  served heavy %5.1f %% light %5.1f %%  steps free=%d share=%d paced=%d",
		"demand 0.4x quota", float64(r.utilPermille)/10, float64(r.servedHeavy)/10, float64(r.servedLight)/10,
		r.modeSteps[ModeFree], r.modeSteps[ModeShare], r.modeSteps[ModePaced])
	if r.servedHeavy != 1000 || r.servedLight != 1000 || r.modeSteps[ModePaced] != 0 {
		t.Errorf("light demand was shaped: %+v", r)
	}
}
