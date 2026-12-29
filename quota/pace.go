package quota

import (
	"errors"
	"fmt"
	"sort"
)

// Demand returns the demand of a consumer in bytes per hour at the hour
// containing now. history holds offered bytes per bucket of bucketSec
// seconds, oldest first, the last bucket ending at now. Each bucket is first
// re-seasonalized to the current hour by the weekly profile (its bytes
// divided by the bucket's profile mass, times the current hour's weight),
// then smoothed by an EWMA with a time constant of one hour:
// ewma ← (ewma·3600 + r·Δ)/(3600 + Δ). Re-seasonalizing keeps the evening
// peak of the last hour from being read as a night-time surge (and vice
// versa) when the profile changes inside the EWMA window. With a flat
// profile it is the plain EWMA. An empty history has zero demand.
func Demand(history []uint64, bucketSec, now int64, p Profile) uint64 {
	return demand(history, bucketSec, now, newProfile(p))
}

func demand(history []uint64, bucketSec, now int64, pr profile) uint64 {
	if len(history) == 0 {
		return 0
	}
	if bucketSec <= 0 {
		bucketSec = DefaultBucketSec
	}
	b := uint64(bucketSec)
	hNow := pr.at(now) * secPerHour
	n := int64(len(history))
	rate := func(k int, x uint64) uint64 {
		end := now - (n-1-int64(k))*bucketSec
		if m := pr.mass(end-bucketSec, end); m > 0 {
			return mulDiv(x, hNow, m)
		}
		return mulDiv(x, secPerHour, b)
	}
	ewma := rate(0, history[0])
	den := secPerHour + b
	for k, x := range history[1:] {
		ewma = addSat(mulDiv(ewma, secPerHour, den), mulDiv(rate(k+1, x), b, den))
	}
	return ewma
}

// pacer carries the per-evaluation state shared by the steps.
type pacer struct {
	in      Input
	p       Params
	prof    profile
	now     int64
	mass    uint64 // profile mass of [now, End)
	hNow    uint64 // profile weight of the current hour × 3600
	cons    []Consumer
	demand  []uint64
	reserve bool // only beneficiary demand may consume the emergency reserve
	out     []ConsumerBudget
}

// forecast converts a demand rate at the current hour into the bytes it
// implies until the period end, following the profile.
func (pc *pacer) forecast(rate uint64) uint64 { return mulDiv(rate, pc.mass, pc.hNow) }

// rate spreads a remaining byte amount over the rest of the period by the
// profile and returns the share of the current hour, bytes/hour.
func (pc *pacer) rate(bytes uint64) uint64 {
	if pc.mass == 0 {
		return bytes
	}
	return mulDiv(bytes, pc.hNow, pc.mass)
}

func (pc *pacer) burst(limit uint64) uint64 {
	if limit == Unlimited {
		return Unlimited
	}
	return mulDiv(limit, pc.p.BurstSec, secPerHour)
}

// Pace evaluates the pacing kernel of ADR-0033 §4.2 for one resource. It is
// pure and deterministic: the result depends only on in, not on the order of
// in.Pools or in.Consumers. It fails only on malformed input (bad period or
// parameters, duplicate or empty ids).
func Pace(in Input) (Decision, error) {
	p := in.Params.withDefaults()
	if err := p.validate(); err != nil {
		return Decision{}, err
	}
	if in.End <= in.Start {
		return Decision{}, fmt.Errorf("quota: empty period [%d, %d)", in.Start, in.End)
	}
	if in.BucketSec <= 0 {
		in.BucketSec = DefaultBucketSec
	}
	cons := append([]Consumer(nil), in.Consumers...)
	sort.SliceStable(cons, func(a, b int) bool { return cons[a].ID < cons[b].ID })
	for i := range cons {
		if i > 0 && cons[i].ID == cons[i-1].ID {
			return Decision{}, fmt.Errorf("quota: duplicate consumer %q", cons[i].ID)
		}
	}
	pools := append([]Pool(nil), in.Pools...)
	sort.SliceStable(pools, func(a, b int) bool { return pools[a].ID < pools[b].ID })
	for i := range pools {
		if pools[i].ID == "" {
			return Decision{}, errors.New("quota: pool with empty id")
		}
		if i > 0 && pools[i].ID == pools[i-1].ID {
			return Decision{}, fmt.Errorf("quota: duplicate pool %q", pools[i].ID)
		}
	}

	now := in.Now
	if now < in.Start {
		now = in.Start
	}
	if now > in.End {
		now = in.End
	}
	pc := &pacer{in: in, p: p, prof: newProfile(in.Profile), now: now, cons: cons}
	pc.mass = pc.prof.mass(now, in.End)
	pc.hNow = pc.prof.at(now) * secPerHour
	pc.demand = make([]uint64, len(cons))
	var totalDemand, attributed uint64
	for i := range cons {
		pc.demand[i] = demand(cons[i].History, in.BucketSec, now, pc.prof)
		totalDemand = addSat(totalDemand, pc.demand[i])
		attributed = addSat(attributed, cons[i].Used)
	}

	d := Decision{Rate: Unlimited}
	d.Quota = in.QuotaBytes
	if in.ProviderTotal != 0 && (d.Quota == 0 || in.ProviderTotal < d.Quota) {
		d.Quota = in.ProviderTotal
	}
	d.Used = max(in.ProviderUsed, in.CountedUsed)
	d.Forecast = addSat(d.Used, pc.forecast(totalDemand))

	// Step 1: raw mode, then hysteresis.
	q := d.Quota
	switch {
	case q == 0:
		d.Candidate = ModeFree
	case d.Used >= ppmOf(q, p.CapPPM):
		d.Candidate = ModeReserve
	case d.Forecast > ppmOf(q, p.HiPPM),
		in.Prev == ModePaced && d.Forecast > ppmOf(q, p.TargetPPM):
		// Enter paced above hi; once paced, stay until the unshaped forecast
		// falls to the set point. Leaving at hi would let the last days run
		// unshaped up to hi (85 %), not to the target.
		d.Candidate = ModePaced
	case d.Forecast < ppmOf(q, p.LoPPM) && !p.ShareDisabled:
		d.Candidate = ModeShare
	default:
		d.Candidate = ModeFree
	}
	d.Mode = hysteresis(in.Prev, in.PrevCandidate, d.Candidate)
	if q == 0 {
		d.Mode = ModeFree
	}
	if d.Mode == ModeShare && p.ShareDisabled {
		d.Mode = ModeFree
	}

	pc.out = make([]ConsumerBudget, len(cons))
	for i := range cons {
		pc.out[i] = ConsumerBudget{ID: cons[i].ID, Demand: pc.demand[i]}
	}
	tree := buildTree(pools, cons)
	for i := range cons {
		pc.out[i].Pool = tree.poolOf[i]
	}

	switch d.Mode {
	case ModePaced, ModeReserve:
		total := ppmOf(q, p.TargetPPM)
		if d.Mode == ModeReserve {
			total = q
			d.NoPathOnly = true
			pc.reserve = true
		}
		unattributed := subSat(d.Used, attributed)
		d.Remaining = subSat(total, d.Used)
		d.Rate = pc.rate(d.Remaining)
		// The root's whole-period entitlement excludes usage not attributed
		// to any consumer, so the root's remaining entitlement equals E.
		rootTotal := subSat(total, unattributed)
		if d.Mode == ModeReserve {
			for i := range cons {
				if !cons[i].Beneficiary {
					pc.demand[i] = 0
				}
			}
		}
		tree.computeSubtree(pc)
		d.Pools = pc.allocNode(tree, tree.root, rootTotal, nil)
		sort.Slice(d.Pools, func(a, b int) bool { return d.Pools[a].ID < d.Pools[b].ID })
		if d.Mode == ModeReserve {
			for i := range cons {
				if !cons[i].Beneficiary {
					pc.out[i].Alloc, pc.out[i].Limit, pc.out[i].Burst = 0, 0, 0
					pc.out[i].Capped = pc.out[i].Demand > 0
				}
			}
		}
	default:
		for i := range cons {
			pc.unshaped(tree, i)
		}
		if d.Mode == ModeShare {
			d.Share = pc.share(d)
		}
	}
	d.Consumers = pc.out
	return d, nil
}

// hysteresis applies "a mode change needs two consecutive evaluations,
// except entering reserve, which is immediate".
func hysteresis(prev, prevCand, cand Mode) Mode {
	switch {
	case prev == ModeNone, cand == ModeReserve, cand == prev:
		return cand
	case cand == prevCand:
		return cand
	default:
		return prev
	}
}

// capRate returns the member-cap rate of consumer i, Unlimited without cap.
func (pc *pacer) capRate(t *tree, i int) uint64 {
	c := t.memberCap[i]
	if c == 0 {
		return Unlimited
	}
	return pc.rate(subSat(c, pc.cons[i].Used))
}

// want is the demand of consumer i that its member cap still lets it use.
// Pools must not borrow slack for demand fillMembers would refuse.
func (pc *pacer) want(t *tree, i int) uint64 {
	return min(pc.demand[i], pc.capRate(t, i))
}

// unshaped fills the budget of consumer i in free and share modes: no
// shaping, only member caps.
func (pc *pacer) unshaped(t *tree, i int) {
	o := &pc.out[i]
	lim := pc.capRate(t, i)
	o.Limit = lim
	o.Burst = pc.burst(lim)
	o.Alloc = min(o.Demand, lim)
	o.Capped = o.Demand > lim
}

// slot is one child at a level of the water-filling: an explicit pool or
// the node's direct members.
type slot struct {
	node      *poolNode // nil for the direct members of the parent
	g, ceil   uint64    // ppm
	weight    uint64
	lend      bool
	used      uint64
	need      uint64 // forecast bytes until period end
	guarantee uint64 // E_c
	ceilRem   uint64
}

// allocNode distributes total (the node's whole-period entitlement) over its
// children (step 3) and its direct members (step 4), appending explicit
// pool budgets to acc.
func (pc *pacer) allocNode(t *tree, n *poolNode, total uint64, acc []PoolBudget) []PoolBudget {
	available := subSat(total, n.used)
	slots := make([]slot, 0, len(n.children)+1)
	var sumG uint64
	for _, c := range n.children {
		sumG += uint64(min(c.pool.GuaranteedPPM, PPMScale))
	}
	scale := sumG > PPMScale
	for _, c := range n.children {
		g := uint64(min(c.pool.GuaranteedPPM, PPMScale))
		if scale {
			g = mulDiv(g, PPMScale, sumG)
		}
		ceil := uint64(c.pool.CeilPPM)
		if ceil == 0 || ceil > PPMScale {
			ceil = PPMScale
		}
		w := uint64(c.pool.Weight)
		if w == 0 {
			w = 1
		}
		slots = append(slots, slot{node: c, g: g, ceil: max(ceil, g), weight: w,
			lend: pc.reserve || !c.pool.NoLendSlack, used: c.used, need: pc.forecast(c.demand)})
	}
	if len(n.members) > 0 {
		var g uint64
		if !scale {
			g = PPMScale - sumG
		}
		var used, dem uint64
		for _, i := range n.members {
			used = addSat(used, pc.cons[i].Used)
			dem = addSat(dem, pc.want(t, i))
		}
		slots = append(slots, slot{g: g, ceil: PPMScale, weight: 1, lend: true,
			used: used, need: pc.forecast(dem)})
	}

	// (a) Guaranteed part, minus what each child already used; lenders keep
	// only their forecast need. Clamped to what the node has.
	base := make([]fillItem, len(slots))
	for k := range slots {
		s := &slots[k]
		s.guarantee = subSat(mulDiv(total, s.g, PPMScale), s.used)
		s.ceilRem = subSat(mulDiv(total, s.ceil, PPMScale), s.used)
		b := s.guarantee
		if s.lend {
			b = min(b, s.need)
		}
		base[k] = fillItem{cap: b, weight: max(s.g, 1)}
	}
	alloc := waterFill(available, base).alloc
	pool := available
	for _, a := range alloc {
		pool -= a
	}
	// (b) Borrowers share the slack by weight, up to their need and ceiling.
	borrow := make([]fillItem, len(slots))
	for k, s := range slots {
		borrow[k] = fillItem{cap: subSat(min(s.need, s.ceilRem), alloc[k]), weight: s.weight}
	}
	for k, a := range waterFill(pool, borrow).alloc {
		alloc[k] += a
		pool -= a
	}
	// (c) Slack nobody needs returns to all children up to their ceiling, so
	// lent entitlement is never lost.
	for k, s := range slots {
		if pc.reserve && s.need == 0 {
			borrow[k] = fillItem{weight: s.weight}
			continue
		}
		borrow[k] = fillItem{cap: subSat(s.ceilRem, alloc[k]), weight: s.weight}
	}
	for k, a := range waterFill(pool, borrow).alloc {
		alloc[k] += a
	}

	for k, s := range slots {
		if s.node == nil {
			pc.fillMembers(t, n.members, alloc[k])
			continue
		}
		acc = append(acc, PoolBudget{ID: s.node.pool.ID, Guaranteed: s.guarantee,
			Need: s.need, Entitlement: alloc[k], Rate: pc.rate(alloc[k])})
		acc = pc.allocNode(t, s.node, addSat(alloc[k], s.used), acc)
	}
	return acc
}

// fillMembers gives the direct members of a node their rates from the
// remaining entitlement by weighted water-filling over demand (step 4).
func (pc *pacer) fillMembers(t *tree, members []int, remaining uint64) {
	budget := pc.rate(remaining)
	items := make([]fillItem, len(members))
	caps := make([]uint64, len(members))
	for k, i := range members {
		w := uint64(pc.cons[i].Weight)
		if w == 0 {
			w = 1
		}
		caps[k] = pc.capRate(t, i)
		items[k] = fillItem{cap: pc.want(t, i), weight: w}
	}
	r := waterFill(budget, items)
	for k, i := range members {
		o := &pc.out[i]
		o.Alloc = r.alloc[k]
		if r.capped[k] {
			o.Limit = r.alloc[k]
		} else {
			o.Limit = min(max(r.levelFor(items[k].weight), r.alloc[k]), caps[k])
		}
		o.Capped = pc.demand[i] > o.Limit
		o.Burst = pc.burst(o.Limit)
	}
}
