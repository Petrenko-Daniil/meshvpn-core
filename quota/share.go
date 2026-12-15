package quota

import "sort"

// share computes the share-mode outcome: the surplus is offered to the
// neediest consumers with a bounded cost bonus, and when needy consumers
// without a seat outnumber free seats, seats of the least-using consumers
// are ranked for release (usage_asc). Nothing is forced on consumers that
// do not need it.
func (pc *pacer) share(d Decision) *Share {
	q := d.Quota
	lo := ppmOf(q, pc.p.LoPPM)
	sh := &Share{Surplus: subSat(ppmOf(q, pc.p.TargetPPM), d.Forecast)}
	if lo > 0 {
		// The bonus is at most ShareBonusMaxPPM (validated <= 1e6), so it fits.
		sh.BonusPPM = uint32(mulDiv(uint64(pc.p.ShareBonusMaxPPM), subSat(lo, d.Forecast), lo)) //nolint:gosec // <= 1e6
	}

	var needy []int
	for i := range pc.cons {
		if pc.cons[i].Need > 0 {
			needy = append(needy, i)
		}
	}
	sort.SliceStable(needy, func(a, b int) bool {
		return pc.cons[needy[a]].Need > pc.cons[needy[b]].Need // ties keep ID order
	})
	items := make([]fillItem, len(needy))
	for k, i := range needy {
		items[k] = fillItem{cap: Unlimited, weight: uint64(pc.cons[i].Need)}
	}
	alloc := waterFill(sh.Surplus, items).alloc
	var seatless uint64
	for k, i := range needy {
		c := pc.cons[i]
		sh.Offers = append(sh.Offers, Offer{ID: c.ID, Need: c.Need, HoldsSeat: c.HoldsSeat, Allowance: alloc[k]})
		if !c.HoldsSeat {
			seatless++
		}
	}

	want := subSat(seatless, uint64(pc.in.FreeSeats))
	if want == 0 {
		return sh
	}
	var cand []int
	for i := range pc.cons {
		c := pc.cons[i]
		if c.HoldsSeat && c.Need == 0 && !c.UntrustedUsage {
			cand = append(cand, i)
		}
	}
	sort.SliceStable(cand, func(a, b int) bool {
		x, y := cand[a], cand[b]
		if pc.cons[x].Used != pc.cons[y].Used {
			return pc.cons[x].Used < pc.cons[y].Used
		}
		return pc.demand[x] < pc.demand[y] // then ID order
	})
	for _, i := range cand[:min(uint64(len(cand)), want)] {
		sh.Release = append(sh.Release, SeatRelease{ID: pc.cons[i].ID, Seat: pc.cons[i].Seat, Used: pc.cons[i].Used})
	}
	return sh
}
