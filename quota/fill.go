package quota

import "sort"

// fillItem is one participant of a water-filling round: it never receives
// more than cap, and below its cap it receives in proportion to weight.
type fillItem struct {
	cap    uint64
	weight uint64 // >= 1
}

// fillResult is the outcome of [waterFill].
type fillResult struct {
	alloc []uint64 // per item, same order as the input
	// capped[i] is true when item i received less than its cap.
	capped []bool
	// Level is the water level levelNum/levelDen per unit of weight; it is
	// meaningful only when some item is capped (saturated == true).
	levelNum, levelDen uint64
	saturated          bool
}

// levelFor returns floor(level*w), or Unlimited when nobody is capped.
func (r fillResult) levelFor(w uint64) uint64 {
	if !r.saturated {
		return Unlimited
	}
	return mulDiv(r.levelNum, w, r.levelDen)
}

// waterFill divides budget among items by weighted max-min fairness: it
// finds the level λ with Σ min(cap_i, λ·w_i) = budget and gives each item
// min(cap_i, λ·w_i), rounded down. Properties (tested): Σ alloc <= budget;
// alloc_i <= cap_i; every capped item has alloc_i/w_i >= alloc_j/w_j for all
// j up to rounding; allocations are monotone in budget. Ties are broken by
// input index, so callers pass items in a canonical order.
func waterFill(budget uint64, items []fillItem) fillResult {
	n := len(items)
	res := fillResult{alloc: make([]uint64, n), capped: make([]bool, n)}
	order := make([]int, n)
	var remW uint64
	for i := range order {
		order[i] = i
		remW = addSat(remW, items[i].weight)
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := items[order[a]], items[order[b]]
		return lessRatio(x.cap, x.weight, y.cap, y.weight)
	})
	remB := budget
	for k, i := range order {
		it := items[i]
		// Item fits entirely when cap/w <= remB/remW.
		if leRatio(it.cap, it.weight, remB, remW) {
			res.alloc[i] = it.cap
			remB -= it.cap // cap <= remB*w/remW <= remB
			remW -= it.weight
			continue
		}
		res.saturated = true
		res.levelNum, res.levelDen = remB, remW
		for _, j := range order[k:] {
			res.alloc[j] = mulDiv(remB, items[j].weight, remW)
			res.capped[j] = true
		}
		break
	}
	return res
}
