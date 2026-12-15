package quota

import (
	"math/big"
	"testing"

	"pgregory.net/rapid"
)

func drawItems(t *rapid.T) []fillItem {
	n := rapid.IntRange(0, 12).Draw(t, "n")
	items := make([]fillItem, n)
	for i := range items {
		items[i] = fillItem{
			cap:    rapid.OneOf(rapid.Uint64Range(0, 1000), rapid.Uint64()).Draw(t, "cap"),
			weight: rapid.Uint64Range(1, 1<<32).Draw(t, "w"),
		}
	}
	return items
}

func TestWaterFillExample(t *testing.T) {
	// Budget 100 over demands 10, 30, 80 (equal weights): level 45 → 10, 30, 60.
	r := waterFill(100, []fillItem{{10, 1}, {80, 1}, {30, 1}})
	if r.alloc[0] != 10 || r.alloc[1] != 60 || r.alloc[2] != 30 {
		t.Fatalf("alloc = %v", r.alloc)
	}
	if r.capped[0] || !r.capped[1] || r.capped[2] || r.levelFor(1) != 60 {
		t.Fatalf("capped = %v level = %d", r.capped, r.levelFor(1))
	}
	// Weights: budget 90, demands 100 each, weights 1 and 2 → 30, 60.
	r = waterFill(90, []fillItem{{100, 1}, {100, 2}})
	if r.alloc[0] != 30 || r.alloc[1] != 60 {
		t.Fatalf("weighted alloc = %v", r.alloc)
	}
	// Enough budget: everyone gets its cap, nobody is limited.
	r = waterFill(1000, []fillItem{{10, 1}, {20, 1}})
	if r.saturated || r.levelFor(1) != Unlimited || r.alloc[1] != 20 {
		t.Fatalf("unsaturated fill = %+v", r)
	}
}

func TestWaterFillProperties(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		items := drawItems(t)
		budget := rapid.OneOf(rapid.Uint64Range(0, 5000), rapid.Uint64()).Draw(t, "budget")
		r := waterFill(budget, items)
		sum := new(big.Int)
		var capSum = new(big.Int)
		for i, it := range items {
			if r.alloc[i] > it.cap {
				t.Fatalf("item %d over cap: %d > %d", i, r.alloc[i], it.cap)
			}
			if !r.capped[i] && r.alloc[i] != it.cap {
				t.Fatalf("uncapped item %d got %d != cap %d", i, r.alloc[i], it.cap)
			}
			sum.Add(sum, new(big.Int).SetUint64(r.alloc[i]))
			capSum.Add(capSum, new(big.Int).SetUint64(it.cap))
		}
		if sum.Cmp(new(big.Int).SetUint64(budget)) > 0 {
			t.Fatalf("Σ alloc %s > budget %d", sum, budget)
		}
		// Work conservation: if not everyone is at cap, unused budget is only
		// rounding (< number of items).
		if r.saturated {
			slack := new(big.Int).Sub(new(big.Int).SetUint64(budget), sum)
			if slack.Cmp(big.NewInt(int64(len(items)))) >= 0 {
				t.Fatalf("saturated fill leaves %s unused", slack)
			}
		}
		// Max-min fairness: a capped item i is never below another item j by
		// more than rounding: alloc_i/w_i >= (alloc_j)/w_j - 1/w_i.
		for i := range items {
			if !r.capped[i] {
				continue
			}
			for j := range items {
				lhs := new(big.Int).Mul(new(big.Int).SetUint64(r.alloc[i]+1), new(big.Int).SetUint64(items[j].weight))
				rhs := new(big.Int).Mul(new(big.Int).SetUint64(r.alloc[j]), new(big.Int).SetUint64(items[i].weight))
				if r.alloc[i] != Unlimited && lhs.Cmp(rhs) < 0 {
					t.Fatalf("unfair: capped %d (%d/%d) below %d (%d/%d)", i, r.alloc[i], items[i].weight, j, r.alloc[j], items[j].weight)
				}
			}
		}
	})
}

func TestWaterFillMonotone(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		items := drawItems(t)
		b1 := rapid.Uint64Range(0, 1<<40).Draw(t, "b1")
		b2 := b1 + rapid.Uint64Range(0, 1<<40).Draw(t, "delta")
		r1, r2 := waterFill(b1, items), waterFill(b2, items)
		for i := range items {
			if r2.alloc[i] < r1.alloc[i] {
				t.Fatalf("item %d decreased from %d to %d when budget grew %d→%d", i, r1.alloc[i], r2.alloc[i], b1, b2)
			}
		}
	})
}
