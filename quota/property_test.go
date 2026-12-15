package quota

import (
	"fmt"
	"math/big"
	"reflect"
	"testing"

	"pgregory.net/rapid"
)

func drawInput(t *rapid.T, huge bool) Input {
	u64 := func(name string, small uint64) uint64 {
		if huge {
			return rapid.OneOf(rapid.Uint64Range(0, small), rapid.Uint64()).Draw(t, name)
		}
		return rapid.Uint64Range(0, small).Draw(t, name)
	}
	start := rapid.Int64Range(-1<<40, 1<<40).Draw(t, "start")
	length := rapid.Int64Range(1, 400*day).Draw(t, "len")
	in := Input{
		Start:        start,
		End:          start + length,
		Now:          start + rapid.Int64Range(-day, length+day).Draw(t, "now"),
		QuotaBytes:   u64("quota", 10_000*gb),
		ProviderUsed: u64("used", 10_000*gb),
		CountedUsed:  u64("counted", 10_000*gb),
		BucketSec:    rapid.Int64Range(0, 7200).Draw(t, "bucket"),
		FreeSeats:    rapid.Uint32Range(0, 4).Draw(t, "free"),
		Prev:         Mode(rapid.Uint8Range(0, 4).Draw(t, "prev")),
	}
	in.PrevCandidate = Mode(rapid.Uint8Range(0, 4).Draw(t, "prevCand"))
	for i := range in.Profile {
		if rapid.Bool().Draw(t, "profSet") {
			in.Profile[i] = rapid.Uint32().Draw(t, "prof")
		}
	}
	np := rapid.IntRange(0, 6).Draw(t, "np")
	ids := []string{"", "p0", "p1", "p2", "p3", "p4", "p5", "zz"}
	for i := range np {
		in.Pools = append(in.Pools, Pool{
			ID:             fmt.Sprintf("p%d", i),
			Side:           Side(rapid.Uint8Range(0, 2).Draw(t, "side")),
			Parent:         rapid.SampledFrom(ids).Draw(t, "parent"),
			GuaranteedPPM:  rapid.Uint32Range(0, 1_200_000).Draw(t, "g"),
			CeilPPM:        rapid.Uint32Range(0, 1_200_000).Draw(t, "ceil"),
			Weight:         rapid.Uint32().Draw(t, "w"),
			MemberCapBytes: u64("mcap", 100*gb),
			NoLendSlack:    rapid.Bool().Draw(t, "nolend"),
		})
	}
	nc := rapid.IntRange(0, 10).Draw(t, "nc")
	for i := range nc {
		c := Consumer{
			ID:             fmt.Sprintf("c%02d", i),
			Side:           Side(rapid.Uint8Range(0, 2).Draw(t, "cside")),
			Pool:           rapid.SampledFrom(ids).Draw(t, "pool"),
			Weight:         rapid.Uint32().Draw(t, "cw"),
			Used:           u64("cused", 1000*gb),
			Need:           rapid.Uint32Range(0, 3).Draw(t, "need"),
			HoldsSeat:      rapid.Bool().Draw(t, "seat"),
			Seat:           uint32(i),
			UntrustedUsage: rapid.Bool().Draw(t, "untrusted"),
			Beneficiary:    rapid.Bool().Draw(t, "benef"),
		}
		for range rapid.IntRange(0, 4).Draw(t, "hl") {
			c.History = append(c.History, u64("h", 10*gb))
		}
		in.Consumers = append(in.Consumers, c)
	}
	return in
}

// checkInvariants verifies the budget invariants of a decision.
func checkInvariants(t interface{ Fatalf(string, ...any) }, in Input, d Decision) {
	for _, c := range d.Consumers {
		if c.Alloc > c.Demand {
			t.Fatalf("%s: alloc %d > demand %d", c.ID, c.Alloc, c.Demand)
		}
		if c.Alloc > c.Limit {
			t.Fatalf("%s: alloc %d > limit %d", c.ID, c.Alloc, c.Limit)
		}
	}
	switch d.Mode {
	case ModePaced, ModeReserve:
		sum := new(big.Int)
		for _, c := range d.Consumers {
			sum.Add(sum, new(big.Int).SetUint64(c.Alloc))
		}
		if sum.Cmp(new(big.Int).SetUint64(d.Rate)) > 0 {
			t.Fatalf("Σ alloc %s > rate %d", sum, d.Rate)
		}
		for _, p := range d.Pools {
			if p.Entitlement > d.Remaining {
				t.Fatalf("pool %s entitlement %d > E %d", p.ID, p.Entitlement, d.Remaining)
			}
		}
		if d.Quota != 0 && d.Remaining > d.Quota {
			t.Fatalf("E %d > Q %d", d.Remaining, d.Quota)
		}
	case ModeShare:
		if d.Share == nil {
			t.Fatalf("share mode without share outcome")
		}
		var total uint64
		for _, o := range d.Share.Offers {
			total = addSat(total, o.Allowance)
		}
		if total > d.Share.Surplus || d.Share.BonusPPM > in.Params.withDefaults().ShareBonusMaxPPM {
			t.Fatalf("share bounds: %+v", d.Share)
		}
	}
}

func TestPaceDeterministicUnderPermutation(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		in := drawInput(t, false)
		d1, err1 := Pace(in)
		perm := in
		perm.Consumers = rapid.Permutation(in.Consumers).Draw(t, "pc")
		perm.Pools = rapid.Permutation(in.Pools).Draw(t, "pp")
		d2, err2 := Pace(perm)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("errors differ: %v / %v", err1, err2)
		}
		if !reflect.DeepEqual(d1, d2) {
			t.Fatalf("decision depends on input order:\n%+v\n%+v", d1, d2)
		}
		if err1 == nil {
			checkInvariants(t, in, d1)
		}
	})
}

func TestPaceOverflowSafety(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		in := drawInput(t, true)
		d, err := Pace(in)
		if err == nil {
			checkInvariants(t, in, d)
		}
	})
}

// TestPacedBudgetMonotoneInQuota: a larger quota never lowers any
// consumer's allocation while the resource stays paced.
func TestPacedBudgetMonotoneInQuota(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		in := baseInput()
		n := rapid.IntRange(1, 8).Draw(t, "n")
		for i := range n {
			in.Consumers = append(in.Consumers, Consumer{ID: fmt.Sprint(i),
				History: hourly(rapid.Uint64Range(0, 10*gb).Draw(t, "d"))})
		}
		in.QuotaBytes = rapid.Uint64Range(gb, 1000*gb).Draw(t, "q")
		d1 := mustPaceR(t, in)
		in.QuotaBytes += rapid.Uint64Range(0, 1000*gb).Draw(t, "dq")
		d2 := mustPaceR(t, in)
		if d1.Mode != ModePaced || d2.Mode != ModePaced {
			t.Skip("not paced")
		}
		for i := range d1.Consumers {
			if d2.Consumers[i].Alloc < d1.Consumers[i].Alloc {
				t.Fatalf("consumer %d alloc fell %d → %d", i, d1.Consumers[i].Alloc, d2.Consumers[i].Alloc)
			}
		}
	})
}

func mustPaceR(t *rapid.T, in Input) Decision {
	d, err := Pace(in)
	if err != nil {
		t.Fatalf("Pace: %v", err)
	}
	return d
}

func FuzzPace(f *testing.F) {
	f.Add(int64(0), 30*day, 10*day, 500*gb, 60*gb, gb, gb, uint32(500_000), uint32(0), uint64(0))
	f.Add(int64(-1), int64(1), int64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0), ^uint32(0), ^uint32(0), ^uint64(0))
	f.Fuzz(func(t *testing.T, start, length, off int64, q, used, d1, d2 uint64, g, w uint32, mcap uint64) {
		if length <= 0 || length > 1<<40 {
			return
		}
		in := Input{Start: start, End: start + length, Now: start + off, QuotaBytes: q, ProviderUsed: used, BucketSec: 3600,
			Pools: []Pool{{ID: "u", GuaranteedPPM: g, Weight: w, MemberCapBytes: mcap}, {ID: "n", Side: SideNodes, GuaranteedPPM: ^g}},
			Consumers: []Consumer{
				{ID: "a", Pool: "u", History: []uint64{d1, d2}, Used: used / 3, Weight: w, Need: g, HoldsSeat: true},
				{ID: "b", Pool: "n", Side: SideNodes, History: []uint64{d2}, Used: used / 2, Beneficiary: true},
				{ID: "c", History: []uint64{d1}, HoldsSeat: true},
			}}
		if in.End < in.Start { // overflow of start+length
			return
		}
		d, err := Pace(in)
		if err != nil {
			return
		}
		checkInvariants(t, in, d)
	})
}
