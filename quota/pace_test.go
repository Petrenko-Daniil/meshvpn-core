package quota

import (
	"fmt"
	"testing"
)

const (
	day = int64(86400)
	gb  = uint64(1_000_000_000)
	// t0 is a Monday 00:00 UTC.
	t0 = int64(4 * 86400)
)

// hourly returns a one-bucket hourly history with the given rate.
func hourly(rate uint64) []uint64 { return []uint64{rate} }

func baseInput() Input {
	return Input{Start: t0, End: t0 + 30*day, Now: t0 + 10*day, BucketSec: 3600}
}

func mustPace(t *testing.T, in Input) Decision {
	t.Helper()
	d, err := Pace(in)
	if err != nil {
		t.Fatalf("Pace: %v", err)
	}
	return d
}

func TestModeBoundaries(t *testing.T) {
	// 480 h remain, uniform profile: P = U + 480·d.
	const q = 480_000_000
	cases := []struct {
		name   string
		used   uint64
		demand uint64
		noSh   bool
		want   Mode
		prev   Mode
	}{
		{"paced stays paced above target", 0, 750_001, false, ModePaced, ModePaced},
		{"paced leaves at target", 0, 750_000, false, ModeFree, ModePaced},
		{"free stays free above target", 0, 750_001, false, ModeFree, ModeFree},
		{"share just below lo", 0, 699_999, false, ModeShare, ModeNone},
		{"free at lo", 0, 700_000, false, ModeFree, ModeNone},
		{"free at hi", 0, 850_000, false, ModeFree, ModeNone},
		{"paced just above hi", 0, 850_001, false, ModePaced, ModeNone},
		{"share disabled", 0, 1, true, ModeFree, ModeNone},
		{"paced just below cap", 456_000_000 - 1, 0, false, ModePaced, ModeNone},
		{"reserve at cap", 456_000_000, 0, false, ModeReserve, ModeNone},
		{"reserve over quota", 2 * q, 0, false, ModeReserve, ModeNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := baseInput()
			in.QuotaBytes = q
			in.ProviderUsed = c.used
			in.Params.ShareDisabled = c.noSh
			in.Consumers = []Consumer{{ID: "a", History: hourly(c.demand)}}
			in.Prev, in.PrevCandidate = c.prev, c.want // second consecutive sighting
			d := mustPace(t, in)
			if d.Candidate != c.want || d.Mode != c.want {
				t.Fatalf("mode %v/%v, want %v (P=%d)", d.Mode, d.Candidate, c.want, d.Forecast)
			}
		})
	}
}

func TestNoQuotaIsFree(t *testing.T) {
	in := baseInput()
	in.Consumers = []Consumer{{ID: "a", History: hourly(1 << 40)}}
	d := mustPace(t, in)
	if d.Mode != ModeFree || d.Consumers[0].Limit != Unlimited {
		t.Fatalf("no quota: %+v", d)
	}
}

func TestEffectiveQuotaAndUsed(t *testing.T) {
	in := baseInput()
	in.QuotaBytes, in.ProviderTotal = 500*gb, 400*gb
	in.ProviderUsed, in.CountedUsed = 10*gb, 12*gb
	d := mustPace(t, in)
	if d.Quota != 400*gb || d.Used != 12*gb {
		t.Fatalf("Q=%d U=%d", d.Quota, d.Used)
	}
	in.QuotaBytes = 0
	if d := mustPace(t, in); d.Quota != 400*gb {
		t.Fatalf("provider total only: Q=%d", d.Quota)
	}
}

func TestHysteresis(t *testing.T) {
	cases := []struct{ prev, prevCand, cand, want Mode }{
		{ModeNone, ModeNone, ModePaced, ModePaced},
		{ModeFree, ModeFree, ModePaced, ModeFree},   // first sighting: stay
		{ModeFree, ModePaced, ModePaced, ModePaced}, // second consecutive: switch
		{ModePaced, ModeFree, ModeShare, ModePaced}, // not consecutive
		{ModeFree, ModeFree, ModeReserve, ModeReserve},
		{ModeReserve, ModeReserve, ModePaced, ModeReserve},
		{ModeReserve, ModePaced, ModePaced, ModePaced},
	}
	for _, c := range cases {
		if got := hysteresis(c.prev, c.prevCand, c.cand); got != c.want {
			t.Errorf("hysteresis(%v,%v,%v) = %v, want %v", c.prev, c.prevCand, c.cand, got, c.want)
		}
	}
	// Through Pace: a paced candidate after free keeps free for one round.
	in := baseInput()
	in.QuotaBytes = 500 * gb
	in.Consumers = []Consumer{{ID: "a", History: hourly(10 * gb)}}
	in.Prev, in.PrevCandidate = ModeFree, ModeFree
	d := mustPace(t, in)
	if d.Mode != ModeFree || d.Candidate != ModePaced || d.Consumers[0].Limit != Unlimited {
		t.Fatalf("first round: %v/%v", d.Mode, d.Candidate)
	}
	in.PrevCandidate = d.Candidate
	if d := mustPace(t, in); d.Mode != ModePaced {
		t.Fatalf("second round: %v", d.Mode)
	}
}

// TestADRExample reproduces the worked example of ADR-0033 §4.2.
func TestADRExample(t *testing.T) {
	in := baseInput()
	in.QuotaBytes = 500 * gb
	in.ProviderUsed = 60 * gb
	// 20 GB/day total: two heavy consumers at 8 GB/day, four light at 1 GB/day.
	perDay := []uint64{8, 8, 1, 1, 1, 1}
	for i, g := range perDay {
		in.Consumers = append(in.Consumers, Consumer{ID: fmt.Sprintf("c%d", i), History: hourly(g * gb / 24)})
	}
	d := mustPace(t, in)
	if d.Mode != ModePaced {
		t.Fatalf("mode %v", d.Mode)
	}
	if d.Forecast/gb != 459 && d.Forecast/gb != 460 { // rounding of hourly rates
		t.Fatalf("P = %d", d.Forecast)
	}
	if d.Remaining != 315*gb {
		t.Fatalf("E = %d", d.Remaining)
	}
	if got := d.Rate * 24; got/gb != 15 { // ≈ 15.75 GB/day
		t.Fatalf("rate %d/day", got)
	}
	var sum uint64
	for i, c := range d.Consumers {
		sum += c.Alloc
		if c.Burst != c.Limit/2 { // 30-minute burst window
			t.Fatalf("burst %d for limit %d", c.Burst, c.Limit)
		}
		if perDay[i] == 1 {
			if c.Capped || c.Alloc != c.Demand {
				t.Fatalf("light consumer %s limited: %+v", c.ID, c)
			}
			if c.Limit < c.Demand {
				t.Fatalf("light consumer %s limit below demand", c.ID)
			}
		} else {
			// (15.75 − 4) / 2 ≈ 5.9 GB/day.
			if !c.Capped || c.Alloc*24/(gb/10) != 58 && c.Alloc*24/(gb/10) != 59 {
				t.Fatalf("heavy consumer %s: %d/day", c.ID, c.Alloc*24)
			}
		}
	}
	if sum > d.Rate {
		t.Fatalf("Σ alloc %d > rate %d", sum, d.Rate)
	}
}

func TestProfileShapesRate(t *testing.T) {
	var p Profile
	for i := range p {
		p[i] = 1
		if i%24 >= 18 {
			p[i] = 4 // evening peak
		}
	}
	in := baseInput()
	in.QuotaBytes = 500 * gb
	in.Profile = p
	in.Consumers = []Consumer{{ID: "a", History: hourly(10 * gb)}}
	in.Now = t0 + 10*day + 3*3600 // night
	night := mustPace(t, in)
	in.Now = t0 + 10*day + 20*3600 // evening
	evening := mustPace(t, in)
	if night.Mode != ModePaced || evening.Mode != ModePaced {
		t.Fatalf("modes %v %v", night.Mode, evening.Mode)
	}
	if r := evening.Rate / night.Rate; r != 4 {
		t.Fatalf("evening/night rate ratio %d, want 4", r)
	}
}

func TestPoolsBorrowSlack(t *testing.T) {
	// Users are guaranteed 60 %, nodes 40 %. Nodes need almost nothing,
	// so their slack is lent to the users.
	in := baseInput()
	in.QuotaBytes = 500 * gb
	in.Pools = []Pool{
		{ID: "users", Side: SideUsers, GuaranteedPPM: 600_000},
		{ID: "nodes", Side: SideNodes, GuaranteedPPM: 400_000},
	}
	in.Consumers = []Consumer{
		{ID: "u1", Pool: "users", History: hourly(gb)},
		{ID: "u2", Pool: "users", History: hourly(gb)},
		{ID: "n1", Side: SideNodes, Pool: "nodes", History: hourly(gb / 100)},
	}
	d := mustPace(t, in)
	if d.Mode != ModePaced {
		t.Fatalf("mode %v", d.Mode)
	}
	pools := map[string]PoolBudget{}
	var sum uint64
	for _, p := range d.Pools {
		pools[p.ID] = p
		sum += p.Entitlement
	}
	u, n := pools["users"], pools["nodes"]
	if sum > d.Remaining {
		t.Fatalf("Σ pool entitlement %d > E %d", sum, d.Remaining)
	}
	if u.Entitlement <= u.Guaranteed {
		t.Fatalf("users did not borrow: %+v", u)
	}
	if n.Entitlement < n.Need {
		t.Fatalf("nodes lost their need: %+v", n)
	}
	if d.Consumers[0].Capped { // n1 sorted first
		t.Fatalf("light node limited: %+v", d.Consumers[0])
	}

	// Without lending, the users stay at their guarantee.
	in.Pools[1].NoLendSlack = true
	d = mustPace(t, in)
	for _, p := range d.Pools {
		if p.ID == "users" && p.Entitlement != p.Guaranteed {
			t.Fatalf("users borrowed without lend_slack: %+v", p)
		}
	}

	// A ceiling bounds borrowing.
	in.Pools[1].NoLendSlack = false
	in.Pools[0].CeilPPM = 700_000
	d = mustPace(t, in)
	for _, p := range d.Pools {
		if p.ID == "users" && p.Entitlement > d.Remaining*7/10+1 {
			t.Fatalf("users above ceiling: %+v (E=%d)", p, d.Remaining)
		}
	}
}

func TestNestedPoolsAndMemberCap(t *testing.T) {
	in := baseInput()
	in.QuotaBytes = 500 * gb
	in.Pools = []Pool{
		{ID: "users", GuaranteedPPM: 1_000_000},
		{ID: "vip", Parent: "users", GuaranteedPPM: 500_000, Weight: 3},
		{ID: "std", Parent: "users", GuaranteedPPM: 500_000, MemberCapBytes: 50 * gb},
	}
	in.Consumers = []Consumer{
		{ID: "v1", Pool: "vip", History: hourly(gb)},
		{ID: "s1", Pool: "std", History: hourly(gb), Used: 49 * gb},
		{ID: "s2", Pool: "std", History: hourly(gb)},
		{ID: "x", Pool: "users", History: hourly(gb / 10)},
	}
	d := mustPace(t, in)
	byID := map[string]ConsumerBudget{}
	for _, c := range d.Consumers {
		byID[c.ID] = c
	}
	// s1 has 1 GB of its 50 GB cap left for 20 days.
	if s1 := byID["s1"]; s1.Limit > gb/(20*24)+1 || !s1.Capped {
		t.Fatalf("member cap not applied: %+v", s1)
	}
	if byID["x"].Pool != "users" || byID["v1"].Pool != "vip" {
		t.Fatalf("pool resolution: %+v", d.Consumers)
	}
	var sum uint64
	for _, p := range d.Pools {
		if p.ID == "users" {
			sum = p.Entitlement
		}
	}
	if sum > d.Remaining {
		t.Fatalf("users entitlement %d > E %d", sum, d.Remaining)
	}
}

func TestTreeFallbacks(t *testing.T) {
	in := baseInput()
	in.QuotaBytes = 500 * gb
	in.Pools = []Pool{
		{ID: "a", Parent: "b", GuaranteedPPM: 300_000},
		{ID: "b", Parent: "a", GuaranteedPPM: 300_000}, // cycle
		{ID: "c", Parent: "a", GuaranteedPPM: 1_000_000},
		{ID: "n", Side: SideNodes, Parent: "a"}, // other side
		{ID: "self", Parent: "self"},
	}
	in.Consumers = []Consumer{
		{ID: "u1", Pool: "c", History: hourly(gb)},
		{ID: "u2", Pool: "missing", History: hourly(gb)},
		{ID: "u3", Pool: "n", History: hourly(gb)}, // user in a node pool
	}
	d := mustPace(t, in)
	if d.Consumers[1].Pool != "" || d.Consumers[2].Pool != "" || d.Consumers[0].Pool != "c" {
		t.Fatalf("fallback pools: %+v", d.Consumers)
	}
	var sum uint64
	for _, c := range d.Consumers {
		sum += c.Alloc
	}
	if sum > d.Rate {
		t.Fatalf("Σ alloc %d > rate %d", sum, d.Rate)
	}
}

func TestReserve(t *testing.T) {
	in := baseInput()
	in.QuotaBytes = 100 * gb
	in.ProviderUsed = 96 * gb
	in.Consumers = []Consumer{
		{ID: "b", Beneficiary: true, History: hourly(gb)},
		{ID: "o", History: hourly(gb)},
	}
	d := mustPace(t, in)
	if d.Mode != ModeReserve || !d.NoPathOnly || d.Remaining != 4*gb {
		t.Fatalf("reserve: %+v", d)
	}
	if b, o := d.Consumers[0], d.Consumers[1]; b.Alloc == 0 || o.Alloc != 0 || o.Limit != 0 || !o.Capped {
		t.Fatalf("reserve budgets: %+v", d.Consumers)
	}
	if d.Consumers[0].Alloc > d.Rate {
		t.Fatal("beneficiary above reserve rate")
	}
	in.ProviderUsed = 120 * gb
	d = mustPace(t, in)
	if d.Remaining != 0 || d.Consumers[0].Alloc != 0 {
		t.Fatalf("over quota: %+v", d)
	}
}

func TestBadInput(t *testing.T) {
	bad := []func(*Input){
		func(in *Input) { in.End = in.Start },
		func(in *Input) { in.Params.LoPPM = 900_000 },
		func(in *Input) { in.Params.CapPPM = 2_000_000; in.Params.HiPPM = 1_500_000 },
		func(in *Input) { in.Consumers = []Consumer{{ID: "a"}, {ID: "a"}} },
		func(in *Input) { in.Pools = []Pool{{ID: ""}} },
		func(in *Input) { in.Pools = []Pool{{ID: "p"}, {ID: "p"}} },
	}
	for i, f := range bad {
		in := baseInput()
		in.QuotaBytes = gb
		f(&in)
		if _, err := Pace(in); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}
}

func TestNowOutsidePeriod(t *testing.T) {
	in := baseInput()
	in.QuotaBytes = 100 * gb
	in.Consumers = []Consumer{{ID: "a", History: hourly(gb)}}
	in.Now = in.End + day
	d := mustPace(t, in)
	if d.Forecast != 0 || d.Mode != ModeShare {
		t.Fatalf("after end: %+v", d)
	}
	in.Now = in.Start - day
	if d := mustPace(t, in); d.Mode != ModePaced {
		t.Fatalf("before start: %v", d.Mode)
	}
}

func TestReserveBypassesIdleNonLendingPool(t *testing.T) {
	in := baseInput()
	in.End = in.Now + 3600
	in.QuotaBytes, in.ProviderUsed = 1000, 950
	in.Pools = []Pool{
		{ID: "general", GuaranteedPPM: 800000, NoLendSlack: true},
		{ID: "vip", GuaranteedPPM: 200000},
	}
	for _, demand := range []uint64{100, 10} {
		in.Consumers = []Consumer{
			{ID: "a", Pool: "general", Used: 700, History: hourly(1000)},
			{ID: "b", Pool: "vip", Used: 250, Beneficiary: true, History: hourly(demand)},
		}
		d := mustPace(t, in)
		if d.Mode != ModeReserve || d.Pools[0].Entitlement != 0 || d.Pools[1].Entitlement != 50 ||
			d.Consumers[0].Limit != 0 || d.Consumers[1].Alloc != min(50, demand) {
			t.Fatalf("reserve with demand %d: %+v", demand, d)
		}
	}
}

func TestMemberCapLimitsPoolNeed(t *testing.T) {
	in := baseInput()
	in.End = in.Now + 3600
	in.QuotaBytes, in.ProviderUsed = 10000, 100
	in.Pools = []Pool{
		{ID: "a", GuaranteedPPM: 100000, MemberCapBytes: 100},
		{ID: "b", GuaranteedPPM: 100000},
	}
	in.Consumers = []Consumer{
		{ID: "a1", Pool: "a", Used: 100, History: hourly(100000)},
		{ID: "b1", Pool: "b", History: hourly(100000)},
	}
	d := mustPace(t, in)
	if d.Pools[0].Need != 0 || d.Consumers[0].Alloc != 0 || d.Pools[1].Entitlement <= d.Pools[0].Entitlement {
		t.Fatalf("capped pool borrowed slack: %+v", d)
	}
}
