package quota

import (
	"reflect"
	"testing"
)

func shareInput() Input {
	in := baseInput()
	in.QuotaBytes = 10_000 * gb // 10 TB, light demand → share
	in.Consumers = []Consumer{
		{ID: "a", History: hourly(gb / 10), Need: 5},
		{ID: "b", History: hourly(gb / 10), Need: 9},
		{ID: "c", History: hourly(gb / 10), Need: 5, HoldsSeat: true, Seat: 7},
		{ID: "h1", History: hourly(gb), HoldsSeat: true, Seat: 1, Used: 30 * gb},
		{ID: "h2", History: hourly(gb / 100), HoldsSeat: true, Seat: 2, Used: 1 * gb},
		{ID: "h3", History: hourly(gb / 50), HoldsSeat: true, Seat: 3, Used: 1 * gb},
		{ID: "h4", HoldsSeat: true, Seat: 4, Used: 0, UntrustedUsage: true},
		{ID: "z", History: hourly(gb)},
	}
	return in
}

func TestShareOffersAndRelease(t *testing.T) {
	in := shareInput()
	d := mustPace(t, in)
	if d.Mode != ModeShare || d.Share == nil {
		t.Fatalf("mode %v", d.Mode)
	}
	sh := d.Share
	gotOrder := []string{}
	for _, o := range sh.Offers {
		gotOrder = append(gotOrder, o.ID)
	}
	if !reflect.DeepEqual(gotOrder, []string{"b", "a", "c"}) {
		t.Fatalf("offer order %v", gotOrder)
	}
	if sh.Offers[0].Allowance <= sh.Offers[1].Allowance || sh.Offers[1].Allowance != sh.Offers[2].Allowance {
		t.Fatalf("allowances not by need: %+v", sh.Offers)
	}
	var total uint64
	for _, o := range sh.Offers {
		total += o.Allowance
	}
	if total > sh.Surplus || sh.Surplus == 0 {
		t.Fatalf("Σ allowance %d vs surplus %d", total, sh.Surplus)
	}
	if sh.BonusPPM == 0 || sh.BonusPPM > DefaultShareBonusMaxPPM {
		t.Fatalf("bonus %d", sh.BonusPPM)
	}
	// Two seatless needy (a, b), no free seats → free two seats by usage_asc:
	// h2 and h3 both used 1 GB; h2 has lower demand. h4 is untrusted, c is needy.
	want := []SeatRelease{{ID: "h2", Seat: 2, Used: gb}, {ID: "h3", Seat: 3, Used: gb}}
	if !reflect.DeepEqual(sh.Release, want) {
		t.Fatalf("release %+v", sh.Release)
	}
	// Nobody is shaped in share mode.
	for _, c := range d.Consumers {
		if c.Limit != Unlimited || c.Capped {
			t.Fatalf("shaped in share: %+v", c)
		}
	}

	in.FreeSeats = 1
	if d := mustPace(t, in); len(d.Share.Release) != 1 || d.Share.Release[0].ID != "h2" {
		t.Fatalf("one free seat: %+v", d.Share.Release)
	}
	in.FreeSeats = 2
	if d := mustPace(t, in); len(d.Share.Release) != 0 {
		t.Fatalf("enough free seats: %+v", d.Share.Release)
	}
}

func TestShareBonusBounded(t *testing.T) {
	in := shareInput()
	in.Consumers = nil // P = 0 → maximal shortfall
	d := mustPace(t, in)
	if d.Share.BonusPPM != DefaultShareBonusMaxPPM {
		t.Fatalf("bonus at zero forecast %d", d.Share.BonusPPM)
	}
	in.Params.ShareBonusMaxPPM = 20_000
	if d := mustPace(t, in); d.Share.BonusPPM != 20_000 {
		t.Fatalf("custom cap %d", d.Share.BonusPPM)
	}
	// Bonus shrinks as the forecast approaches lo.
	in = shareInput()
	small := mustPace(t, in).Share.BonusPPM
	for i := range in.Consumers {
		in.Consumers[i].History = hourly(5 * gb)
	}
	if larger := mustPace(t, in); larger.Mode == ModeShare && larger.Share.BonusPPM >= small {
		t.Fatalf("bonus did not shrink: %d vs %d", larger.Share.BonusPPM, small)
	}
}

func TestMemberCapInFreeMode(t *testing.T) {
	in := shareInput()
	in.Pools = []Pool{{ID: "p", MemberCapBytes: 10 * gb}}
	in.Consumers = []Consumer{{ID: "a", Pool: "p", Used: 10 * gb, History: hourly(gb)}}
	d := mustPace(t, in)
	if c := d.Consumers[0]; c.Limit != 0 || !c.Capped || c.Alloc != 0 {
		t.Fatalf("exhausted member cap: %+v", c)
	}
}
