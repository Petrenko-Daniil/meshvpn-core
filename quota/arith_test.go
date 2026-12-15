package quota

import (
	"math/big"
	"testing"

	"pgregory.net/rapid"
)

func TestMulDiv(t *testing.T) {
	cases := []struct{ a, b, c, want uint64 }{
		{0, 5, 0, 0},
		{5, 0, 0, 0},
		{1, 1, 0, Unlimited},
		{10, 3, 4, 7},
		{Unlimited, Unlimited, Unlimited, Unlimited},
		{Unlimited, 2, 1, Unlimited},
		{Unlimited, 1, 2, Unlimited / 2},
	}
	for _, c := range cases {
		if got := mulDiv(c.a, c.b, c.c); got != c.want {
			t.Errorf("mulDiv(%d,%d,%d) = %d, want %d", c.a, c.b, c.c, got, c.want)
		}
	}
}

func TestMulDivMatchesBig(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		a, b := rapid.Uint64().Draw(t, "a"), rapid.Uint64().Draw(t, "b")
		c := rapid.Uint64Min(1).Draw(t, "c")
		want := new(big.Int).Mul(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
		want.Quo(want, new(big.Int).SetUint64(c))
		got := mulDiv(a, b, c)
		if want.IsUint64() {
			if got != want.Uint64() {
				t.Fatalf("mulDiv(%d,%d,%d) = %d, want %s", a, b, c, got, want)
			}
		} else if got != Unlimited {
			t.Fatalf("mulDiv(%d,%d,%d) = %d, want saturation", a, b, c, got)
		}
	})
}

func TestHourOfWeek(t *testing.T) {
	// 1970-01-05T00:00Z is a Monday.
	monday := int64(4 * 86400)
	for _, c := range []struct {
		t    int64
		want int
	}{{0, 72}, {monday, 0}, {monday + 3599, 0}, {monday + 3600, 1}, {monday - 1, 167}, {-1, 71}, {monday + secPerWeek, 0}} {
		if got := HourOfWeek(c.t); got != c.want {
			t.Errorf("HourOfWeek(%d) = %d, want %d", c.t, got, c.want)
		}
	}
}

func TestProfileMass(t *testing.T) {
	var p Profile
	for i := range p {
		p[i] = uint32(i%24 + 1)
	}
	pr := newProfile(p)
	rapid.Check(t, func(t *rapid.T) {
		from := rapid.Int64Range(-3*secPerWeek, 3*secPerWeek).Draw(t, "from")
		span := rapid.Int64Range(0, 5*secPerWeek).Draw(t, "span")
		mid := from + rapid.Int64Range(0, span).Draw(t, "mid")
		to := from + span
		var naive uint64
		for s := from; s < to; s++ {
			if s%60 != 0 && s != from {
				continue
			}
			end := min((s/60+1)*60, to)
			if s < 0 && s%60 != 0 {
				end = min((s/60)*60, to)
			}
			naive += pr.h[HourOfWeek(s)] * uint64(end-s) //nolint:gosec // 0 < end-s <= 60
		}
		if got := pr.mass(from, to); got != naive {
			t.Fatalf("mass(%d,%d) = %d, want %d", from, to, got, naive)
		}
		if pr.mass(from, mid)+pr.mass(mid, to) != pr.mass(from, to) {
			t.Fatal("mass is not additive")
		}
	})
}

func TestDemandEWMA(t *testing.T) {
	if Demand(nil, 900, 0, Profile{}) != 0 {
		t.Fatal("empty history must have zero demand")
	}
	if got := Demand([]uint64{1000}, 3600, 0, Profile{}); got != 1000 {
		t.Fatalf("one hourly bucket: %d", got)
	}
	if got := Demand([]uint64{250, 250, 250, 250}, 900, 0, Profile{}); got != 1000 {
		t.Fatalf("steady 15-min buckets: %d, want 1000", got)
	}
	// A step up moves the EWMA toward the new rate but not all the way.
	got := Demand([]uint64{0, 0, 0, 1000}, 900, 0, Profile{})
	if got == 0 || got >= 4000 {
		t.Fatalf("step response %d out of (0, 4000)", got)
	}
}

func TestDemandReseasonalized(t *testing.T) {
	var p Profile
	for i := range p {
		p[i] = 1
		if i%24 >= 18 {
			p[i] = 5 // evening
		}
	}
	// Steady at the profile's level: 5 units/h in the evening, 1 at night.
	// At 00:15 after an evening, the night demand must read ~1, not ~5.
	now := t0 + 24*3600 + 900 // Tuesday 00:15
	hist := []uint64{5000 / 4, 5000 / 4, 5000 / 4, 1000 / 4}
	got := Demand(hist, 900, now, p)
	if got != 1000 {
		t.Fatalf("re-seasonalized night demand %d, want 1000", got)
	}
}
