package quota

import (
	"math"
	"math/bits"
)

// Unlimited marks a rate or byte amount without a bound.
const Unlimited = math.MaxUint64

// PPMScale is 100 % in parts per million.
const PPMScale = 1_000_000

// mulDiv returns floor(a*b/c), saturating at Unlimited. c == 0 yields
// Unlimited unless a*b == 0.
func mulDiv(a, b, c uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi == 0 && lo == 0 {
		return 0
	}
	if c == 0 || hi >= c {
		return Unlimited
	}
	q, _ := bits.Div64(hi, lo, c)
	return q
}

// ppmOf returns floor(x*ppm/1e6).
func ppmOf(x uint64, ppm uint32) uint64 { return mulDiv(x, uint64(ppm), PPMScale) }

// addSat returns a+b saturating at Unlimited.
func addSat(a, b uint64) uint64 {
	s, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return Unlimited
	}
	return s
}

// subSat returns a-b, or 0 when b > a.
func subSat(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

// lessRatio reports a/b < c/d for b, d > 0 using exact 128-bit products.
func lessRatio(a, b, c, d uint64) bool {
	h1, l1 := bits.Mul64(a, d)
	h2, l2 := bits.Mul64(c, b)
	return h1 < h2 || (h1 == h2 && l1 < l2)
}

// leRatio reports a/b <= c/d for b, d > 0.
func leRatio(a, b, c, d uint64) bool { return !lessRatio(c, d, a, b) }
