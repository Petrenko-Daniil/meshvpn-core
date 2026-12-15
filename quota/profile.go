package quota

// HoursPerWeek is the length of a [Profile].
const HoursPerWeek = 168

const (
	secPerHour = 3600
	secPerWeek = HoursPerWeek * secPerHour
	// epochHourOfWeek is the hour of week of 1970-01-01T00:00Z (a Thursday)
	// counted from Monday 00:00 UTC.
	epochHourOfWeek = 72
)

// Profile is a weekly demand profile: relative demand per hour of week,
// index 0 = Monday 00:00–01:00 UTC. Only ratios matter. An all-zero profile
// is uniform.
type Profile [HoursPerWeek]uint32

// HourOfWeek returns the profile index of Unix time t (seconds).
func HourOfWeek(t int64) int {
	h := t / secPerHour
	if t%secPerHour < 0 {
		h--
	}
	m := (h + epochHourOfWeek) % HoursPerWeek
	if m < 0 {
		m += HoursPerWeek
	}
	return int(m)
}

type profile struct {
	h   [HoursPerWeek]uint64
	sum uint64 // Σ h
}

func newProfile(p Profile) profile {
	var out profile
	for i, v := range p {
		out.h[i] = uint64(v)
		out.sum += uint64(v)
	}
	if out.sum == 0 {
		for i := range out.h {
			out.h[i] = 1
		}
		out.sum = HoursPerWeek
	}
	return out
}

// at returns the profile weight of the hour containing t; an hour with zero
// weight is replaced by the mean so that ratios stay defined.
func (p profile) at(t int64) uint64 {
	if v := p.h[HourOfWeek(t)]; v > 0 {
		return v
	}
	if m := p.sum / HoursPerWeek; m > 0 {
		return m
	}
	return 1
}

// mass returns Σ h(τ)·seconds over [from, to), in weight·seconds.
func (p profile) mass(from, to int64) uint64 {
	if to <= from {
		return 0
	}
	var total uint64
	if span := to - from; span >= secPerWeek {
		weeks := span / secPerWeek
		total = mulDiv(uint64(weeks), p.sum*secPerHour, 1) //nolint:gosec // weeks > 0
		from += weeks * secPerWeek
	}
	for from < to {
		next := (from/secPerHour + 1) * secPerHour
		if from < 0 && from%secPerHour != 0 {
			next = (from / secPerHour) * secPerHour
		}
		if next > to {
			next = to
		}
		total = addSat(total, p.h[HourOfWeek(from)]*uint64(next-from)) //nolint:gosec // 0 < next-from <= 3600
		from = next
	}
	return total
}
