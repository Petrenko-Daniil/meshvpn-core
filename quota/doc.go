// Package quota implements the quota pacing kernel of ADR-0033 §4: a pure,
// deterministic function that decides how a resource's traffic quota is
// spent over its period.
//
// [Pace] forecasts the bytes used at the end of the period from current
// demand and a weekly demand profile, chooses a mode (free, share, paced or
// reserve), and in the shaped modes divides the remaining entitlement over a
// tree of quota pools and then over consumers by hierarchical weighted
// water-filling: light consumers are never limited, only the heaviest are
// capped. In share mode the surplus is offered to the neediest consumers
// with a bounded cost bonus, and seats held by the least-using consumers are
// ranked for release (shrink key usage_asc).
//
// Determinism: the package never reads the wall clock, the network, the
// filesystem or global randomness; "now" is an input. All decisions use
// integer arithmetic (bytes, bytes per hour, parts per million) with
// saturating 128-bit intermediate products, so results are identical on
// every platform and independent of the order of the input slices.
package quota
