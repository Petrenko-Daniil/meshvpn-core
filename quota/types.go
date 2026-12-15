package quota

import "fmt"

// Mode is the pacing mode of a resource (ADR-0033 §4.2).
type Mode uint8

// Modes. The zero value means "no previous evaluation".
const (
	ModeNone    Mode = 0
	ModeFree    Mode = 1 // forecast inside the corridor: no shaping
	ModeShare   Mode = 2 // forecast below lo: offer the surplus to the neediest
	ModePaced   Mode = 3 // forecast above hi: shape to land on target
	ModeReserve Mode = 4 // used >= cap: only the emergency reserve, only beneficiaries
)

func (m Mode) String() string {
	switch m {
	case ModeNone:
		return "none"
	case ModeFree:
		return "free"
	case ModeShare:
		return "share"
	case ModePaced:
		return "paced"
	case ModeReserve:
		return "reserve"
	}
	return fmt.Sprintf("mode(%d)", uint8(m))
}

// Side separates user pools from node (server) pools.
type Side uint8

// Sides. The zero value is treated as SideUsers.
const (
	SideUsers Side = 1
	SideNodes Side = 2
)

func (s Side) norm() Side {
	if s == 0 {
		return SideUsers
	}
	return s
}

// Params are the pacing parameters of a resource (`Resource.pacing`). A zero
// field takes its default.
type Params struct {
	LoPPM     uint32 // lower bound of the target corridor, default 70 %
	TargetPPM uint32 // set point, default 75 %
	HiPPM     uint32 // upper bound of the corridor, default 85 %
	CapPPM    uint32 // hard ceiling; the rest is the emergency reserve, default 95 %
	// ShareDisabled turns the share mode off (share is on by default).
	ShareDisabled bool
	// ShareBonusMaxPPM caps the cost bonus offered to needy consumers,
	// default 5 %.
	ShareBonusMaxPPM uint32
	// BurstSec is the token-bucket burst window, default 1800 s.
	BurstSec uint64
}

// Defaults of [Params].
const (
	DefaultLoPPM            = 700_000
	DefaultTargetPPM        = 750_000
	DefaultHiPPM            = 850_000
	DefaultCapPPM           = 950_000
	DefaultShareBonusMaxPPM = 50_000
	DefaultBurstSec         = 1800
	DefaultBucketSec        = 900
)

func (p Params) withDefaults() Params {
	def := func(v *uint32, d uint32) {
		if *v == 0 {
			*v = d
		}
	}
	def(&p.LoPPM, DefaultLoPPM)
	def(&p.TargetPPM, DefaultTargetPPM)
	def(&p.HiPPM, DefaultHiPPM)
	def(&p.CapPPM, DefaultCapPPM)
	def(&p.ShareBonusMaxPPM, DefaultShareBonusMaxPPM)
	if p.BurstSec == 0 {
		p.BurstSec = DefaultBurstSec
	}
	return p
}

func (p Params) validate() error {
	if p.LoPPM > p.TargetPPM || p.TargetPPM > p.HiPPM || p.HiPPM > p.CapPPM || p.CapPPM > PPMScale {
		return fmt.Errorf("quota: params must satisfy lo <= target <= hi <= cap <= 100%% (got %d/%d/%d/%d ppm)",
			p.LoPPM, p.TargetPPM, p.HiPPM, p.CapPPM)
	}
	if p.ShareBonusMaxPPM > PPMScale {
		return fmt.Errorf("quota: share bonus %d ppm exceeds 100%%", p.ShareBonusMaxPPM)
	}
	return nil
}

// Pool is one `QuotaPool` node applied to this resource (ADR-0033 §4.1).
type Pool struct {
	ID     string
	Side   Side
	Parent string // "" or unknown: child of the resource root
	// GuaranteedPPM is the share of the parent's entitlement guaranteed to
	// this pool. Siblings summing above 100 % are scaled down
	// proportionally.
	GuaranteedPPM uint32
	// CeilPPM is the borrow ceiling as a share of the parent's entitlement;
	// 0 means 100 %. A ceiling below the guarantee is raised to it.
	CeilPPM uint32
	// Weight is the share of borrowed slack among pools that need more;
	// 0 means 1. Weight modes (by group rank, extension) are resolved by the
	// caller.
	Weight uint32
	// MemberCapBytes is a hard cap per direct member per period; 0 = none.
	MemberCapBytes uint64
	// NoLendSlack disables lending the pool's expected unused entitlement to
	// its siblings (lend_slack = false).
	NoLendSlack bool
}

// Consumer is one holder × beneficiary pair of the resource: behind a
// gateway, each user or node using the exit.
type Consumer struct {
	ID   string
	Side Side
	// Pool is the id of the pool the consumer belongs to directly. "" or an
	// unknown id (or a pool of the other side) puts it into the implicit
	// pool at the resource root.
	Pool string
	// Weight within its pool; 0 means 1.
	Weight uint32
	// Used is the consumer's attributed usage in the current period, bytes.
	Used uint64
	// History is offered traffic (before shaping) per bucket of
	// Input.BucketSec seconds, oldest first; demand is its EWMA (see
	// [Demand]).
	History []uint64
	// Need is the need score for share mode: > 0 makes the consumer an
	// eligible borrower (own paths degraded, tier T1, worst recent cost);
	// higher is needier.
	Need uint32
	// HoldsSeat and Seat identify a seat the consumer holds on this
	// resource; such seats are release candidates in share mode.
	HoldsSeat bool
	Seat      uint32
	// UntrustedUsage marks usage reported by the consumer itself rather than
	// a trusted counter; such seats are never chosen by usage_asc.
	UntrustedUsage bool
	// Beneficiary marks a beneficiary of the resource: in reserve mode only
	// beneficiaries receive a budget.
	Beneficiary bool
}

// Input is everything [Pace] needs for one resource at one instant.
type Input struct {
	// Period [Start, End) in Unix seconds.
	Start, End int64
	// Now is the evaluation time in Unix seconds; it is clamped to the
	// period.
	Now int64
	// QuotaBytes is the configured quota; ProviderTotal the provider's total
	// (0 = unknown). The effective quota is the smaller non-zero one; no
	// quota means mode free.
	QuotaBytes, ProviderTotal uint64
	// ProviderUsed is the provider's used counter; CountedUsed is Σ trusted
	// gateway counters + attributed direct usage. U = max of both.
	ProviderUsed, CountedUsed uint64
	// BucketSec is the length of Consumer.History buckets; 0 = 900 s.
	BucketSec int64
	Profile   Profile
	Pools     []Pool
	Consumers []Consumer
	// FreeSeats is the number of unheld seats available to needy consumers.
	FreeSeats uint32
	Params    Params
	// Prev is the mode published by the previous evaluation and
	// PrevCandidate the raw mode it computed (Decision.Mode and
	// Decision.Candidate); both zero on the first evaluation.
	Prev, PrevCandidate Mode
}

// ConsumerBudget is the outcome for one consumer. Rates are bytes per hour
// for the current hour.
type ConsumerBudget struct {
	ID     string
	Pool   string // resolved pool ("" = implicit root pool)
	Demand uint64 // EWMA demand, bytes/hour
	// Alloc is the consumer's share of its pool's rate budget; Σ Alloc
	// within a pool never exceeds the pool's rate. Equals Demand when the
	// consumer is not capped.
	Alloc uint64
	// Limit is the shaping rate of the consumer's token bucket: Alloc for a
	// capped consumer, the water level for an uncapped one (it may grow up
	// to it), Unlimited when nothing applies.
	Limit uint64
	// Burst is the bucket size, Limit × BurstSec (Unlimited when Limit is).
	Burst uint64
	// Capped is true when the consumer's demand exceeds its limit.
	Capped bool
}

// PoolBudget is the outcome for one explicit pool (paced and reserve modes).
type PoolBudget struct {
	ID string
	// Guaranteed is the pool's guaranteed remaining entitlement, bytes.
	Guaranteed uint64
	// Need is the forecast demand of the pool until the period end, bytes.
	Need uint64
	// Entitlement is the final remaining entitlement after borrowing, bytes.
	Entitlement uint64
	// Rate is the pool's rate budget for the current hour, bytes/hour.
	Rate uint64
}

// Offer is a needy consumer offered the surplus in share mode.
type Offer struct {
	ID        string
	Need      uint32
	HoldsSeat bool
	// Allowance is the consumer's part of the surplus (by need), bytes.
	Allowance uint64
}

// SeatRelease is a seat proposed for release to needy consumers, by
// usage_asc (for direct seats via a loan with drain and rest).
type SeatRelease struct {
	ID   string
	Seat uint32
	Used uint64
}

// Share is the share-mode outcome.
type Share struct {
	// BonusPPM is the cost bonus for needy consumers, proportional to the
	// forecast shortfall (lo·Q − P)/(lo·Q), at most ShareBonusMaxPPM.
	BonusPPM uint32
	// Surplus is target·Q − P, the bytes that may be handed out.
	Surplus uint64
	Offers  []Offer       // Need desc, ID asc
	Release []SeatRelease // in release order
}

// Decision is the output of [Pace], published as `pace/<resource_id>`.
type Decision struct {
	Mode Mode // effective mode after hysteresis
	// Candidate is the raw mode of this evaluation; feed it back as
	// Input.PrevCandidate.
	Candidate Mode
	Quota     uint64 // effective quota Q (0 = none)
	Used      uint64 // U
	Forecast  uint64 // P, bytes at period end
	// Remaining is the remaining entitlement E (paced: target·Q − U;
	// reserve: Q − U).
	Remaining uint64
	// Rate is the resource rate budget for the current hour, bytes/hour
	// (Unlimited in free and share).
	Rate uint64
	// NoPathOnly is set in reserve: only no_path traffic may use the
	// resource.
	NoPathOnly bool
	Pools      []PoolBudget     // by ID
	Consumers  []ConsumerBudget // by ID
	Share      *Share           // share mode only
}
