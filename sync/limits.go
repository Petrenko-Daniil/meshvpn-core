package sync

import (
	"container/heap"
	"math"
	gosync "sync"

	"meshvpn.local/core/env"
)

// Size, count, and timeout limits from spec/proto/authority/README.md §6.1.
const (
	MaxSubmitOpRequestBytes            = 256 << 10 // 256 KiB
	MaxSingleOpBytes                   = 64 << 10  // 64 KiB
	MaxSubmitOpAUMs                    = 16
	MaxSyncDigestRequestBytes          = 16 << 10 // 16 KiB
	MaxSyncDigestResponseBytes         = 1 << 20  // 1 MiB
	MaxSyncDigestAuthorsLimit          = 256
	MaxSyncDigestHashesLimit           = 1024
	MaxSyncDigestChainLimit            = 1024
	MaxSyncOpsRequestBytes             = 64 << 10 // 64 KiB
	MaxSyncOpsAUMIDs                   = 256
	MaxSyncOpsOpIDs                    = 1024
	MaxSyncOpsRanges                   = 256
	DefaultSyncOpsMaxOps               = 256
	MaxSyncOpsMaxOps                   = 1024
	DefaultSyncOpsMaxBytes             = 2 << 20 // 2 MiB
	MaxSyncOpsMaxBytes                 = 4 << 20 // 4 MiB
	MaxSyncOpsResponseBytes            = 4 << 20 // 4 MiB
	MaxGetBundleRequestBytes           = 4 << 10 // 4 KiB
	MaxGetBundleResponseBytes          = 8 << 20 // 8 MiB
	MaxGetBundleChallengeRequestBytes  = 4 << 10 // 4 KiB
	MaxGetBundleChallengeResponseBytes = 4 << 10 // 4 KiB
	MaxGetSubscriptionResponseBytes    = 1 << 20 // 1 MiB

	DefaultSyncIntervalMs    int64 = 10_000
	DefaultRequestTimeoutMs  int64 = 15_000
	DefaultSyncOpsTimeoutMs  int64 = 30_000
	DefaultBucketSplitThresh       = 1024

	// DefaultMaxRateLimitBuckets caps the number of tracked per-identity buckets
	// in RateLimiter to bound memory under floods of distinct keys.
	DefaultMaxRateLimitBuckets = 65536
)

// CallerRole classifies the authenticated caller of an authority endpoint (§2.3).
type CallerRole uint8

// Caller roles defined by spec/proto/authority/README.md §2.3.
const (
	CallerAnonymous CallerRole = iota
	CallerAdmin
	CallerPeerAuthority
	CallerNode
	CallerDevice
)

// Caller identifies the authenticated identity making a request.
type Caller struct {
	Role CallerRole
	ID   string // node_id / key_id / token / source IP for rate-limit keying
}

// Endpoint identifiers for rate limiting.
type Endpoint uint8

// Endpoints covered by rate limits (§6.2).
const (
	EndpointSubmitOp Endpoint = iota + 1
	EndpointSyncDigest
	EndpointSyncOps
	EndpointGetBundle
	EndpointGetBundleChallenge
	EndpointGetBundleChallengePreAuth
	EndpointGetSubscription
	EndpointHealth
)

// RateLimitRule configures a token bucket: RatePerMin tokens refilled every
// 60,000 ms, up to Burst tokens.
type RateLimitRule struct {
	RatePerMin uint32
	Burst      uint32
}

// RateLimits configures per-endpoint token bucket limits (§6.2).
type RateLimits struct {
	SubmitOpAdmin             RateLimitRule
	SubmitOpPeer              RateLimitRule
	SyncDigest                RateLimitRule
	SyncOps                   RateLimitRule
	GetBundle                 RateLimitRule
	GetBundleChallenge        RateLimitRule
	GetBundleChallengePreAuth RateLimitRule
	GetSubscription           RateLimitRule
	Health                    RateLimitRule
}

// DefaultRateLimits returns the default rate limits of spec/proto/authority/README.md §6.2.
func DefaultRateLimits() RateLimits {
	return RateLimits{
		SubmitOpAdmin:             RateLimitRule{RatePerMin: 60, Burst: 20},
		SubmitOpPeer:              RateLimitRule{RatePerMin: 300, Burst: 50},
		SyncDigest:                RateLimitRule{RatePerMin: 120, Burst: 30},
		SyncOps:                   RateLimitRule{RatePerMin: 120, Burst: 30},
		GetBundle:                 RateLimitRule{RatePerMin: 30, Burst: 5},
		GetBundleChallenge:        RateLimitRule{RatePerMin: 30, Burst: 5},
		GetBundleChallengePreAuth: RateLimitRule{RatePerMin: 120, Burst: 30},
		GetSubscription:           RateLimitRule{RatePerMin: 30, Burst: 5},
		Health:                    RateLimitRule{RatePerMin: 60, Burst: 15},
	}
}

type bucketKey struct {
	ep   Endpoint
	peer bool // distinguishes CallerPeerAuthority from non-peer roles on EndpointSubmitOp
	key  string
}

type tokenBucket struct {
	key bucketKey
	// milliTokens stores tokens * 60_000 so integer arithmetic is exact for any
	// ratePerMin and millisecond elapsed time.
	milliTokens int64
	lastMs      int64
	// fullAtMs is the earliest clock reading at which this bucket refills to
	// maxTokens (assuming no further consumption or backward clock step).
	fullAtMs int64
	// seq breaks ties on fullAtMs deterministically.
	seq     uint64
	heapIdx int
}

// bucketHeap is a min-heap of active buckets ordered by (fullAtMs, seq).
type bucketHeap []*tokenBucket

func (h bucketHeap) Len() int { return len(h) }

func (h bucketHeap) Less(i, j int) bool {
	if h[i].fullAtMs != h[j].fullAtMs {
		return h[i].fullAtMs < h[j].fullAtMs
	}
	return h[i].seq < h[j].seq
}

func (h bucketHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx = i
	h[j].heapIdx = j
}

func (h *bucketHeap) Push(x any) {
	b := x.(*tokenBucket)
	b.heapIdx = len(*h)
	*h = append(*h, b)
}

func (h *bucketHeap) Pop() any {
	old := *h
	n := len(old)
	b := old[n-1]
	old[n-1] = nil
	b.heapIdx = -1
	*h = old[:n-1]
	return b
}

func computeFullAtMs(milliTokens, maxTokens, rate, lastMs int64) int64 {
	if milliTokens >= maxTokens {
		return lastMs
	}
	deficit := maxTokens - milliTokens
	waitMs := (deficit + rate - 1) / rate
	if lastMs > math.MaxInt64-waitMs {
		return math.MaxInt64
	}
	return lastMs + waitMs
}

func msToRetryAfterSec(waitMs int64) int {
	if waitMs <= 1000 {
		return 1
	}
	if waitMs > math.MaxInt64-999 {
		return int(math.MaxInt64 / 1000)
	}
	sec := (waitMs + 999) / 1000
	if sec > math.MaxInt {
		return math.MaxInt
	}
	return int(sec)
}

const bucketScale = int64(60_000)

// RateLimiter enforces deterministic per-identity token-bucket rate limits
// using an injected env.Clock. Safe for concurrent use.
type RateLimiter struct {
	mu         gosync.Mutex
	clock      env.Clock
	limits     RateLimits
	maxBuckets int
	hasNow     bool
	lastRaw    int64
	mono       int64
	seq        uint64
	buckets    map[bucketKey]*tokenBucket
	fullHeap   bucketHeap
}

// NewRateLimiter creates a deterministic RateLimiter reading time from clock.
func NewRateLimiter(clock env.Clock, limits RateLimits) *RateLimiter {
	return &RateLimiter{
		clock:      clock,
		limits:     limits,
		maxBuckets: DefaultMaxRateLimitBuckets,
		buckets:    map[bucketKey]*tokenBucket{},
	}
}

func (rl *RateLimiter) evictFullLocked(now int64) {
	for len(rl.fullHeap) > 0 && rl.fullHeap[0].fullAtMs <= now {
		b := heap.Pop(&rl.fullHeap).(*tokenBucket)
		delete(rl.buckets, b.key)
	}
}

func (rl *RateLimiter) ruleFor(ep Endpoint, role CallerRole) RateLimitRule {
	switch ep {
	case EndpointSubmitOp:
		if role == CallerPeerAuthority {
			return rl.limits.SubmitOpPeer
		}
		return rl.limits.SubmitOpAdmin
	case EndpointSyncDigest:
		return rl.limits.SyncDigest
	case EndpointSyncOps:
		return rl.limits.SyncOps
	case EndpointGetBundle:
		return rl.limits.GetBundle
	case EndpointGetBundleChallenge:
		return rl.limits.GetBundleChallenge
	case EndpointGetBundleChallengePreAuth:
		return rl.limits.GetBundleChallengePreAuth
	case EndpointGetSubscription:
		return rl.limits.GetSubscription
	case EndpointHealth:
		return rl.limits.Health
	default:
		return RateLimitRule{}
	}
}

func (rl *RateLimiter) nowLocked() int64 {
	raw := rl.clock.Now()
	if !rl.hasNow {
		rl.hasNow = true
		rl.lastRaw = raw
		rl.mono = raw
		return raw
	}
	if raw > rl.lastRaw {
		if rl.lastRaw < 0 && raw > math.MaxInt64+rl.lastRaw {
			rl.mono = math.MaxInt64
		} else {
			delta := raw - rl.lastRaw
			if rl.mono >= 0 && delta >= math.MaxInt64-rl.mono {
				rl.mono = math.MaxInt64
			} else {
				rl.mono += delta
			}
		}
	}
	rl.lastRaw = raw
	return rl.mono
}

// Allow checks and consumes 1 token for (ep, role, identityKey). If the limit
// is exceeded, it returns (false, retryAfterSeconds) without consuming a token.
// A rule with RatePerMin == 0 or Burst == 0 disables limiting for that endpoint.
func (rl *RateLimiter) Allow(ep Endpoint, role CallerRole, identityKey string) (allowed bool, retryAfterSec int) {
	if rl == nil || rl.clock == nil {
		return true, 0
	}
	rule := rl.ruleFor(ep, role)
	if rule.RatePerMin == 0 || rule.Burst == 0 {
		return true, 0
	}
	rate := int64(rule.RatePerMin)
	maxTokens := int64(rule.Burst) * bucketScale

	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.nowLocked()

	maxBuckets := rl.maxBuckets
	if maxBuckets <= 0 {
		maxBuckets = DefaultMaxRateLimitBuckets
	}

	k := bucketKey{
		ep:   ep,
		peer: ep == EndpointSubmitOp && role == CallerPeerAuthority,
		key:  identityKey,
	}
	b, ok := rl.buckets[k]
	if !ok {
		rl.evictFullLocked(now)
		if len(rl.buckets) >= maxBuckets {
			waitMs := int64(0)
			if len(rl.fullHeap) > 0 && rl.fullHeap[0].fullAtMs > now {
				if now < 0 && rl.fullHeap[0].fullAtMs > math.MaxInt64+now {
					waitMs = math.MaxInt64
				} else {
					waitMs = rl.fullHeap[0].fullAtMs - now
				}
			}
			return false, msToRetryAfterSec(waitMs)
		}
		rl.seq++
		milliTokens := maxTokens - bucketScale
		b = &tokenBucket{
			key:         k,
			milliTokens: milliTokens,
			lastMs:      now,
			fullAtMs:    computeFullAtMs(milliTokens, maxTokens, rate, now),
			seq:         rl.seq,
		}
		rl.buckets[k] = b
		heap.Push(&rl.fullHeap, b)
		return true, 0
	}

	if now > b.lastMs {
		// Avoid overflow for huge elapsed intervals.
		if b.lastMs < 0 && now > math.MaxInt64+b.lastMs {
			b.milliTokens = maxTokens
		} else {
			elapsed := now - b.lastMs
			if elapsed > maxTokens/rate+1 {
				b.milliTokens = maxTokens
			} else {
				b.milliTokens = min(maxTokens, b.milliTokens+elapsed*rate)
			}
		}
		b.lastMs = now
	} else if now < b.lastMs {
		// Re-anchor without losing existing tokens.
		b.lastMs = now
	}

	if b.milliTokens >= bucketScale {
		b.milliTokens -= bucketScale
		b.fullAtMs = computeFullAtMs(b.milliTokens, maxTokens, rate, b.lastMs)
		heap.Fix(&rl.fullHeap, b.heapIdx)
		return true, 0
	}

	b.fullAtMs = computeFullAtMs(b.milliTokens, maxTokens, rate, b.lastMs)
	heap.Fix(&rl.fullHeap, b.heapIdx)
	deficit := bucketScale - b.milliTokens
	waitMs := (deficit + rate - 1) / rate
	return false, msToRetryAfterSec(waitMs)
}
