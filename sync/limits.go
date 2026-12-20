package sync

import (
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
	ep  Endpoint
	key string
}

type tokenBucket struct {
	// milliTokens stores tokens * 60_000 so integer arithmetic is exact for any
	// ratePerMin and millisecond elapsed time.
	milliTokens int64
	lastMs      int64
}

const bucketScale = int64(60_000)

// RateLimiter enforces deterministic per-identity token-bucket rate limits
// using an injected env.Clock. Safe for concurrent use.
type RateLimiter struct {
	mu      gosync.Mutex
	clock   env.Clock
	limits  RateLimits
	buckets map[bucketKey]*tokenBucket
}

// NewRateLimiter creates a deterministic RateLimiter reading time from clock.
func NewRateLimiter(clock env.Clock, limits RateLimits) *RateLimiter {
	return &RateLimiter{
		clock:   clock,
		limits:  limits,
		buckets: map[bucketKey]*tokenBucket{},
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
	maxTokens := int64(rule.Burst) * bucketScale
	now := rl.clock.Now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	k := bucketKey{ep: ep, key: identityKey}
	b, ok := rl.buckets[k]
	if !ok {
		b = &tokenBucket{milliTokens: maxTokens, lastMs: now}
		rl.buckets[k] = b
	} else if now > b.lastMs {
		elapsed := now - b.lastMs
		b.lastMs = now
		rate := int64(rule.RatePerMin)
		// Avoid overflow for huge elapsed intervals.
		if elapsed > maxTokens/rate+1 {
			b.milliTokens = maxTokens
		} else {
			b.milliTokens = min(maxTokens, b.milliTokens+elapsed*rate)
		}
	} else if now < b.lastMs {
		// Clock stepped backwards: re-anchor without losing existing tokens.
		b.lastMs = now
	}

	if b.milliTokens >= bucketScale {
		b.milliTokens -= bucketScale
		return true, 0
	}
	deficit := bucketScale - b.milliTokens
	rate := int64(rule.RatePerMin)
	waitMs := (deficit + rate - 1) / rate
	sec := int((waitMs + 999) / 1000)
	if sec < 1 {
		sec = 1
	}
	return false, sec
}
