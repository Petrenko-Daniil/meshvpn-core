package sync

import (
	"fmt"
	"testing"

	"meshvpn.local/core/env"
)

type fakeClock struct {
	now int64
}

func (c *fakeClock) Now() int64                        { return c.now }
func (c *fakeClock) AfterFunc(int64, func()) env.Timer { return nil }

func TestRateLimiterDeterministicTokenBucket(t *testing.T) {
	clk := &fakeClock{now: 1_000_000}
	limits := DefaultRateLimits()
	limits.SubmitOpAdmin = RateLimitRule{RatePerMin: 60, Burst: 3} // 1 token per 1000 ms
	rl := NewRateLimiter(clk, limits)

	caller := Caller{Role: CallerAdmin, ID: "admin-1"}
	for i := range 3 {
		ok, retry := rl.Allow(EndpointSubmitOp, caller.Role, caller.ID)
		if !ok || retry != 0 {
			t.Fatalf("burst %d: got (%v, %d), want (true, 0)", i, ok, retry)
		}
	}
	ok, retry := rl.Allow(EndpointSubmitOp, caller.Role, caller.ID)
	if ok || retry != 1 {
		t.Fatalf("4th request: got (%v, %d), want (false, 1)", ok, retry)
	}

	// Advance 500 ms: still < 1000 ms, must stay denied with retry=1.
	clk.now += 500
	if ok, retry := rl.Allow(EndpointSubmitOp, caller.Role, caller.ID); ok || retry != 1 {
		t.Fatalf("at +500ms: got (%v, %d), want (false, 1)", ok, retry)
	}

	// Advance another 500 ms (total 1000 ms): 1 token refilled.
	clk.now += 500
	if ok, retry := rl.Allow(EndpointSubmitOp, caller.Role, caller.ID); !ok || retry != 0 {
		t.Fatalf("at +1000ms: got (%v, %d), want (true, 0)", ok, retry)
	}

	// Peer authority uses separate SubmitOpPeer limit (higher burst/rate) and key.
	peer := Caller{Role: CallerPeerAuthority, ID: "auth-2"}
	for i := range int(limits.SubmitOpPeer.Burst) {
		if ok, _ := rl.Allow(EndpointSubmitOp, peer.Role, peer.ID); !ok {
			t.Fatalf("peer burst %d rejected", i)
		}
	}
	if ok, retry := rl.Allow(EndpointSubmitOp, peer.Role, peer.ID); ok || retry < 1 {
		t.Fatalf("peer over burst: got (%v, %d)", ok, retry)
	}
}

func assertHeapSynced(t *testing.T, rl *RateLimiter) {
	t.Helper()
	if len(rl.fullHeap) != len(rl.buckets) {
		t.Fatalf("heap len %d != buckets len %d", len(rl.fullHeap), len(rl.buckets))
	}
	for i, b := range rl.fullHeap {
		if b.heapIdx != i {
			t.Fatalf("heap[%d].heapIdx = %d", i, b.heapIdx)
		}
		if rl.buckets[b.key] != b {
			t.Fatalf("heap[%d] key %+v missing or mismatched in buckets map", i, b.key)
		}
		if i > 0 {
			p := (i - 1) / 2
			if rl.fullHeap.Less(i, p) {
				t.Fatalf("heap order violated: child %d (%d,%d) < parent %d (%d,%d)",
					i, b.fullAtMs, b.seq, p, rl.fullHeap[p].fullAtMs, rl.fullHeap[p].seq)
			}
		}
	}
}

func TestRateLimiterEvictsFullBuckets(t *testing.T) {
	clk := &fakeClock{now: 1_000_000}
	limits := DefaultRateLimits()
	limits.GetBundleChallengePreAuth = RateLimitRule{RatePerMin: 60, Burst: 3} // 1 token/s, full in 3s
	limits.SubmitOpAdmin = RateLimitRule{RatePerMin: 60, Burst: 10}            // 1 token/s, full in 10s
	rl := NewRateLimiter(clk, limits)

	// Slow-refilling bucket inserted first: exhaust 3 tokens -> refills in 3s.
	for i := range 3 {
		if ok, _ := rl.Allow(EndpointSubmitOp, CallerAdmin, "admin-slow"); !ok {
			t.Fatalf("admin-slow request %d denied", i)
		}
	}
	// Fast-refilling IP buckets inserted after: consume 1 token each -> refill in 1s.
	for i := range 50 {
		key := fmt.Sprintf("ip:192.0.2.%d", i)
		if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, key); !ok {
			t.Fatalf("ip %d denied", i)
		}
	}
	// Bundle-IP buckets consume 1 token -> refill in 1s.
	for i := range 50 {
		key := fmt.Sprintf("bundle-ip:198.51.100.%d", i)
		if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, key); !ok {
			t.Fatalf("bundle-ip %d denied", i)
		}
	}
	if len(rl.buckets) != 101 {
		t.Fatalf("got %d buckets, want 101", len(rl.buckets))
	}

	// Just before 1s: nothing evicted.
	clk.now += 999
	if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:203.0.113.1"); !ok {
		t.Fatal("new key denied")
	}
	if len(rl.buckets) != 102 {
		t.Fatalf("before refill: got %d buckets, want 102", len(rl.buckets))
	}
	assertHeapSynced(t, rl)

	// At +1000ms: the 100 IP/bundle-ip buckets are full and evicted, leaving
	// admin-slow, ip:203.0.113.1 (still missing 1 token), and ip:203.0.113.2.
	clk.now++
	if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:203.0.113.2"); !ok {
		t.Fatal("new key denied after refill")
	}
	if len(rl.buckets) != 3 {
		t.Fatalf("after refill: got %d buckets, want 3", len(rl.buckets))
	}
	assertHeapSynced(t, rl)
}

func TestRateLimiterCapPreservesThrottledAndPartialBuckets(t *testing.T) {
	clk := &fakeClock{now: 1_000_000}
	limits := DefaultRateLimits()
	limits.GetBundleChallengePreAuth = RateLimitRule{RatePerMin: 60, Burst: 3} // 1 token/s
	rl := NewRateLimiter(clk, limits)
	rl.maxBuckets = 8

	throttledKey := "ip:198.51.100.1"
	for i := range 3 {
		if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, throttledKey); !ok {
			t.Fatalf("burst %d denied", i)
		}
	}
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, throttledKey); ok || retry != 1 {
		t.Fatalf("throttled check: got (%v, %d), want (false, 1)", ok, retry)
	}

	partialKey := "bundle-ip:198.51.100.2"
	for i := range 2 {
		if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, partialKey); !ok {
			t.Fatalf("partial burst %d denied", i)
		}
	}

	// Fill remaining slots with distinct hostile IPs, then flood well past cap.
	for i := range 50 {
		key := fmt.Sprintf("ip:2001:db8::%d", i+1)
		ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, key)
		if i < 6 && (!ok || retry != 0) {
			t.Fatalf("slot %d: got (%v, %d), want (true, 0)", i, ok, retry)
		}
		if i >= 6 && (ok || retry < 1) {
			t.Fatalf("overflow %d: got (%v, %d), want (false, >=1)", i, ok, retry)
		}
		if len(rl.buckets) > rl.maxBuckets {
			t.Fatalf("buckets %d exceeded cap %d", len(rl.buckets), rl.maxBuckets)
		}
	}
	assertHeapSynced(t, rl)

	// Throttled client must remain denied; flooding must not reset its limit.
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, throttledKey); ok || retry != 1 {
		t.Fatalf("throttled after flood: got (%v, %d), want (false, 1)", ok, retry)
	}

	// Partially depleted client must still have only 1 token left.
	if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, partialKey); !ok {
		t.Fatal("partial client lost its remaining token")
	}
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, partialKey); ok || retry != 1 {
		t.Fatalf("partial client reset: got (%v, %d), want (false, 1)", ok, retry)
	}

	// Before refill, throttled client is still denied.
	clk.now += 999
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, throttledKey); ok || retry != 1 {
		t.Fatalf("throttled at +999ms: got (%v, %d), want (false, 1)", ok, retry)
	}

	// After 1 token refills, throttled client is allowed once and denied again.
	clk.now++
	if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, throttledKey); !ok {
		t.Fatal("throttled client denied after refill")
	}
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, throttledKey); ok || retry != 1 {
		t.Fatalf("throttled client 2nd req after 1 token: got (%v, %d), want (false, 1)", ok, retry)
	}

	// Advance past full refill for all buckets: new key succeeds and evicts them.
	clk.now += 10_000
	if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:192.0.2.99"); !ok {
		t.Fatal("new key denied after full refill")
	}
	if len(rl.buckets) != 1 {
		t.Fatalf("after full refill: got %d buckets, want 1", len(rl.buckets))
	}
	assertHeapSynced(t, rl)
}

func TestRateLimiterDefaultCapAndExactRefill(t *testing.T) {
	clk := &fakeClock{now: 1_000_000}
	limits := DefaultRateLimits()
	limits.GetBundleChallengePreAuth = RateLimitRule{RatePerMin: 7, Burst: 1} // non-divisible rate: full in 8572 ms
	rl := NewRateLimiter(clk, limits)

	for i := range DefaultMaxRateLimitBuckets {
		key := fmt.Sprintf("ip:%d", i)
		if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, key); !ok {
			t.Fatalf("key %d denied before cap", i)
		}
	}
	if len(rl.buckets) != DefaultMaxRateLimitBuckets {
		t.Fatalf("got %d buckets, want %d", len(rl.buckets), DefaultMaxRateLimitBuckets)
	}

	// One millisecond before refill: still capped and denied.
	clk.now += 8571
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:over"); ok || retry != 1 {
		t.Fatalf("at +8571ms: got (%v, %d), want (false, 1)", ok, retry)
	}
	if len(rl.buckets) != DefaultMaxRateLimitBuckets {
		t.Fatalf("cap exceeded: got %d", len(rl.buckets))
	}

	// At exact refill millisecond (8572 ms): all buckets evicted and new key allowed.
	clk.now++
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:after"); !ok || retry != 0 {
		t.Fatalf("at +8572ms: got (%v, %d), want (true, 0)", ok, retry)
	}
	if len(rl.buckets) != 1 {
		t.Fatalf("after exact refill: got %d buckets, want 1", len(rl.buckets))
	}
	assertHeapSynced(t, rl)
}

func TestRateLimiterBackwardClockStepKeepsHeapValid(t *testing.T) {
	clk := &fakeClock{now: 2_000_000}
	limits := DefaultRateLimits()
	limits.GetBundleChallengePreAuth = RateLimitRule{RatePerMin: 60, Burst: 2}
	rl := NewRateLimiter(clk, limits)
	rl.maxBuckets = 2

	for range 2 {
		if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:192.0.2.1"); !ok {
			t.Fatal("initial burst denied")
		}
	}
	if ok, _ := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:192.0.2.2"); !ok {
		t.Fatal("second ip denied")
	}
	assertHeapSynced(t, rl)

	// Step clock backward and hit existing throttled client.
	clk.now = 1_500_000
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:192.0.2.1"); ok || retry != 1 {
		t.Fatalf("after backward step: got (%v, %d), want (false, 1)", ok, retry)
	}
	assertHeapSynced(t, rl)

	// Third key at earlier clock must still see cap and not evict non-full buckets.
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:192.0.2.3"); ok || retry < 1 {
		t.Fatalf("cap after backward step: got (%v, %d), want (false, >=1)", ok, retry)
	}
}
