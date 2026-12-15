package sync

import (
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
