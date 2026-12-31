package sync

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	gosync "sync"
	"sync/atomic"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/env/rpc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sim"
)

type yieldingSeqClock struct {
	base int64
	seq  atomic.Int64
}

func (c *yieldingSeqClock) Now() int64 {
	n := c.seq.Add(1)
	if n%2 == 1 {
		runtime.Gosched()
	}
	return c.base + n
}

func (c *yieldingSeqClock) AfterFunc(int64, func()) env.Timer { return nil }

func TestRateLimiterConcurrentNowDoesNotMintTokens(t *testing.T) {
	// Burst 1, 1 token per 1000ms. Across 4 goroutines reading timestamps 1ms
	// apart (total span 4ms << 1000ms), strictly 1 request must be allowed.
	for range 200 {
		clk := &yieldingSeqClock{base: 1_000_000}
		limits := DefaultRateLimits()
		limits.SubmitOpAdmin = RateLimitRule{RatePerMin: 60, Burst: 1}
		rl := NewRateLimiter(clk, limits)

		var allowed atomic.Int64
		var wg gosync.WaitGroup
		start := make(chan struct{})
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if ok, _ := rl.Allow(EndpointSubmitOp, CallerAdmin, "admin-race"); ok {
					allowed.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		// Advance only 500ms (< 1000ms): must still be denied! If a goroutine
		// rewound b.lastMs during the race, this call or a concurrent one mints
		// an extra token.
		if allowed.Load() != 1 {
			t.Fatalf("allowed %d concurrent requests with Burst=1 in <10ms", allowed.Load())
		}
		// Check b.lastMs was never rewound below the highest timestamp read.
		rl.mu.Lock()
		b := rl.buckets[bucketKey{ep: EndpointSubmitOp, key: "admin-race"}]
		maxNow := clk.base + clk.seq.Load()
		lastMs := b.lastMs
		rl.mu.Unlock()
		if lastMs < maxNow-1 {
			t.Fatalf("concurrent Allow rewound b.lastMs to %d (maxNow=%d)", lastMs, maxNow)
		}
	}
}

func TestRateLimiterSeparatesPeerAndAdminSubmitOpBuckets(t *testing.T) {
	clk := &fakeClock{now: 1_000_000}
	limits := DefaultRateLimits()
	limits.SubmitOpAdmin = RateLimitRule{RatePerMin: 60, Burst: 1}
	limits.SubmitOpPeer = RateLimitRule{RatePerMin: 60, Burst: 3}
	rl := NewRateLimiter(clk, limits)

	const sharedKey = "shared-id"
	if ok, _ := rl.Allow(EndpointSubmitOp, CallerAdmin, sharedKey); !ok {
		t.Fatal("admin burst 1 denied")
	}
	if ok, _ := rl.Allow(EndpointSubmitOp, CallerAdmin, sharedKey); ok {
		t.Fatal("admin should be throttled after burst 1")
	}
	// Peer authority with the same key must get its own full burst of 3.
	for i := range 3 {
		if ok, _ := rl.Allow(EndpointSubmitOp, CallerPeerAuthority, sharedKey); !ok {
			t.Fatalf("peer burst %d denied due to admin bucket collision", i)
		}
	}
	if ok, _ := rl.Allow(EndpointSubmitOp, CallerPeerAuthority, sharedKey); ok {
		t.Fatal("peer should be throttled after burst 3")
	}
}

func TestRateLimiterBackwardClockStepDoesNotStrandUntouchedBuckets(t *testing.T) {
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

	// Step clock backward by 500s.
	clk.now = 1_500_000
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:192.0.2.3"); ok || retry != 1 {
		t.Fatalf("at cap after backward step: got (%v, %d), want (false, 1)", ok, retry)
	}

	// Advance 1s: untouched bucket ip:192.0.2.2 refills and must be evicted.
	clk.now += 1_000
	if ok, retry := rl.Allow(EndpointGetBundleChallengePreAuth, CallerAnonymous, "ip:192.0.2.3"); !ok || retry != 0 {
		t.Fatalf("after +1s post-jump: got (%v, %d), want (true, 0)", ok, retry)
	}
}

type fakeSyncTransport struct {
	digestFn func(peer env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error))
	opsFn    func(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error))
}

func (f *fakeSyncTransport) SyncDigest(peer env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
	f.digestFn(peer, req, cb)
}

func (f *fakeSyncTransport) SyncOps(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
	f.opsFn(peer, req, cb)
}

func TestNodeStartRestartAndStopDoNotLeakSyncTimers(t *testing.T) {
	f := newTestFixture(t)
	s := sim.New(42)
	var node *Node
	s.AddNode("a1", func(env.NodeID) sim.Node {
		node = NewNode(NodeConfig{
			NetworkID:      f.netID,
			AuthorityID:    [32]byte{1},
			InitialAUMs:    f.aumRaw,
			SyncIntervalMs: 1_000,
		})
		return node
	})

	// Record how many sync timer callbacks fire after restarting Start on the
	// same Node instance and after Stop.
	var timerStarts int
	s.Schedule(sim.Epoch+100, func() {
		origEnv := node.env
		wrapped := origEnv
		wrapped.Clock = &countingClock{
			Clock: origEnv.Clock,
			onAfter: func() {
				timerStarts++
			},
		}
		node.Start(wrapped)
		node.Start(wrapped)
	})
	s.Schedule(sim.Epoch+10_100, func() {
		// With 1s interval (+ up to 20% jitter), 10s should schedule ~10 timers,
		// not ~20 from two leaked loops.
		if timerStarts > 13 {
			t.Fatalf("Start restart leaked duplicate sync timer loop: %d timers scheduled in 10s", timerStarts)
		}
		beforeStop := timerStarts
		node.Stop()
		s.Schedule(sim.Epoch+20_100, func() {
			if timerStarts != beforeStop {
				t.Fatalf("Stop did not halt sync timers: scheduled %d more timers", timerStarts-beforeStop)
			}
		})
	})
	s.RunFor(25_000)
}

type countingClock struct {
	env.Clock
	onAfter func()
}

func (c *countingClock) AfterFunc(delay int64, f func()) env.Timer {
	c.onAfter()
	return c.Clock.AfterFunc(delay, f)
}

type withholdingPeerNode struct {
	netID    chain.Hash
	fakeHash []byte
	ep       *rpc.Endpoint
}

func (w *withholdingPeerNode) Start(e env.Env) {
	w.ep = rpc.New(e)
	w.ep.Serve(func(_ env.NodeID, req []byte, reply func([]byte)) {
		switch req[0] {
		case rpcMsgSyncDigest:
			dreq, err := DecodeSyncDigestRequest(req[1:])
			if err != nil {
				return
			}
			var diff [32]byte
			diff[0] = 0x55
			resp := &SyncDigestResponse{
				Version:         ProtocolVersion,
				NetworkID:       bytes.Clone(w.netID[:]),
				ChainHead:       bytes.Clone(w.netID[:]),
				ChainTreeDigest: bytes.Clone(diff[:]),
				OpsDigest:       bytes.Clone(diff[:]),
			}
			if dreq.Mode == DigestChain {
				resp.ChainEntries = []ChainDigestEntry{{AUMHash: w.fakeHash, SigsHash: w.fakeHash}}
			}
			b, _ := resp.Encode()
			reply(frameRPCResponse(HTTPStatusOK, b))
		case rpcMsgSyncOps:
			resp := &SyncOpsResponse{
				Version:    ProtocolVersion,
				NetworkID:  bytes.Clone(w.netID[:]),
				MissingIDs: [][]byte{bytes.Clone(w.fakeHash)},
			}
			b, _ := resp.Encode()
			reply(frameRPCResponse(HTTPStatusOK, b))
		}
	})
}

func TestNodeWithheldReportsBounded(t *testing.T) {
	f := newTestFixture(t)
	s := sim.New(7)
	s.Net = sim.NetConfig{MinDelay: 1, MaxDelay: 1}
	fakeHash := bytes.Repeat([]byte{0xcd}, crypto.HashSize)
	var node *Node
	s.AddNode("a1", func(env.NodeID) sim.Node {
		node = NewNode(NodeConfig{
			NetworkID:      f.netID,
			AuthorityID:    [32]byte{1},
			Peers:          []env.NodeID{"a2"},
			InitialAUMs:    f.aumRaw[:1],
			SyncIntervalMs: 60_000,
		})
		return node
	})
	s.AddNode("a2", func(env.NodeID) sim.Node {
		return &withholdingPeerNode{netID: f.netID, fakeHash: fakeHash}
	})
	for i := range 350 {
		s.Schedule(sim.Epoch+int64(100+i*100), func() {
			node.TriggerSync()
		})
	}
	s.RunFor(40_000)
	if got := len(node.WithheldReports()); got <= 0 {
		t.Fatal("expected withheld reports from peer a2")
	} else if got > 256 {
		t.Fatalf("WithheldReports grew unboundedly: got %d, want <= 256", got)
	}
}

func TestPeerSessionRejectsStuckPaginationAndBadBucketPrefix(t *testing.T) {
	f := newTestFixture(t)
	st := NewMemStore()
	if _, _, err := st.AddAUM(f.aumRaw[0]); err != nil {
		t.Fatal(err)
	}
	head, _ := st.ChainHead()
	treeDig, _ := st.ChainTreeDigest()
	opsDig, _ := st.OpsDigest()
	diffTree := treeDig
	diffTree[0] ^= 0xff
	diffOps := opsDig
	diffOps[0] ^= 0xff
	fakeHash := bytes.Repeat([]byte{0xab}, crypto.HashSize)

	cases := []struct {
		name      string
		transport *fakeSyncTransport
	}{
		{
			name: "summary-repeat-cursor",
			transport: &fakeSyncTransport{
				digestFn: func(_ env.NodeID, _ *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					cb(&SyncDigestResponse{
						Version:         ProtocolVersion,
						NetworkID:       bytes.Clone(f.netID[:]),
						ChainHead:       bytes.Clone(head[:]),
						ChainTreeDigest: bytes.Clone(treeDig[:]),
						OpsDigest:       bytes.Clone(opsDig[:]),
						NextCursor:      []byte{1, 2, 3},
					}, nil)
				},
			},
		},
		{
			name: "chain-empty-progress",
			transport: &fakeSyncTransport{
				digestFn: func(_ env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					resp := &SyncDigestResponse{
						Version:         ProtocolVersion,
						NetworkID:       bytes.Clone(f.netID[:]),
						ChainHead:       bytes.Clone(head[:]),
						ChainTreeDigest: bytes.Clone(diffTree[:]),
						OpsDigest:       bytes.Clone(opsDig[:]),
					}
					if req.Mode == DigestChain {
						resp.NextCursor = append(bytes.Clone(req.Cursor), 1)
					}
					cb(resp, nil)
				},
			},
		},
		{
			name: "aum-pull-empty-progress",
			transport: &fakeSyncTransport{
				digestFn: func(_ env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					resp := &SyncDigestResponse{
						Version:         ProtocolVersion,
						NetworkID:       bytes.Clone(f.netID[:]),
						ChainHead:       bytes.Clone(head[:]),
						ChainTreeDigest: bytes.Clone(diffTree[:]),
						OpsDigest:       bytes.Clone(opsDig[:]),
					}
					if req.Mode == DigestChain {
						resp.ChainEntries = []ChainDigestEntry{{AUMHash: fakeHash, SigsHash: fakeHash}}
					}
					cb(resp, nil)
				},
				opsFn: func(_ env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
					cb(&SyncOpsResponse{
						Version:    ProtocolVersion,
						NetworkID:  bytes.Clone(f.netID[:]),
						NextCursor: append(bytes.Clone(req.Cursor), 1),
					}, nil)
				},
			},
		},
		{
			name: "bucket-non-extending-prefix",
			transport: &fakeSyncTransport{
				digestFn: func(_ env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					resp := &SyncDigestResponse{
						Version:         ProtocolVersion,
						NetworkID:       bytes.Clone(f.netID[:]),
						ChainHead:       bytes.Clone(head[:]),
						ChainTreeDigest: bytes.Clone(treeDig[:]),
						OpsDigest:       bytes.Clone(diffOps[:]),
						OpCount:         DefaultBucketSplitThresh + 100,
					}
					if req.Mode == DigestBuckets {
						// Return prefix [0x01] at depth 1 repeatedly (same prefix when queried).
						resp.Buckets = []BucketDigest{{
							Prefix: []byte{0x01},
							Count:  DefaultBucketSplitThresh + 50,
							Hash:   fakeHash,
						}}
					}
					cb(resp, nil)
				},
			},
		},
		{
			name: "hashes-empty-progress",
			transport: &fakeSyncTransport{
				digestFn: func(_ env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					resp := &SyncDigestResponse{
						Version:         ProtocolVersion,
						NetworkID:       bytes.Clone(f.netID[:]),
						ChainHead:       bytes.Clone(head[:]),
						ChainTreeDigest: bytes.Clone(treeDig[:]),
						OpsDigest:       bytes.Clone(diffOps[:]),
						OpCount:         10,
					}
					if req.Mode == DigestHashes {
						resp.NextCursor = append(bytes.Clone(req.Cursor), 1)
					}
					cb(resp, nil)
				},
			},
		},
		{
			name: "range-pull-empty-progress",
			transport: &fakeSyncTransport{
				digestFn: func(_ env.NodeID, _ *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					cb(&SyncDigestResponse{
						Version:         ProtocolVersion,
						NetworkID:       bytes.Clone(f.netID[:]),
						ChainHead:       bytes.Clone(head[:]),
						ChainTreeDigest: bytes.Clone(treeDig[:]),
						OpsDigest:       bytes.Clone(diffOps[:]),
						OpCount:         1,
						Authors: []AuthorFrontier{{
							Key:           fakeHash,
							Incarnation:   1,
							ContiguousSeq: 1,
							MaxSeq:        1,
							MaxHLC:        1,
							FrontierHash:  fakeHash,
						}},
					}, nil)
				},
				opsFn: func(_ env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
					cb(&SyncOpsResponse{
						Version:    ProtocolVersion,
						NetworkID:  bytes.Clone(f.netID[:]),
						NextCursor: append(bytes.Clone(req.Cursor), 1),
					}, nil)
				},
			},
		},
		{
			name: "op-pull-empty-progress",
			transport: &fakeSyncTransport{
				digestFn: func(_ env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					resp := &SyncDigestResponse{
						Version:         ProtocolVersion,
						NetworkID:       bytes.Clone(f.netID[:]),
						ChainHead:       bytes.Clone(head[:]),
						ChainTreeDigest: bytes.Clone(treeDig[:]),
						OpsDigest:       bytes.Clone(diffOps[:]),
						OpCount:         1,
					}
					if req.Mode == DigestHashes {
						resp.Hashes = []OpDigestEntry{{OpHash: fakeHash, CopiesHash: fakeHash}}
					}
					cb(resp, nil)
				},
				opsFn: func(_ env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
					cb(&SyncOpsResponse{
						Version:    ProtocolVersion,
						NetworkID:  bytes.Clone(f.netID[:]),
						NextCursor: append(bytes.Clone(req.Cursor), 1),
					}, nil)
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			tr := &fakeSyncTransport{
				digestFn: func(peer env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					calls++
					if calls > 10 {
						cb(nil, fmt.Errorf("infinite loop detected after %d calls", calls))
						return
					}
					tc.transport.digestFn(peer, req, cb)
				},
				opsFn: func(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
					calls++
					if calls > 10 {
						cb(nil, fmt.Errorf("infinite loop detected after %d calls", calls))
						return
					}
					tc.transport.opsFn(peer, req, cb)
				},
			}
			ps := NewPeerSession(f.netID, "peer", st, tr)
			var res Result
			ps.Start(func(r Result) { res = r })
			if res.Err == nil {
				t.Fatalf("expected error from stuck peer, got nil (calls=%d)", calls)
			}
			if calls > 10 {
				t.Fatalf("session looped instead of rejecting bad pagination: %v", res.Err)
			}
		})
	}
}

func TestAuthoritySyncOpsEnforcesLimitsOnCursor(t *testing.T) {
	f := newTestFixture(t)
	st := NewMemStore()
	for _, raw := range f.aumRaw {
		if _, _, err := st.AddAUM(raw); err != nil {
			t.Fatal(err)
		}
	}
	auth := NewAuthority(AuthorityConfig{
		NetworkID: f.netID,
		Store:     st,
	})

	ids := make([][]byte, MaxSyncOpsOpIDs+1)
	for i := range ids {
		var h oplog.Hash
		h[0] = byte(i >> 8)
		h[1] = byte(i)
		ids[i] = bytes.Clone(h[:])
	}
	curBytes, err := cbor.Marshal(syncOpsCursor{OpIDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	req := &SyncOpsRequest{
		Version:   ProtocolVersion,
		NetworkID: bytes.Clone(f.netID[:]),
		Cursor:    curBytes,
	}
	_, err = auth.SyncOps(Caller{Role: CallerPeerAuthority, ID: "peer"}, req)
	if err == nil || Code(err) != CodePayloadTooLarge {
		t.Fatalf("expected payload_too_large for oversized cursor, got %v", err)
	}
}

func TestNodeRefusesToRestartWithoutInstalledPin(t *testing.T) {
	f := newTestFixture(t)
	s := sim.New(42)
	node := NewNode(NodeConfig{NetworkID: f.netID, InitialAUMs: f.aumRaw})
	s.AddNode("A", func(env.NodeID) sim.Node { return node })
	s.Schedule(sim.Epoch+1, func() {
		e := node.env
		pin := pinBytes(t, f.netID, f.head)
		e.Storage.Put(ChainPinKey, pin)
		node.Start(e)
		if got, ok := node.Store().PinnedHead(); !ok || got != f.head {
			t.Fatal("pin not installed")
		}
		e.Storage.Delete(ChainPinKey)
		node.Start(e)
		if node.StartError() == nil || node.Authority() != nil || node.Store() != nil || node.Endpoint() != nil || node.syncTimer != nil {
			t.Fatal("started an unpinned authority after losing the pin")
		}
		node.TriggerSync()
		if _, err := node.SubmitLocal(nil, nil); err == nil {
			t.Fatal("accepted a submission after startup failure")
		}
		e.Storage.Put(ChainPinKey, pin)
		node.Start(e)
		if got, ok := node.Store().PinnedHead(); !ok || got != f.head {
			t.Fatal("could not restart with restored pin")
		}
	})
	s.RunFor(100)
}

func TestNodeRejectsWrongBootstrapNetwork(t *testing.T) {
	f := newTestFixture(t)
	node := NewNode(NodeConfig{NetworkID: chain.Hash{1}, InitialAUMs: f.aumRaw})
	s := sim.New(42)
	s.AddNode("A", func(env.NodeID) sim.Node { return node })
	s.RunFor(1)
	if !errors.Is(node.StartError(), ErrWrongNetwork) || node.Store() != nil || len(node.env.Storage.Keys("aum/")) != 0 {
		t.Fatal("installed bootstrap for another network")
	}
}

func TestNodeRestrictsPeerRPCAndDiscardsOldRetries(t *testing.T) {
	f := newTestFixture(t)
	s := sim.New(42)
	node := NewNode(NodeConfig{
		NetworkID: f.netID, InitialAUMs: f.aumRaw, Peers: []env.NodeID{"B"},
		SyncIntervalMs: 60_000, RequestTimeoutMs: 100,
	})
	s.AddNode("A", func(env.NodeID) sim.Node { return node })
	s.Schedule(sim.Epoch+1, func() {
		call := func(from env.NodeID, method byte) (int, []byte) {
			var frame []byte
			node.handleRPC(from, []byte{method}, func(b []byte) { frame = b })
			status, body, err := unframeRPCResponse(frame)
			if err != nil {
				t.Fatal(err)
			}
			return status, body
		}
		for _, method := range []byte{rpcMsgSubmitOp, rpcMsgSyncDigest, rpcMsgSyncOps} {
			if status, _ := call("stranger", method); status != HTTPStatusUnauthorized {
				t.Fatalf("unexpected status for method %d: %d", method, status)
			}
		}
		for _, from := range []env.NodeID{"stranger", "B"} {
			status, raw := call(from, rpcMsgHealth)
			h, err := DecodeHealthResponse(raw)
			if err != nil || status != HTTPStatusOK || (len(h.NetworkID) != 0) != (from == "B") {
				t.Fatalf("health for %s: %v, %v", from, h, err)
			}
		}
		node.handleOneway("stranger", []byte{rpcOnewayNotify})
		if node.Endpoint().Pending() != 0 {
			t.Fatal("started a session with an unknown peer")
		}
		node.handleOneway("B", []byte{rpcOnewayNotify})
		if node.Endpoint().Pending() != 1 {
			t.Fatal("expected a pending call to B")
		}
		node.Start(node.env)
	})
	s.RunFor(500)
	if node.Endpoint().Stats().Calls != 0 {
		t.Fatal("old session retried after restart")
	}
}
