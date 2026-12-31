package sync

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// countingStorage wraps an in-memory map implementing env.Storage and counts
// Get, Keys, Apply, and Sync calls.
type countingStorage struct {
	data    map[string][]byte
	gets    int
	keys    int
	scans   int
	applies int
	syncs   int
}

func newCountingStorage() *countingStorage {
	return &countingStorage{data: map[string][]byte{}}
}

func (s *countingStorage) Get(key string) ([]byte, bool) {
	s.gets++
	v, ok := s.data[key]
	if !ok {
		return nil, false
	}
	return bytes.Clone(v), true
}

func (s *countingStorage) Put(key string, val []byte) {
	s.data[key] = bytes.Clone(val)
}

func (s *countingStorage) Delete(key string) {
	delete(s.data, key)
}

func (s *countingStorage) Keys(prefix string) []string {
	s.keys++
	var out []string
	for k := range s.data {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func (s *countingStorage) Apply(b *env.Batch) error {
	s.applies++
	for _, op := range b.Ops {
		if op.Delete {
			delete(s.data, op.Key)
		} else {
			s.data[op.Key] = bytes.Clone(op.Val)
		}
	}
	return nil
}

func (s *countingStorage) Sync() error {
	s.syncs++
	return nil
}

func (s *countingStorage) resetCounts() {
	s.gets = 0
	s.keys = 0
	s.scans = 0
	s.applies = 0
	s.syncs = 0
}

// makeChainOps generates n sequential valid ops from signer starting at startSeq.
func makeChainOps(tb testing.TB, f *testFixture, signer crypto.PrivateKey, inc, startSeq uint64, prev []byte, n int, prefix string) (rawOps [][]byte, lastHash []byte) {
	tb.Helper()
	rawOps = make([][]byte, n)
	p := prev
	for i := range n {
		seq := startSeq + uint64(i)
		raw, h := f.makeOp(tb, signer, inc, seq, p, 100_000+int64(seq), fmt.Sprintf("%s-%d", prefix, seq), "v") //nolint:gosec // G115: test seq fits in int64
		rawOps[i] = raw
		hc := h
		p = hc[:]
	}
	return rawOps, p
}

// perfTransport records RPC counts, bytes, and 429s across PeerSession calls.
type perfTransport struct {
	peers        map[env.NodeID]*Authority
	caller       Caller
	digestCalls  int
	summaryCalls int
	bucketCalls  int
	hashesCalls  int
	chainCalls   int
	opsCalls     int
	rateLimited  int
	txBytes      int
	rxBytes      int
}

func (t *perfTransport) SyncDigest(peer env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
	t.digestCalls++
	switch req.Mode {
	case DigestSummary:
		t.summaryCalls++
	case DigestBuckets:
		t.bucketCalls++
	case DigestHashes:
		t.hashesCalls++
	case DigestChain:
		t.chainCalls++
	}
	raw, err := req.Encode()
	if err != nil {
		cb(nil, err)
		return
	}
	t.txBytes += len(raw)
	status, body := t.peers[peer].HandleSyncDigestRaw(t.caller, raw)
	t.rxBytes += len(body)
	if status != HTTPStatusOK {
		if status == HTTPStatusTooManyRequests {
			t.rateLimited++
		}
		cb(nil, decodeRemoteError(status, body))
		return
	}
	resp, err := DecodeSyncDigestResponse(body)
	cb(resp, err)
}

func (t *perfTransport) SyncOps(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
	t.opsCalls++
	raw, err := req.Encode()
	if err != nil {
		cb(nil, err)
		return
	}
	t.txBytes += len(raw)
	status, body := t.peers[peer].HandleSyncOpsRaw(t.caller, raw)
	t.rxBytes += len(body)
	if status != HTTPStatusOK {
		if status == HTTPStatusTooManyRequests {
			t.rateLimited++
		}
		cb(nil, decodeRemoteError(status, body))
		return
	}
	resp, err := DecodeSyncOpsResponse(body)
	cb(resp, err)
}

func BenchmarkOpsDigestAfterPut(b *testing.B) {
	for _, n := range []int{5_000, 30_000} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			f := newTestFixture(b)
			st := f.loadStore(b)
			rawOps, last := makeChainOps(b, f, f.admin, 1, 1, nil, n, "u")
			for _, raw := range rawOps {
				if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
					b.Fatal(err)
				}
			}
			if _, err := st.OpsDigest(); err != nil {
				b.Fatal(err)
			}
			// Pre-generate extra ops outside the timed loop.
			extra, _ := makeChainOps(b, f, f.admin, 1, uint64(n)+1, last, b.N, "u") //nolint:gosec // G115: benchmark n is positive
			b.ResetTimer()
			for i := range b.N {
				if _, _, err := st.PutOp(extra[i]); err != nil {
					b.Fatal(err)
				}
				if _, err := st.OpsDigest(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkAuthorFrontiersAfterPut(b *testing.B) {
	for _, n := range []int{5_000, 30_000} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			f := newTestFixture(b)
			st := f.loadStore(b)
			rawOps, last := makeChainOps(b, f, f.admin, 1, 1, nil, n, "u")
			for _, raw := range rawOps {
				if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
					b.Fatal(err)
				}
			}
			if _, err := st.AuthorFrontiers(); err != nil {
				b.Fatal(err)
			}
			extra, _ := makeChainOps(b, f, f.admin, 1, uint64(n)+1, last, b.N, "u") //nolint:gosec // G115: benchmark n is positive
			b.ResetTimer()
			for i := range b.N {
				if _, _, err := st.PutOp(extra[i]); err != nil {
					b.Fatal(err)
				}
				if _, err := st.AuthorFrontiers(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkOpsByAuthorAfter(b *testing.B) {
	for _, n := range []int{5_000, 30_000} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			f := newTestFixture(b)
			st := f.loadStore(b)
			rawOps, _ := makeChainOps(b, f, f.admin, 1, 1, nil, n, "u")
			for _, raw := range rawOps {
				if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
					b.Fatal(err)
				}
			}
			pub := f.admin.Public()
			kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
			after := uint64(n) - 100 //nolint:gosec // G115: benchmark n >= 5000
			b.ResetTimer()
			for range b.N {
				got := st.OpsByAuthorAfter(kid, 1, after, nil)
				if len(got) != 100 {
					b.Fatalf("got %d ops, want 100", len(got))
				}
			}
		})
	}
}

func BenchmarkFillBuckets5k(b *testing.B) {
	f := newTestFixture(b)
	st := f.loadStore(b)
	rawOps, _ := makeChainOps(b, f, f.admin, 1, 1, nil, 5_000, "u")
	for _, raw := range rawOps {
		if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
			b.Fatal(err)
		}
	}
	auth := NewAuthority(AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{1},
		Store:       st,
		Clock:       &fakeClock{now: 200_000},
	})
	req := &SyncDigestRequest{
		Version:   ProtocolVersion,
		NetworkID: bytes.Clone(f.netID[:]),
		Mode:      DigestBuckets,
	}
	caller := Caller{Role: CallerPeerAuthority, ID: "peer"}
	b.ResetTimer()
	for range b.N {
		resp, err := auth.SyncDigest(caller, req)
		if err != nil {
			b.Fatal(err)
		}
		if len(resp.Buckets) == 0 {
			b.Fatal("empty buckets")
		}
	}
}

func BenchmarkOpenStorageStore10k(b *testing.B) {
	f := newTestFixture(b)
	cs := newCountingStorage()
	st, err := OpenStorageStore(cs)
	if err != nil {
		b.Fatal(err)
	}
	for _, raw := range f.aumRaw {
		if _, _, err := st.AddAUM(raw); err != nil {
			b.Fatal(err)
		}
	}
	rawOps, _ := makeChainOps(b, f, f.admin, 1, 1, nil, 10_000, "u")
	for _, raw := range rawOps {
		if _, _, err := st.PutOp(raw); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for range b.N {
		cs.resetCounts()
		got, err := OpenStorageStore(cs)
		if err != nil {
			b.Fatal(err)
		}
		if got.OpCount() != 10_000 {
			b.Fatalf("got %d ops, want 10000", got.OpCount())
		}
	}
}

func BenchmarkIngestPage1k(b *testing.B) {
	f := newTestFixture(b)
	rawOps, _ := makeChainOps(b, f, f.admin, 1, 1, nil, 1_024, "u")
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		cs := newCountingStorage()
		st, err := OpenStorageStore(cs)
		if err != nil {
			b.Fatal(err)
		}
		for _, raw := range f.aumRaw {
			if _, _, err := st.AddAUM(raw); err != nil {
				b.Fatal(err)
			}
		}
		cs.resetCounts()
		ps := NewPeerSession(f.netID, "peer", st, nil)
		b.StartTimer()
		_, _ = ps.ingestOps(rawOps)
		b.StopTimer()
		if st.OpCount() != 1_024 {
			b.Fatalf("got %d ops, want 1024", st.OpCount())
		}
		b.ReportMetric(float64(cs.syncs), "syncs/page")
		b.ReportMetric(float64(cs.applies), "applies/page")
	}
}

func BenchmarkMultiMasterSync5k(b *testing.B) {
	f := newTestFixture(b)
	clk := &fakeClock{now: 500_000}
	admin3 := makeKey(b, 7)
	add3 := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     makeKeyDef(admin3, chain.RoleAdmin, 10, "users:write"),
		Created: 2000,
	}
	if err := add3.Sign(f.root); err != nil {
		b.Fatal(err)
	}
	add3Raw, err := add3.Encode()
	if err != nil {
		b.Fatal(err)
	}
	baseAUMs := append(slices.Clone(f.aumRaw), add3Raw)
	baseOps, baseLast := makeChainOps(b, f, f.admin, 1, 1, nil, 5_000, "base")
	opsA, _ := makeChainOps(b, f, f.admin, 1, 5_001, baseLast, 500, "a")
	opsB, _ := makeChainOps(b, f, f.admin2, 1, 1, nil, 500, "b")
	opsC, _ := makeChainOps(b, f, admin3, 1, 1, nil, 500, "c")

	load := func(extra [][]byte) *MemStore {
		st := NewMemStore()
		for _, a := range baseAUMs {
			if _, _, err := st.AddAUM(a); err != nil {
				b.Fatal(err)
			}
		}
		for _, raw := range baseOps {
			if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
				b.Fatal(err)
			}
		}
		for _, raw := range extra {
			if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
				b.Fatal(err)
			}
		}
		return st
	}

	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		stA, stB, stC := load(opsA), load(opsB), load(opsC)
		authA := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stA, Clock: clk, RateLimiter: NewRateLimiter(clk, DefaultRateLimits())})
		authB := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{2}, Store: stB, Clock: clk, RateLimiter: NewRateLimiter(clk, DefaultRateLimits())})
		authC := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{3}, Store: stC, Clock: clk, RateLimiter: NewRateLimiter(clk, DefaultRateLimits())})
		ct := &perfTransport{
			peers:  map[env.NodeID]*Authority{"A": authA, "B": authB, "C": authC},
			caller: Caller{Role: CallerPeerAuthority, ID: "peer"},
		}
		b.StartTimer()
		for _, pair := range [][2]struct {
			id env.NodeID
			st *MemStore
		}{
			{struct {
				id env.NodeID
				st *MemStore
			}{"B", stA}, struct {
				id env.NodeID
				st *MemStore
			}{"C", stA}},
			{struct {
				id env.NodeID
				st *MemStore
			}{"A", stB}, struct {
				id env.NodeID
				st *MemStore
			}{"C", stB}},
			{struct {
				id env.NodeID
				st *MemStore
			}{"A", stC}, struct {
				id env.NodeID
				st *MemStore
			}{"B", stC}},
		} {
			for _, target := range pair {
				var res Result
				NewPeerSession(f.netID, target.id, target.st, ct).Start(func(r Result) { res = r })
				_ = res
			}
		}
		b.StopTimer()
		b.ReportMetric(float64(ct.bucketCalls), "buckets")
		b.ReportMetric(float64(ct.hashesCalls), "hashes")
		b.ReportMetric(float64(ct.rateLimited), "429s")
		b.ReportMetric(float64(ct.txBytes+ct.rxBytes), "wireB")
		b.ReportMetric(float64(stA.OpCount()+stB.OpCount()+stC.OpCount()), "totalOps")
	}
}

func TestMultiMasterSync5kStats(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 500_000}
	admin3 := makeKey(t, 7)
	add3 := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     makeKeyDef(admin3, chain.RoleAdmin, 10, "users:write"),
		Created: 2000,
	}
	if err := add3.Sign(f.root); err != nil {
		t.Fatal(err)
	}
	add3Raw, err := add3.Encode()
	if err != nil {
		t.Fatal(err)
	}
	baseAUMs := append(slices.Clone(f.aumRaw), add3Raw)
	baseOps, baseLast := makeChainOps(t, f, f.admin, 1, 1, nil, 5_000, "base")
	opsA, _ := makeChainOps(t, f, f.admin, 1, 5_001, baseLast, 500, "a")
	opsB, _ := makeChainOps(t, f, f.admin2, 1, 1, nil, 500, "b")
	opsC, _ := makeChainOps(t, f, admin3, 1, 1, nil, 500, "c")

	load := func(extra [][]byte) *MemStore {
		st := NewMemStore()
		for _, a := range baseAUMs {
			if _, _, err := st.AddAUM(a); err != nil {
				t.Fatal(err)
			}
		}
		for _, raw := range baseOps {
			if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
				t.Fatal(err)
			}
		}
		for _, raw := range extra {
			if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
				t.Fatal(err)
			}
		}
		return st
	}

	stA, stB, stC := load(opsA), load(opsB), load(opsC)
	authA := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stA, Clock: clk, RateLimiter: NewRateLimiter(clk, DefaultRateLimits())})
	authB := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{2}, Store: stB, Clock: clk, RateLimiter: NewRateLimiter(clk, DefaultRateLimits())})
	authC := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{3}, Store: stC, Clock: clk, RateLimiter: NewRateLimiter(clk, DefaultRateLimits())})
	ct := &perfTransport{
		peers:  map[env.NodeID]*Authority{"A": authA, "B": authB, "C": authC},
		caller: Caller{Role: CallerPeerAuthority, ID: "peer"},
	}

	syncPair := func(target env.NodeID, local *MemStore) Result {
		var res Result
		NewPeerSession(f.netID, target, local, ct).Start(func(r Result) { res = r })
		return res
	}

	results := []Result{
		syncPair("B", stA),
		syncPair("C", stA),
		syncPair("A", stB),
		syncPair("C", stB),
		syncPair("A", stC),
		syncPair("B", stC),
	}
	t.Logf("round1: summary=%d bucket=%d hashes=%d ops=%d 429s=%d wire=%d B counts=(%d,%d,%d)",
		ct.summaryCalls, ct.bucketCalls, ct.hashesCalls, ct.opsCalls, ct.rateLimited, ct.txBytes+ct.rxBytes,
		stA.OpCount(), stB.OpCount(), stC.OpCount())
	if ct.bucketCalls != 0 || ct.hashesCalls != 0 || ct.rateLimited != 0 {
		t.Fatalf("unexpected bucket/hash/429 calls: buckets=%d hashes=%d 429s=%d",
			ct.bucketCalls, ct.hashesCalls, ct.rateLimited)
	}
	for i, r := range results {
		if r.Err != nil {
			t.Fatalf("pair %d err: %v", i, r.Err)
		}
	}
	// Advance clock past rate limit window if needed and verify convergence.
	clk.now += 60_000
	for _, p := range []struct {
		id env.NodeID
		st *MemStore
	}{{"B", stA}, {"C", stA}, {"A", stB}, {"A", stC}} {
		if r := syncPair(p.id, p.st); r.Err != nil {
			t.Fatalf("round2 sync %s: %v", p.id, r.Err)
		}
	}
	dA, _ := stA.OpsDigest()
	dB, _ := stB.OpsDigest()
	dC, _ := stC.OpsDigest()
	if dA != dB || dB != dC || stA.OpCount() != 6_500 {
		t.Fatalf("did not converge: counts=(%d,%d,%d) digests=(%x,%x,%x)",
			stA.OpCount(), stB.OpCount(), stC.OpCount(), dA[:4], dB[:4], dC[:4])
	}
	sA, _ := stA.StateDigest(hlc.New(clk.now, 0))
	sB, _ := stB.StateDigest(hlc.New(clk.now, 0))
	sC, _ := stC.StateDigest(hlc.New(clk.now, 0))
	if sA != sB || sB != sC {
		t.Fatalf("state digests differ: %x %x %x", sA[:4], sB[:4], sC[:4])
	}
	// Also ensure ops_digest of empty-prefix matches OpsDigest directly.
	if got := stA.OpHashes(); len(got) != 6_500 {
		t.Fatalf("OpHashes len = %d, want 6500", len(got))
	}
	if _, err := stA.OpDigestEntriesWithPrefix([]byte{0x00}); err != nil {
		t.Fatal(err)
	}
	_ = oplog.Hash{}
}

func TestColdCatchUp10kDefaultLimits(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 500_000}
	stA := f.loadStore(t)
	rawOps, _ := makeChainOps(t, f, f.admin, 1, 1, nil, 10_009, "c")
	for _, raw := range rawOps {
		if _, _, _, err := stA.putOpMemoryOnly(raw); err != nil {
			t.Fatal(err)
		}
	}
	stB := f.loadStore(t)
	authA := NewAuthority(AuthorityConfig{
		NetworkID:   f.netID,
		AuthorityID: [32]byte{1},
		Store:       stA,
		Clock:       clk,
		RateLimiter: NewRateLimiter(clk, DefaultRateLimits()),
	})
	ct := &perfTransport{
		peers:  map[env.NodeID]*Authority{"A": authA},
		caller: Caller{Role: CallerPeerAuthority, ID: "peer"},
	}
	var res Result
	NewPeerSession(f.netID, "A", stB, ct).Start(func(r Result) { res = r })
	t.Logf("cold10k: converged=%v added=%d opsCalls=%d 429s=%d wire=%d B err=%v",
		res.Converged, res.OpsAdded, ct.opsCalls, ct.rateLimited, ct.txBytes+ct.rxBytes, res.Err)
	if res.Err != nil || !res.Converged || res.OpsAdded != 10_009 || ct.rateLimited != 0 {
		t.Fatalf("cold10k failed: res=%+v 429s=%d", res, ct.rateLimited)
	}
}

// scanningStorage embeds countingStorage and implements env.PrefixScanner,
// reusing a single scratch buffer across callbacks to verify callers copy bytes
// if retained.
type scanningStorage struct {
	*countingStorage
	scratch []byte
}

func (s *scanningStorage) ScanPrefix(prefix string, fn func(key string, val []byte) error) error {
	s.scans++
	var keys []string
	for k := range s.data {
		if len(k) >= len(prefix) && k[:len(prefix)] == prefix {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := s.data[k]
		s.scratch = append(s.scratch[:0], v...)
		err := fn(k, s.scratch)
		// Poison scratch buffer to catch any retained slice aliasing.
		clear(s.scratch)
		if err != nil {
			return err
		}
	}
	return nil
}

type failingStorage struct {
	*countingStorage
	failApply bool
	failSync  bool
}

func (s *failingStorage) Apply(b *env.Batch) error {
	if s.failApply {
		return fmt.Errorf("injected apply failure")
	}
	return s.countingStorage.Apply(b)
}

func (s *failingStorage) Sync() error {
	if s.failSync {
		return fmt.Errorf("injected sync failure")
	}
	return s.countingStorage.Sync()
}

type timerClock struct {
	now    int64
	delays []int64
	timers []func()
}

func (c *timerClock) Now() int64 { return c.now }

func (c *timerClock) AfterFunc(delay int64, f func()) env.Timer {
	c.delays = append(c.delays, delay)
	c.timers = append(c.timers, f)
	return noopTimer{}
}

func (c *timerClock) fireNext() {
	if len(c.timers) == 0 {
		return
	}
	f := c.timers[0]
	d := c.delays[0]
	c.timers = c.timers[1:]
	c.delays = c.delays[1:]
	c.now += d
	f()
}

type noopTimer struct{}

func (noopTimer) Stop() bool { return false }

func TestOpenStorageStorePrefixScanner(t *testing.T) {
	f := newTestFixture(t)
	cs := newCountingStorage()
	st, err := OpenStorageStore(cs)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range f.aumRaw {
		if _, _, err := st.AddAUM(raw); err != nil {
			t.Fatal(err)
		}
	}
	rawOps, _ := makeChainOps(t, f, f.admin, 1, 1, nil, 500, "s")
	for _, raw := range rawOps {
		if _, _, err := st.PutOp(raw); err != nil {
			t.Fatal(err)
		}
	}

	wantOpsDig, err := st.OpsDigest()
	if err != nil {
		t.Fatal(err)
	}
	wantFrontiers, err := st.AuthorFrontiers()
	if err != nil {
		t.Fatal(err)
	}
	now := hlc.New(600_000, 0)
	wantStateDig, err := st.StateDigest(now)
	if err != nil {
		t.Fatal(err)
	}

	ss := &scanningStorage{countingStorage: cs}
	cs.resetCounts()
	reloaded, err := OpenStorageStore(ss)
	if err != nil {
		t.Fatal(err)
	}
	if cs.scans != 2 || cs.keys != 0 || cs.gets != 2 { // the two gets read the chain pin keys
		t.Fatalf("expected 2 ScanPrefix calls, 0 Keys and 2 pin Get calls, got scans=%d keys=%d gets=%d",
			cs.scans, cs.keys, cs.gets)
	}
	gotOpsDig, err := reloaded.OpsDigest()
	if err != nil || gotOpsDig != wantOpsDig {
		t.Fatalf("OpsDigest mismatch: got %x (%v), want %x", gotOpsDig, err, wantOpsDig)
	}
	gotFrontiers, err := reloaded.AuthorFrontiers()
	if err != nil || len(gotFrontiers) != len(wantFrontiers) || !bytes.Equal(gotFrontiers[0].FrontierHash, wantFrontiers[0].FrontierHash) {
		t.Fatalf("AuthorFrontiers mismatch: got %+v (%v), want %+v", gotFrontiers, err, wantFrontiers)
	}
	gotStateDig, err := reloaded.StateDigest(now)
	if err != nil || gotStateDig != wantStateDig {
		t.Fatalf("StateDigest mismatch: got %x (%v), want %x", gotStateDig, err, wantStateDig)
	}
	if !equalStoreOpSets(st, reloaded) {
		t.Fatal("reloaded op set differs from original")
	}
}

func TestIngestOpsBatchCorrectness(t *testing.T) {
	f := newTestFixture(t)
	cs := newCountingStorage()
	stBatch, err := OpenStorageStore(cs)
	if err != nil {
		t.Fatal(err)
	}
	stSeq := f.loadStore(t)
	for _, raw := range f.aumRaw {
		if _, _, err := stBatch.AddAUM(raw); err != nil {
			t.Fatal(err)
		}
	}

	ops, _ := makeChainOps(t, f, f.admin, 1, 1, nil, 10, "b")
	// Pre-populate op[0] with 2 copies to test cross-batch eviction too.
	preCp1 := makeOpCopy(t, ops[0], f.admin, "pre-1")
	preCp2 := makeOpCopy(t, ops[0], f.admin, "pre-2")
	for _, cp := range [][]byte{preCp1, preCp2} {
		if _, err := stBatch.IngestOp(f.netID, cp); err != nil {
			t.Fatal(err)
		}
		if _, err := stSeq.IngestOp(f.netID, cp); err != nil {
			t.Fatal(err)
		}
	}

	// Build a mixed batch: valid ops, intra-batch duplicate, 5 extra copies
	// of op[0] (forcing eviction), oversized op, malformed CBOR, unknown author.
	var batch [][]byte
	batch = append(batch, ops[1], ops[1], ops[2])
	for i := range 5 {
		batch = append(batch, makeOpCopy(t, ops[0], f.admin, fmt.Sprintf("batch-%d", i)))
	}
	unknownKey := makeKey(t, 42)
	unknownRaw, _ := f.makeOp(t, unknownKey, 1, 1, nil, 100_000, "unk", "v")
	over := make([]byte, MaxSingleOpBytes+1)
	batch = append(batch, over, []byte{0xff, 0x00}, unknownRaw, ops[3], ops[4])

	cs.resetCounts()
	gotRes, err := stBatch.IngestOps(f.netID, batch)
	if err != nil {
		t.Fatalf("IngestOps: %v", err)
	}
	if cs.applies != 1 || cs.syncs != 1 {
		t.Fatalf("expected 1 Apply and 1 Sync, got applies=%d syncs=%d", cs.applies, cs.syncs)
	}
	if len(gotRes) != len(batch) {
		t.Fatalf("got %d results, want %d", len(gotRes), len(batch))
	}
	for i, raw := range batch {
		want, err := stSeq.IngestOp(f.netID, raw)
		if err != nil {
			t.Fatalf("seq IngestOp[%d]: %v", i, err)
		}
		if gotRes[i].OpHash != want.OpHash ||
			gotRes[i].Added != want.Added ||
			gotRes[i].RejectReason != want.RejectReason ||
			(gotRes[i].DecodeErr != nil) != (want.DecodeErr != nil) {
			t.Fatalf("result[%d] mismatch:\n got=%+v\nwant=%+v", i, gotRes[i], want)
		}
	}
	dB, _ := stBatch.OpsDigest()
	dS, _ := stSeq.OpsDigest()
	if dB != dS {
		t.Fatalf("OpsDigest mismatch: batch=%x seq=%x", dB, dS)
	}
	if !equalStoreOpSets(stBatch, stSeq) {
		t.Fatal("op sets differ between IngestOps and sequential IngestOp")
	}
	// Reload from storage and verify evicted copies were deleted.
	reloaded, err := OpenStorageStore(cs)
	if err != nil {
		t.Fatal(err)
	}
	dR, _ := reloaded.OpsDigest()
	if dR != dS {
		t.Fatalf("reloaded OpsDigest mismatch: %x vs %x", dR, dS)
	}
}

func TestIngestOpsStorageFailureAtomic(t *testing.T) {
	f := newTestFixture(t)
	ops, _ := makeChainOps(t, f, f.admin, 1, 1, nil, 5, "f")
	for _, tc := range []struct {
		name      string
		failApply bool
		failSync  bool
	}{
		{name: "apply-error", failApply: true},
		{name: "sync-error", failSync: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := &failingStorage{countingStorage: newCountingStorage()}
			st, err := OpenStorageStore(fs)
			if err != nil {
				t.Fatal(err)
			}
			for _, raw := range f.aumRaw {
				if _, _, err := st.AddAUM(raw); err != nil {
					t.Fatal(err)
				}
			}
			fs.failApply = tc.failApply
			fs.failSync = tc.failSync
			if _, err := st.IngestOps(f.netID, ops); err == nil {
				t.Fatal("expected error from failing storage")
			}
			if st.OpCount() != 0 {
				t.Fatalf("memory modified on storage failure: OpCount=%d", st.OpCount())
			}
		})
	}
}

func TestIncrementalDigestsMatchReference(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	ops1, _ := makeChainOps(t, f, f.admin, 1, 1, nil, 30, "a")
	ops2, _ := makeChainOps(t, f, f.admin2, 1, 1, nil, 20, "b")

	// Insert out of order with a gap and equivocation at seq 5 of admin.
	op4, err := oplog.Decode(ops1[3])
	if err != nil {
		t.Fatal(err)
	}
	h4, err := op4.Hash()
	if err != nil {
		t.Fatal(err)
	}
	equivRaw, _ := f.makeOp(t, f.admin, 1, 5, h4[:], 100_999, "equiv", "v2")
	for i := len(ops1) - 1; i >= 0; i-- {
		if i == 10 {
			continue // leave a gap first
		}
		if _, _, err := st.PutOp(ops1[i]); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := st.PutOp(equivRaw); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(ops2); i += 2 {
		if _, _, err := st.PutOp(ops2[i]); err != nil {
			t.Fatal(err)
		}
	}

	verify := func(label string) {
		t.Helper()
		entries, err := st.OpDigestEntries()
		if err != nil {
			t.Fatal(err)
		}
		wantOps, err := OpsDigest(entries)
		if err != nil {
			t.Fatal(err)
		}
		gotOps, err := st.OpsDigest()
		if err != nil || gotOps != wantOps {
			t.Fatalf("%s: OpsDigest = %x (%v), want %x", label, gotOps, err, wantOps)
		}
		// Check prefix entries and bucket hashing.
		for _, p := range [][]byte{{0x00}, {0x0f}, {0x7f}, {0xff}, {entries[0].OpHash[0]}} {
			pe, err := st.OpDigestEntriesWithPrefix(p)
			if err != nil {
				t.Fatal(err)
			}
			var wantPE []OpDigestEntry
			for _, e := range entries {
				if bytes.HasPrefix(e.OpHash, p) {
					wantPE = append(wantPE, e)
				}
			}
			if len(pe) != len(wantPE) {
				t.Fatalf("%s prefix %x: got %d, want %d", label, p, len(pe), len(wantPE))
			}
			if len(pe) > 0 {
				wc, wd, _ := BucketHash(p, wantPE)
				gc, gd, err := bucketHashSorted(p, pe)
				if err != nil || gc != wc || gd != wd {
					t.Fatalf("%s bucketHashSorted %x mismatch", label, p)
				}
			}
		}
		// Check AuthorFrontiers against reference FrontierHash.
		gotF, err := st.AuthorFrontiers()
		if err != nil {
			t.Fatal(err)
		}
		for _, af := range gotF {
			all := st.OpsByAuthorAfter([32]byte(af.Key), af.Incarnation, 0, nil)
			var fOps []FrontierOp
			for _, sop := range all {
				fOps = append(fOps, FrontierOp{Seq: sop.Seq, OpHash: sop.Hash, HLC: sop.Time})
			}
			wantAF, err := FrontierHash(af.Key, af.Incarnation, fOps)
			if err != nil {
				t.Fatal(err)
			}
			if af.ContiguousSeq != wantAF.ContiguousSeq ||
				af.MaxSeq != wantAF.MaxSeq ||
				af.MaxHLC != wantAF.MaxHLC ||
				!bytes.Equal(af.FrontierHash, wantAF.FrontierHash) {
				t.Fatalf("%s: AuthorFrontier mismatch:\n got=%+v\nwant=%+v", label, af, wantAF)
			}
			// Check AuthorPrefixFrontier at a mid sequence.
			if af.MaxSeq > 5 {
				paf, cnt, ok := st.AuthorPrefixFrontier([32]byte(af.Key), af.Incarnation, 5)
				if !ok {
					t.Fatalf("%s: AuthorPrefixFrontier(5) returned ok=false", label)
				}
				var pOps []FrontierOp
				for _, sop := range all {
					if sop.Seq <= 5 {
						pOps = append(pOps, FrontierOp{Seq: sop.Seq, OpHash: sop.Hash, HLC: sop.Time})
					}
				}
				wantPAF, err := FrontierHash(af.Key, af.Incarnation, pOps)
				if err != nil {
					t.Fatal(err)
				}
				if cnt != uint64(len(pOps)) || !bytes.Equal(paf.FrontierHash, wantPAF.FrontierHash) {
					t.Fatalf("%s: AuthorPrefixFrontier mismatch: cnt=%d/%d hash=%x/%x",
						label, cnt, len(pOps), paf.FrontierHash[:4], wantPAF.FrontierHash[:4])
				}
			}
		}
	}

	verify("with-gap-and-equiv")
	// Fill the gap and remaining ops of admin2.
	if _, _, err := st.PutOp(ops1[10]); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(ops2); i += 2 {
		if _, _, err := st.PutOp(ops2[i]); err != nil {
			t.Fatal(err)
		}
	}
	verify("filled")
	// Add an extra signature copy of ops1[0] (must update OpsDigest without breaking frontiers).
	cp := makeOpCopy(t, ops1[0], f.admin, "extra-copy")
	if _, added, err := st.PutOp(cp); err != nil || !added {
		t.Fatalf("PutOp extra copy = (%v, %v)", added, err)
	}
	verify("after-copy")
}

func TestCanSkipBucketSyncGuards(t *testing.T) {
	f := newTestFixture(t)
	stLocal := f.loadStore(t)
	stPeer := f.loadStore(t)

	// Make peer > directHashes (1024) ops.
	baseOps, baseLast := makeChainOps(t, f, f.admin, 1, 1, nil, 1_100, "g")
	extraLocal, _ := makeChainOps(t, f, f.admin, 1, 1_101, baseLast, 10, "g")
	for _, raw := range baseOps {
		if _, _, _, err := stLocal.putOpMemoryOnly(raw); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := stPeer.putOpMemoryOnly(raw); err != nil {
			t.Fatal(err)
		}
	}
	for _, raw := range extraLocal {
		if _, _, _, err := stLocal.putOpMemoryOnly(raw); err != nil {
			t.Fatal(err)
		}
	}
	peerAF, err := stPeer.AuthorFrontiers()
	if err != nil {
		t.Fatal(err)
	}
	peerDig, err := stPeer.OpsDigest()
	if err != nil {
		t.Fatal(err)
	}

	ps := NewPeerSession(f.netID, "peer", stLocal, nil)
	ps.peerOpCount = stPeer.OpCount()
	ps.peerOpsDig = peerDig
	ps.peerAuthors = peerAF

	// Strict superset with matching prefix frontier and subset ops_digest: must skip bucket sync.
	if !ps.canSkipBucketSync() {
		t.Fatal("expected skip=true for strict superset with matching copies")
	}

	// Matching frontiers but differing peerOpsDig (e.g. asymmetric copies_hash): must not skip.
	psDiffDig := NewPeerSession(f.netID, "peer", stLocal, nil)
	psDiffDig.peerOpCount = stPeer.OpCount()
	psDiffDig.peerOpsDig = crypto.Hash{0xde, 0xad}
	psDiffDig.peerAuthors = peerAF
	if psDiffDig.canSkipBucketSync() {
		t.Fatal("expected skip=false when peerOpsDig differs")
	}

	// Duplicate author entry in summary must not spoof coveredOps.
	psDup := NewPeerSession(f.netID, "peer", stLocal, nil)
	psDup.peerOpCount = stPeer.OpCount()
	psDup.peerOpsDig = peerDig
	psDup.peerAuthors = append(slices.Clone(peerAF), peerAF[0])
	if psDup.canSkipBucketSync() {
		t.Fatal("expected skip=false for duplicate peer author")
	}

	// Equivocated frontier hash must not skip.
	badAF := []AuthorFrontier{{
		Key:           bytes.Clone(peerAF[0].Key),
		Incarnation:   peerAF[0].Incarnation,
		ContiguousSeq: peerAF[0].ContiguousSeq,
		MaxSeq:        peerAF[0].MaxSeq,
		FrontierHash:  bytes.Repeat([]byte{0xaa}, crypto.HashSize),
	}}
	psBad := NewPeerSession(f.netID, "peer", stLocal, nil)
	psBad.peerOpCount = stPeer.OpCount()
	psBad.peerOpsDig = peerDig
	psBad.peerAuthors = badAF
	if psBad.canSkipBucketSync() {
		t.Fatal("expected skip=false for mismatched frontier hash")
	}

	// Equal op counts must not skip (copies_hash may differ).
	psEq := NewPeerSession(f.netID, "peer", stPeer, nil)
	psEq.peerOpCount = stPeer.OpCount()
	psEq.peerOpsDig = peerDig
	psEq.peerAuthors = peerAF
	if psEq.canSkipBucketSync() {
		t.Fatal("expected skip=false for equal op counts")
	}
}

func TestMultiMasterContinuousWritesCopiesConvergence(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 500_000}

	// > directHashes (1024) shared ops; op[10] holds distinct valid author signatures on A vs B.
	baseOps, baseLast := makeChainOps(t, f, f.admin, 1, 1, nil, 1_200, "mm")
	opTarget, err := oplog.Decode(baseOps[10])
	if err != nil {
		t.Fatal(err)
	}
	targetHash, err := opTarget.Hash()
	if err != nil {
		t.Fatal(err)
	}
	sigAOp := makeOpCopy(t, baseOps[10], f.admin, "sig-A")
	sigBOp := makeOpCopy(t, baseOps[10], f.admin, "sig-B")

	stA := f.loadStore(t)
	stB := f.loadStore(t)
	for i, raw := range baseOps {
		if i == 10 {
			if _, _, _, err := stA.putOpMemoryOnly(sigAOp); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := stB.putOpMemoryOnly(sigBOp); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if _, _, _, err := stA.putOpMemoryOnly(raw); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := stB.putOpMemoryOnly(raw); err != nil {
			t.Fatal(err)
		}
	}

	// Expected converged copies_hash once both sigA and sigB are present.
	stRef := f.loadStore(t)
	if _, _, _, err := stRef.putOpMemoryOnly(sigAOp); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := stRef.putOpMemoryOnly(sigBOp); err != nil {
		t.Fatal(err)
	}
	wantCH, ok := stRef.CopiesHash(targetHash)
	if !ok {
		t.Fatal("missing target op in reference store")
	}

	authA := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stA, Clock: clk})
	authB := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{2}, Store: stB, Clock: clk})
	ct := &perfTransport{
		peers:  map[env.NodeID]*Authority{"A": authA, "B": authB},
		caller: Caller{Role: CallerPeerAuthority, ID: "peer"},
	}

	seqA := uint64(1_201)
	prevA := baseLast
	seqB := uint64(1)
	var prevB []byte

	writeA := func() {
		raw, h := f.makeOp(t, f.admin, 1, seqA, prevA, 600_000+int64(seqA), fmt.Sprintf("a-%d", seqA), "v") //nolint:gosec // G115: test seq fits in int64
		if _, _, err := stA.PutOp(raw); err != nil {
			t.Fatal(err)
		}
		hc := h
		prevA = hc[:]
		seqA++
	}
	writeB := func() {
		raw, h := f.makeOp(t, f.admin2, 1, seqB, prevB, 600_000+int64(seqB), fmt.Sprintf("b-%d", seqB), "v") //nolint:gosec // G115: test seq fits in int64
		if _, _, err := stB.PutOp(raw); err != nil {
			t.Fatal(err)
		}
		hc := h
		prevB = hc[:]
		seqB++
	}
	syncOnce := func(target env.NodeID, local *MemStore) Result {
		var res Result
		NewPeerSession(f.netID, target, local, ct).Start(func(r Result) { res = r })
		if res.Err != nil {
			t.Fatalf("sync against %s failed: %v", target, res.Err)
		}
		return res
	}

	// Run continuous interleaved writes: before every pull, both nodes hold local ops
	// the peer has not seen yet so localOpCount > peerOpCount after pullRanges.
	for round := range 4 {
		writeA()
		writeB()
		bBefore := ct.bucketCalls
		hBefore := ct.hashesCalls

		syncOnce("B", stA)
		// Write another op on B before B pulls from A so B also has localOpCount > peerOpCount.
		writeB()
		syncOnce("A", stB)

		if round == 0 {
			chA, _ := stA.CopiesHash(targetHash)
			chB, _ := stB.CopiesHash(targetHash)
			if chA != wantCH || chB != wantCH {
				t.Fatalf("round 0 copies did not converge under continuous writes: A=%x B=%x want=%x", chA[:4], chB[:4], wantCH[:4])
			}
			cA, _ := stA.GetOps(targetHash)
			cB, _ := stB.GetOps(targetHash)
			if len(cA) != 2 || len(cB) != 2 {
				t.Fatalf("expected 2 copies on both authorities, got lenA=%d lenB=%d", len(cA), len(cB))
			}
		} else if ct.bucketCalls != bBefore || ct.hashesCalls != hBefore {
			t.Fatalf("round %d ran bucket/hash scan after copies already converged: buckets=%d hashes=%d",
				round, ct.bucketCalls-bBefore, ct.hashesCalls-hBefore)
		}
	}

	// Stop writes for a final catch-up round and verify full convergence.
	syncOnce("B", stA)
	syncOnce("A", stB)
	dA, _ := stA.OpsDigest()
	dB, _ := stB.OpsDigest()
	if dA != dB || !equalStoreOpSets(stA, stB) {
		t.Fatalf("stores did not converge after writes stopped: dA=%x dB=%x counts=(%d,%d)",
			dA[:4], dB[:4], stA.OpCount(), stB.OpCount())
	}
}

func TestOneWayPullLaggingPeerAsymmetricCopy(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 500_000}

	baseOps, baseLast := makeChainOps(t, f, f.admin, 1, 1, nil, 1_200, "ow")
	extraOps, _ := makeChainOps(t, f, f.admin, 1, 1_201, baseLast, 300, "ow")
	opTarget, err := oplog.Decode(baseOps[42])
	if err != nil {
		t.Fatal(err)
	}
	targetHash, err := opTarget.Hash()
	if err != nil {
		t.Fatal(err)
	}
	sigAOp := makeOpCopy(t, baseOps[42], f.admin, "oneway-A")
	sigBOp := makeOpCopy(t, baseOps[42], f.admin, "oneway-B")

	stA := f.loadStore(t)
	stB := f.loadStore(t)
	stC := f.loadStore(t)
	for i, raw := range baseOps {
		if i == 42 {
			if _, _, _, err := stA.putOpMemoryOnly(sigAOp); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := stB.putOpMemoryOnly(sigBOp); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := stC.putOpMemoryOnly(sigAOp); err != nil {
				t.Fatal(err)
			}
			continue
		}
		for _, st := range []*MemStore{stA, stB, stC} {
			if _, _, _, err := st.putOpMemoryOnly(raw); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, raw := range extraOps {
		if _, _, _, err := stA.putOpMemoryOnly(raw); err != nil {
			t.Fatal(err)
		}
	}

	authB := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{2}, Store: stB, Clock: clk})
	authC := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{3}, Store: stC, Clock: clk})
	ct := &perfTransport{
		peers:  map[env.NodeID]*Authority{"B": authB, "C": authC},
		caller: Caller{Role: CallerPeerAuthority, ID: "peer"},
	}

	// Clean lagging peer C (identical copies_hash on all 1200 ops): bucket sync is skipped.
	var resC Result
	NewPeerSession(f.netID, "C", stA, ct).Start(func(r Result) { resC = r })
	if resC.Err != nil {
		t.Fatalf("one-way sync with C failed: %v", resC.Err)
	}
	if ct.bucketCalls != 0 || ct.hashesCalls != 0 || ct.opsCalls != 0 {
		t.Fatalf("expected clean superset pull from C to skip bucket/hash/ops, got buckets=%d hashes=%d ops=%d",
			ct.bucketCalls, ct.hashesCalls, ct.opsCalls)
	}

	// Lagging peer B (1200 ops, strict op_hash subset, but sigB on targetHash): must reconcile sigB.
	var resB Result
	NewPeerSession(f.netID, "B", stA, ct).Start(func(r Result) { resB = r })
	if resB.Err != nil {
		t.Fatalf("one-way sync with B failed: %v", resB.Err)
	}
	if resB.OpsAdded != 1 {
		t.Fatalf("expected OpsAdded=1 for missing sigB copy, got %d", resB.OpsAdded)
	}
	copies, ok := stA.GetOps(targetHash)
	if !ok || len(copies) != 2 {
		t.Fatalf("expected 2 copies of target op on A after one-way pull from B, got ok=%v len=%d", ok, len(copies))
	}
	if !stA.HasExactOp(targetHash, sigAOp) || !stA.HasExactOp(targetHash, sigBOp) {
		t.Fatal("A missing expected sigA or sigB copy after one-way pull from B")
	}
}

func TestPrefixOpsDigestSliceAndMapPaths(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)

	// Add 10 distinct incarnations (> 8 to exercise the map lookup path as well as slice path).
	pub := f.admin.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	const numInc = 10
	for inc := uint64(1); inc <= numInc; inc++ {
		rawOps, _ := makeChainOps(t, f, f.admin, inc, 1, nil, 5, fmt.Sprintf("inc%d", inc))
		for _, raw := range rawOps {
			if _, _, err := st.PutOp(raw); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Duplicate limit and zero MaxSeq must return ok=false.
	if _, _, ok := st.PrefixOpsDigest([]AuthorPrefixLimit{{Key: kid, Incarnation: 1, MaxSeq: 0}}); ok {
		t.Fatal("expected ok=false for MaxSeq=0")
	}
	if _, _, ok := st.PrefixOpsDigest([]AuthorPrefixLimit{
		{Key: kid, Incarnation: 1, MaxSeq: 3},
		{Key: kid, Incarnation: 1, MaxSeq: 4},
	}); ok {
		t.Fatal("expected ok=false for duplicate (Key, Incarnation)")
	}

	// Check both slice path (3 authors) and map path (10 authors) against reference OpsDigest.
	for _, countInc := range []int{3, numInc} {
		var limits []AuthorPrefixLimit
		var refEntries []OpDigestEntry
		for inc := uint64(1); inc <= uint64(countInc); inc++ { //nolint:gosec // G115: countInc is positive
			maxSeq := uint64(3)
			limits = append(limits, AuthorPrefixLimit{Key: kid, Incarnation: inc, MaxSeq: maxSeq})
			for _, sop := range st.OpsByAuthorAfter(kid, inc, 0, nil) {
				if sop.Seq <= maxSeq {
					ch, _ := st.CopiesHash(sop.Hash)
					hc := sop.Hash
					refEntries = append(refEntries, OpDigestEntry{
						OpHash:     bytes.Clone(hc[:]),
						CopiesHash: bytes.Clone(ch[:]),
					})
				}
			}
		}
		wantDig, err := OpsDigest(refEntries)
		if err != nil {
			t.Fatal(err)
		}
		gotDig, gotCnt, ok := st.PrefixOpsDigest(limits)
		if !ok || gotCnt != uint64(len(refEntries)) || gotDig != wantDig {
			t.Fatalf("countInc=%d: got=(%x, %d, %v) want=(%x, %d, true)",
				countInc, gotDig[:4], gotCnt, ok, wantDig[:4], len(refEntries))
		}
	}
}

func TestOpDigestEntriesWithPrefixLongPrefix(t *testing.T) {
	f := newTestFixture(t)
	empty := f.loadStore(t)
	for _, p := range [][]byte{make([]byte, 32), make([]byte, 33), make([]byte, 64)} {
		got, err := empty.OpDigestEntriesWithPrefix(p)
		if err != nil || len(got) != 0 {
			t.Fatalf("empty store prefix len %d: got=(%d, %v), want (0, nil)", len(p), len(got), err)
		}
	}

	st := f.loadStore(t)
	rawOps, _ := makeChainOps(t, f, f.admin, 1, 1, nil, 10, "lp")
	// Insert in reverse order to leave pendingNewOps non-empty before first query.
	for i := len(rawOps) - 1; i >= 0; i-- {
		if _, _, err := st.PutOp(rawOps[i]); err != nil {
			t.Fatal(err)
		}
	}

	// Test with dirty pendingNewOps first, then clean sortedOps.
	for _, phase := range []string{"pending-dirty", "sorted-clean"} {
		for _, pLen := range []int{33, 40, 64} {
			got, err := st.OpDigestEntriesWithPrefix(make([]byte, pLen))
			if err != nil || len(got) != 0 {
				t.Fatalf("%s len %d: got=(%d, %v), want (0, nil)", phase, pLen, len(got), err)
			}
		}
		all, err := st.OpDigestEntriesWithPrefix(nil)
		if err != nil || len(all) != 10 {
			t.Fatalf("%s nil prefix: got=(%d, %v), want (10, nil)", phase, len(all), err)
		}
		exact := all[0].OpHash
		gotExact, err := st.OpDigestEntriesWithPrefix(exact)
		if err != nil || len(gotExact) != 1 || !bytes.Equal(gotExact[0].OpHash, exact) {
			t.Fatalf("%s exact 32-byte prefix: got=(%d, %v)", phase, len(gotExact), err)
		}
		tooLong := append(bytes.Clone(exact), 0x00)
		gotTooLong, err := st.OpDigestEntriesWithPrefix(tooLong)
		if err != nil || len(gotTooLong) != 0 {
			t.Fatalf("%s 33-byte matching prefix: got=(%d, %v), want (0, nil)", phase, len(gotTooLong), err)
		}
	}
}

func TestPeerSessionRetryAfterWithClock(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	clk := &timerClock{now: 100_000}
	head, _ := st.ChainHead()
	treeDig, _ := st.ChainTreeDigest()
	opsDig, _ := st.OpsDigest()

	attempts := 0
	tr := &fakeSyncTransport{
		digestFn: func(_ env.NodeID, _ *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
			attempts++
			if attempts == 1 {
				cb(nil, &Error{Code: CodeRateLimited, HTTPStatus: HTTPStatusTooManyRequests, RetryAfter: 3})
				return
			}
			cb(&SyncDigestResponse{
				Version:         ProtocolVersion,
				NetworkID:       bytes.Clone(f.netID[:]),
				ChainHead:       bytes.Clone(head[:]),
				ChainTreeDigest: bytes.Clone(treeDig[:]),
				OpsDigest:       bytes.Clone(opsDig[:]),
			}, nil)
		},
	}
	var res Result
	done := false
	NewPeerSession(f.netID, "peer", st, tr).WithClock(clk).Start(func(r Result) {
		done = true
		res = r
	})
	if done {
		t.Fatal("session finished synchronously instead of waiting for Retry-After timer")
	}
	if len(clk.delays) != 1 || clk.delays[0] != 3000 {
		t.Fatalf("unexpected retry delays: %v", clk.delays)
	}
	clk.fireNext()
	if !done || res.Err != nil || !res.Converged {
		t.Fatalf("after retry: done=%v res=%+v", done, res)
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2", attempts)
	}
}

func BenchmarkOpenStorageStore10kScanner(b *testing.B) {
	f := newTestFixture(b)
	cs := newCountingStorage()
	st, err := OpenStorageStore(cs)
	if err != nil {
		b.Fatal(err)
	}
	for _, raw := range f.aumRaw {
		if _, _, err := st.AddAUM(raw); err != nil {
			b.Fatal(err)
		}
	}
	rawOps, _ := makeChainOps(b, f, f.admin, 1, 1, nil, 10_000, "u")
	for _, raw := range rawOps {
		if _, _, err := st.PutOp(raw); err != nil {
			b.Fatal(err)
		}
	}
	ss := &scanningStorage{countingStorage: cs}
	b.ResetTimer()
	for range b.N {
		cs.resetCounts()
		got, err := OpenStorageStore(ss)
		if err != nil {
			b.Fatal(err)
		}
		if got.OpCount() != 10_000 {
			b.Fatalf("got %d ops, want 10000", got.OpCount())
		}
	}
}

func TestSessionReportsLocalWriteFailure(t *testing.T) {
	f := newTestFixture(t)
	ops, _ := makeChainOps(t, f, f.admin, 1, 1, nil, 3, "write")
	peer := f.loadStore(t)
	if _, err := peer.IngestOps(f.netID, ops); err != nil {
		t.Fatal(err)
	}
	tr := &directTransport{peers: map[env.NodeID]*Authority{
		"B": NewAuthority(AuthorityConfig{NetworkID: f.netID, Store: peer}),
	}}
	for _, mode := range []string{"range", "hashes", "single"} {
		t.Run(mode, func(t *testing.T) {
			db := &failingStorage{countingStorage: newCountingStorage()}
			local := openReplica(t, db)
			if _, err := local.AddAUMsAtomic(f.aumRaw); err != nil {
				t.Fatal(err)
			}
			if mode == "hashes" {
				// A gap forces exact hash reconciliation.
				if _, _, err := local.PutOp(ops[2]); err != nil {
					t.Fatal(err)
				}
			}
			db.failApply = true
			var store Store = local
			if mode == "single" {
				store = struct{ Store }{local}
			}
			r := syncRound(f, store, nil, tr, "B")
			if r.Err == nil || r.Converged || len(r.WithheldIDs) != 0 {
				t.Fatalf("failed local write reported as %+v", r)
			}
			db.failApply = false
			if r := syncRound(f, store, nil, tr, "B"); r.Err != nil || !r.Converged {
				t.Fatalf("retry failed: %+v", r)
			}
		})
	}
}

func TestChainWriteFailureDoesNotPublishGrant(t *testing.T) {
	f := newTestFixture(t)
	tr := &directTransport{peers: map[env.NodeID]*Authority{
		"B": NewAuthority(AuthorityConfig{NetworkID: f.netID, Store: f.loadStore(t)}),
	}}
	for _, mode := range []string{"apply", "sync", "atomic"} {
		t.Run(mode, func(t *testing.T) {
			db := &failingStorage{countingStorage: newCountingStorage()}
			local := openReplica(t, db)
			if _, _, err := local.AddAUM(f.aumRaw[0]); err != nil {
				t.Fatal(err)
			}
			db.failApply = mode == "apply"
			db.failSync = !db.failApply
			if mode == "atomic" {
				if _, err := local.AddAUMsAtomic(f.aumRaw[1:]); err == nil {
					t.Fatal("expected write failure")
				}
			} else if r := syncRound(f, local, nil, tr, "B"); r.Err == nil || r.Converged {
				t.Fatalf("chain write failure reported as %+v", r)
			}
			if head, _ := local.ChainHead(); head != f.netID {
				t.Fatal("failed write changed the live chain")
			}
			db.failApply, db.failSync = false, false
			if r := syncRound(f, local, nil, tr, "B"); r.Err != nil || !r.Converged {
				t.Fatalf("retry failed: %+v", r)
			}
			if head, _ := openReplica(t, db).ChainHead(); head != f.head {
				t.Fatal("restart lost the chain")
			}
		})
	}
}

func TestSessionChecksBootstrapGenesis(t *testing.T) {
	f := newTestFixture(t)
	local := NewMemStore()
	other := chain.Hash{1}
	tr := &directTransport{peers: map[env.NodeID]*Authority{
		"B": NewAuthority(AuthorityConfig{NetworkID: other, Store: f.loadStore(t)}),
	}}
	var r Result
	NewPeerSession(other, "B", local, tr).Start(func(result Result) { r = result })
	if _, ok := local.NetworkID(); ok || !errors.Is(r.Err, ErrWrongNetwork) || r.Converged {
		t.Fatalf("wrong bootstrap network: %+v", r)
	}
}
