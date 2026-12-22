package sync

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/oplog"
)

func syncRound(f *testFixture, local Store, nc *NegativeCache, tr Transport, peer env.NodeID) Result {
	var res Result
	NewPeerSession(f.netID, peer, local, tr).WithNegativeCache(nc).Start(func(r Result) { res = r })
	return res
}

// corruptingTransport makes peer "B" advertise honest hashes but answer with a
// damaged copy of one op.
type corruptingTransport struct {
	*directTransport
	target  oplog.Hash
	corrupt func(*oplog.Op) []byte
}

func (c *corruptingTransport) SyncOps(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
	c.directTransport.SyncOps(peer, req, func(resp *SyncOpsResponse, err error) {
		if peer == "B" && resp != nil {
			for i, raw := range resp.Ops {
				op, dErr := oplog.Decode(raw)
				if dErr != nil {
					continue
				}
				if h, _ := op.Hash(); h == c.target {
					resp.Ops[i] = c.corrupt(op)
				}
			}
		}
		cb(resp, err)
	})
}

func TestMaliciousPeerCannotPoisonNegativeCacheForOthers(t *testing.T) {
	cases := map[string]func(*oplog.Op) []byte{
		"bad-signature": func(op *oplog.Op) []byte {
			op.Signatures[0].Sig[0] ^= 1
			raw, _ := op.Encode()
			return raw
		},
		"undecodable": func(*oplog.Op) []byte { return []byte{0xff} },
	}
	for name, corrupt := range cases {
		t.Run(name, func(t *testing.T) {
			f := newTestFixture(t)
			clk := &fakeClock{now: 40_000}
			op1, h1 := f.makeOp(t, f.admin, 1, 1, nil, 1000, "u1", "a")
			op2, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 1001, "u2", "b")
			op3, _ := f.makeOp(t, f.admin, 1, 3, h2[:], 1002, "u3", "c")
			mk := func(ops ...[]byte) (*MemStore, *Authority) {
				st := f.loadStore(t)
				for _, o := range ops {
					if _, _, err := st.PutOp(o); err != nil {
						t.Fatal(err)
					}
				}
				return st, NewAuthority(AuthorityConfig{NetworkID: f.netID, Store: st, Clock: clk})
			}
			// The seq gap on A keeps the fast path from fetching op2.
			stA, _ := mk(op1, op3)
			_, b := mk(op1, op2, op3)
			_, c := mk(op1, op2, op3)
			nc := NewNegativeCache(0)
			tr := &corruptingTransport{
				directTransport: &directTransport{peers: map[env.NodeID]*Authority{"B": b, "C": c}},
				target:          h2,
				corrupt:         corrupt,
			}
			syncRound(f, stA, nc, tr, "B")
			syncRound(f, stA, nc, tr, "C")
			if !stA.HasOp(h2) {
				t.Fatal("op2 from honest peer C blocked by peer B's junk")
			}
		})
	}
}

func TestSubmitOpRejectedAUMDoesNotPoisonNegativeCache(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 40_000}
	op1, h1 := f.makeOp(t, f.admin, 1, 1, nil, 1000, "u1", "a")
	op2, h2 := f.makeOp(t, f.admin, 1, 2, h1[:], 1001, "u2", "b")
	op3, _ := f.makeOp(t, f.admin, 1, 3, h2[:], 1002, "u3", "c")

	stA, stC := f.loadStore(t), f.loadStore(t)
	nc := NewNegativeCache(0)
	a := NewAuthority(AuthorityConfig{NetworkID: f.netID, Store: stA, Clock: clk, NegCache: nc})
	c := NewAuthority(AuthorityConfig{NetworkID: f.netID, Store: stC, Clock: clk})
	submit := func(x *Authority, op []byte, aums [][]byte, want uint8) {
		t.Helper()
		r, err := x.SubmitOp(Caller{Role: CallerAdmin, ID: "adm"},
			&SubmitOpRequest{Version: ProtocolVersion, NetworkID: f.netID[:], Op: op, AUMs: aums})
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != want {
			t.Fatalf("status=%d reason=%q, want %d", r.Status, r.Reason, want)
		}
	}
	// An AUM signed without enough chain weight is rejected.
	bad := &chain.AUM{Version: 1, Kind: chain.KindNoOp, Prev: bytes.Clone(f.head[:]), Created: 5}
	if err := bad.Sign(f.admin); err != nil {
		t.Fatal(err)
	}
	badRaw, err := bad.Encode()
	if err != nil {
		t.Fatal(err)
	}
	submit(a, op1, nil, SubmitAccepted)
	submit(a, op2, [][]byte{badRaw}, SubmitRejected)
	submit(c, op1, nil, SubmitAccepted)
	submit(c, op2, nil, SubmitAccepted)
	submit(a, op3, nil, SubmitAccepted)

	tr := &directTransport{peers: map[env.NodeID]*Authority{"C": c}}
	syncRound(f, stA, nc, tr, "C")
	if !stA.HasOp(h2) {
		t.Fatal("op2 never arrives after its submission with a bad AUM was rejected")
	}
}

// A peer that keeps returning new cursors must not grow a round without bound.
func TestPeerSessionBoundsPeerPagination(t *testing.T) {
	f := newTestFixture(t)
	st := f.loadStore(t)
	treeDig, _ := st.ChainTreeDigest()
	other := treeDig
	other[0] ^= 0xff
	fake := bytes.Repeat([]byte{0xab}, crypto.HashSize)

	for name, limit := range map[string]func(*PeerSession){
		"pages":   func(ps *PeerSession) { ps.maxPages = 5 },
		"entries": func(ps *PeerSession) { ps.maxEntries = 5 },
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			tr := &fakeSyncTransport{
				digestFn: func(_ env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
					if calls++; calls > 20 {
						cb(nil, fmt.Errorf("unbounded"))
						return
					}
					resp := &SyncDigestResponse{
						Version:         ProtocolVersion,
						NetworkID:       bytes.Clone(f.netID[:]),
						ChainHead:       bytes.Clone(f.head[:]),
						ChainTreeDigest: bytes.Clone(other[:]),
						OpsDigest:       bytes.Clone(other[:]),
						NextCursor:      append(bytes.Clone(req.Cursor), 1),
					}
					if req.Mode == DigestSummary {
						resp.Authors = []AuthorFrontier{{Key: fake, Incarnation: 1, FrontierHash: fake}}
					}
					cb(resp, nil)
				},
			}
			ps := NewPeerSession(f.netID, "peer", st, tr)
			limit(ps)
			var res Result
			ps.Start(func(r Result) { res = r })
			if !errors.Is(res.Err, &Error{Code: CodePayloadTooLarge}) {
				t.Fatalf("err=%v after %d calls, want payload_too_large", res.Err, calls)
			}
		})
	}
}
