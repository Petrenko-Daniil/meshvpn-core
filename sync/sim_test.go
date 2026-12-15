package sync

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/env/rpc"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sim"
)

func simSeeds(full uint64) uint64 {
	if testing.Short() {
		return max(1, full/10)
	}
	return full
}

func runThreeAuthorityScenario(t *testing.T, seed uint64, replay bool) (string, error) {
	f := newTestFixture(t)
	s := sim.New(seed)
	if replay {
		s.KeepTrace(100)
	}

	// Randomize loss, duplication, base delay, and heavy tail reordering from seed.
	r := s.Rand()
	s.Net = sim.NetConfig{
		Loss:      0.05 + r.Float64()*0.20, // 5%..25% loss
		Dup:       0.10 + r.Float64()*0.25, // 10%..35% duplicate delivery
		MinDelay:  2,
		MaxDelay:  40 + r.Int64N(120),
		TailProb:  0.10 + r.Float64()*0.20,
		TailDelay: 100 + r.Int64N(400),
	}

	allIDs := []env.NodeID{"a1", "a2", "a3"}
	nodes := map[env.NodeID]*Node{}
	for i, id := range allIDs {
		var peers []env.NodeID
		for _, p := range allIDs {
			if p != id {
				peers = append(peers, p)
			}
		}
		// Give a1 the full initial chain and a2/a3 only Genesis so chain sync is exercised.
		initAUMs := [][]byte{f.aumRaw[0]}
		if id == "a1" {
			initAUMs = f.aumRaw
		}
		cfg := NodeConfig{
			NetworkID:        f.netID,
			AuthorityID:      [32]byte{byte(i + 1)},
			Peers:            peers,
			InitialAUMs:      initAUMs,
			SyncIntervalMs:   2_000,
			RequestTimeoutMs: 1_500,
			SyncOpsTimeoutMs: 3_000,
		}
		s.AddNode(id, func(nid env.NodeID) sim.Node {
			n := NewNode(cfg)
			nodes[nid] = n
			return n
		})
		// Small bounded clock offset/drift (+/- 3s, +/- 500 ppm).
		offset := r.Int64N(6001) - 3000
		drift := r.Int64N(1001) - 500
		s.SetClock(id, offset, drift)
	}

	// Track expected accepted/stored ops and all submitted signature copies.
	expectedOps := map[oplog.Hash]bool{}
	expectedCopies := map[oplog.Hash][][]byte{}
	var adminSeq, admin2Seq uint64
	var adminPrev, admin2Prev []byte
	var extraKey crypto.PrivateKey
	var extraAUMRaw []byte
	var extraHead chain.Hash

	recordCopy := func(h oplog.Hash, raw []byte) {
		op, err := oplog.Decode(raw)
		if err != nil {
			return
		}
		_, sig, ok := extractAuthorSig(op)
		if !ok {
			return
		}
		for _, prev := range expectedCopies[h] {
			if bytes.Equal(prev, sig[:]) {
				return
			}
		}
		expectedCopies[h] = append(expectedCopies[h], bytes.Clone(sig[:]))
		slices.SortFunc(expectedCopies[h], bytes.Compare)
		if len(expectedCopies[h]) > MaxCopiesPerOp {
			expectedCopies[h] = expectedCopies[h][:MaxCopiesPerOp]
		}
	}

	submitCopyTo := func(targetID env.NodeID, raw []byte, aums [][]byte) {
		if !s.Up(targetID) {
			return
		}
		target := nodes[targetID]
		resp, err := target.SubmitLocal(raw, aums)
		if err != nil {
			return
		}
		if resp.Status == SubmitAccepted || resp.Status == SubmitDuplicate || resp.Status == SubmitStored {
			h := oplog.Hash(resp.OpHash)
			expectedOps[h] = true
			recordCopy(h, raw)
		}
	}

	submitRandomOp := func(authorIdx int, includeExtraAUM bool) {
		var signer crypto.PrivateKey
		var seq uint64
		var prev []byte
		var trustHead []byte
		if includeExtraAUM {
			signer = extraKey
			seq = 1
			trustHead = extraHead[:]
		} else if authorIdx == 0 {
			adminSeq++
			seq = adminSeq
			signer = f.admin
			prev = adminPrev
			trustHead = f.head[:]
		} else {
			admin2Seq++
			seq = admin2Seq
			signer = f.admin2
			prev = admin2Prev
			trustHead = f.head[:]
		}

		// Pick any live authority.
		var up []env.NodeID
		for _, id := range allIDs {
			if s.Up(id) {
				up = append(up, id)
			}
		}
		if len(up) == 0 {
			return
		}
		targetID := up[r.IntN(len(up))]
		target := nodes[targetID]

		pub := signer.Public()
		kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
		entity := fmt.Sprintf("u-%d", r.IntN(5))
		valRaw, _ := cbor.Marshal(fmt.Sprintf("val-%d-%d", seq, r.IntN(100)))
		// Occasionally emit a near-future op (deferred at submission, valid by Phase 4).
		ts := s.Now()
		if !includeExtraAUM && r.IntN(5) == 0 {
			ts += oplog.MaxFutureMs + 15_000
		}
		op := &oplog.Op{
			Version:      1,
			Network:      f.netID[:],
			Author:       oplog.SignerID{Key: kid[:], Incarnation: 1},
			Seq:          seq,
			PrevByAuthor: prev,
			TrustHead:    trustHead,
			Time:         hlc.New(ts, uint16(r.IntN(16))).Uint64(), //nolint:gosec // G115: IntN(16) fits in uint16
			Body: oplog.OpBody{
				Entity: oplog.EntityRef{Type: oplog.EntityUser, ID: []byte(entity)},
				Action: oplog.ActionPut,
				Fields: map[uint64]cbor.RawMessage{oplog.UserDisplayName: valRaw},
			},
		}
		_ = op.Sign(signer)
		raw, _ := op.Encode()
		h, _ := op.Hash()

		var aums [][]byte
		// If target lacks full chain yet, accompany with AUMs sometimes.
		if _, _, _, ok := target.Store().GetAUM(f.head); !ok {
			aums = f.aumRaw[1:]
		}
		if includeExtraAUM && len(extraAUMRaw) > 0 {
			aums = append(aums, extraAUMRaw)
		}

		resp, err := target.SubmitLocal(raw, aums)
		if err != nil {
			return
		}
		if resp.Status == SubmitAccepted || resp.Status == SubmitDuplicate || resp.Status == SubmitStored {
			expectedOps[h] = true
			recordCopy(h, raw)
			if !includeExtraAUM {
				if authorIdx == 0 {
					adminPrev = bytes.Clone(h[:])
				} else {
					admin2Prev = bytes.Clone(h[:])
				}
			}
			// Submit additional valid signature copies to other live authorities
			// so signature-copy reconciliation and the 4-copy cap are exercised.
			if len(up) > 1 && r.IntN(2) == 0 {
				numCopies := 1 + r.IntN(5) // up to 6 total copies including the original
				for cIdx := range numCopies {
					cp := makeOpCopy(t, raw, signer, fmt.Sprintf("sim-%d-%d", seq, cIdx))
					peerTarget := up[r.IntN(len(up))]
					var cpAUMs [][]byte
					if _, _, _, ok := nodes[peerTarget].Store().GetAUM(f.head); !ok {
						cpAUMs = f.aumRaw[1:]
					}
					if includeExtraAUM && len(extraAUMRaw) > 0 {
						cpAUMs = append(cpAUMs, extraAUMRaw)
					}
					submitCopyTo(peerTarget, cp, cpAUMs)
				}
			}
		}
	}

	// Prepare an extra key AUM to be submitted mid-run.
	extraKey = makeKey(t, 9)
	extraAUM := &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    f.head[:],
		Key:     makeKeyDef(extraKey, chain.RoleAdmin, 10, "users:write"),
		Created: 5000,
	}
	_ = extraAUM.Sign(f.root)
	extraAUMRaw, _ = extraAUM.Encode()
	extraHead, _ = extraAUM.Hash()

	// Phase 1: Initial submissions across authorities (0..10s).
	for i := range 6 {
		at := sim.Epoch + int64(500+i*1200)
		idx := i % 2
		s.Schedule(at, func() { submitRandomOp(idx, false) })
	}

	// Phase 2: Network partitions (both symmetric and asymmetric) while ops keep arriving (10s..30s).
	s.Schedule(sim.Epoch+10_000, func() {
		s.Partition([]env.NodeID{"a1"}, []env.NodeID{"a2", "a3"})
	})
	for i := range 6 {
		at := sim.Epoch + int64(11_000+i*2500)
		idx := i % 2
		s.Schedule(at, func() { submitRandomOp(idx, false) })
	}
	s.Schedule(sim.Epoch+18_000, func() {
		s.Heal()
		// Asymmetric one-way block while another split runs.
		s.Block("a1", "a2")
		s.Block("a3", "a1")
	})
	s.Schedule(sim.Epoch+22_000, func() {
		submitRandomOp(0, true) // submit op with new AUM during partial connectivity
	})

	// Phase 3: Crash one authority ("down then back"), keep submitting to survivors (25s..45s).
	victim := allIDs[r.IntN(len(allIDs))]
	s.Schedule(sim.Epoch+25_000, func() {
		s.Heal()
		s.Partition([]env.NodeID{"a1", "a2"}, []env.NodeID{"a3"})
		s.Crash(victim, 0)
	})
	for i := range 4 {
		at := sim.Epoch + int64(27_000+i*3000)
		idx := i % 2
		s.Schedule(at, func() { submitRandomOp(idx, false) })
	}
	s.Schedule(sim.Epoch+40_000, func() {
		s.Restart(victim)
	})

	// Phase 4: Heal all partitions and run enough rounds for full convergence (45s..100s).
	s.Schedule(sim.Epoch+45_000, func() {
		s.Heal()
	})

	// Run long enough after healing (at 45s) and after any future ops (+315s)
	// so every replica converges on chain, op copies, and evaluated state.
	s.RunFor(400_000)
	if err := s.Err(); err != nil {
		return s.TraceHash(), err
	}

	// Verify convergence invariants across all 3 authorities.
	evalNow := hlc.New(s.Now(), 0)
	var snapshots []AuthorityDigest
	var refOps []oplog.Hash
	var refCopies map[oplog.Hash][][]byte
	var refTree, refOpsDig, refState crypto.Hash
	var refHead chain.Hash

	for i, id := range allIDs {
		if !s.Up(id) {
			return s.TraceHash(), fmt.Errorf("authority %s is still down", id)
		}
		st := nodes[id].Store()
		head, ok := st.ChainHead()
		if !ok {
			return s.TraceHash(), fmt.Errorf("%s: missing chain head", id)
		}
		treeDig, err := st.ChainTreeDigest()
		if err != nil {
			return s.TraceHash(), err
		}
		opsDig, err := st.OpsDigest()
		if err != nil {
			return s.TraceHash(), err
		}
		stateDig, err := st.StateDigest(evalNow)
		if err != nil {
			return s.TraceHash(), err
		}
		hashes := st.OpHashes()
		copiesMap := make(map[oplog.Hash][][]byte, len(hashes))
		for _, h := range hashes {
			cp, ok := st.GetOps(h)
			if !ok || len(cp) == 0 || len(cp) > MaxCopiesPerOp {
				return s.TraceHash(), fmt.Errorf("%s: op %x invalid copy count %d (ok=%v)", id, h, len(cp), ok)
			}
			copiesMap[h] = cp
		}

		snapshots = append(snapshots, AuthorityDigest{
			AuthorityID: id,
			ChainHead:   head,
			OpsDigest:   opsDig,
			OpCount:     st.OpCount(),
			ObservedAt:  s.Now(),
		})

		if i == 0 {
			refHead, refTree, refOpsDig, refState, refOps, refCopies = head, treeDig, opsDig, stateDig, hashes, copiesMap
			continue
		}
		if head != refHead {
			return s.TraceHash(), fmt.Errorf("chain head mismatch: %s=%x vs %s=%x", allIDs[0], refHead, id, head)
		}
		if treeDig != refTree {
			return s.TraceHash(), fmt.Errorf("chain_tree_digest mismatch: %s=%x vs %s=%x", allIDs[0], refTree, id, treeDig)
		}
		if opsDig != refOpsDig {
			if replay {
				for _, nid := range allIDs {
					st2 := nodes[nid].Store()
					h2, _ := st2.ChainHead()
					td2, _ := st2.ChainTreeDigest()
					af2, _ := st2.AuthorFrontiers()
					t.Logf("node %s: ops=%d head=%x tree=%x frontiers=%d inFlight=%v pending=%d stats=%+v",
						nid, st2.OpCount(), h2[:4], td2[:4], len(af2), nodes[nid].inFlight, nodes[nid].Endpoint().Pending(), nodes[nid].Endpoint().Stats())
				}
				t.Logf("sim processed=%d", s.Processed())
				t.Logf("trace tail:\n%s", s.TraceTail())
			}
			return s.TraceHash(), fmt.Errorf("ops_digest mismatch: %s=%x vs %s=%x (counts %d vs %d)",
				allIDs[0], refOpsDig, id, opsDig, len(refOps), len(hashes))
		}
		if stateDig != refState {
			return s.TraceHash(), fmt.Errorf("state_digest mismatch: %s=%x vs %s=%x", allIDs[0], refState, id, stateDig)
		}
		if !slices.Equal(hashes, refOps) {
			return s.TraceHash(), fmt.Errorf("op hash sets differ between %s and %s", allIDs[0], id)
		}
		for _, h := range refOps {
			if !slices.EqualFunc(copiesMap[h], refCopies[h], bytes.Equal) {
				return s.TraceHash(), fmt.Errorf("signature copies for op %x differ between %s and %s", h, allIDs[0], id)
			}
		}
	}

	if len(refOps) != len(expectedOps) {
		return s.TraceHash(), fmt.Errorf("converged op count %d, want %d expected accepted ops", len(refOps), len(expectedOps))
	}
	for h := range expectedOps {
		if !slices.Contains(refOps, h) {
			return s.TraceHash(), fmt.Errorf("accepted op %x missing after convergence", h)
		}
		wantCH, err := CopiesHash(expectedCopies[h])
		if err != nil {
			return s.TraceHash(), err
		}
		gotCH, ok := nodes[allIDs[0]].Store().CopiesHash(h)
		if !ok || gotCH != wantCH {
			return s.TraceHash(), fmt.Errorf("converged copies_hash for %x = %x, want %x", h, gotCH, wantCH)
		}
	}

	audit := AuditDigests(snapshots)
	if !audit.Converged || len(audit.Outliers) != 0 {
		return s.TraceHash(), fmt.Errorf("AuditDigests not converged: %+v", audit)
	}

	return s.TraceHash(), nil
}

func TestSimThreeAuthoritiesConverge(t *testing.T) {
	sim.RunSeeds(t, simSeeds(100), func(seed uint64, replay bool) error {
		_, err := runThreeAuthorityScenario(t, seed, replay)
		return err
	})
}

func TestSimSameSeedSameTrace(t *testing.T) {
	h1, err1 := runThreeAuthorityScenario(t, 42, false)
	if err1 != nil {
		t.Fatalf("seed 42 run 1: %v", err1)
	}
	h2, err2 := runThreeAuthorityScenario(t, 42, false)
	if err2 != nil {
		t.Fatalf("seed 42 run 2: %v", err2)
	}
	if h1 != h2 {
		t.Fatalf("same seed produced different traces: %s vs %s", h1, h2)
	}
	h3, err3 := runThreeAuthorityScenario(t, 43, false)
	if err3 != nil {
		t.Fatalf("seed 43: %v", err3)
	}
	if h1 == h3 {
		t.Fatalf("different seeds produced identical trace %s", h1)
	}
}

// maliciousAuthorityNode wraps an authority that withholds operations:
//   - freezeMode=true: stops syncing and drops ops after a cutoff, lagging behind honest peers.
//   - freezeMode=false: advertises hashes in SyncDigest, but strips withheld op(s) from SyncOps.
type maliciousAuthorityNode struct {
	netID       chain.Hash
	authorityID [32]byte
	store       *MemStore
	auth        *Authority
	ep          *rpc.Endpoint
	freezeMode  bool
	withheld    map[oplog.Hash]bool
	frozen      bool
}

func (m *maliciousAuthorityNode) Start(e env.Env) {
	m.ep = rpc.New(e)
	m.auth = NewAuthority(AuthorityConfig{
		NetworkID:   m.netID,
		AuthorityID: m.authorityID,
		Store:       m.store,
		Clock:       e.Clock,
	})
	m.ep.Serve(func(from env.NodeID, req []byte, reply func([]byte)) {
		if len(req) == 0 {
			return
		}
		caller := Caller{Role: CallerPeerAuthority, ID: string(from)}
		var status int
		var body []byte
		switch req[0] {
		case rpcMsgSyncDigest:
			status, body = m.auth.HandleSyncDigestRaw(caller, req[1:])
		case rpcMsgSyncOps:
			status, body = m.auth.HandleSyncOpsRaw(caller, req[1:])
			if !m.freezeMode && status == HTTPStatusOK {
				resp, err := DecodeSyncOpsResponse(body)
				if err == nil {
					var kept [][]byte
					for _, raw := range resp.Ops {
						op, dErr := oplog.Decode(raw)
						if dErr == nil {
							h, _ := op.Hash()
							if m.withheld[h] {
								continue
							}
						}
						kept = append(kept, raw)
					}
					resp.Ops = kept
					if enc, eErr := resp.Encode(); eErr == nil {
						body = enc
					}
				}
			}
		case rpcMsgHealth:
			status, body = m.auth.HandleHealthRaw(caller)
		default:
			status, body = encodeErrResp(ErrForbidden)
		}
		out := make([]byte, 2+len(body))
		binary.BigEndian.PutUint16(out[:2], uint16(status)) //nolint:gosec // G115: HTTP status fits in uint16
		copy(out[2:], body)
		reply(out)
	})
}

func TestSimMaliciousWithholdingDetected(t *testing.T) {
	sim.RunSeeds(t, simSeeds(30), func(seed uint64, _ bool) error {
		f := newTestFixture(t)
		s := sim.New(seed)
		r := s.Rand()
		s.Net = sim.NetConfig{
			Loss:      0.05 + r.Float64()*0.10,
			Dup:       0.10,
			MinDelay:  2,
			MaxDelay:  40,
			TailProb:  0.10,
			TailDelay: 100,
		}

		freezeMode := seed%2 == 0
		n1 := NewNode(NodeConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Peers: []env.NodeID{"a2", "a3"}, InitialAUMs: f.aumRaw, SyncIntervalMs: 2_000, RequestTimeoutMs: 1_500, SyncOpsTimeoutMs: 3_000})
		n2 := NewNode(NodeConfig{NetworkID: f.netID, AuthorityID: [32]byte{2}, Peers: []env.NodeID{"a1", "a3"}, InitialAUMs: f.aumRaw, SyncIntervalMs: 2_000, RequestTimeoutMs: 1_500, SyncOpsTimeoutMs: 3_000})
		mal := &maliciousAuthorityNode{
			netID:       f.netID,
			authorityID: [32]byte{3},
			store:       f.loadStore(t),
			freezeMode:  freezeMode,
			withheld:    map[oplog.Hash]bool{},
		}

		s.AddNode("a1", func(env.NodeID) sim.Node { return n1 })
		s.AddNode("a2", func(env.NodeID) sim.Node { return n2 })
		s.AddNode("a3", func(env.NodeID) sim.Node { return mal })

		// Submit initial op visible to all, then additional ops withheld by a3.
		op1, h1Op := f.makeOp(t, f.admin, 1, 1, nil, sim.Epoch+100, "u1", "Shared")
		op2Fix, h2Fix := f.makeOp(t, f.admin, 1, 2, h1Op[:], sim.Epoch+200, "u2", "Withheld")

		s.Schedule(sim.Epoch+100, func() {
			_, _ = n1.SubmitLocal(op1, nil)
			_, _, _ = mal.store.PutOp(op1)
		})
		s.Schedule(sim.Epoch+3_000, func() {
			if freezeMode {
				// Honest a1 accepts op2Fix and syncs with honest a2; malicious a3 stays frozen.
				_, _ = n1.SubmitLocal(op2Fix, nil)
				mal.frozen = true
			} else {
				// Malicious a3 holds op2Fix locally, advertises it in SyncDigest,
				// but strips it from SyncOps responses when a1/a2 try to pull it!
				mal.withheld[h2Fix] = true
				_, _, _ = mal.store.PutOp(op2Fix)
			}
		})

		s.RunFor(40_000)

		if freezeMode {
			// Honest a1 and a2 must converge, while cross-authority AuditDigests flags a3.
			d1, _ := n1.Store().OpsDigest()
			d2, _ := n2.Store().OpsDigest()
			d3, _ := mal.store.OpsDigest()
			h1, _ := n1.Store().ChainHead()
			h2Head, _ := n2.Store().ChainHead()
			h3Head, _ := mal.store.ChainHead()
			if d1 != d2 {
				return fmt.Errorf("honest authorities did not converge: %x vs %x", d1, d2)
			}
			audit := AuditDigests([]AuthorityDigest{
				{AuthorityID: "a1", ChainHead: h1, OpsDigest: d1, OpCount: n1.Store().OpCount()},
				{AuthorityID: "a2", ChainHead: h2Head, OpsDigest: d2, OpCount: n2.Store().OpCount()},
				{AuthorityID: "a3", ChainHead: h3Head, OpsDigest: d3, OpCount: mal.store.OpCount()},
			})
			if audit.Converged {
				return fmt.Errorf("expected divergence when a3 froze ops")
			}
			foundA3 := false
			for _, o := range audit.Outliers {
				if o.AuthorityID == "a3" {
					foundA3 = true
				}
			}
			if !foundA3 {
				return fmt.Errorf("AuditDigests failed to identify malicious a3: %+v", audit.Outliers)
			}
		} else {
			// Mode B: a1/a2 detect a3 withholding h2Fix via WithheldReports AND AuditDigests!
			reports := append(n1.WithheldReports(), n2.WithheldReports()...)
			detected := false
			for _, rep := range reports {
				if rep.Peer == "a3" {
					for _, id := range rep.WithheldIDs {
						if bytes.Equal(id, h2Fix[:]) {
							detected = true
						}
					}
				}
			}
			if !detected {
				return fmt.Errorf("honest authorities failed to detect selective SyncOps withholding by a3")
			}
			d1, _ := n1.Store().OpsDigest()
			d2, _ := n2.Store().OpsDigest()
			d3, _ := mal.store.OpsDigest()
			h1, _ := n1.Store().ChainHead()
			h2Head, _ := n2.Store().ChainHead()
			h3Head, _ := mal.store.ChainHead()
			audit := AuditDigests([]AuthorityDigest{
				{AuthorityID: "a1", ChainHead: h1, OpsDigest: d1, OpCount: n1.Store().OpCount()},
				{AuthorityID: "a2", ChainHead: h2Head, OpsDigest: d2, OpCount: n2.Store().OpCount()},
				{AuthorityID: "a3", ChainHead: h3Head, OpsDigest: d3, OpCount: mal.store.OpCount()},
			})
			if audit.Converged {
				return fmt.Errorf("expected AuditDigests divergence when a3 withholds op %x", h2Fix)
			}
		}
		return nil
	})
}

func TestPropertyEqualDigestsEqualOpSetsWithCopies(t *testing.T) {
	f := newTestFixture(t)
	clk := &fakeClock{now: 100_000}

	rapid.Check(t, func(rt *rapid.T) {
		numOps := rapid.IntRange(1, 6).Draw(rt, "numOps")
		type opWithCopies struct {
			hash   oplog.Hash
			copies [][]byte
		}
		var all []opWithCopies
		var prev []byte
		for i := range numOps {
			baseRaw, h := f.makeOp(t, f.admin, 1, uint64(i+1), prev, 100_000+int64(i), fmt.Sprintf("pu-%d", i), fmt.Sprintf("v-%d", i))
			hCopy := h
			prev = hCopy[:]
			numCopies := rapid.IntRange(1, 6).Draw(rt, fmt.Sprintf("copies-%d", i))
			cps := make([][]byte, numCopies)
			for j := range numCopies {
				cps[j] = makeOpCopy(t, baseRaw, f.admin, fmt.Sprintf("prop-%d-%d", i, j))
			}
			all = append(all, opWithCopies{hash: h, copies: cps})
		}

		stA := f.loadStore(t)
		stB := f.loadStore(t)
		for _, item := range all {
			for _, cp := range item.copies {
				toA := rapid.Bool().Draw(rt, "toA")
				toB := rapid.Bool().Draw(rt, "toB")
				if !toA && !toB {
					toA = true
				}
				if toA {
					if _, err := stA.IngestOp(f.netID, cp); err != nil {
						rt.Fatal(err)
					}
				}
				if toB {
					if _, err := stB.IngestOp(f.netID, cp); err != nil {
						rt.Fatal(err)
					}
				}
			}
		}

		digA0, _ := stA.OpsDigest()
		digB0, _ := stB.OpsDigest()
		if digA0 == digB0 && !equalStoreOpSets(stA, stB) {
			rt.Fatalf("pre-sync: equal OpsDigest %x but op sets/copies differ", digA0)
		}
		if digA0 != digB0 && equalStoreOpSets(stA, stB) {
			rt.Fatalf("pre-sync: equal op sets/copies but differing OpsDigest %x vs %x", digA0, digB0)
		}

		authA := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{1}, Store: stA, Clock: clk})
		authB := NewAuthority(AuthorityConfig{NetworkID: f.netID, AuthorityID: [32]byte{2}, Store: stB, Clock: clk})
		dt := &directTransport{peers: map[env.NodeID]*Authority{"A": authA, "B": authB}}

		var res Result
		NewPeerSession(f.netID, "A", stB, dt).Start(func(r Result) { res = r })
		if res.Err != nil {
			rt.Fatal(res.Err)
		}
		NewPeerSession(f.netID, "B", stA, dt).Start(func(r Result) { res = r })
		if res.Err != nil || !res.Converged {
			rt.Fatalf("sync did not converge: %+v", res)
		}

		digA1, _ := stA.OpsDigest()
		digB1, _ := stB.OpsDigest()
		if digA1 != digB1 {
			rt.Fatalf("post-sync digest mismatch: %x vs %x", digA1, digB1)
		}
		if !equalStoreOpSets(stA, stB) {
			rt.Fatalf("equal OpsDigest %x after sync, but op sets including copies differ", digA1)
		}
	})
}

func equalStoreOpSets(a, b Store) bool {
	ha, hb := a.OpHashes(), b.OpHashes()
	if !slices.Equal(ha, hb) {
		return false
	}
	for _, h := range ha {
		ca, okA := a.GetOps(h)
		cb, okB := b.GetOps(h)
		if okA != okB || !slices.EqualFunc(ca, cb, bytes.Equal) {
			return false
		}
	}
	return true
}
