package sync

import (
	"bytes"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/quota"
	"meshvpn.local/core/sim"
)

type simRichFixture struct {
	netID        chain.Hash
	baseHead     chain.Hash
	root         crypto.PrivateKey
	recovery     crypto.PrivateKey
	admin        crypto.PrivateKey
	admin2       crypto.PrivateKey
	revokedAdmin crypto.PrivateKey
	issuer       crypto.PrivateKey
	adminKID     chain.KeyID
	admin2KID    chain.KeyID
	revokedKID   chain.KeyID
	issuerKID    chain.KeyID
	issuerNodeID [32]byte
	aumRaw       [][]byte
	revokeFwdRaw []byte
	revokeFwdH   chain.Hash
	revokeFulRaw []byte
	revokeFulH   chain.Hash
	forkLowRaw   []byte
	forkLowH     chain.Hash
	forkHighRaw  []byte
	forkHighH    chain.Hash
	addLateRaw   []byte
	addLateH     chain.Hash
	lateKey      crypto.PrivateKey
}

func mustEncode(t testing.TB, v any) cbor.RawMessage {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatalf("cbor.Marshal: %v", err)
	}
	return b
}

func mustSignAUM(t testing.TB, a *chain.AUM, signers ...crypto.PrivateKey) ([]byte, chain.Hash) {
	t.Helper()
	for _, s := range signers {
		if err := a.Sign(s); err != nil {
			t.Fatalf("aum.Sign: %v", err)
		}
	}
	raw, err := a.Encode()
	if err != nil {
		t.Fatalf("aum.Encode: %v", err)
	}
	h, err := a.Hash()
	if err != nil {
		t.Fatalf("aum.Hash: %v", err)
	}
	return raw, h
}

func newSimRichFixture(t testing.TB) *simRichFixture {
	t.Helper()
	root := makeKey(t, 0x11)
	recovery := makeKey(t, 0x12)
	admin := makeKey(t, 0x13)
	admin2 := makeKey(t, 0x14)
	revokedAdmin := makeKey(t, 0x15)
	issuer := makeKey(t, 0x16)
	lateKey := makeKey(t, 0x17)

	issuerNodeID := [32]byte{0xAA, 0x01}
	issuerLabel := fmt.Sprintf("authority %x", issuerNodeID)

	genRaw, netID := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindGenesis,
		Key:     makeKeyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params:  &chain.Params{NetworkName: "sim-invariants", ChainThreshold: 100},
		Created: 1000,
	}, root)

	addRecRaw, hRec := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    netID[:],
		Key:     makeKeyDef(recovery, chain.RoleRecovery, 100, chain.ScopeChain),
		Created: 1001,
	}, root)

	add1Raw, h1 := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    hRec[:],
		Key: makeKeyDef(admin, chain.RoleAdmin, 10,
			"awg:lease", "network:write", "nodes:revoke", "nodes:write", "res:lease", "res:policy", "res:write", "users:write"),
		Created: 1002,
	}, root)

	add2Raw, h2 := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    h1[:],
		Key: makeKeyDef(admin2, chain.RoleAdmin, 10,
			"awg:lease", "nodes:write", "res:lease", "res:policy", "res:write", "users:write"),
		Created: 1003,
	}, root)

	addRevRaw, hRev := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    h2[:],
		Key:     makeKeyDef(revokedAdmin, chain.RoleAdmin, 10, "nodes:write", "users:write"),
		Created: 1004,
	}, root)

	issKD := makeKeyDef(issuer, chain.RoleService, 0, "awg:lease", "bundle:issue", "res:lease")
	issKD.Label = issuerLabel
	addIssRaw, hBase := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    hRev[:],
		Key:     issKD,
		Created: 1005,
	}, root)

	revPub := revokedAdmin.Public()
	revKID := chain.KeyIDOf(chain.KeyTypeEd25519, revPub[:])
	admPub := admin.Public()
	adm2Pub := admin2.Public()
	issPub := issuer.Public()

	// Forward revocation of revokedAdmin (keeps prior ops valid).
	revFwdRaw, revFwdH := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		Prev:    hBase[:],
		KeyID:   revKID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeForward},
		Created: 2000,
	}, root)

	// Full revocation upgrade of revokedAdmin with higher weight (root+recovery=200 > 100)
	// so it deterministically wins a fork against a single-signed sibling.
	revFulRaw, revFulH := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindRemoveKey,
		Prev:    hBase[:],
		KeyID:   revKID[:],
		Revoke:  &chain.RevokeSpec{Mode: chain.RevokeFull},
		Created: 2001,
	}, root, recovery)

	// Competing fork siblings on revFwdH: NoOp (weight 100) vs UpdateKey (weight 200).
	forkLowRaw, forkLowH := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindNoOp,
		Prev:    revFwdH[:],
		Created: 2010,
	}, root)
	adm2KID := chain.KeyIDOf(chain.KeyTypeEd25519, adm2Pub[:])
	forkHighRaw, forkHighH := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindUpdateKey,
		Prev:    revFwdH[:],
		KeyID:   adm2KID[:],
		Update: &chain.KeyUpdate{
			Weight: 15,
			Scopes: []string{"awg:lease", "nodes:write", "res:lease", "res:policy", "res:write", "users:write"},
		},
		Created: 2011,
	}, root, recovery)

	addLateRaw, addLateH := mustSignAUM(t, &chain.AUM{
		Version: 1,
		Kind:    chain.KindAddKey,
		Prev:    revFulH[:],
		Key:     makeKeyDef(lateKey, chain.RoleAdmin, 10, "nodes:write", "users:write"),
		Created: 3000,
	}, root)

	return &simRichFixture{
		netID:        netID,
		baseHead:     hBase,
		root:         root,
		recovery:     recovery,
		admin:        admin,
		admin2:       admin2,
		revokedAdmin: revokedAdmin,
		issuer:       issuer,
		adminKID:     chain.KeyIDOf(chain.KeyTypeEd25519, admPub[:]),
		admin2KID:    adm2KID,
		revokedKID:   revKID,
		issuerKID:    chain.KeyIDOf(chain.KeyTypeEd25519, issPub[:]),
		issuerNodeID: issuerNodeID,
		aumRaw:       [][]byte{genRaw, addRecRaw, add1Raw, add2Raw, addRevRaw, addIssRaw},
		revokeFwdRaw: revFwdRaw,
		revokeFwdH:   revFwdH,
		revokeFulRaw: revFulRaw,
		revokeFulH:   revFulH,
		forkLowRaw:   forkLowRaw,
		forkLowH:     forkLowH,
		forkHighRaw:  forkHighRaw,
		forkHighH:    forkHighH,
		addLateRaw:   addLateRaw,
		addLateH:     addLateH,
		lateKey:      lateKey,
	}
}

type opBuilder struct {
	t     testing.TB
	netID chain.Hash
	seq   map[[33]byte]uint64
	prev  map[[33]byte][]byte
}

func newOpBuilder(t testing.TB, netID chain.Hash) *opBuilder {
	return &opBuilder{
		t:     t,
		netID: netID,
		seq:   map[[33]byte]uint64{},
		prev:  map[[33]byte][]byte{},
	}
}

func (b *opBuilder) build(signer crypto.PrivateKey, inc uint64, trustHead chain.Hash, ts uint64, etype uint8, id []byte, action uint8, fields map[uint64]cbor.RawMessage, deps ...oplog.Hash) ([]byte, oplog.Hash) {
	b.t.Helper()
	pub := signer.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	var ak [33]byte
	copy(ak[:32], kid[:])
	ak[32] = byte(inc) //nolint:gosec // G115: tests use small incarnations
	b.seq[ak]++
	var depBytes [][]byte
	if len(deps) > 0 {
		sorted := slices.Clone(deps)
		slices.SortFunc(sorted, func(a, c oplog.Hash) int { return bytes.Compare(a[:], c[:]) })
		depBytes = make([][]byte, 0, len(sorted))
		for i, d := range sorted {
			if i > 0 && d == sorted[i-1] {
				continue
			}
			depBytes = append(depBytes, bytes.Clone(d[:]))
		}
	}
	op := &oplog.Op{
		Version:      1,
		Network:      b.netID[:],
		Author:       oplog.SignerID{Key: kid[:], Incarnation: inc},
		Seq:          b.seq[ak],
		PrevByAuthor: b.prev[ak],
		TrustHead:    bytes.Clone(trustHead[:]),
		Time:         ts,
		Body: oplog.OpBody{
			Entity: oplog.EntityRef{Type: etype, ID: bytes.Clone(id)},
			Action: action,
			Fields: fields,
		},
		Deps: depBytes,
	}
	if err := op.Sign(signer); err != nil {
		b.t.Fatalf("op.Sign: %v", err)
	}
	raw, err := op.Encode()
	if err != nil {
		b.t.Fatalf("op.Encode: %v", err)
	}
	h, err := op.Hash()
	if err != nil {
		b.t.Fatalf("op.Hash: %v", err)
	}
	b.prev[ak] = bytes.Clone(h[:])
	return raw, h
}

func makeSimAuthorities(s *sim.Sim, netID chain.Hash, initAUMs [][]byte) ([]env.NodeID, map[env.NodeID]*Node) {
	allIDs := []env.NodeID{"a1", "a2", "a3"}
	nodes := map[env.NodeID]*Node{}
	for i, id := range allIDs {
		var peers []env.NodeID
		for _, p := range allIDs {
			if p != id {
				peers = append(peers, p)
			}
		}
		cfg := NodeConfig{
			NetworkID:        netID,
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
	}
	return allIDs, nodes
}

// buildFreshEvaluator constructs an independent chain.Chain and oplog.Set
// from a MemStore's accepted AUMs and stored op copies, bypassing Replay/cache.
func buildFreshEvaluator(t testing.TB, st *MemStore, now hlc.Timestamp) (*oplog.Evaluator, error) {
	t.Helper()
	entries, err := st.ChainEntries()
	if err != nil {
		return nil, err
	}
	type item struct {
		raw     []byte
		prev    chain.Hash
		hasPrev bool
		h       chain.Hash
	}
	byH := make(map[chain.Hash]item, len(entries))
	var hs []chain.Hash
	for _, e := range entries {
		h := chain.Hash(e.AUMHash)
		raw, prev, hasPrev, ok := st.GetAUM(h)
		if !ok {
			return nil, fmt.Errorf("missing AUM %x", h[:4])
		}
		byH[h] = item{raw: raw, prev: prev, hasPrev: hasPrev, h: h}
		hs = append(hs, h)
	}
	c := chain.New()
	done := map[chain.Hash]bool{}
	for len(done) < len(hs) {
		prog := false
		for _, h := range hs {
			if done[h] {
				continue
			}
			it := byH[h]
			if it.hasPrev && !done[it.prev] {
				continue
			}
			if _, err := c.Add(it.raw); err != nil {
				return nil, fmt.Errorf("chain.Add %x: %w", h[:4], err)
			}
			done[h] = true
			prog = true
		}
		if !prog {
			return nil, fmt.Errorf("AUM cycle")
		}
	}
	set := oplog.NewSet()
	for _, h := range st.OpHashes() {
		cps, ok := st.GetOps(h)
		if !ok {
			continue
		}
		for _, cp := range cps {
			if _, err := set.Add(cp); err != nil {
				return nil, fmt.Errorf("set.Add %x: %w", h[:4], err)
			}
		}
	}
	return oplog.NewEvaluator(c, set, now), nil
}

func checkReplayMatchesFull(t testing.TB, id env.NodeID, st *MemStore, now hlc.Timestamp) error {
	cached, err := st.OplogStateSnapshot(now)
	if err != nil {
		return fmt.Errorf("%s OplogStateSnapshot: %w", id, err)
	}
	ev, err := buildFreshEvaluator(t, st, now)
	if err != nil {
		return fmt.Errorf("%s buildFreshEvaluator: %w", id, err)
	}
	full := ev.State()
	cb, err := cached.Encode()
	if err != nil {
		return err
	}
	fb, err := full.Encode()
	if err != nil {
		return err
	}
	if !bytes.Equal(cb, fb) {
		return fmt.Errorf("%s replay/cache diverged from full eval at t=%d", id, now.Physical())
	}
	return nil
}

func checkAllConverged(t testing.TB, allIDs []env.NodeID, nodes map[env.NodeID]*Node, evalNow hlc.Timestamp) error {
	var refHead chain.Hash
	var refTree, refOpsDig, refStateDig crypto.Hash
	var refStateEnc, refSeatEnc []byte
	var refHashes []oplog.Hash
	refCopies := map[oplog.Hash][][]byte{}
	for i, id := range allIDs {
		st := nodes[id].Store()
		head, ok := st.ChainHead()
		if !ok {
			return fmt.Errorf("%s: missing chain head", id)
		}
		treeDig, err := st.ChainTreeDigest()
		if err != nil {
			return err
		}
		opsDig, err := st.OpsDigest()
		if err != nil {
			return err
		}
		stateDig, err := st.StateDigest(evalNow)
		if err != nil {
			return err
		}
		if err := checkReplayMatchesFull(t, id, st, evalNow); err != nil {
			return err
		}
		ev, err := buildFreshEvaluator(t, st, evalNow)
		if err != nil {
			return err
		}
		stateEnc, err := ev.State().Encode()
		if err != nil {
			return err
		}
		seatEnc, err := ev.Seats().Encode()
		if err != nil {
			return err
		}
		hs := st.OpHashes()
		if i == 0 {
			refHead, refTree, refOpsDig, refStateDig = head, treeDig, opsDig, stateDig
			refStateEnc, refSeatEnc, refHashes = stateEnc, seatEnc, hs
			for _, h := range hs {
				refCopies[h], _ = st.GetOps(h)
			}
			continue
		}
		if head != refHead {
			return fmt.Errorf("head mismatch: %s=%x vs %s=%x", allIDs[0], refHead[:4], id, head[:4])
		}
		if treeDig != refTree {
			return fmt.Errorf("chain_tree_digest mismatch: %s=%x vs %s=%x", allIDs[0], refTree[:4], id, treeDig[:4])
		}
		if opsDig != refOpsDig {
			return fmt.Errorf("ops_digest mismatch: %s=%x vs %s=%x", allIDs[0], refOpsDig[:4], id, opsDig[:4])
		}
		if stateDig != refStateDig {
			return fmt.Errorf("state_digest mismatch: %s=%x vs %s=%x", allIDs[0], refStateDig[:4], id, stateDig[:4])
		}
		if !bytes.Equal(stateEnc, refStateEnc) {
			return fmt.Errorf("state encoding mismatch between %s and %s", allIDs[0], id)
		}
		if !bytes.Equal(seatEnc, refSeatEnc) {
			return fmt.Errorf("seat projection mismatch between %s and %s", allIDs[0], id)
		}
		if !slices.Equal(hs, refHashes) {
			return fmt.Errorf("op hashes mismatch between %s and %s", allIDs[0], id)
		}
		for _, h := range refHashes {
			cp, _ := st.GetOps(h)
			if !slices.EqualFunc(cp, refCopies[h], bytes.Equal) {
				return fmt.Errorf("signature copies mismatch for %x between %s and %s", h[:4], allIDs[0], id)
			}
		}
	}
	return nil
}

// runOplogConvergenceChaos exercises multi-entity oplog convergence, trust
// chain forks and full/forward revocations, large clock skew (crossing
// MaxFutureMs) with backward clock steps, asymmetric partitions, loss/dup/
// reordering, and crashing/restarting every authority.
func runOplogConvergenceChaos(t *testing.T, seed uint64) (string, error) {
	f := newSimRichFixture(t)
	s := sim.New(seed)
	r := s.Rand()
	s.Net = sim.NetConfig{
		Loss:      0.08 + r.Float64()*0.17,
		Dup:       0.15 + r.Float64()*0.25,
		MinDelay:  1,
		MaxDelay:  50 + r.Int64N(150),
		TailProb:  0.15 + r.Float64()*0.20,
		TailDelay: 120 + r.Int64N(500),
	}

	allIDs, nodes := makeSimAuthorities(s, f.netID, f.aumRaw)
	// Start authorities with large skewed clocks (+/- 10 min, crossing MaxFutureMs = 5 min).
	for _, id := range allIDs {
		offset := r.Int64N(1_200_001) - 600_000
		drift := r.Int64N(4001) - 2000
		s.SetClock(id, offset, drift)
	}

	ob := newOpBuilder(t, f.netID)
	nodeID1 := make([]byte, 32)
	nodeID1[0] = 0x10
	nodeID2 := make([]byte, 32)
	nodeID2[0] = 0x20
	user1 := bytes.Repeat([]byte{0x01}, 16)
	user2 := bytes.Repeat([]byte{0x02}, 16)
	dev1 := bytes.Repeat([]byte{0xD1}, 16)
	dev2 := bytes.Repeat([]byte{0xD2}, 16)
	grp1 := bytes.Repeat([]byte{0xA1}, 16)
	resNonce := bytes.Repeat([]byte{0xB1}, 16)
	resID := oplog.CreatorID(oplog.LabelResourceID, f.adminKID[:], resNonce)

	pickUp := func() env.NodeID {
		var up []env.NodeID
		for _, id := range allIDs {
			if s.Up(id) {
				up = append(up, id)
			}
		}
		if len(up) == 0 {
			return ""
		}
		return up[r.IntN(len(up))]
	}
	submit := func(raw []byte, aums [][]byte) {
		id := pickUp()
		if id == "" {
			return
		}
		_, _ = nodes[id].SubmitLocal(raw, aums)
	}

	// Track monotonicity of revocations observed at each authority once the
	// chain head stabilizes on revokeFulH (or later).
	seenRevoked := map[env.NodeID]map[oplog.EntityKey]bool{}
	for _, id := range allIDs {
		seenRevoked[id] = map[oplog.EntityKey]bool{}
	}
	var invariantErr error
	s.SetInvariant(func(simCur *sim.Sim) error {
		if invariantErr != nil {
			return invariantErr
		}
		now := hlc.New(simCur.Now(), 0)
		for _, id := range allIDs {
			if !simCur.Up(id) {
				continue
			}
			st := nodes[id].Store()
			snap, err := st.OplogStateSnapshot(now)
			if err != nil {
				continue
			}
			for ek := range seenRevoked[id] {
				if !snap.Revoked[ek] {
					invariantErr = fmt.Errorf("authority %s lost revocation for %+v", id, ek)
					return invariantErr
				}
			}
			for ek, v := range snap.Revoked {
				if v {
					seenRevoked[id][ek] = true
				}
			}
		}
		return nil
	})

	// Build ops covering Network, Node, User, Device, Group, Resource, Policy, QuotaPool.
	netOp, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+100, 0).Uint64(),
		oplog.EntityNetwork, []byte("net"), oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.NetworkName: mustEncode(t, "mesh-chaos"),
		})
	n1Op, n1H := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+200, 0).Uint64(),
		oplog.EntityNode, nodeID1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.NodeSignKey: mustEncode(t, bytes.Repeat([]byte{0x31}, 32)),
			oplog.NodeBoxKey:  mustEncode(t, bytes.Repeat([]byte{0x41}, 32)),
			oplog.NodeRoles:   mustEncode(t, []string{"entry", "exit"}),
			oplog.NodeTags:    mustEncode(t, []string{"region:eu", "tier:1"}),
		})
	n2Op, _ := ob.build(f.admin2, 1, f.baseHead, hlc.New(sim.Epoch+210, 0).Uint64(),
		oplog.EntityNode, nodeID2, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.NodeSignKey: mustEncode(t, bytes.Repeat([]byte{0x32}, 32)),
			oplog.NodeBoxKey:  mustEncode(t, bytes.Repeat([]byte{0x42}, 32)),
			oplog.NodeRoles:   mustEncode(t, []string{"exit"}),
		})
	u1RevAuth, _ := ob.build(f.revokedAdmin, 1, f.baseHead, hlc.New(sim.Epoch+250, 0).Uint64(),
		oplog.EntityUser, user1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.UserDisplayName: mustEncode(t, "written-by-soon-full-revoked"),
		})
	u1Good, u1H := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+240, 0).Uint64(),
		oplog.EntityUser, user1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.UserDisplayName: mustEncode(t, "alice"),
			oplog.UserStatus:      mustEncode(t, uint64(1)),
		})
	u2Future, _ := ob.build(f.admin2, 1, f.baseHead, hlc.New(sim.Epoch+oplog.MaxFutureMs+90_000, 0).Uint64(),
		oplog.EntityUser, user2, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.UserDisplayName: mustEncode(t, "bob-future"),
		})
	// Conflicting concurrent writes to user1 with same physical ms, different logical / author.
	u1TieA, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+500, 1).Uint64(),
		oplog.EntityUser, user1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.UserDisplayName: mustEncode(t, "alice-a"),
		})
	u1TieB, _ := ob.build(f.admin2, 1, f.baseHead, hlc.New(sim.Epoch+500, 1).Uint64(),
		oplog.EntityUser, user1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.UserDisplayName: mustEncode(t, "alice-b"),
		})
	// Device dependent on user1, then revoked.
	d1Put, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+600, 0).Uint64(),
		oplog.EntityDevice, dev1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.DeviceUser:  mustEncode(t, user1),
			oplog.DeviceKind:  mustEncode(t, uint64(1)),
			oplog.DeviceSlot:  mustEncode(t, uint64(0)),
			oplog.DeviceLabel: mustEncode(t, "laptop"),
		}, u1H)
	d2Put, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+650, 0).Uint64(),
		oplog.EntityDevice, dev2, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.DeviceUser: mustEncode(t, user1),
			oplog.DeviceKind: mustEncode(t, uint64(2)),
			oplog.DeviceSlot: mustEncode(t, uint64(1)),
		}, u1H)
	d2Tomb, _ := ob.build(f.admin2, 1, f.baseHead, hlc.New(sim.Epoch+700, 0).Uint64(),
		oplog.EntityDevice, dev2, oplog.ActionTombstone, nil)
	d1Rev, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+800, 0).Uint64(),
		oplog.EntityDevice, dev1, oplog.ActionRevoke, nil)
	grpOp, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+900, 0).Uint64(),
		oplog.EntityGroup, grp1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.GroupName: mustEncode(t, "core-users"),
			oplog.GroupKind: mustEncode(t, uint64(1)),
		})
	resOp, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+1000, 0).Uint64(),
		oplog.EntityResource, resID, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.ResourceLabel:        mustEncode(t, "res-1"),
			oplog.ResourceKind:         mustEncode(t, uint64(1)),
			oplog.ResourceCapacityMode: mustEncode(t, uint64(1)),
			oplog.ResourceCapacity:     mustEncode(t, uint64(2)),
			oplog.ResourceCreatorKey:   mustEncode(t, f.adminKID[:]),
			oplog.ResourceIDNonce:      mustEncode(t, resNonce),
		})
	// Late op signed by a key added on the winning full-revocation branch.
	lateOp, _ := ob.build(f.lateKey, 1, f.addLateH, hlc.New(sim.Epoch+3000, 0).Uint64(),
		oplog.EntityNode, nodeID1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.NodeRegion: mustEncode(t, "eu-central"),
		}, n1H)
	// Extra signature copy of d1Put to exercise copy reconciliation across partitions.
	d1Copy := makeOpCopy(t, d1Put, f.admin, fmt.Sprintf("chaos-%d", seed))

	// Schedule submissions out-of-order (deps and PrevByAuthor intentionally scrambled).
	s.Schedule(sim.Epoch+300, func() {
		submit(d1Put, nil) // arrives before u1Good
		submit(u1RevAuth, nil)
		submit(netOp, nil)
		submit(n2Op, nil)
	})
	s.Schedule(sim.Epoch+1_500, func() {
		submit(u1TieA, nil)
		submit(u2Future, nil)
		submit(d2Tomb, nil) // arrives before d2Put
	})
	// Partition and introduce competing chain forks.
	s.Schedule(sim.Epoch+4_000, func() {
		s.Partition([]env.NodeID{"a1"}, []env.NodeID{"a2", "a3"})
		_, _, _ = nodes["a1"].Store().AddAUM(f.revokeFwdRaw)
		_, _, _ = nodes["a1"].Store().AddAUM(f.forkLowRaw)
		submit(u1TieB, nil)
		submit(resOp, nil)
		submit(grpOp, nil)
		// Step a1's clock backwards by 12 minutes to stress cache validity bounds.
		s.SetClock("a1", -720_000, 1500)
	})
	s.Schedule(sim.Epoch+10_000, func() {
		submit(d2Put, nil)
		submit(u1Good, nil)
		submit(n1Op, nil)
		submit(d1Copy, nil)
		// Submit the heavier full-revocation branch on a2.
		_, _, _ = nodes["a2"].Store().AddAUM(f.revokeFulRaw)
		_, _, _ = nodes["a2"].Store().AddAUM(f.addLateRaw)
		_, _ = nodes["a2"].SubmitLocal(lateOp, nil)
		// Check Replay == full evaluation mid-partition on every live node.
		for _, id := range allIDs {
			if s.Up(id) {
				if err := checkReplayMatchesFull(t, id, nodes[id].Store(), hlc.New(s.Now(), 0)); err != nil {
					invariantErr = err
				}
			}
		}
	})
	s.Schedule(sim.Epoch+16_000, func() {
		s.Heal()
		s.Block("a2", "a3")
		submit(d1Rev, nil)
		// Step a2 forward past MaxFutureMs, a3 backward.
		s.SetClock("a2", 420_000, -1000)
		s.SetClock("a3", -300_000, 2000)
		_, _, _ = nodes["a3"].Store().AddAUM(f.forkHighRaw)
	})
	// Crash & restart every authority at least once.
	for i, victim := range allIDs {
		at := sim.Epoch + int64(22_000+i*12_000)
		v := victim
		s.Schedule(at, func() {
			s.Crash(v, 0)
		})
		s.Schedule(at+4_000, func() {
			s.Restart(v)
			if err := checkReplayMatchesFull(t, v, nodes[v].Store(), hlc.New(s.Now(), 0)); err != nil {
				invariantErr = err
			}
		})
	}
	s.Schedule(sim.Epoch+60_000, func() {
		s.Heal()
	})

	// Run well past the future op window (MaxFutureMs + 90s = 390s) and allow convergence.
	s.RunFor(480_000)
	if err := s.Err(); err != nil {
		return s.TraceHash(), err
	}

	evalNow := hlc.New(s.Now(), 0)
	if err := checkAllConverged(t, allIDs, nodes, evalNow); err != nil {
		return s.TraceHash(), err
	}

	// Verify semantic outcome: winning chain head is addLateH (heavier full-revocation
	// branch), revokedAdmin's op did NOT win, d1 is revoked, d2 tombstoned, u2Future applied.
	st0 := nodes["a1"].Store()
	head, _ := st0.ChainHead()
	if head != f.addLateH {
		return s.TraceHash(), fmt.Errorf("expected winning head %x (addLateH), got %x", f.addLateH[:4], head[:4])
	}
	ev, err := buildFreshEvaluator(t, st0, evalNow)
	if err != nil {
		return s.TraceHash(), err
	}
	mat := ev.State()
	if !mat.Revoked[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(dev1)}] {
		return s.TraceHash(), fmt.Errorf("dev1 not revoked after convergence")
	}
	if _, alive := mat.Entities[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(dev2)}]; alive {
		return s.TraceHash(), fmt.Errorf("dev2 should be tombstoned after convergence")
	}
	if _, ok := mat.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(user2)}]; !ok {
		return s.TraceHash(), fmt.Errorf("future op for user2 did not apply after time advanced")
	}
	u1Fields := mat.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(user1)}]
	var name string
	if err := cbor.Unmarshal(u1Fields[oplog.UserDisplayName], &name); err != nil {
		return s.TraceHash(), err
	}
	if name == "written-by-soon-full-revoked" {
		return s.TraceHash(), fmt.Errorf("full-revoked admin op survived in user1 display_name")
	}
	return s.TraceHash(), nil
}

func TestSimOplogConvergenceChaos(t *testing.T) {
	sim.RunSeeds(t, simSeeds(40), func(seed uint64, _ bool) error {
		_, err := runOplogConvergenceChaos(t, seed)
		return err
	})
}

func TestSimOplogConvergenceChaosDeterministic(t *testing.T) {
	h1, err1 := runOplogConvergenceChaos(t, 7)
	if err1 != nil {
		t.Fatalf("run 1: %v", err1)
	}
	h2, err2 := runOplogConvergenceChaos(t, 7)
	if err2 != nil {
		t.Fatalf("run 2: %v", err2)
	}
	if h1 != h2 {
		t.Fatalf("nondeterministic trace: %s vs %s", h1, h2)
	}
}

// runSecretRotationScenario replicates User.cred_gen / cred_grace,
// Device.slot_gen / slot_grace, and AwgLease rotations across 3 partitioned,
// skewed, restarting authorities, verifying window/InstalledSet/AWG/derivation
// invariants at grace boundaries and after convergence.
func runSecretRotationScenario(t *testing.T, seed uint64) error {
	f := newSimRichFixture(t)
	s := sim.New(seed)
	r := s.Rand()
	s.Net = sim.NetConfig{
		Loss:      0.05 + r.Float64()*0.15,
		Dup:       0.10 + r.Float64()*0.25,
		MinDelay:  1,
		MaxDelay:  40 + r.Int64N(100),
		TailProb:  0.10 + r.Float64()*0.15,
		TailDelay: 100 + r.Int64N(300),
	}

	allIDs, nodes := makeSimAuthorities(s, f.netID, f.aumRaw)
	for _, id := range allIDs {
		s.SetClock(id, r.Int64N(240_001)-120_000, r.Int64N(2001)-1000)
	}

	ob := newOpBuilder(t, f.netID)
	nodeID := bytes.Repeat([]byte{0x55}, 32)
	userID := bytes.Repeat([]byte{0x07}, 16)
	devID := bytes.Repeat([]byte{0xD7}, 16)
	master := bytes.Repeat([]byte{0x42}, 32)
	pseudo, err := creds.PseudoSecret(master, f.netID[:])
	if err != nil {
		return err
	}
	uid, err := creds.UID(pseudo, nodeID, userID)
	if err != nil {
		return err
	}
	pool, err := creds.ParsePool("10.77.0.0/16", "fd00:77::/64")
	if err != nil {
		return err
	}

	// Allocate two distinct AWG leases for slot_gen 0 and 1.
	addr0, err := pool.Allocate(nil, uid, 0, 0)
	if err != nil {
		return err
	}
	addr1, err := pool.Allocate([]netip.Addr{addr0.IPv4}, uid, 0, 1)
	if err != nil {
		return err
	}
	ip0, ip1 := addr0.IPv4, addr1.IPv4
	if ip0 == ip1 {
		return fmt.Errorf("allocated duplicate AWG IPv4 %s", ip0)
	}
	lease0ID := oplog.AwgLeaseID(nodeID, uid, 0, 0)
	lease1ID := oplog.AwgLeaseID(nodeID, uid, 0, 1)

	t0 := sim.Epoch / 1000
	uInit, uH := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+100, 0).Uint64(),
		oplog.EntityUser, userID, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.UserDisplayName: mustEncode(t, "rot-user"),
			oplog.UserStatus:      mustEncode(t, uint64(1)),
			oplog.UserCredGen:     mustEncode(t, uint64(0)),
			oplog.UserCredGrace:   mustEncode(t, uint64(0)),
		})
	dInit, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+200, 0).Uint64(),
		oplog.EntityDevice, devID, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.DeviceUser:      mustEncode(t, userID),
			oplog.DeviceKind:      mustEncode(t, uint64(1)),
			oplog.DeviceSlot:      mustEncode(t, uint64(0)),
			oplog.DeviceSlotGen:   mustEncode(t, uint64(0)),
			oplog.DeviceSlotGrace: mustEncode(t, uint64(0)),
		}, uH)
	l0Op, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(sim.Epoch+300, 0).Uint64(),
		oplog.EntityAwgLease, lease0ID[:], oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.AwgLeaseNode:    mustEncode(t, nodeID),
			oplog.AwgLeaseUID:     mustEncode(t, uid),
			oplog.AwgLeaseSlot:    mustEncode(t, uint64(0)),
			oplog.AwgLeaseSlotGen: mustEncode(t, uint64(0)),
			oplog.AwgLeaseIPv4:    mustEncode(t, ip0.AsSlice()),
		})

	// Planned rotation of c (0->1, grace 120s) and c_d (0->1, grace 180s).
	cRotAt := t0 + 10
	cdRotAt := t0 + 12
	planned := seed%2 == 0
	cGrace := uint64(0)
	cdGrace := uint64(0)
	if planned {
		cGrace = 120
		cdGrace = 180
	}
	uRot, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(cRotAt*1000, 0).Uint64(),
		oplog.EntityUser, userID, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.UserCredGen:   mustEncode(t, uint64(1)),
			oplog.UserCredGrace: mustEncode(t, cGrace),
		})
	dRot, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(cdRotAt*1000, 0).Uint64(),
		oplog.EntityDevice, devID, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.DeviceSlotGen:   mustEncode(t, uint64(1)),
			oplog.DeviceSlotGrace: mustEncode(t, cdGrace),
		})
	l1Op, _ := ob.build(f.admin2, 1, f.baseHead, hlc.New(cdRotAt*1000, 1).Uint64(),
		oplog.EntityAwgLease, lease1ID[:], oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.AwgLeaseNode:    mustEncode(t, nodeID),
			oplog.AwgLeaseUID:     mustEncode(t, uid),
			oplog.AwgLeaseSlot:    mustEncode(t, uint64(0)),
			oplog.AwgLeaseSlotGen: mustEncode(t, uint64(1)),
			oplog.AwgLeaseIPv4:    mustEncode(t, ip1.AsSlice()),
		})

	submit := func(raw []byte) {
		var up []env.NodeID
		for _, id := range allIDs {
			if s.Up(id) {
				up = append(up, id)
			}
		}
		if len(up) > 0 {
			_, _ = nodes[up[r.IntN(len(up))]].SubmitLocal(raw, nil)
		}
	}

	s.Schedule(sim.Epoch+200, func() {
		submit(uInit)
		submit(dInit)
		submit(l0Op)
	})
	s.Schedule(sim.Epoch+5_000, func() {
		s.Partition([]env.NodeID{"a1"}, []env.NodeID{"a2", "a3"})
		submit(uRot)
		s.SetClock("a1", -90_000, 500)
	})
	s.Schedule(sim.Epoch+12_000, func() {
		submit(dRot)
		submit(l1Op)
		s.Crash("a2", 0)
	})
	s.Schedule(sim.Epoch+18_000, func() {
		s.Restart("a2")
		s.Heal()
	})

	s.RunFor(40_000)
	if err := s.Err(); err != nil {
		return err
	}
	evalNow := hlc.New(s.Now(), 0)
	if err := checkAllConverged(t, allIDs, nodes, evalNow); err != nil {
		return err
	}

	// Read rotated state from every authority and assert identical window sets,
	// AWG isolation, boundary transitions, and derived credentials.
	gRotAt := t0 + 10
	gGrace := int64(0)
	if planned {
		gGrace = 90
	}
	readWin := func(st *MemStore, atSec int64) (creds.WindowState, error) {
		mat, err := st.OplogStateSnapshot(evalNow)
		if err != nil {
			return creds.WindowState{}, err
		}
		uf := mat.Entities[oplog.EntityKey{Type: oplog.EntityUser, ID: string(userID)}]
		df := mat.Entities[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(devID)}]
		var c, cg, cd, cdg uint64
		if err := cbor.Unmarshal(uf[oplog.UserCredGen], &c); err != nil {
			return creds.WindowState{}, err
		}
		if err := cbor.Unmarshal(uf[oplog.UserCredGrace], &cg); err != nil {
			return creds.WindowState{}, err
		}
		if err := cbor.Unmarshal(df[oplog.DeviceSlotGen], &cd); err != nil {
			return creds.WindowState{}, err
		}
		if err := cbor.Unmarshal(df[oplog.DeviceSlotGrace], &cdg); err != nil {
			return creds.WindowState{}, err
		}
		return creds.WindowState{
			Now:         atSec,
			Interval:    86400,
			SoftExpiry:  259200,
			G:           1,
			GRotatedAt:  gRotAt,
			GGrace:      gGrace,
			C:           c,
			CChangedAt:  cRotAt,
			CGrace:      int64(cg), //nolint:gosec // G115: small grace seconds
			CD:          cd,
			CDChangedAt: cdRotAt,
			CDGrace:     int64(cdg), //nolint:gosec // G115: small grace seconds
		}, nil
	}

	probeTimes := []int64{t0 + 50, gRotAt + gGrace, cRotAt + int64(cGrace), cdRotAt + int64(cdGrace)} //nolint:gosec // G115: small grace seconds
	for _, atSec := range probeTimes {
		var refV, refA creds.WindowSet
		for i, id := range allIDs {
			ws, err := readWin(nodes[id].Store(), atSec)
			if err != nil {
				return err
			}
			vSet, err := creds.InstalledSet(ws, creds.VLESS)
			if err != nil {
				return err
			}
			aSet, err := creds.InstalledSet(ws, creds.AWG)
			if err != nil {
				return err
			}
			// AWG must never accept g-1, c-1, or non-zero s.
			for _, tp := range aSet.Tuples {
				if tp.G != ws.G || tp.C != ws.C || tp.S != 0 {
					return fmt.Errorf("awg installed forbidden tuple %+v under %+v", tp, ws)
				}
			}
			// Non-AWG InstalledSet must match Accept exactly for (g, c, cd) in {0,1}^3 and nearby slots.
			nowSlot := uint64(atSec) / uint64(ws.Interval) //nolint:gosec // G115: atSec >= sim.Epoch/1000
			vMap := map[creds.Tuple]bool{}
			for _, tp := range vSet.Tuples {
				vMap[tp] = true
			}
			for _, g := range []uint64{0, 1} {
				for _, c := range []uint64{0, 1} {
					for _, cd := range []uint64{0, 1} {
						for sVal := nowSlot - 4; sVal <= nowSlot+2; sVal++ {
							tp := creds.Tuple{G: g, C: c, CD: cd, S: sVal}
							reason, err := creds.Accept(ws, tp)
							if err != nil {
								return err
							}
							want := reason == creds.ReasonOK
							if vMap[tp] != want {
								return fmt.Errorf("vless InstalledSet/Accept mismatch for %+v at %d: inSet=%v reason=%s", tp, atSec, vMap[tp], reason)
							}
						}
					}
				}
			}
			if i == 0 {
				refV, refA = vSet, aSet
			} else if !slices.Equal(vSet.Tuples, refV.Tuples) || !slices.Equal(aSet.Tuples, refA.Tuples) {
				return fmt.Errorf("window set mismatch at %d between %s and %s", atSec, allIDs[0], id)
			}
			// Verify grace boundary drops old generation at NextChangeAt.
			if atSec == gRotAt+gGrace && planned {
				for _, tp := range vSet.Tuples {
					if tp.G == 0 {
						return fmt.Errorf("vless kept g=0 at exact g_grace expiry %d", atSec)
					}
				}
			}
			if atSec == cRotAt+int64(cGrace) { //nolint:gosec // G115: small grace seconds
				for _, tp := range vSet.Tuples {
					if tp.C == 0 {
						return fmt.Errorf("vless kept c=0 at exact c_grace expiry %d", atSec)
					}
				}
			}
			if atSec == cdRotAt+int64(cdGrace) { //nolint:gosec // G115: small grace seconds
				for _, tp := range aSet.Tuples {
					if tp.CD == 0 {
						return fmt.Errorf("awg kept cd=0 at exact cd_grace expiry %d", atSec)
					}
				}
			}
		}
	}

	// Verify key separation between generation 0 and 1, and identical derivation across nodes.
	cs0, _ := creds.CredSecret(master, f.netID[:], 0)
	cs1, _ := creds.CredSecret(master, f.netID[:], 1)
	kn0, _ := creds.NodeKey(cs0, nodeID)
	kn1, _ := creds.NodeKey(cs1, nodeID)
	c0, _ := creds.Cred(kn0, uid, 0, 0, 0, 0)
	c1, _ := creds.Cred(kn1, uid, 0, 1, 1, 0)
	if bytes.Equal(c0, c1) {
		return fmt.Errorf("rotated cred equals old cred")
	}
	return nil
}

func TestSimSecretRotationInvariants(t *testing.T) {
	sim.RunSeeds(t, simSeeds(40), func(seed uint64, _ bool) error {
		return runSecretRotationScenario(t, seed)
	})
}

func checkQuotaDecisionInvariants(d quota.Decision) error {
	for _, c := range d.Consumers {
		if c.Alloc > c.Demand {
			return fmt.Errorf("consumer %s alloc %d > demand %d", c.ID, c.Alloc, c.Demand)
		}
		if c.Alloc > c.Limit {
			return fmt.Errorf("consumer %s alloc %d > limit %d", c.ID, c.Alloc, c.Limit)
		}
	}
	switch d.Mode {
	case quota.ModePaced, quota.ModeReserve:
		sum := new(big.Int)
		for _, c := range d.Consumers {
			sum.Add(sum, new(big.Int).SetUint64(c.Alloc))
		}
		if sum.Cmp(new(big.Int).SetUint64(d.Rate)) > 0 {
			return fmt.Errorf("sum(alloc)=%s > rate=%d", sum, d.Rate)
		}
		for _, p := range d.Pools {
			if p.Entitlement > d.Remaining {
				return fmt.Errorf("pool %s entitlement %d > remaining %d", p.ID, p.Entitlement, d.Remaining)
			}
		}
		if d.Quota != 0 && d.Remaining > d.Quota {
			return fmt.Errorf("remaining %d > quota %d", d.Remaining, d.Quota)
		}
	case quota.ModeShare:
		if d.Share == nil {
			return fmt.Errorf("share mode without share outcome")
		}
		var total uint64
		for _, o := range d.Share.Offers {
			if total > ^uint64(0)-o.Allowance {
				return fmt.Errorf("share total overflow")
			}
			total += o.Allowance
		}
		if total > d.Share.Surplus {
			return fmt.Errorf("share total %d > surplus %d", total, d.Share.Surplus)
		}
	}
	return nil
}

func checkSeatProjectionInvariants(ev *oplog.Evaluator, proj *oplog.SeatProjection) error {
	st := ev.State()
	seen := map[string]bool{}
	for _, sv := range proj.Seats {
		key := fmt.Sprintf("%x:%d", sv.Resource, sv.SeatIdx)
		if seen[key] {
			return fmt.Errorf("duplicate seat view for %s", key)
		}
		seen[key] = true
		if sv.Compiled {
			if sv.State != oplog.SeatActive && sv.State != oplog.SeatDraining {
				return fmt.Errorf("compiled seat %s has state %d", key, sv.State)
			}
			switch sv.Holder.Kind {
			case oplog.HolderDevice:
				df, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityDevice, ID: string(sv.Holder.ID)}]
				if !ok {
					return fmt.Errorf("compiled seat %s held by missing/revoked device", key)
				}
				var slot uint64
				if err := cbor.Unmarshal(df[oplog.DeviceSlot], &slot); err != nil || slot != sv.Holder.Slot {
					return fmt.Errorf("compiled seat %s slot mismatch", key)
				}
			case oplog.HolderNode:
				if _, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityNode, ID: string(sv.Holder.ID)}]; !ok {
					return fmt.Errorf("compiled seat %s held by missing/revoked node", key)
				}
			}
		}
	}
	return nil
}

// runSeatAndQuotaScenario replicates Resource, User, Device, Node, Group,
// QuotaPool, and competing/chained SeatLease epochs across 3 authorities with
// partitions, reordering, duplication, clock skew, and crashes/restarts.
func runSeatAndQuotaScenario(t *testing.T, seed uint64) error {
	f := newSimRichFixture(t)
	s := sim.New(seed)
	r := s.Rand()
	s.Net = sim.NetConfig{
		Loss:      0.08 + r.Float64()*0.15,
		Dup:       0.12 + r.Float64()*0.25,
		MinDelay:  1,
		MaxDelay:  45 + r.Int64N(120),
		TailProb:  0.10 + r.Float64()*0.18,
		TailDelay: 120 + r.Int64N(360),
	}

	allIDs, nodes := makeSimAuthorities(s, f.netID, f.aumRaw)
	for _, id := range allIDs {
		s.SetClock(id, r.Int64N(240_001)-120_000, r.Int64N(2001)-1000)
	}

	ob := newOpBuilder(t, f.netID)
	resNonce := bytes.Repeat([]byte{0x91}, 16)
	resID := oplog.CreatorID(oplog.LabelResourceID, f.adminKID[:], resNonce)
	poolNonce := bytes.Repeat([]byte{0x92}, 16)
	poolID := oplog.CreatorID(oplog.LabelPoolID, f.adminKID[:], poolNonce)
	user1 := bytes.Repeat([]byte{0x21}, 16)
	user2 := bytes.Repeat([]byte{0x22}, 16)
	dev1 := bytes.Repeat([]byte{0xE1}, 16)
	dev2 := bytes.Repeat([]byte{0xE2}, 16)
	dev3 := bytes.Repeat([]byte{0xE3}, 16)

	const quotaBytes uint64 = 100 * 1_000_000_000
	baseTS := sim.Epoch + 1_000

	resOp, resH := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS, 0).Uint64(),
		oplog.EntityResource, resID, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.ResourceLabel:               mustEncode(t, "ext-sub-sim"),
			oplog.ResourceKind:                mustEncode(t, uint64(1)),
			oplog.ResourceDelivery:            mustEncode(t, uint64(2)), // direct
			oplog.ResourceCapacityMode:        mustEncode(t, uint64(1)),
			oplog.ResourceCapacity:            mustEncode(t, uint64(1)),
			oplog.ResourceQuotaBytes:          mustEncode(t, quotaBytes),
			oplog.ResourceCooldownSec:         mustEncode(t, uint64(30)),
			oplog.ResourceMinDwellSec:         mustEncode(t, uint64(20)),
			oplog.ResourceMaxSourcesPerPeriod: mustEncode(t, uint64(2)),
			oplog.ResourceSourcePeriodSec:     mustEncode(t, uint64(3600)),
			oplog.ResourceRebindPolicy:        mustEncode(t, uint64(3)),
			oplog.ResourceCreatorKey:          mustEncode(t, f.adminKID[:]),
			oplog.ResourceIDNonce:             mustEncode(t, resNonce),
		})
	poolOp, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+10, 0).Uint64(),
		oplog.EntityQuotaPool, poolID, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.PoolLabel:         mustEncode(t, "vip"),
			oplog.PoolSide:          mustEncode(t, uint64(1)),
			oplog.PoolGuaranteedPPM: mustEncode(t, uint64(600_000)),
			oplog.PoolCeilPPM:       mustEncode(t, uint64(900_000)),
			oplog.PoolWeight:        mustEncode(t, uint64(2)),
			oplog.PoolCreatorKey:    mustEncode(t, f.adminKID[:]),
			oplog.PoolIDNonce:       mustEncode(t, poolNonce),
		})
	u1Op, u1H := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+20, 0).Uint64(),
		oplog.EntityUser, user1, oplog.ActionPut, map[uint64]cbor.RawMessage{oplog.UserDisplayName: mustEncode(t, "u1")})
	u2Op, u2H := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+25, 0).Uint64(),
		oplog.EntityUser, user2, oplog.ActionPut, map[uint64]cbor.RawMessage{oplog.UserDisplayName: mustEncode(t, "u2")})
	d1Op, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+30, 0).Uint64(),
		oplog.EntityDevice, dev1, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.DeviceUser: mustEncode(t, user1), oplog.DeviceKind: mustEncode(t, uint64(1)), oplog.DeviceSlot: mustEncode(t, uint64(0)),
		}, u1H)
	d2Op, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+35, 0).Uint64(),
		oplog.EntityDevice, dev2, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.DeviceUser: mustEncode(t, user2), oplog.DeviceKind: mustEncode(t, uint64(1)), oplog.DeviceSlot: mustEncode(t, uint64(0)),
		}, u2H)
	d3Op, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+40, 0).Uint64(),
		oplog.EntityDevice, dev3, oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.DeviceUser: mustEncode(t, user2), oplog.DeviceKind: mustEncode(t, uint64(1)), oplog.DeviceSlot: mustEncode(t, uint64(1)),
		}, u2H)

	// Epoch 1: anchored assignment to dev1 (wins over unanchored competing assignment to dev2).
	ep1ID := oplog.SeatLeaseID(resID, 0, 1)
	ep1Anchored, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+1000, 0).Uint64(),
		oplog.EntitySeatLease, ep1ID[:], oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.SeatResource:   mustEncode(t, resID),
			oplog.SeatIdx:        mustEncode(t, uint64(0)),
			oplog.SeatEpoch:      mustEncode(t, uint64(1)),
			oplog.SeatHolderKind: mustEncode(t, oplog.HolderDevice),
			oplog.SeatHolderID:   mustEncode(t, dev1),
			oplog.SeatSlot:       mustEncode(t, uint64(0)),
			oplog.SeatState:      mustEncode(t, uint64(oplog.SeatActive)),
		}, resH)
	// Competing unanchored epoch 1 assignment by admin2 with earlier HLC — must LOSE to anchored!
	ep1Unanchored, _ := ob.build(f.admin2, 1, f.baseHead, hlc.New(baseTS+500, 0).Uint64(),
		oplog.EntitySeatLease, ep1ID[:], oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.SeatResource:   mustEncode(t, resID),
			oplog.SeatIdx:        mustEncode(t, uint64(0)),
			oplog.SeatEpoch:      mustEncode(t, uint64(1)),
			oplog.SeatHolderKind: mustEncode(t, oplog.HolderDevice),
			oplog.SeatHolderID:   mustEncode(t, dev2),
			oplog.SeatSlot:       mustEncode(t, uint64(0)),
			oplog.SeatState:      mustEncode(t, uint64(oplog.SeatActive)),
		})
	// Release epoch 1 after min_dwell (20s).
	ep1Rel, ep1RelH := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+25_000, 0).Uint64(),
		oplog.EntitySeatLease, ep1ID[:], oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.SeatState: mustEncode(t, uint64(oplog.SeatReleased)),
		})
	// Premature epoch 2 (only 10s after release < cooldown 30s) — must be blocked!
	ep2BadID := oplog.SeatLeaseID(resID, 0, 2)
	ep2Bad, _ := ob.build(f.admin2, 1, f.baseHead, hlc.New(baseTS+35_000, 0).Uint64(),
		oplog.EntitySeatLease, ep2BadID[:], oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.SeatResource:   mustEncode(t, resID),
			oplog.SeatIdx:        mustEncode(t, uint64(0)),
			oplog.SeatEpoch:      mustEncode(t, uint64(2)),
			oplog.SeatHolderKind: mustEncode(t, oplog.HolderDevice),
			oplog.SeatHolderID:   mustEncode(t, dev2),
			oplog.SeatSlot:       mustEncode(t, uint64(0)),
			oplog.SeatState:      mustEncode(t, uint64(oplog.SeatActive)),
		}, resH, ep1RelH)
	// Valid epoch 3 (after cooldown 30s: 25s + 35s = 60s).
	ep3ID := oplog.SeatLeaseID(resID, 0, 3)
	ep3Good, _ := ob.build(f.admin, 1, f.baseHead, hlc.New(baseTS+60_000, 0).Uint64(),
		oplog.EntitySeatLease, ep3ID[:], oplog.ActionPut, map[uint64]cbor.RawMessage{
			oplog.SeatResource:   mustEncode(t, resID),
			oplog.SeatIdx:        mustEncode(t, uint64(0)),
			oplog.SeatEpoch:      mustEncode(t, uint64(3)),
			oplog.SeatHolderKind: mustEncode(t, oplog.HolderDevice),
			oplog.SeatHolderID:   mustEncode(t, dev3),
			oplog.SeatSlot:       mustEncode(t, uint64(1)),
			oplog.SeatState:      mustEncode(t, uint64(oplog.SeatActive)),
		}, resH, ep1RelH)

	submit := func(raw []byte) {
		var up []env.NodeID
		for _, id := range allIDs {
			if s.Up(id) {
				up = append(up, id)
			}
		}
		if len(up) > 0 {
			_, _ = nodes[up[r.IntN(len(up))]].SubmitLocal(raw, nil)
		}
	}

	var invariantErr error
	lastSeen := map[env.NodeID]struct {
		head  chain.Hash
		ops   uint64
		nowMs int64
	}{}
	s.SetInvariant(func(simCur *sim.Sim) error {
		if invariantErr != nil {
			return invariantErr
		}
		nowMs := simCur.Now()
		now := hlc.New(nowMs, 0)
		for _, id := range allIDs {
			if !simCur.Up(id) {
				continue
			}
			st := nodes[id].Store()
			opCnt := st.OpCount()
			if opCnt == 0 {
				continue
			}
			head, _ := st.ChainHead()
			key := struct {
				head  chain.Hash
				ops   uint64
				nowMs int64
			}{head: head, ops: opCnt, nowMs: nowMs / 1000}
			if prev, ok := lastSeen[id]; ok && prev == key {
				continue
			}
			lastSeen[id] = key
			ev, err := buildFreshEvaluator(t, st, now)
			if err != nil {
				continue
			}
			if err := checkSeatProjectionInvariants(ev, ev.Seats()); err != nil {
				invariantErr = fmt.Errorf("%s: %w", id, err)
				return invariantErr
			}
		}
		return nil
	})

	// Deliver ops scrambled across partitions and restarts.
	s.Schedule(sim.Epoch+200, func() {
		submit(ep1Unanchored)
		submit(resOp)
		submit(poolOp)
		submit(u1Op)
		submit(u2Op)
		submit(d1Op)
		submit(d2Op)
		submit(d3Op)
	})
	s.Schedule(sim.Epoch+4_000, func() {
		s.Partition([]env.NodeID{"a1", "a2"}, []env.NodeID{"a3"})
		submit(ep1Anchored)
		submit(ep2Bad) // arrives before ep1Rel
	})
	s.Schedule(sim.Epoch+10_000, func() {
		submit(ep3Good)
		submit(ep1Rel)
		s.Crash("a1", 0)
	})
	s.Schedule(sim.Epoch+16_000, func() {
		s.Restart("a1")
		s.SetClock("a3", -60_000, 1500)
		s.Heal()
	})

	s.RunFor(120_000)
	if err := s.Err(); err != nil {
		return err
	}

	evalNow := hlc.New(s.Now(), 0)
	if err := checkAllConverged(t, allIDs, nodes, evalNow); err != nil {
		return err
	}

	// Verify final seat projection: epoch 3 (dev3) won, ep2Bad blocked, ep1Unanchored flagged.
	ev, err := buildFreshEvaluator(t, nodes["a1"].Store(), evalNow)
	if err != nil {
		return err
	}
	proj := ev.Seats()
	sv, ok := proj.Seat(resID, 0)
	if !ok {
		return fmt.Errorf("missing seat (resID, 0) in converged projection")
	}
	if sv.Epoch != 3 || !bytes.Equal(sv.Holder.ID, dev3) || !sv.Compiled {
		return fmt.Errorf("unexpected winning seat view: epoch=%d holder=%x compiled=%v", sv.Epoch, sv.Holder.ID, sv.Compiled)
	}
	var sawConflict, sawBlocked bool
	for _, a := range proj.Alarms {
		if a.Code == oplog.AlarmSeatConflict {
			sawConflict = true
		}
		if a.Code == oplog.AlarmSeatRebindBlocked {
			sawBlocked = true
		}
	}
	if !sawConflict {
		return fmt.Errorf("expected AlarmSeatConflict for competing unanchored ep1")
	}
	if !sawBlocked {
		return fmt.Errorf("expected AlarmSeatRebindBlocked for premature ep2")
	}

	// Verify quota.Pace evaluated from replicated resource/pool config yields
	// identical, invariant-satisfying decisions on every authority.
	const periodSec = int64(30 * 86400)
	startSec := sim.Epoch / 1000
	var refDec quota.Decision
	for i, id := range allIDs {
		mat, err := nodes[id].Store().OplogStateSnapshot(evalNow)
		if err != nil {
			return err
		}
		rf := mat.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(resID)}]
		pf := mat.Entities[oplog.EntityKey{Type: oplog.EntityQuotaPool, ID: string(poolID)}]
		var q uint64
		var gPPM, cPPM uint32
		if err := cbor.Unmarshal(rf[oplog.ResourceQuotaBytes], &q); err != nil {
			return err
		}
		if err := cbor.Unmarshal(pf[oplog.PoolGuaranteedPPM], &gPPM); err != nil {
			return err
		}
		if err := cbor.Unmarshal(pf[oplog.PoolCeilPPM], &cPPM); err != nil {
			return err
		}
		for _, usedPct := range []uint64{10, 80, 96} {
			in := quota.Input{
				Start:        startSec,
				End:          startSec + periodSec,
				Now:          startSec + periodSec/2,
				QuotaBytes:   q,
				ProviderUsed: q * usedPct / 100,
				BucketSec:    900,
				Pools: []quota.Pool{
					{ID: "vip", Side: quota.SideUsers, GuaranteedPPM: gPPM, CeilPPM: cPPM, Weight: 2},
				},
				Consumers: []quota.Consumer{
					{ID: "u1", Side: quota.SideUsers, Pool: "vip", Used: q * usedPct / 200, History: []uint64{3_000_000_000, 3_000_000_000}, HoldsSeat: true, Beneficiary: true},
					{ID: "u2", Side: quota.SideUsers, Used: q * usedPct / 200, History: []uint64{5_000_000_000, 5_000_000_000}},
				},
			}
			d, err := quota.Pace(in)
			if err != nil {
				return err
			}
			if err := checkQuotaDecisionInvariants(d); err != nil {
				return fmt.Errorf("%s usedPct=%d: %w", id, usedPct, err)
			}
			if usedPct == 96 && d.Mode != quota.ModeReserve {
				return fmt.Errorf("expected ModeReserve at 96%% usage, got %v", d.Mode)
			}
			if i == 0 && usedPct == 80 {
				refDec = d
			} else if i > 0 && usedPct == 80 {
				if d.Mode != refDec.Mode || d.Rate != refDec.Rate || d.Remaining != refDec.Remaining {
					return fmt.Errorf("quota decision mismatch between %s and %s: %+v vs %+v", allIDs[0], id, refDec, d)
				}
			}
		}
	}
	return nil
}

func TestSimSeatAndQuotaInvariants(t *testing.T) {
	sim.RunSeeds(t, simSeeds(40), func(seed uint64, _ bool) error {
		return runSeatAndQuotaScenario(t, seed)
	})
}

// runRandomOplogReplayScenario generates randomized ops (multiple entities,
// actions, deps, incarnations, future timestamps, >MaxCopiesPerOp signature
// copies triggering eviction) across 3 authorities with random chain forks,
// partitions, backward clock steps, and restarts. It asserts incremental
// Replay == full evaluation at every intermediate skewed local time and full
// convergence of chain, op copies, state, and seat projection after healing.
func runRandomOplogReplayScenario(t *testing.T, seed uint64) (string, error) {
	f := newSimRichFixture(t)
	s := sim.New(seed)
	r := s.Rand()
	s.Net = sim.NetConfig{
		Loss:      0.05 + r.Float64()*0.20,
		Dup:       0.10 + r.Float64()*0.25,
		MinDelay:  1,
		MaxDelay:  40 + r.Int64N(120),
		TailProb:  0.10 + r.Float64()*0.20,
		TailDelay: 80 + r.Int64N(300),
	}

	allIDs, nodes := makeSimAuthorities(s, f.netID, f.aumRaw)
	for _, id := range allIDs {
		s.SetClock(id, r.Int64N(900_001)-450_000, r.Int64N(4001)-2000)
	}

	ob := newOpBuilder(t, f.netID)
	signers := []crypto.PrivateKey{f.admin, f.admin2, f.revokedAdmin}
	userIDs := make([][]byte, 4)
	devIDs := make([][]byte, 4)
	for i := range 4 {
		userIDs[i] = bytes.Repeat([]byte{byte(0x40 + i)}, 16)
		devIDs[i] = bytes.Repeat([]byte{byte(0x60 + i)}, 16)
	}

	type genOp struct {
		raw    []byte
		h      oplog.Hash
		signer crypto.PrivateKey
		copies [][]byte
	}
	nOps := 14 + r.IntN(10)
	ops := make([]genOp, 0, nOps)
	var prevHashes []oplog.Hash
	for i := range nOps {
		signer := signers[r.IntN(len(signers))]
		inc := 1 + r.Uint64N(2)
		// Mix past, present, near-boundary, and future timestamps around MaxFutureMs.
		var tsOffset int64
		switch r.IntN(5) {
		case 0:
			tsOffset = -60_000 + r.Int64N(60_000)
		case 1:
			tsOffset = oplog.MaxFutureMs - 5_000 + r.Int64N(10_000)
		case 2:
			tsOffset = oplog.MaxFutureMs + 20_000 + r.Int64N(60_000)
		default:
			tsOffset = r.Int64N(30_000)
		}
		ts := hlc.New(sim.Epoch+tsOffset, uint16(r.IntN(8))).Uint64() //nolint:gosec // G115: IntN(8) fits in uint16

		var deps []oplog.Hash
		if len(prevHashes) > 0 && r.IntN(2) == 0 {
			numDeps := 1 + r.IntN(min(2, len(prevHashes)))
			for range numDeps {
				deps = append(deps, prevHashes[r.IntN(len(prevHashes))])
			}
		}

		var raw []byte
		var h oplog.Hash
		if r.IntN(2) == 0 {
			uid := userIDs[r.IntN(len(userIDs))]
			action := oplog.ActionPut
			var fields map[uint64]cbor.RawMessage
			switch r.IntN(4) {
			case 0:
				action = oplog.ActionTombstone
			default:
				fields = map[uint64]cbor.RawMessage{
					oplog.UserDisplayName: mustEncode(t, fmt.Sprintf("u-%d-%d", seed, i)),
					oplog.UserCredGen:     mustEncode(t, r.Uint64N(3)),
					oplog.UserCredGrace:   mustEncode(t, r.Uint64N(120)),
				}
			}
			raw, h = ob.build(signer, inc, f.baseHead, ts, oplog.EntityUser, uid, action, fields, deps...)
		} else {
			did := devIDs[r.IntN(len(devIDs))]
			uid := userIDs[r.IntN(len(userIDs))]
			action := oplog.ActionPut
			var fields map[uint64]cbor.RawMessage
			switch r.IntN(5) {
			case 0:
				action = oplog.ActionRevoke
			case 1:
				action = oplog.ActionTombstone
			default:
				fields = map[uint64]cbor.RawMessage{
					oplog.DeviceUser:      mustEncode(t, uid),
					oplog.DeviceKind:      mustEncode(t, 1+r.Uint64N(4)),
					oplog.DeviceSlot:      mustEncode(t, r.Uint64N(3)),
					oplog.DeviceSlotGen:   mustEncode(t, r.Uint64N(3)),
					oplog.DeviceSlotGrace: mustEncode(t, r.Uint64N(120)),
				}
			}
			raw, h = ob.build(signer, inc, f.baseHead, ts, oplog.EntityDevice, did, action, fields, deps...)
		}
		var cps [][]byte
		if r.IntN(3) == 0 {
			numCopies := 1 + r.IntN(5) // up to 6 total copies to trigger MaxCopiesPerOp=4 eviction
			for c := range numCopies {
				cps = append(cps, makeOpCopy(t, raw, signer, fmt.Sprintf("rnd-%d-%d-%d", seed, i, c)))
			}
		}
		ops = append(ops, genOp{raw: raw, h: h, signer: signer, copies: cps})
		prevHashes = append(prevHashes, h)
	}

	// Shuffle delivery order.
	r.Shuffle(len(ops), func(i, j int) { ops[i], ops[j] = ops[j], ops[i] })

	var invariantErr error
	pickUp := func() env.NodeID {
		var up []env.NodeID
		for _, id := range allIDs {
			if s.Up(id) {
				up = append(up, id)
			}
		}
		if len(up) == 0 {
			return ""
		}
		return up[r.IntN(len(up))]
	}
	verifyAllReplay := func() {
		if invariantErr != nil {
			return
		}
		globalNow := hlc.New(s.Now(), 0)
		for _, id := range allIDs {
			if !s.Up(id) {
				continue
			}
			st := nodes[id].Store()
			if err := checkReplayMatchesFull(t, id, st, globalNow); err != nil {
				invariantErr = err
				return
			}
			// Also test at a skewed local timestamp (possibly crossing MaxFutureMs boundary).
			skewNow := hlc.New(max(int64(1), s.Now()+r.Int64N(800_000)-400_000), uint16(r.IntN(4))) //nolint:gosec // G115: IntN(4) fits in uint16
			if err := checkReplayMatchesFull(t, id, st, skewNow); err != nil {
				invariantErr = err
				return
			}
		}
	}

	for i, gop := range ops {
		at := sim.Epoch + int64(200+i*1_200)
		goItem := gop
		s.Schedule(at, func() {
			if id := pickUp(); id != "" {
				_, _ = nodes[id].SubmitLocal(goItem.raw, nil)
			}
			for _, cp := range goItem.copies {
				if id := pickUp(); id != "" {
					_, _ = nodes[id].SubmitLocal(cp, nil)
				}
			}
			verifyAllReplay()
		})
	}

	// Random partitions, clock steps, chain fork + full-revocation upgrade, and crashes.
	s.Schedule(sim.Epoch+5_000, func() {
		s.Partition([]env.NodeID{"a1"}, []env.NodeID{"a2", "a3"})
		_, _, _ = nodes["a1"].Store().AddAUM(f.revokeFwdRaw)
		s.SetClock("a1", -600_000, 1500)
		verifyAllReplay()
	})
	s.Schedule(sim.Epoch+12_000, func() {
		_, _, _ = nodes["a2"].Store().AddAUM(f.revokeFulRaw)
		s.SetClock("a2", 450_000, -1500)
		verifyAllReplay()
	})
	victim := allIDs[r.IntN(len(allIDs))]
	s.Schedule(sim.Epoch+16_000, func() {
		s.Crash(victim, 0)
	})
	s.Schedule(sim.Epoch+22_000, func() {
		s.Restart(victim)
		s.SetClock(victim, -400_000, 1000)
		verifyAllReplay()
	})
	s.Schedule(sim.Epoch+30_000, func() {
		s.Heal()
	})

	s.RunFor(450_000)
	if invariantErr != nil {
		return s.TraceHash(), invariantErr
	}
	if err := s.Err(); err != nil {
		return s.TraceHash(), err
	}

	evalNow := hlc.New(s.Now(), 0)
	if err := checkAllConverged(t, allIDs, nodes, evalNow); err != nil {
		return s.TraceHash(), err
	}
	return s.TraceHash(), nil
}

func TestSimRandomOplogReplayAndCopies(t *testing.T) {
	sim.RunSeeds(t, simSeeds(40), func(seed uint64, _ bool) error {
		_, err := runRandomOplogReplayScenario(t, seed)
		return err
	})
}
