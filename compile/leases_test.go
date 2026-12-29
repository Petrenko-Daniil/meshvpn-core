package compile

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"pgregory.net/rapid"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/spec/vectors"
)

// leaseOp signs action a as an op of the fixture owner (who holds
// awg:lease) at unixSec, raised above MinHLC so that it is anchored.
func (f *fixture) leaseOp(t testing.TB, a LeaseAction, unixSec uint64) []byte {
	t.Helper()
	return f.leaseOpAt(t, a, max(hlc.New(int64(unixSec)*1000, 0).Uint64(), a.MinHLC+1)) //nolint:gosec // test constants
}

// leaseOpAt is leaseOp with the op Time ts as given.
func (f *fixture) leaseOpAt(t testing.TB, a LeaseAction, ts uint64) []byte {
	t.Helper()
	netID, _ := f.chain.NetworkID()
	pub := f.owner.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	body := must(a.Body())
	o := &oplog.Op{Version: 1, Network: netID[:], Seq: 1, TrustHead: f.head[:], Time: ts,
		Author: oplog.SignerID{Key: kid[:]}, Body: body, Deps: a.Deps}
	if err := o.Sign(f.owner); err != nil {
		t.Fatal(err)
	}
	return must(o.Encode())
}

// stateAt evaluates raws with metadata taken from the oplog itself.
func (f *fixture) stateAt(t testing.TB, raws [][]byte) *State {
	t.Helper()
	s := oplog.NewSet()
	for _, r := range raws {
		if _, err := s.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	ost := oplog.NewEvaluator(f.chain, s, hlc.New((tLater+86_400)*1000, 0)).State()
	return must(FromOplog(ost, MetaFromOplog(ost)))
}

func opHashOf(t testing.TB, raw []byte) []byte {
	t.Helper()
	h := must(must(oplog.Decode(raw)).Hash())
	return h[:]
}

// withoutLeases drops the fixture's AwgLease ops.
func withoutLeases(_ testing.TB, raws [][]byte) [][]byte {
	var out [][]byte
	for _, r := range raws {
		if must(oplog.Decode(r)).Body.Entity.Type != oplog.EntityAwgLease {
			out = append(out, r)
		}
	}
	return out
}

// checkAWGBook fails if two installed peers of node share an address or a
// slot of an active device has no current AWG peer on node.
func checkAWGBook(t testing.TB, st *State, sec IssuerSecrets, nodeID []byte, now int64) *awgBook {
	t.Helper()
	ns := must(NodeSlots(st, sec, nodeID, now))
	b := &awgBook{byAddr: map[netip.Addr]string{}}
	for _, s := range ns.Slots {
		var cur bool
		for _, p := range s.AWG {
			a, _ := netip.AddrFromSlice(p.IPv4)
			key := fmt.Sprintf("%x/%d/%d", s.UID, s.Slot, p.SlotGen)
			if prev, dup := b.byAddr[a]; dup && prev != key {
				t.Fatalf("address %v installed twice", a)
			}
			b.byAddr[a] = key
			cur = cur || p.SlotGen == s.SlotGen
		}
		if !cur {
			t.Fatalf("slot %x/%d has no current AWG peer: %+v", s.UID, s.Slot, s.AWG)
		}
	}
	return b
}

type awgBook struct{ byAddr map[netip.Addr]string }

func TestPlanLeasesFixtureRelocatesConflictLoser(t *testing.T) {
	f := newFixture(t)
	st := f.stateAt(t, f.ops)
	acts, err := PlanLeases(st, f.sec, tNow, LeasePlanOptions{ReleaseAfter: 600})
	if err != nil {
		t.Fatal(err)
	}
	u1E, u4E := f.uid(t, nodeE, userU1), f.uid(t, nodeE, userU4)
	if len(acts) != 1 || acts[0].Kind != LeaseRelocate || !bytes.Equal(acts[0].UID, u4E) || acts[0].Slot != 0 {
		t.Fatalf("plan = %+v, want one relocate of u4 slot 0", acts)
	}
	a := acts[0]
	var winner, loser *Lease
	for i := range st.Leases {
		l := &st.Leases[i]
		if bytes.Equal(l.UID, u1E) && l.Slot == 0 {
			winner = l
		}
		if bytes.Equal(l.UID, u4E) {
			loser = l
		}
	}
	want := [][]byte{f.meta.NodeAWG[string(nodeE)].OpHash, winner.OpHash, loser.OpHash}
	slices.SortFunc(want, bytes.Compare)
	if !slices.EqualFunc(a.Deps, want, bytes.Equal) {
		t.Fatalf("relocate deps = %x, want pool op and both leases %x", a.Deps, want)
	}
	if a.IPv4 == winner.IPv4 || !pool4.Contains(a.IPv4) {
		t.Fatalf("relocate address %v (winner holds %v)", a.IPv4, winner.IPv4)
	}
	if a.MinHLC != max(winner.HLC, loser.HLC, f.meta.NodeAWG[string(nodeE)].HLC) {
		t.Fatalf("MinHLC = %d", a.MinHLC)
	}

	ops := append(slices.Clone(f.ops), f.leaseOp(t, a, tNow))
	st = f.stateAt(t, ops)
	if again := must(PlanLeases(st, f.sec, tNow, LeasePlanOptions{ReleaseAfter: 600})); len(again) != 0 {
		t.Fatalf("second plan = %+v, want none", again)
	}
	checkAWGBook(t, st, f.sec, nodeE, tNow)
	for i := range st.Leases {
		if l := &st.Leases[i]; bytes.Equal(l.UID, u4E) && (!l.Anchored || l.IPv4 != a.IPv4) {
			t.Fatalf("relocated lease = %+v, want anchored at %v", l, a.IPv4)
		}
	}

	// After c_d_grace of dev-B the lease of (u1, 1, 0) is released.
	acts = must(PlanLeases(st, f.sec, tLater, LeasePlanOptions{ReleaseAfter: 600}))
	if len(acts) != 1 || acts[0].Kind != LeaseRelease || !bytes.Equal(acts[0].UID, u1E) || acts[0].Slot != 1 || acts[0].SlotGen != 0 {
		t.Fatalf("plan after grace = %+v, want release of u1 1/0", acts)
	}
	ops = append(ops, f.leaseOp(t, acts[0], tLater))
	st = f.stateAt(t, ops)
	if again := must(PlanLeases(st, f.sec, tLater, LeasePlanOptions{ReleaseAfter: 600})); len(again) != 0 {
		t.Fatalf("plan after release = %+v, want none", again)
	}
}

func TestPlanLeasesGrantRevokeRelease(t *testing.T) {
	f := newFixture(t)
	ops := withoutLeases(t, f.ops)
	st := f.stateAt(t, ops)
	acts := must(PlanLeases(st, f.sec, tNow, LeasePlanOptions{ReleaseAfter: 600}))
	// Current peers of active slots on E: u1 0/0, u1 1/1, u2 0/0, u4 0/0.
	// u1 1/0 is in c_d_grace but gets no new lease; u3 is suspended; dev-C
	// is revoked; X serves no AWG.
	type pk struct {
		uid      string
		d, cd    uint64
		grantKnd LeaseActionKind
	}
	var got []pk
	addrs := map[netip.Addr]bool{}
	poolOp := f.meta.NodeAWG[string(nodeE)]
	for _, a := range acts {
		got = append(got, pk{string(a.UID), a.Slot, a.SlotGen, a.Kind})
		if addrs[a.IPv4] {
			t.Fatalf("address %v granted twice", a.IPv4)
		}
		addrs[a.IPv4] = true
		if len(a.Deps) != 1 || !bytes.Equal(a.Deps[0], poolOp.OpHash) || a.MinHLC != poolOp.HLC {
			t.Fatalf("grant deps = %x / %d, want the pool op", a.Deps, a.MinHLC)
		}
	}
	u := func(user []byte) string { return string(f.uid(t, nodeE, user)) }
	want := []pk{{u(userU1), 0, 0, LeaseGrant}, {u(userU1), 1, 1, LeaseGrant}, {u(userU2), 0, 0, LeaseGrant}, {u(userU4), 0, 0, LeaseGrant}}
	slices.SortFunc(want, func(a, b pk) int {
		return compareActions(LeaseAction{UID: []byte(a.uid), Slot: a.d, SlotGen: a.cd}, LeaseAction{UID: []byte(b.uid), Slot: b.d, SlotGen: b.cd})
	})
	if !slices.Equal(got, want) {
		t.Fatalf("grants = %+v\nwant %+v", got, want)
	}
	for _, a := range acts {
		ops = append(ops, f.leaseOp(t, a, tNow))
	}
	st = f.stateAt(t, ops)
	if again := must(PlanLeases(st, f.sec, tNow, LeasePlanOptions{ReleaseAfter: 600})); len(again) != 0 {
		t.Fatalf("second plan = %+v, want none", again)
	}
	for _, l := range st.Leases {
		if !l.Anchored {
			t.Fatalf("lease %+v not anchored", l)
		}
	}
	// The leases reach the device credentials and the node peers.
	_, dc := must2(DeviceBundle(st, f.sec, devA, fixtureView(), tNow))
	var awgCred bool
	for _, c := range dc.Creds {
		if string(c.Target) == "e-awg" {
			a, _ := netip.AddrFromSlice(c.Addr4)
			if !addrs[a] || len(c.Addr6) != 16 {
				t.Fatalf("dev-A AWG cred addresses %v / %x", a, c.Addr6)
			}
			awgCred = true
		}
	}
	if !awgCred {
		t.Fatalf("dev-A has no AWG credential: %+v", dc.Creds)
	}
	checkAWGBook(t, st, f.sec, nodeE, tNow)

	// Revoking dev-A releases its lease once the lease is ReleaseAfter old.
	ops = append(ops, f.op(t, oplog.EntityDevice, devA, oplog.ActionRevoke, tNow+10, nil))
	st = f.stateAt(t, ops)
	if acts := must(PlanLeases(st, f.sec, tNow+20, LeasePlanOptions{ReleaseAfter: 600})); len(acts) != 0 {
		t.Fatalf("plan for a young lease = %+v, want none", acts)
	}
	acts = must(PlanLeases(st, f.sec, tNow+600, LeasePlanOptions{ReleaseAfter: 600}))
	if len(acts) != 1 || acts[0].Kind != LeaseRelease || string(acts[0].UID) != u(userU1) || acts[0].Slot != 0 {
		t.Fatalf("plan after revoke = %+v, want release of u1 0/0", acts)
	}
	ops = append(ops, f.leaseOp(t, acts[0], tNow+600))
	st = f.stateAt(t, ops)
	if again := must(PlanLeases(st, f.sec, tNow+600, LeasePlanOptions{ReleaseAfter: 600})); len(again) != 0 {
		t.Fatalf("plan after release = %+v, want none", again)
	}
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

// collidingUser finds a 16-byte user id whose current peer (d = 0, c_d = 0)
// on node has the same first address candidate as target.
func collidingUser(t testing.TB, f *fixture, node []byte, target netip.Addr) []byte {
	t.Helper()
	pool := must(creds.NewPool(pool4, pool6))
	for i := uint64(0); i < 1<<22; i++ {
		u := make([]byte, 16)
		u[0] = 0xc5
		binary.BigEndian.PutUint64(u[8:], i)
		a := must(pool.Allocate(nil, f.uid(t, node, u), 0, 0))
		if a.IPv4 == target {
			return u
		}
	}
	t.Fatal("no colliding user found")
	return nil
}

// TestPlanLeasesTwoAuthoritiesConverge: two authorities with partitioned
// views grant the same address to different peers; after their logs merge
// the loser of the spec order is relocated, concurrent relocations collapse
// by LWW, and the plan becomes empty with no duplicate address.
func TestPlanLeasesTwoAuthoritiesConverge(t *testing.T) {
	f := newFixture(t)
	base := withoutLeases(t, f.ops)
	u1E := f.uid(t, nodeE, userU1)
	target := must(must(creds.NewPool(pool4, pool6)).Allocate(nil, u1E, 0, 0)).IPv4
	u5 := collidingUser(t, f, nodeE, target)
	devG := []byte("dev-G")
	extra := [][]byte{
		f.op(t, oplog.EntityUser, u5, oplog.ActionPut, tChange, map[uint64]any{1: "u5", 2: uint64(1), 3: uint64(0)}),
		f.op(t, oplog.EntityDevice, devG, oplog.ActionPut, tChange, map[uint64]any{1: u5, 2: rep(0x5a), 3: uint64(3), 5: uint64(0), 6: uint64(0)}),
	}
	// View A lacks u5; view B lacks dev-A (u1 slot 0).
	viewA := slices.Clone(base)
	var viewB [][]byte
	for _, r := range base {
		if b := must(oplog.Decode(r)).Body; b.Entity.Type != oplog.EntityDevice || !bytes.Equal(b.Entity.ID, devA) {
			viewB = append(viewB, r)
		}
	}
	viewB = append(viewB, extra...)
	write := func(view [][]byte, at uint64) [][]byte {
		acts := must(PlanLeases(f.stateAt(t, view), f.sec, int64(at), LeasePlanOptions{ReleaseAfter: 600})) //nolint:gosec // test constants
		var out [][]byte
		for _, a := range acts {
			out = append(out, f.leaseOp(t, a, at))
		}
		return out
	}
	opsA, opsB := write(viewA, tNow), write(viewB, tNow+1)
	merged := slices.Concat(base, extra, opsA, opsB)
	st := f.stateAt(t, merged)
	u5E := f.uid(t, nodeE, u5)
	var holders int
	for _, l := range st.Leases {
		if l.IPv4 == target {
			holders++
		}
	}
	if holders != 2 {
		t.Fatalf("want a partition conflict on %v, %d holders", target, holders)
	}
	// Both anchored: the smaller HLC (A's grant to u1) wins; u5 is relocated.
	relA := must(PlanLeases(st, f.sec, tNow+30, LeasePlanOptions{ReleaseAfter: 600}))
	relB := must(PlanLeases(st, f.sec, tNow+31, LeasePlanOptions{ReleaseAfter: 600}))
	if len(relA) != 1 || relA[0].Kind != LeaseRelocate || !bytes.Equal(relA[0].UID, u5E) {
		t.Fatalf("plan on merged view = %+v, want relocate of u5", relA)
	}
	if relA[0].IPv4 != relB[0].IPv4 || len(relA[0].Deps) != 3 {
		t.Fatalf("authorities relocate differently: %+v vs %+v", relA[0], relB[0])
	}
	merged = append(merged, f.leaseOp(t, relA[0], tNow+30), f.leaseOp(t, relB[0], tNow+31))
	st = f.stateAt(t, merged)
	if again := must(PlanLeases(st, f.sec, tNow+40, LeasePlanOptions{ReleaseAfter: 600})); len(again) != 0 {
		t.Fatalf("plan after relocation = %+v, want none", again)
	}
	book := checkAWGBook(t, st, f.sec, nodeE, tNow+40)
	if _, ok := book.byAddr[target]; !ok {
		t.Fatalf("winner lost its address %v", target)
	}
}

// TestLeaseAnchoringFromOplog: an anchored lease (Deps hold the pool op, a
// later HLC) beats an unanchored lease with a lower HLC on the same address,
// computed from real ops (spec/oplog §5.1, vector
// lower_bound_anchored_beats_low_hlc).
func TestLeaseAnchoringFromOplog(t *testing.T) {
	f := newFixture(t)
	ops := withoutLeases(t, f.ops)
	u1E, u2E := f.uid(t, nodeE, userU1), f.uid(t, nodeE, userU2)
	addr := netip.MustParseAddr("10.77.1.2")
	poolOp := f.meta.NodeAWG[string(nodeE)]
	mk := func(uid []byte) LeaseAction {
		id := oplog.AwgLeaseID(nodeE, uid, 0, 0)
		return LeaseAction{Kind: LeaseGrant, ID: id[:], Node: nodeE, UID: uid, IPv4: addr}
	}
	low := mk(u1E) // no Deps: unanchored, HLC far below the pool op
	anch := mk(u2E)
	anch.Deps, anch.MinHLC = [][]byte{poolOp.OpHash}, poolOp.HLC
	ops = append(ops, f.leaseOp(t, low, 1000), f.leaseOp(t, anch, tNow))
	st := f.stateAt(t, ops)
	for _, l := range st.Leases {
		if want := bytes.Equal(l.UID, u2E); l.Anchored != want {
			t.Fatalf("lease %x anchored = %v, want %v", l.UID, l.Anchored, want)
		}
	}
	ns := must(NodeSlots(st, f.sec, nodeE, tNow))
	for _, s := range ns.Slots {
		has := len(s.AWG) > 0
		if want := bytes.Equal(s.UID, u2E); has != want {
			t.Fatalf("slot %x AWG = %+v, want installed=%v", s.UID, s.AWG, want)
		}
	}
	// One tick after the pool op is anchored; the same Time is not (the
	// lease's Time must be greater than every op in its Deps).
	late := mk(u2E)
	late.Deps = [][]byte{poolOp.OpHash}
	raw := f.leaseOpAt(t, late, poolOp.HLC+1)
	st = f.stateAt(t, append(withoutLeases(t, f.ops), raw))
	if !st.Leases[0].Anchored {
		t.Fatal("lease one tick after its pool op is not anchored")
	}
	if st.Leases[0].MaxDepHLC != poolOp.HLC || !bytes.Equal(st.Leases[0].OpHash, opHashOf(t, raw)) {
		t.Fatalf("lease meta = %+v", st.Leases[0])
	}
	st = f.stateAt(t, append(withoutLeases(t, f.ops), f.leaseOpAt(t, late, poolOp.HLC)))
	if st.Leases[0].Anchored {
		t.Fatal("lease at the Time of its pool op is anchored")
	}
}

type pinnedLease struct {
	OpHash    vectors.Hex `json:"op_hash"`
	HLC       uint64      `json:"hlc"`
	Author    vectors.Hex `json:"author"`
	UID       vectors.Hex `json:"uid"`
	D         uint64      `json:"d"`
	CD        uint64      `json:"c_d"`
	IPv4      string      `json:"ipv4"`
	Tombstone bool        `json:"tombstone"`
	Anchored  bool        `json:"anchored"`
}

// TestVectorsAWGPinnedPlannerView runs creds/awg_pinned through the address
// book the planner uses (resolveAWG over compile Leases): the installed
// peers and the conflict losers it would relocate match the vectors. Cases
// with tombstones are left to core/oplog (State drops tombstoned leases).
func TestVectorsAWGPinnedPlannerView(t *testing.T) {
	vectors.MustLoad(t, "creds/awg_pinned").Run(t, func(t *testing.T, c vectors.Case) {
		if _, isErr := c.ExpectError(); isErr {
			t.Skip("error cases are covered by core/creds")
		}
		var ops []pinnedLease
		if err := json.Unmarshal(c.Input["ops"], &ops); err != nil {
			t.Fatal(err)
		}
		var p4, p6 string
		_ = json.Unmarshal(c.Input["ipv4_prefix"], &p4)
		_ = json.Unmarshal(c.Input["ipv6_prefix"], &p6)
		n := &Node{ID: nodeE, AWG: &AWGPub{Pool4: netip.MustParsePrefix(p4), Pool6: netip.MustParsePrefix(p6)}}
		var ls []Lease
		for _, o := range ops {
			if o.Tombstone {
				t.Skip("tombstones are resolved by core/oplog before compile")
			}
			id := oplog.AwgLeaseID(nodeE, o.UID, o.D, o.CD)
			ls = append(ls, Lease{ID: id[:], Node: nodeE, UID: o.UID, Slot: o.D, SlotGen: o.CD,
				IPv4: netip.MustParseAddr(o.IPv4), HLC: o.HLC, Author: o.Author, OpHash: o.OpHash, Anchored: o.Anchored})
		}
		book := must(resolveAWG(n, ls))
		type peerJ struct {
			UID string `json:"uid"`
			D   uint64 `json:"d"`
			CD  uint64 `json:"c_d"`
		}
		type instJ struct {
			UID  string `json:"uid"`
			D    uint64 `json:"d"`
			CD   uint64 `json:"c_d"`
			IPv4 string `json:"ipv4"`
			IPv6 string `json:"ipv6"`
		}
		type confJ struct {
			UID    string `json:"uid"`
			D      uint64 `json:"d"`
			CD     uint64 `json:"c_d"`
			IPv4   string `json:"ipv4"`
			LostTo peerJ  `json:"lost_to"`
		}
		var wantI []instJ
		var wantC []confJ
		if err := json.Unmarshal(c.Expect["installed"], &wantI); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(c.Expect["conflicts"], &wantC); err != nil {
			t.Fatal(err)
		}
		hexOf := func(p creds.Peer) string { return vectors.Hex(p.UID[:]).String() }
		gotI := []instJ{}
		for _, i := range book.installed {
			gotI = append(gotI, instJ{hexOf(i.Peer), i.Peer.D, i.Peer.CD, i.IPv4.String(), i.IPv6.String()})
		}
		gotC := []confJ{}
		for _, x := range book.conflicts {
			gotC = append(gotC, confJ{hexOf(x.Peer), x.Peer.D, x.Peer.CD, x.IPv4.String(), peerJ{hexOf(x.LostTo), x.LostTo.D, x.LostTo.CD}})
		}
		byPeer := func(a, b string, ad, bd, ac, bc uint64) int {
			return compareActions(LeaseAction{UID: []byte(a), Slot: ad, SlotGen: ac}, LeaseAction{UID: []byte(b), Slot: bd, SlotGen: bc})
		}
		slices.SortFunc(gotI, func(a, b instJ) int { return byPeer(a.UID, b.UID, a.D, b.D, a.CD, b.CD) })
		slices.SortFunc(gotC, func(a, b confJ) int { return byPeer(a.UID, b.UID, a.D, b.D, a.CD, b.CD) })
		if wantI == nil {
			wantI = []instJ{}
		}
		if wantC == nil {
			wantC = []confJ{}
		}
		if !slices.Equal(gotI, wantI) || !slices.Equal(gotC, wantC) {
			t.Fatalf("installed %+v\nwant %+v\nconflicts %+v\nwant %+v", gotI, wantI, gotC, wantC)
		}
	})
}

// --- property tests on hand-built states ---

type propNet struct {
	st  *State
	sec IssuerSecrets
	now int64
}

// drawNet draws a node serving AWG, users with devices, and leases whose
// addresses come from a handful of values so that conflicts are common.
func drawNet(rt *rapid.T) propNet {
	pseudo := bytes.Repeat([]byte{0x31}, 32)
	sec := IssuerSecrets{PseudoSecret: pseudo, CredSecrets: map[uint64][]byte{0: bytes.Repeat([]byte{0x32}, 32)}}
	poolOp := LeaseOp{HLC: hlc.New(1_000_000, 0).Uint64(), OpHash: rep(0xee)}
	st := &State{
		Nodes: []Node{{
			ID: nodeE, Roles: []string{RoleEntry},
			Endpoints: []Endpoint{{Ref: []byte("e-awg"), Address: netip.MustParseAddr("192.0.2.10"), Port: 51820, Profile: []byte("p-awg"), Bucket: bucket}},
			AWG:       &AWGPub{PublicKey: rep(0x33), Pool4: pool4, Pool6: pool6, Op: poolOp},
		}},
		Profiles: []Profile{{ID: []byte("p-awg"), Protocol: ProtoAWG}},
	}
	now := int64(2_000_000)
	nUsers := rapid.IntRange(1, 8).Draw(rt, "users")
	addrs := []netip.Addr{
		netip.MustParseAddr("10.77.0.5"), netip.MustParseAddr("10.77.0.6"),
		netip.MustParseAddr("10.77.200.1"), netip.MustParseAddr("10.77.9.9"),
	}
	k := 0
	for i := range nUsers {
		uid := bytes.Repeat([]byte{byte(0x10 + i)}, 16) //nolint:gosec // G115: small loop
		status := uint64(UserActive)
		if rapid.IntRange(0, 5).Draw(rt, "suspended") == 0 {
			status = UserSuspended
		}
		st.Users = append(st.Users, User{ID: uid, Status: status})
		for d := range rapid.IntRange(0, 3).Draw(rt, "devices") {
			gen := uint64(rapid.IntRange(0, 2).Draw(rt, "slot_gen"))                              //nolint:gosec // G115: tiny range
			dev := Device{ID: []byte{byte(i), byte(d)}, User: uid, Slot: uint64(d), SlotGen: gen} //nolint:gosec // G115: tiny range
			if gen > 0 && rapid.Bool().Draw(rt, "grace") {
				dev.CdChangedAt, dev.CdGrace = uint64(now)-10, 3600
			}
			st.Devices = append(st.Devices, dev)
			uN := must(creds.UID(pseudo, nodeE, uid))
			for cd := uint64(0); cd <= gen+1; cd++ {
				if !rapid.Bool().Draw(rt, "has_lease") {
					continue
				}
				k++
				id := oplog.AwgLeaseID(nodeE, uN, uint64(d), cd) //nolint:gosec // G115: tiny range
				ip := addrs[rapid.IntRange(0, len(addrs)-1).Draw(rt, "addr")]
				h := sha256.Sum256([]byte{byte(k)})
				st.Leases = append(st.Leases, Lease{
					ID: id[:], Node: nodeE, UID: uN, Slot: uint64(d), SlotGen: cd, IPv4: ip, //nolint:gosec // G115: tiny range
					HLC:    hlc.New(int64(rapid.IntRange(500_000, 1_900_000).Draw(rt, "hlc")), 0).Uint64(),
					Author: rep(0x70), OpHash: h[:], Anchored: rapid.Bool().Draw(rt, "anchored"),
				})
			}
		}
	}
	return propNet{st: st, sec: sec, now: now}
}

// applyPlan applies acts to a copy of st as the issuer's ops would.
func applyPlan(st *State, acts []LeaseAction, at uint64) *State {
	out := *st
	out.Leases = slices.Clone(st.Leases)
	for i, a := range acts {
		j := slices.IndexFunc(out.Leases, func(l Lease) bool { return bytes.Equal(l.ID, a.ID) })
		if a.Kind == LeaseRelease {
			if j >= 0 {
				out.Leases = slices.Delete(out.Leases, j, j+1)
			}
			continue
		}
		h := sha256.Sum256(append([]byte("applied"), byte(i)))
		l := Lease{ID: a.ID, Node: a.Node, UID: a.UID, Slot: a.Slot, SlotGen: a.SlotGen, IPv4: a.IPv4,
			HLC: max(at, a.MinHLC+1), Author: rep(0x71), OpHash: h[:], Deps: a.Deps, MaxDepHLC: a.MinHLC}
		l.Anchored = slices.ContainsFunc(a.Deps, func(d []byte) bool { return bytes.Equal(d, rep(0xee)) })
		if j >= 0 {
			out.Leases[j] = l
		} else {
			out.Leases = append(out.Leases, l)
		}
	}
	return &out
}

// TestPropertyPlanLeases: for any state, (1) installed peers get no action
// (stability), (2) granted addresses are distinct and free, (3) after the
// plan is applied every current peer of an active slot is installed with no
// duplicate address and planning again changes nothing (idempotence), and
// (4) the plan does not depend on the order of the state's lists.
func TestPropertyPlanLeases(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		n := drawNet(rt)
		opt := LeasePlanOptions{ReleaseAfter: 0}
		acts, err := PlanLeases(n.st, n.sec, n.now, opt)
		if err != nil {
			rt.Fatal(err)
		}
		book := must(resolveAWG(&n.st.Nodes[0], n.st.Leases))
		seen := map[netip.Addr]bool{}
		for _, i := range book.installed {
			seen[i.IPv4] = true
		}
		for _, a := range acts {
			if a.Kind == LeaseRelease {
				continue
			}
			p := peerOf(a.UID, a.Slot, a.SlotGen)
			if _, ok := book.installed[p]; ok {
				rt.Fatalf("installed peer %x/%d/%d got %v", a.UID, a.Slot, a.SlotGen, a.Kind)
			}
			if _, lost := book.conflicts[p]; lost != (a.Kind == LeaseRelocate) {
				rt.Fatalf("kind %v for conflict=%v", a.Kind, lost)
			}
			if seen[a.IPv4] {
				rt.Fatalf("address %v granted while taken", a.IPv4)
			}
			seen[a.IPv4] = true
		}
		st2 := applyPlan(n.st, acts, hlc.New(n.now*1000, 0).Uint64())
		if again := must(PlanLeases(st2, n.sec, n.now, opt)); len(again) != 0 {
			rt.Fatalf("plan after apply = %+v", again)
		}
		book2 := must(resolveAWG(&st2.Nodes[0], st2.Leases))
		x := newIndex(st2)
		for _, r := range activeSlots(st2, x) {
			uN := must(creds.UID(n.sec.PseudoSecret, nodeE, r.user.ID))
			if _, ok := book2.installed[peerOf(uN, r.dev.Slot, r.dev.SlotGen)]; !ok {
				rt.Fatalf("slot %x/%d not installed after apply", uN, r.dev.Slot)
			}
		}
		if len(book2.conflicts) != 0 {
			rt.Fatalf("conflicts after apply: %+v", book2.conflicts)
		}

		perm := *n.st
		perm.Users = rapid.Permutation(n.st.Users).Draw(rt, "pu")
		perm.Devices = rapid.Permutation(n.st.Devices).Draw(rt, "pd")
		perm.Leases = rapid.Permutation(n.st.Leases).Draw(rt, "pl")
		acts2 := must(PlanLeases(&perm, n.sec, n.now, opt))
		if !bytes.Equal(jsonOf(acts2), jsonOf(acts)) {
			rt.Fatalf("plan depends on state order")
		}
	})
}
