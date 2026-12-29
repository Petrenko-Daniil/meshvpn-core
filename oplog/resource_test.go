package oplog

import (
	"bytes"
	"encoding/hex"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
)

// resFixture is a chain with a full-scope admin, an @own-scoped key and an
// authority issuer key of node issuerNode.
type resFixture struct {
	chain      *chain.Chain
	head       chain.Hash
	owner      crypto.PrivateKey // full res:* scopes
	own        crypto.PrivateKey // res:*@own only
	issuer     crypto.PrivateKey // authority issuer key, res:lease
	issuerNode []byte
	webkey     crypto.PrivateKey // users:create only (ADR-0041 addendum)
}

func newResFixture(t testing.TB) *resFixture {
	root, owner, own, issuer, webkey := testKey(t, 1), testKey(t, 2), testKey(t, 4), testKey(t, 5), testKey(t, 6)
	node := bytes.Repeat([]byte{0xab}, 32)
	c := chain.New()
	prev := chain.Hash{}
	add := func(a *chain.AUM) {
		if prev != (chain.Hash{}) {
			a.Prev = prev[:]
		}
		if err := a.Sign(root); err != nil {
			t.Fatal(err)
		}
		raw, _ := a.Encode()
		if out, err := c.Add(raw); err != nil || out != chain.Accepted {
			t.Fatalf("chain: %v %v", out, err)
		}
		prev, _ = a.Hash()
	}
	add(&chain.AUM{Version: 1, Kind: chain.KindGenesis, Key: keyDef(root, chain.RoleRoot, 100, chain.ScopeChain),
		Params: &chain.Params{NetworkName: "res", ChainThreshold: 100}, Created: 1})
	add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Created: 2,
		Key: keyDef(owner, chain.RoleAdmin, 10, "nodes:write", "res:lease", "res:policy", "res:write", "users:write")})
	add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Created: 3,
		Key: keyDef(own, chain.RoleAdmin, 10, "res:lease@own", "res:policy@own", "res:write@own")})
	kd := keyDef(issuer, chain.RoleService, 0, "awg:lease", "res:lease")
	kd.Label = "authority " + hex.EncodeToString(node)
	add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Created: 4, Key: kd})
	add(&chain.AUM{Version: 1, Kind: chain.KindAddKey, Created: 5,
		Key: keyDef(webkey, chain.RoleService, 0, "users:create")})
	return &resFixture{chain: c, head: prev, owner: owner, own: own, issuer: issuer, issuerNode: node, webkey: webkey}
}

func keyIDOf(k crypto.PrivateKey) []byte {
	pub := k.Public()
	kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
	return kid[:]
}

type testOp struct {
	raw []byte
	h   Hash
}

// fataler is the part of testing.TB and *rapid.T that op needs.
type fataler interface {
	Helper()
	Fatal(args ...any)
}

func (f *resFixture) op(t fataler, signer crypto.PrivateKey, etype uint8, id []byte, action uint8,
	fields map[uint64]any, sec int64, deps ...Hash) testOp {
	t.Helper()
	netID, _ := f.chain.NetworkID()
	op := &Op{Version: 1, Network: netID[:], Seq: 1, TrustHead: f.head[:], Time: hlc.New(sec*1000, 0).Uint64(),
		Author: SignerID{Key: keyIDOf(signer)}, Body: OpBody{Entity: EntityRef{Type: etype, ID: id}, Action: action}}
	if fields != nil {
		op.Body.Fields = map[uint64]cbor.RawMessage{}
		for k, v := range fields {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			op.Body.Fields[k] = b
		}
	}
	sortHashes(deps)
	for _, d := range deps {
		op.Deps = append(op.Deps, bytes.Clone(d[:]))
	}
	if err := op.Sign(signer); err != nil {
		t.Fatal(err)
	}
	raw, err := op.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h, _ := op.Hash()
	return testOp{raw: raw, h: h}
}

func sortHashes(hs []Hash) {
	for i := 1; i < len(hs); i++ {
		for j := i; j > 0 && bytes.Compare(hs[j-1][:], hs[j][:]) > 0; j-- {
			hs[j-1], hs[j] = hs[j], hs[j-1]
		}
	}
}

func (f *resFixture) eval(t testing.TB, now int64, ops ...testOp) (*Evaluator, map[Hash]string) {
	t.Helper()
	s := NewSet()
	for _, o := range ops {
		if _, err := s.Add(o.raw); err != nil {
			t.Fatal(err)
		}
	}
	e := NewEvaluator(f.chain, s, hlc.New(now*1000, 0))
	st := map[Hash]string{}
	for _, o := range ops {
		d, _ := Decode(o.raw)
		st[o.h] = e.Status(d)
	}
	return e, st
}

func rid(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

func seatID(r []byte, idx, epoch uint64) []byte { h := SeatLeaseID(r, idx, epoch); return h[:] }

func assign(r []byte, idx, epoch uint64, dev string, slot uint64, state uint8) map[uint64]any {
	return map[uint64]any{SeatResource: r, SeatIdx: idx, SeatEpoch: epoch, SeatHolderKind: HolderDevice,
		SeatHolderID: []byte(dev), SeatSlot: slot, SeatState: state}
}

func wantStatus(t *testing.T, st map[Hash]string, o testOp, want string) {
	t.Helper()
	if st[o.h] != want {
		t.Fatalf("status %q, want %q", st[o.h], want)
	}
}

func TestDerivedIDs(t *testing.T) {
	a := CreatorID(LabelResourceID, bytes.Repeat([]byte{1}, 32), rid(2))
	if len(a) != 16 || bytes.Equal(a, CreatorID(LabelPolicyID, bytes.Repeat([]byte{1}, 32), rid(2))) {
		t.Fatal("creator ids must be 16 bytes and label-separated")
	}
	if SeatLeaseID(rid(1), 0, 1) == SeatLeaseID(rid(1), 1, 0) {
		t.Fatal("seat lease ids collide")
	}
}

func TestAuthorityNode(t *testing.T) {
	node := bytes.Repeat([]byte{0xab}, 32)
	kd := chain.KeyDef{Role: chain.RoleService, Label: "authority " + hex.EncodeToString(node)}
	if got, ok := AuthorityNode(kd); !ok || !bytes.Equal(got, node) {
		t.Fatal("issuer key not recognised")
	}
	for _, bad := range []chain.KeyDef{
		{Role: chain.RoleAdmin, Label: kd.Label},
		{Role: chain.RoleService, Label: "authority " + hex.EncodeToString(node[:31])},
		{Role: chain.RoleService, Label: "Authority " + hex.EncodeToString(node)},
		{Role: chain.RoleService, Label: "authority AB" + hex.EncodeToString(node)[2:]},
	} {
		if _, ok := AuthorityNode(bad); ok {
			t.Fatalf("%+v recognised as issuer", bad)
		}
	}
}

func TestOwnScopes(t *testing.T) {
	f := newResFixture(t)
	ownKey, nonce := keyIDOf(f.own), rid(9)
	r := CreatorID(LabelResourceID, ownKey, nonce)
	create := f.op(t, f.own, EntityResource, r, ActionPut,
		map[uint64]any{ResourceKind: uint64(1), ResourceCreatorKey: ownKey, ResourceIDNonce: nonce}, 1)
	// A resource created for another key and a random-id resource are not owned.
	other := keyIDOf(f.owner)
	foreign := f.op(t, f.own, EntityResource, CreatorID(LabelResourceID, other, nonce), ActionPut,
		map[uint64]any{ResourceKind: uint64(1), ResourceCreatorKey: other, ResourceIDNonce: nonce}, 1)
	random := f.op(t, f.own, EntityResource, rid(3), ActionPut, map[uint64]any{ResourceKind: uint64(1)}, 1)
	edit := f.op(t, f.own, EntityResource, r, ActionPut, map[uint64]any{ResourceLabel: "x"}, 2, create.h)
	editNoDeps := f.op(t, f.own, EntityResource, r, ActionPut, map[uint64]any{ResourceLabel: "y"}, 2)
	lease := f.op(t, f.own, EntitySeatLease, seatID(r, 0, 0), ActionPut, assign(r, 0, 0, "d", 0, SeatActive), 3, create.h)
	leaseNoDeps := f.op(t, f.own, EntitySeatLease, seatID(r, 0, 1), ActionPut, assign(r, 0, 1, "d", 0, SeatActive), 3)
	release := f.op(t, f.own, EntitySeatLease, seatID(r, 0, 0), ActionPut,
		map[uint64]any{SeatState: uint64(SeatReleased)}, 4, lease.h, create.h)
	tomb := f.op(t, f.own, EntitySeatLease, seatID(r, 0, 0), ActionTombstone, nil, 4, create.h)
	pid := CreatorID(LabelPolicyID, ownKey, nonce)
	policy := f.op(t, f.own, EntityResourcePolicy, pid, ActionPut, map[uint64]any{PolicyCreatorKey: ownKey,
		PolicyIDNonce: nonce, PolicyResources: map[uint64]any{1: []any{r}}}, 3, create.h)
	policyTags := f.op(t, f.own, EntityResourcePolicy, pid, ActionPut, map[uint64]any{PolicyCreatorKey: ownKey,
		PolicyIDNonce: nonce, PolicyResources: map[uint64]any{2: []any{"a:b"}}}, 3)
	_, st := f.eval(t, 100, create, foreign, random, edit, editNoDeps, lease, leaseNoDeps, release, tomb, policy, policyTags)
	wantStatus(t, st, create, StatusOK)
	wantStatus(t, st, foreign, "not_owner")
	wantStatus(t, st, random, "not_owner")
	wantStatus(t, st, edit, StatusOK)
	wantStatus(t, st, editNoDeps, "not_owner")
	wantStatus(t, st, lease, StatusOK)
	wantStatus(t, st, leaseNoDeps, "not_owner")
	wantStatus(t, st, release, StatusOK)
	wantStatus(t, st, tomb, "not_owner") // no identity: the lease op is not in Deps
	wantStatus(t, st, policy, StatusOK)
	wantStatus(t, st, policyTags, "not_owner")
}

// TestCreateScope exercises the "users:create" scope of ADR-0041's addendum
// (README §5.2, §6 steps 3, 8c): a key holding only "users:create" may
// create a new User and enroll its first Device, nothing else.
func TestCreateScope(t *testing.T) {
	f := newResFixture(t)
	webKey, nonce := keyIDOf(f.webkey), rid(7)
	uid := CreatorID(LabelUserID, webKey, nonce)
	createUser := f.op(t, f.webkey, EntityUser, uid, ActionPut,
		map[uint64]any{UserDisplayName: "New User", UserCreatorKey: webKey, UserIDNonce: nonce}, 1)

	dnonce := rid(8)
	did := CreatorID(LabelDeviceID, webKey, dnonce)
	createDevice := f.op(t, f.webkey, EntityDevice, did, ActionPut,
		map[uint64]any{DeviceUser: uid, DeviceKind: uint64(1), DeviceSlot: uint64(1), DeviceSlotGen: uint64(1),
			DeviceCreatorKey: webKey, DeviceIDNonce: dnonce},
		1, createUser.h)
	deviceNoDep := f.op(t, f.webkey, EntityDevice,
		CreatorID(LabelDeviceID, webKey, rid(9)), ActionPut,
		map[uint64]any{DeviceUser: uid, DeviceKind: uint64(1), DeviceCreatorKey: webKey, DeviceIDNonce: rid(9)}, 1)

	missingFields := f.op(t, f.webkey, EntityUser, rid(10), ActionPut,
		map[uint64]any{UserDisplayName: "No Nonce"}, 1)

	// An existing User created by the admin key: webkey cannot edit it.
	existing := f.op(t, f.owner, EntityUser, rid(11), ActionPut, map[uint64]any{UserDisplayName: "Alice"}, 1)
	editOther := f.op(t, f.webkey, EntityUser, rid(11), ActionPut, map[uint64]any{UserDisplayName: "Renamed"}, 2)

	selfEdit := f.op(t, f.webkey, EntityUser, uid, ActionPut,
		map[uint64]any{UserDisplayName: "Renamed Self", UserCreatorKey: webKey, UserIDNonce: nonce}, 2, createUser.h)
	tombOwn := f.op(t, f.webkey, EntityUser, uid, ActionTombstone, nil, 2)
	revokeDevice := f.op(t, f.webkey, EntityDevice, did, ActionRevoke, nil, 2)
	groupPut := f.op(t, f.webkey, EntityGroup, rid(12), ActionPut, map[uint64]any{GroupName: "vip"}, 1)

	_, st := f.eval(t, 100, createUser, createDevice, deviceNoDep, missingFields, existing, editOther, selfEdit,
		tombOwn, revokeDevice, groupPut)
	wantStatus(t, st, createUser, StatusOK)
	wantStatus(t, st, createDevice, StatusOK)
	wantStatus(t, st, deviceNoDep, "not_creator")
	wantStatus(t, st, missingFields, "not_creator")
	wantStatus(t, st, existing, StatusOK)
	wantStatus(t, st, editOther, "not_creator")
	wantStatus(t, st, selfEdit, StatusOK)
	wantStatus(t, st, tombOwn, "no_scope")
	wantStatus(t, st, revokeDevice, "no_scope")
	wantStatus(t, st, groupPut, "no_scope")
}

func TestCreateScopeUserFields(t *testing.T) {
	f := newResFixture(t)
	key, nonce := keyIDOf(f.webkey), rid(7)
	uid := CreatorID(LabelUserID, key, nonce)
	for _, tc := range []struct {
		name  string
		field uint64
		value any
	}{
		{"groups", UserGroups, [][]byte{rid(1)}},
		{"tags", UserTags, []string{"vip"}},
		{"clear groups", UserGroups, [][]byte{}},
		{"clear tags", UserTags, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[uint64]any{UserCreatorKey: key, UserIDNonce: nonce, tc.field: tc.value}
			create := f.op(t, f.webkey, EntityUser, uid, ActionPut, fields, 1)
			admin := f.op(t, f.owner, EntityUser, uid, ActionPut, fields, 2)
			edit := f.op(t, f.webkey, EntityUser, uid, ActionPut, fields, 3, admin.h)
			e, st := f.eval(t, 100, create, admin, edit)
			wantStatus(t, st, admin, StatusOK)
			wantStatus(t, st, create, "no_scope")
			wantStatus(t, st, edit, "no_scope")
			if e.State().Winners[EntityKey{EntityUser, string(uid)}][tc.field].OpHash != admin.h {
				t.Fatal("only users:write may set or clear the field")
			}
		})
	}
}

func TestSingleAllocator(t *testing.T) {
	f := newResFixture(t)
	r := rid(1)
	res := f.op(t, f.owner, EntityResource, r, ActionPut,
		map[uint64]any{ResourceKind: uint64(1), ResourceAllocatorNode: f.issuerNode}, 1)
	other := f.op(t, f.owner, EntityResource, r, ActionPut,
		map[uint64]any{ResourceKind: uint64(1), ResourceAllocatorNode: bytes.Repeat([]byte{1}, 32)}, 1)
	ok := f.op(t, f.issuer, EntitySeatLease, seatID(r, 0, 0), ActionPut, assign(r, 0, 0, "d", 0, SeatActive), 2, res.h)
	noDep := f.op(t, f.issuer, EntitySeatLease, seatID(r, 0, 1), ActionPut, assign(r, 0, 1, "d", 0, SeatActive), 2)
	wrong := f.op(t, f.issuer, EntitySeatLease, seatID(r, 0, 2), ActionPut, assign(r, 0, 2, "d", 0, SeatActive), 2, other.h)
	admin := f.op(t, f.owner, EntitySeatLease, seatID(r, 0, 3), ActionPut, assign(r, 0, 3, "d", 0, SeatActive), 2)
	_, st := f.eval(t, 100, res, other, ok, noDep, wrong, admin)
	wantStatus(t, st, ok, StatusOK)
	wantStatus(t, st, noDep, "not_allocator")
	wantStatus(t, st, wrong, "not_allocator")
	wantStatus(t, st, admin, StatusOK)
}

func TestResourceBodyChecks(t *testing.T) {
	f := newResFixture(t)
	r := rid(1)
	cases := []struct {
		name   string
		etype  uint8
		id     []byte
		fields map[uint64]any
		want   string
	}{
		{"short id", EntityResource, []byte{1}, map[uint64]any{ResourceKind: uint64(1)}, "bad_body"},
		{"capacity unlimited", EntityResource, r, map[uint64]any{ResourceCapacityMode: uint64(3), ResourceCapacity: uint64(2)}, "bad_body"},
		{"pool seats alone", EntityResource, r, map[uint64]any{ResourcePoolSeats: uint64(2)}, "bad_body"},
		{"pacing order", EntityResource, r, map[uint64]any{ResourcePacing: map[uint64]any{1: uint64(800000)}}, "bad_body"},
		{"pacing ok", EntityResource, r, map[uint64]any{ResourcePacing: map[uint64]any{1: uint64(100), 9: "x"}}, StatusOK},
		{"period days", EntityResource, r, map[uint64]any{ResourcePeriod: map[uint64]any{1: uint64(0), 2: uint64(1), 3: uint64(5)}}, "bad_body"},
		{"cohort", EntityResource, r, map[uint64]any{ResourceHomeCohort: "UA/AS0"}, "bad_body"},
		{"cohort ok", EntityResource, r, map[uint64]any{ResourceHomeCohort: "UA/AS15895"}, StatusOK},
		{"tag", EntityResource, r, map[uint64]any{ResourceTags: []any{"A"}}, "bad_body"},
		{"holder without state", EntitySeatLease, seatID(r, 0, 0), map[uint64]any{SeatResource: r, SeatIdx: uint64(0),
			SeatEpoch: uint64(0), SeatHolderKind: HolderDevice, SeatHolderID: []byte("d"), SeatSlot: uint64(0)}, "bad_body"},
		{"wrong lease id", EntitySeatLease, seatID(r, 0, 1), assign(r, 0, 0, "d", 0, SeatActive), "bad_body"},
		{"loan of later epoch", EntitySeatLease, seatID(r, 0, 1), map[uint64]any{SeatResource: r, SeatIdx: uint64(0),
			SeatEpoch: uint64(1), SeatLoanOfEpoch: uint64(1)}, "bad_body"},
		{"node holder short", EntitySeatLease, seatID(r, 0, 0), map[uint64]any{SeatResource: r, SeatIdx: uint64(0),
			SeatEpoch: uint64(0), SeatHolderKind: HolderNode, SeatHolderID: []byte("n"), SeatState: uint64(1)}, "bad_body"},
		{"pool ceil", EntityQuotaPool, r, map[uint64]any{PoolGuaranteedPPM: uint64(5), PoolCeilPPM: uint64(4)}, "bad_body"},
		{"shrink dup", EntityResourcePolicy, r, map[uint64]any{PolicyShrinkOrder: []any{uint64(3), uint64(1), uint64(3)}}, "bad_body"},
		{"shrink order", EntityResourcePolicy, r, map[uint64]any{PolicyShrinkOrder: []any{uint64(3), uint64(1)}}, StatusOK},
		{"creator half", EntityQuotaPool, r, map[uint64]any{PoolCreatorKey: bytes.Repeat([]byte{1}, 32)}, "bad_body"},
		{"group kind", EntityGroup, r, map[uint64]any{GroupKind: uint64(3)}, "bad_body"},
		{"user groups", EntityUser, []byte("u"), map[uint64]any{UserGroups: []any{rid(2), rid(1)}}, "bad_body"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := f.op(t, f.owner, c.etype, c.id, ActionPut, c.fields, 1)
			_, st := f.eval(t, 100, o)
			wantStatus(t, st, o, c.want)
		})
	}
}

// seatViews computes the projection and checks that it encodes.
func seatViews(t *testing.T, e *Evaluator) *SeatProjection {
	t.Helper()
	p := e.Seats()
	if _, err := p.Encode(); err != nil {
		t.Fatal(err)
	}
	return p
}

func alarmCodes(p *SeatProjection) map[Hash]string {
	out := map[Hash]string{}
	for _, a := range p.Alarms {
		out[a.Op] = a.Code
	}
	return out
}

func TestSeatProjectionRules(t *testing.T) {
	f := newResFixture(t)
	r := rid(1)
	dev := func(id string, sec int64) testOp {
		return f.op(t, f.owner, EntityDevice, []byte(id), ActionPut, map[uint64]any{DeviceSlot: uint64(0)}, sec)
	}
	da, db := dev("a", 1), dev("b", 1)
	resOp := func(extra map[uint64]any) testOp {
		fl := map[uint64]any{ResourceKind: uint64(1), ResourceDelivery: uint64(1)}
		for k, v := range extra {
			fl[k] = v
		}
		return f.op(t, f.owner, EntityResource, r, ActionPut, fl, 1)
	}

	t.Run("anchored beats earlier unanchored", func(t *testing.T) {
		res := resOp(nil)
		early := f.op(t, f.owner, EntitySeatLease, seatID(r, 0, 0), ActionPut, assign(r, 0, 0, "a", 0, SeatActive), 0)
		late := f.op(t, f.owner, EntitySeatLease, seatID(r, 0, 5), ActionPut, assign(r, 0, 5, "b", 0, SeatActive), 9, res.h)
		e, _ := f.eval(t, 100, da, db, res, early, late)
		p := seatViews(t, e)
		v, ok := p.Seat(r, 0)
		if !ok || v.HolderOp != late.h || !v.Compiled {
			t.Fatalf("view %+v", v)
		}
		if alarmCodes(p)[early.h] != AlarmSeatConflict {
			t.Fatalf("alarms %+v", p.Alarms)
		}
	})

	succession := func(extra map[uint64]any, nextSec int64, gone bool) (*SeatProjection, testOp) {
		res := resOp(extra)
		first := f.op(t, f.owner, EntitySeatLease, seatID(r, 0, 0), ActionPut, assign(r, 0, 0, "a", 0, SeatActive), 2, res.h)
		rel := f.op(t, f.owner, EntitySeatLease, seatID(r, 0, 0), ActionPut,
			map[uint64]any{SeatState: uint64(SeatReleased)}, 3, first.h)
		next := f.op(t, f.owner, EntitySeatLease, seatID(r, 0, 1), ActionPut, assign(r, 0, 1, "b", 0, SeatActive),
			nextSec, res.h, rel.h)
		ops := []testOp{db, res, first, rel, next}
		if !gone {
			ops = append(ops, da)
		}
		e, _ := f.eval(t, 100, ops...)
		return seatViews(t, e), next
	}
	t.Run("after cooldown", func(t *testing.T) {
		p, next := succession(map[uint64]any{ResourceCooldownSec: uint64(5)}, 9, false)
		if v, _ := p.Seat(r, 0); v.HolderOp != next.h || v.Sources != 1 {
			t.Fatalf("view %+v alarms %+v", v, p.Alarms)
		}
	})
	t.Run("cooldown blocks", func(t *testing.T) {
		p, next := succession(map[uint64]any{ResourceCooldownSec: uint64(10)}, 9, false)
		if v, _ := p.Seat(r, 0); v.Epoch != 0 || v.State != SeatReleased || v.Compiled ||
			alarmCodes(p)[next.h] != AlarmSeatRebindBlocked {
			t.Fatalf("view %+v alarms %+v", v, p.Alarms)
		}
	})
	t.Run("never", func(t *testing.T) {
		p, next := succession(map[uint64]any{ResourceRebindPolicy: uint64(1)}, 9, false)
		if alarmCodes(p)[next.h] != AlarmSeatRebindBlocked {
			t.Fatalf("alarms %+v", p.Alarms)
		}
	})
	t.Run("min dwell and gone holder", func(t *testing.T) {
		p, next := succession(map[uint64]any{ResourceMinDwellSec: uint64(100)}, 9, false)
		if alarmCodes(p)[next.h] != AlarmSeatRebindBlocked {
			t.Fatalf("alarms %+v", p.Alarms)
		}
		p, next = succession(map[uint64]any{ResourceMinDwellSec: uint64(100)}, 9, true)
		if v, _ := p.Seat(r, 0); v.HolderOp != next.h {
			t.Fatalf("gone holder must lift min dwell: %+v", p.Alarms)
		}
	})
	t.Run("source budget", func(t *testing.T) {
		p, next := succession(map[uint64]any{ResourceMaxSourcesPerPeriod: uint64(0)}, 9, false)
		if alarmCodes(p)[next.h] != AlarmSeatSourceBudget {
			t.Fatalf("alarms %+v", p.Alarms)
		}
	})
	t.Run("saturating dwell", func(t *testing.T) {
		p, next := succession(map[uint64]any{ResourceMinDwellSec: uint64(maxInt)}, 9, false)
		if alarmCodes(p)[next.h] != AlarmSeatRebindBlocked {
			t.Fatalf("alarms %+v", p.Alarms)
		}
	})
	t.Run("shed and expiry", func(t *testing.T) {
		res := resOp(map[uint64]any{ResourceCapacityMode: uint64(1), ResourceCapacity: uint64(1)})
		s0 := f.op(t, f.owner, EntitySeatLease, seatID(r, 0, 0), ActionPut, assign(r, 0, 0, "a", 0, SeatActive), 2, res.h)
		fl := assign(r, 1, 0, "b", 0, SeatDraining)
		s1 := f.op(t, f.owner, EntitySeatLease, seatID(r, 1, 0), ActionPut, fl, 2, res.h)
		na := assign(r, 0, 0, "a", 0, SeatActive)
		na[SeatNotAfter] = uint64(50)
		exp := f.op(t, f.owner, EntitySeatLease, seatID(r, 0, 0), ActionPut, na, 3, res.h)
		e, _ := f.eval(t, 100, da, db, res, s0, s1)
		p := seatViews(t, e)
		if v, _ := p.Seat(r, 0); !v.Compiled {
			t.Fatal("seat 0 must be compiled")
		}
		if v, _ := p.Seat(r, 1); v.Compiled {
			t.Fatal("seat 1 is shed")
		}
		e, _ = f.eval(t, 100, da, db, res, s0, exp)
		if v, _ := seatViews(t, e).Seat(r, 0); v.Compiled {
			t.Fatal("expired seat compiled")
		}
	})
}

func TestOwnRejectsEmptyTagsAndKindsInResourceSelector(t *testing.T) {
	f := newResFixture(t)
	ownKey := keyIDOf(f.own)
	resNonce := bytes.Repeat([]byte{0x11}, 16)
	resID := CreatorID(LabelResourceID, ownKey, resNonce)
	resOp := f.op(t, f.own, EntityResource, resID, ActionPut, map[uint64]any{
		ResourceLabel:      "own-res",
		ResourceKind:       uint64(1),
		ResourceCreatorKey: ownKey,
		ResourceIDNonce:    resNonce,
	}, 1)

	for _, tc := range []struct {
		name  string
		etype uint8
		label string
		sel   map[uint64]any
	}{
		{"policy empty tags", EntityResourcePolicy, LabelPolicyID, map[uint64]any{1: [][]byte{resID}, 2: []string{}}},
		{"policy empty kinds", EntityResourcePolicy, LabelPolicyID, map[uint64]any{1: [][]byte{resID}, 3: []uint64{}}},
		{"pool empty tags", EntityQuotaPool, LabelPoolID, map[uint64]any{1: [][]byte{resID}, 2: []string{}}},
		{"pool empty kinds", EntityQuotaPool, LabelPoolID, map[uint64]any{1: [][]byte{resID}, 3: []uint64{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nonce := bytes.Repeat([]byte{0x22}, 16)
			id := CreatorID(tc.label, ownKey, nonce)
			op := f.op(t, f.own, tc.etype, id, ActionPut, map[uint64]any{
				PolicyResources:  tc.sel,
				PolicyCreatorKey: ownKey,
				PolicyIDNonce:    nonce,
			}, 2, resOp.h)
			_, st := f.eval(t, 10, resOp, op)
			if got := st[op.h]; got != "not_owner" {
				t.Fatalf("status = %q, want not_owner", got)
			}
		})
	}
}
