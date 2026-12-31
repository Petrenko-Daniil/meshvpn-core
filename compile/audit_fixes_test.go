package compile

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

func nodeSlot(ns *bundle.NodeSlots, uid []byte, d uint64) *bundle.NodeSlot {
	for i := range ns.Slots {
		if string(ns.Slots[i].UID) == string(uid) && ns.Slots[i].Slot == d {
			return &ns.Slots[i]
		}
	}
	return nil
}

// TestRetiredSlotNotReused: credentials do not depend on device_id, so a
// device that takes over the (user, d, c_d) of a revoked or tombstoned
// device would hand the removed device its access back. Such a device gets
// no slot until its slot_gen is above every retired c_d of that slot, and
// then never with a grace window that reopens the retired c_d.
func TestRetiredSlotNotReused(t *testing.T) {
	devG, devZ := []byte("dev-G"), []byte("dev-Z")
	devPut := func(f *fixture, t *testing.T, id []byte, at, slot, gen, grace uint64) {
		fl := map[uint64]any{1: userU1, 2: rep(0x60), 3: uint64(3), 5: slot, 6: gen}
		if grace > 0 {
			fl[8] = grace
		}
		f.put(t, oplog.EntityDevice, id, at, fl)
		f.meta.SlotGen[string(id)] = Change{At: at, Grace: grace}
	}
	inactive := func(t *testing.T, f *fixture, st *State, dev []byte, d uint64) {
		t.Helper()
		if _, _, err := DeviceBundle(st, f.sec, dev, fixtureView(), tNow); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("device %s on a retired slot got a bundle: %v", dev, err)
		}
		ns := must(NodeSlots(st, f.sec, nodeE, tNow))
		if s := nodeSlot(ns, f.uid(t, nodeE, userU1), d); s != nil {
			t.Fatalf("retired slot %d is back in NodeSlots: %+v", d, s)
		}
	}

	t.Run("new device on a revoked slot", func(t *testing.T) {
		f := newFixture(t) // dev-C (u1, d 2, c_d 0) is revoked at tChange
		devPut(f, t, devG, tChange+10, 2, 0, 0)
		inactive(t, f, f.state(t, f.ops), devG, 2)
	})
	t.Run("collision loser after the winner is revoked", func(t *testing.T) {
		f := newFixture(t) // dev-A holds (u1, d 0, c_d 0)
		devPut(f, t, devZ, tChange+10, 0, 0, 0)
		f.op(t, oplog.EntityDevice, devA, oplog.ActionRevoke, tChange+20, nil)
		inactive(t, f, f.state(t, f.ops), devZ, 0)
	})
	t.Run("new device on a tombstoned slot", func(t *testing.T) {
		f := newFixture(t)
		f.op(t, oplog.EntityDevice, devA, oplog.ActionTombstone, tChange+10, nil)
		devPut(f, t, devG, tChange+20, 0, 0, 0)
		inactive(t, f, f.state(t, f.ops), devG, 0)
	})
	t.Run("later edits cannot hide a retired generation", func(t *testing.T) {
		f := newFixture(t)
		f.op(t, oplog.EntityDevice, devB, oplog.ActionTombstone, tChange+10, nil)
		devPut(f, t, devB, tChange+20, 3, 0, 0)
		devPut(f, t, devG, tChange+30, 1, 1, 0)
		inactive(t, f, f.state(t, f.ops), devG, 1)
	})
	t.Run("bumped slot_gen without the retired generation", func(t *testing.T) {
		f := newFixture(t)
		devPut(f, t, devG, tChange+10, 2, 1, 86_400)
		st := f.state(t, f.ops)
		if _, _, err := DeviceBundle(st, f.sec, devG, fixtureView(), tNow); err != nil {
			t.Fatalf("device on a bumped slot_gen: %v", err)
		}
		ns := must(NodeSlots(st, f.sec, nodeE, tNow))
		s := nodeSlot(ns, f.uid(t, nodeE, userU1), 2)
		if s == nil || s.SlotGen != 1 {
			t.Fatalf("slot 2 = %+v, want c_d 1", s)
		}
		if s.CdGrace != 0 {
			t.Fatalf("CdGrace = %d: the grace window would reopen the revoked c_d 0", s.CdGrace)
		}
	})
}

func TestRetiredSlotReplay(t *testing.T) {
	f := newFixture(t)
	set := oplog.NewSet()
	now := hlc.New(tNow*1000, 0)
	for _, raw := range f.ops {
		must(set.Add(raw))
	}
	replay, before := oplog.NewReplay(f.chain, set, now)
	// Receive the revoke before a slot change that predates it.
	must(set.Add(f.op(t, oplog.EntityDevice, devB, oplog.ActionRevoke, tChange+20, nil)))
	first, ok := replay.Update(now)
	if !ok || len(first.RetiredSlots[string(devB)]) != 1 {
		t.Fatal("replay did not retire the revoked slot")
	}
	must(set.Add(f.op(t, oplog.EntityDevice, devB, oplog.ActionPut, tChange+10,
		map[uint64]any{oplog.DeviceSlot: uint64(7)})))
	after, ok := replay.Update(now)
	want := []oplog.RetiredSlot{{User: string(userU1), Slot: 1, SlotGen: 1}, {User: string(userU1), Slot: 7, SlotGen: 1}}
	if !ok || !slices.Equal(after.RetiredSlots[string(devB)], want) {
		t.Fatal("lost prior slot after incremental replay")
	}
	if len(before.RetiredSlots[string(devB)]) != 0 || len(first.RetiredSlots[string(devB)]) != 1 {
		t.Fatal("replay mutated prior snapshots")
	}
}

func TestIncompletePutDoesNotRestoreAccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		typ    uint8
		id     []byte
		fields map[uint64]any
	}{
		{"display name only", oplog.EntityUser, userU1, map[uint64]any{1: "rename"}},
		{"missing status", oplog.EntityUser, userU1, map[uint64]any{3: uint64(1)}},
		{"missing cred_gen", oplog.EntityUser, userU1, map[uint64]any{2: uint64(UserActive)}},
		{"owner only", oplog.EntityDevice, devA, map[uint64]any{1: userU1}},
		{"missing slot", oplog.EntityDevice, devA, map[uint64]any{1: userU1, 2: rep(0x55), 6: uint64(1)}},
		{"missing slot_gen", oplog.EntityDevice, devA, map[uint64]any{1: userU1, 2: rep(0x55), 5: uint64(4)}},
		{"missing box key", oplog.EntityDevice, devA, map[uint64]any{1: userU1, 5: uint64(4), 6: uint64(1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.op(t, tc.typ, tc.id, oplog.ActionTombstone, tChange+1, nil)
			f.put(t, tc.typ, tc.id, tChange+2, tc.fields)
			st := f.state(t, f.ops)
			if _, _, err := DeviceBundle(st, f.sec, devA, fixtureView(), tNow); !errors.Is(err, ErrNoDevice) {
				t.Fatalf("device received credentials: %v", err)
			}
			ns := must(NodeSlots(st, f.sec, nodeE, tNow))
			uid := f.uid(t, nodeE, userU1)
			if nodeSlot(ns, uid, 0) != nil || nodeSlot(ns, uid, 4) != nil {
				t.Fatal("node installed incomplete credentials")
			}
		})
	}
}

// A plan beyond the timer window limit removes only its own user; the node
// bundle stays buildable for everyone else.
func TestOversizedTimerWindowDropsOnlyThatUser(t *testing.T) {
	f := newFixture(t)
	f.meta.Plans = map[string]Plan{string(userU1): {Interval: 1, SoftExpiry: creds.MaxTimerWindow + 1}}
	st := f.state(t, f.ops)
	slots := must(NodeSlots(st, f.sec, nodeE, tNow))
	uid1, uid2 := f.uid(t, nodeE, userU1), f.uid(t, nodeE, userU2)
	seen2 := false
	for _, s := range slots.Slots {
		if bytes.Equal(s.UID, uid1) {
			t.Fatal("user with an oversized window got a slot")
		}
		seen2 = seen2 || bytes.Equal(s.UID, uid2)
	}
	if !seen2 {
		t.Fatal("another user lost its slot")
	}
	if _, _, err := DeviceBundle(st, f.sec, devA, fixtureView(), tNow); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("device bundle = %v, want ErrNoDevice", err)
	}
}
