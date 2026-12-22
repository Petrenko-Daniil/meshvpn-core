package compile

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
)

// IssuerSecrets are the issuer's (authority's) secrets and secret-generation
// state. g_rotated_at / g_grace come from RotateSecret, which has no v0
// entity (spec/oplog §5), so they are inputs.
type IssuerSecrets struct {
	PseudoSecret []byte            // 32 bytes
	CredSecrets  map[uint64][]byte // cred_secret[g]; Device needs the current SecretGen
	SecretGen    uint64
	GRotatedAt   uint64 // Unix seconds
	GGrace       uint64 // seconds
}

// slotRec is one active device slot (u, d).
type slotRec struct {
	user *User
	dev  *Device
}

type slotKey struct {
	user [creds.UserIDSize]byte
	slot uint64
}

// activeSlots lists the device slots that hold credentials: devices whose
// user exists, is active and has a 16-byte id (spec/oplog §5 "user_id
// length"). When two devices of one user claim the same slot d, the device
// with the smallest id keeps it. The result is sorted by (user id, d).
func activeSlots(st *State, x *index) []slotRec {
	seen := make(map[slotKey]bool, len(st.Devices))
	out := make([]slotRec, 0, len(st.Devices))
	devs := make([]*Device, len(st.Devices))
	for i := range st.Devices {
		devs[i] = &st.Devices[i]
	}
	slices.SortFunc(devs, func(a, b *Device) int { return bytes.Compare(a.ID, b.ID) })
	for _, d := range devs { // ascending device id: the smallest id wins a slot
		u := x.users[string(d.User)]
		if u == nil || !u.Active() || len(u.ID) != creds.UserIDSize {
			continue
		}
		var k slotKey
		copy(k.user[:], u.ID)
		k.slot = d.Slot
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, slotRec{user: u, dev: d})
	}
	slices.SortFunc(out, func(a, b slotRec) int {
		return cmp.Or(bytes.Compare(a.user.ID, b.user.ID), cmp.Compare(a.dev.Slot, b.dev.Slot))
	})
	return out
}

// toInt converts a seconds value of the spec (uint) to the int64 of
// creds.WindowState.
func toInt(vs ...uint64) ([]int64, error) {
	out := make([]int64, len(vs))
	for i, v := range vs {
		if v > creds.MaxInt {
			return nil, creds.ErrBadInteger
		}
		out[i] = int64(v)
	}
	return out, nil
}

// windowOf returns the acceptance window state of one node slot at now.
func windowOf(ns *bundle.NodeSlots, s *bundle.NodeSlot, now int64) (creds.WindowState, error) {
	v, err := toInt(s.Interval, s.SoftExpiry, ns.GRotatedAt, ns.GGrace, s.CChangedAt, s.CGrace, s.CdChangedAt, s.CdGrace)
	if err != nil {
		return creds.WindowState{}, err
	}
	return creds.WindowState{
		Now: now, Interval: v[0], SoftExpiry: v[1],
		G: ns.SecretGen, GRotatedAt: v[2], GGrace: v[3],
		C: s.CredGen, CChangedAt: v[4], CGrace: v[5],
		CD: s.SlotGen, CDChangedAt: v[6], CDGrace: v[7],
	}, nil
}

// ErrNodeID is returned for a node id that credentials cannot be derived
// for (not 32 bytes, CONTROL_PLANE §5.1a) or that is not in the state.
var ErrNodeID = errors.New("compile: node id is unknown or not 32 bytes")

// NodeSlots computes the acceptance-window input of node nodeID at now
// (Unix seconds) — bundle field 15 (spec/bundle §4.1.1). Every active device
// slot is listed; AWG peers are the resolved leases of the generations the
// node installs for AWG (c_d, and c_d − 1 during c_d_grace).
func NodeSlots(st *State, sec IssuerSecrets, nodeID []byte, now int64) (*bundle.NodeSlots, error) {
	x := newIndex(st)
	n := x.nodes[string(nodeID)]
	if n == nil || len(nodeID) != creds.NodeIDSize {
		return nil, ErrNodeID
	}
	awg, err := resolveAWG(n, st.Leases)
	if err != nil {
		return nil, fmt.Errorf("compile: node %x awg: %w", nodeID, err)
	}
	out := &bundle.NodeSlots{SecretGen: sec.SecretGen, GRotatedAt: sec.GRotatedAt, GGrace: sec.GGrace, Slots: []bundle.NodeSlot{}}
	for _, r := range activeSlots(st, x) {
		uid, err := creds.UID(sec.PseudoSecret, nodeID, r.user.ID)
		if err != nil {
			return nil, fmt.Errorf("compile: uid: %w", err)
		}
		s := bundle.NodeSlot{
			UID: uid, Slot: r.dev.Slot,
			CredGen: r.user.CredGen, CChangedAt: r.user.CChangedAt, CGrace: r.user.CGrace,
			SlotGen: r.dev.SlotGen, CdChangedAt: r.dev.CdChangedAt, CdGrace: r.dev.CdGrace,
			Interval: r.user.Interval, SoftExpiry: r.user.SoftExpiry,
		}
		if awg != nil {
			ws, err := windowOf(out, &s, now)
			if err != nil {
				return nil, fmt.Errorf("compile: window: %w", err)
			}
			set, err := creds.InstalledSet(ws, creds.AWG)
			if err != nil {
				return nil, fmt.Errorf("compile: window: %w", err)
			}
			for _, t := range set.Tuples { // sorted; AWG has one (g, c), so CDs ascend
				v4, v6, ok := awg.lookup(uid, s.Slot, t.CD)
				if !ok {
					continue
				}
				p := bundle.NodeAwgPeer{SlotGen: t.CD}
				if v4.IsValid() {
					p.IPv4 = v4.AsSlice()
				}
				if v6.IsValid() {
					p.IPv6 = v6.AsSlice()
				}
				s.AWG = append(s.AWG, p)
			}
		}
		out.Slots = append(out.Slots, s)
	}
	slices.SortFunc(out.Slots, func(a, b bundle.NodeSlot) int {
		return cmp.Or(bytes.Compare(a.UID, b.UID), cmp.Compare(a.Slot, b.Slot))
	})
	return out, nil
}
