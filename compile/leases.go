package compile

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/oplog"
)

// AWG lease planning (ADR-0018, ADR-0030, spec/oplog §5.1). An authority
// holding awg:lease runs PlanLeases over its view and writes the returned
// actions as AwgLease ops with its issuer key. The plan is a pure function
// of the state, the issuer secrets and now: two authorities with one view
// plan the same addresses, and running the plan again after its ops were
// applied plans nothing (idempotence).

// LeaseActionKind says which op a LeaseAction asks for.
type LeaseActionKind uint8

// Lease action kinds.
const (
	// LeaseGrant is a Put that pins an address for a peer whose lease is
	// missing, tombstoned, or pins an address outside the node's pool.
	LeaseGrant LeaseActionKind = 1 + iota
	// LeaseRelocate is a Put that pins a fresh address for a peer that lost
	// an address conflict (re-lease, spec/oplog §5.1). The writer waits a
	// random 0-30 s and re-plans before writing it.
	LeaseRelocate
	// LeaseRelease is a Tombstone of a lease no active slot needs.
	LeaseRelease
)

func (k LeaseActionKind) String() string {
	switch k {
	case LeaseGrant:
		return "grant"
	case LeaseRelocate:
		return "relocate"
	case LeaseRelease:
		return "release"
	}
	return fmt.Sprintf("kind(%d)", uint8(k))
}

// LeaseAction is one AwgLease op to write.
type LeaseAction struct {
	Kind    LeaseActionKind
	ID      []byte // lease_id (Entity.ID), 32 bytes
	Node    []byte
	UID     []byte // uid_N, 16 bytes
	Slot    uint64
	SlotGen uint64
	IPv4    netip.Addr // Grant and Relocate only
	// Deps of the op, strictly ascending: the op that won the node's pool,
	// and for a Relocate both conflicting leases (the HLC lower bound,
	// spec/oplog §5.1). Empty when the pool op is unknown.
	Deps [][]byte
	// MinHLC is the largest HLC of the ops in Deps: the op's Time must be
	// greater for the lease to be anchored.
	MinHLC uint64
}

// Body returns the OpBody of the action: a Put with all five lease fields,
// or a Tombstone.
func (a LeaseAction) Body() (oplog.OpBody, error) {
	if len(a.ID) != 32 {
		return oplog.OpBody{}, errors.New("compile: lease id must be 32 bytes")
	}
	ref := oplog.EntityRef{Type: oplog.EntityAwgLease, ID: bytes.Clone(a.ID)}
	if a.Kind == LeaseRelease {
		return oplog.OpBody{Entity: ref, Action: oplog.ActionTombstone}, nil
	}
	if !a.IPv4.Is4() {
		return oplog.OpBody{}, errors.New("compile: lease without an IPv4 address")
	}
	fs := map[uint64]cbor.RawMessage{}
	for f, v := range map[uint64]any{
		oplog.AwgLeaseNode: a.Node, oplog.AwgLeaseUID: a.UID, oplog.AwgLeaseSlot: a.Slot,
		oplog.AwgLeaseSlotGen: a.SlotGen, oplog.AwgLeaseIPv4: a.IPv4.AsSlice(),
	} {
		raw, err := cbor.Marshal(v)
		if err != nil {
			return oplog.OpBody{}, err
		}
		fs[f] = raw
	}
	return oplog.OpBody{Entity: ref, Action: oplog.ActionPut, Fields: fs}, nil
}

// LeasePlanOptions tunes PlanLeases.
type LeasePlanOptions struct {
	// ReleaseAfter is the age in seconds (now minus the HLC of the lease's
	// winning op) a lease no slot needs must reach before it is released.
	// It keeps an authority from releasing a lease another authority just
	// wrote for a device this authority has not received yet. A revoked
	// slot loses its peer at once anyway: NodeSlots lists active slots only.
	ReleaseAfter uint64
}

// awgServed reports whether node n serves AWG to devices: it has an AWG
// IPv4 pool and an endpoint with an awg profile.
func awgServed(n *Node, x *index) bool {
	if n.AWG == nil || !n.AWG.Pool4.IsValid() {
		return false
	}
	for _, e := range n.Endpoints {
		if p := x.profiles[string(e.Profile)]; p != nil && p.Protocol == ProtoAWG {
			return true
		}
	}
	return false
}

// PlanLeases returns the AwgLease ops the issuer should write at now (Unix
// seconds) so that every active device slot has an address on every node
// that serves AWG, and no lease outlives its slot:
//
//   - Grant: the current peer (uid_N, d, c_d) of an active slot has no
//     usable lease. Its address is the first candidate h4(k) that is not
//     reserved and not pinned by any lease of the node in this view
//     (creds.Pool.Allocate), taking peers in ascending (uid_N, d, c_d) order
//     and counting addresses granted earlier in the same plan.
//   - Relocate: the current peer lost an address conflict
//     (creds.Pool.Resolve); same allocation rule, Deps add both leases.
//   - Release: a lease whose peer is neither the current peer of an active
//     slot nor its previous peer inside c_d_grace (creds.InstalledSet for
//     AWG), once it is ReleaseAfter old.
//
// A previous-generation peer (c_d − 1 in grace) keeps its lease but never
// gets a new one. Actions are sorted by (node, uid_N, d, c_d). A node whose
// pool is exhausted gets no more grants; the error reports it after the
// plan for every other node.
func PlanLeases(st *State, sec IssuerSecrets, now int64, opt LeasePlanOptions) ([]LeaseAction, error) {
	if now < 0 {
		return nil, creds.ErrBadInteger
	}
	x := newIndex(st)
	slots := activeSlots(st, x)
	var out []LeaseAction
	var errs []error
	served := map[string]bool{}
	nodes := make([]*Node, len(st.Nodes))
	for i := range st.Nodes {
		nodes[i] = &st.Nodes[i]
	}
	slices.SortFunc(nodes, func(a, b *Node) int { return bytes.Compare(a.ID, b.ID) })
	for _, n := range nodes {
		if len(n.ID) != creds.NodeIDSize || !awgServed(n, x) {
			continue
		}
		served[string(n.ID)] = true
		acts, keep, err := planNode(st, sec, n, slots, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("compile: node %x: %w", n.ID, err))
		}
		out = append(out, acts...)
		if keep != nil { // never release on a node whose wanted set is unknown
			out = append(out, releases(st, n.ID, keep, now, opt)...)
		}
	}
	// Leases on nodes that do not serve AWG (or are gone) are released too.
	gone := map[string]bool{}
	for i := range st.Leases {
		if n := st.Leases[i].Node; !served[string(n)] {
			gone[string(n)] = true
		}
	}
	for n := range gone {
		out = append(out, releases(st, []byte(n), nil, now, opt)...)
	}
	slices.SortFunc(out, compareActions)
	return out, errors.Join(errs...)
}

func compareActions(a, b LeaseAction) int {
	return cmp.Or(bytes.Compare(a.Node, b.Node), bytes.Compare(a.UID, b.UID),
		cmp.Compare(a.Slot, b.Slot), cmp.Compare(a.SlotGen, b.SlotGen), bytes.Compare(a.ID, b.ID))
}

// planNode plans grants and relocations on node n and returns the set of
// peers whose leases must be kept.
func planNode(st *State, sec IssuerSecrets, n *Node, slots []slotRec, now int64) ([]LeaseAction, map[creds.Peer]bool, error) {
	book, err := resolveAWG(n, st.Leases)
	if err != nil {
		return nil, nil, err
	}
	type want struct {
		peer creds.Peer
		uid  []byte
	}
	keep := map[creds.Peer]bool{}
	var wants []want
	hdr := &bundle.NodeSlots{SecretGen: sec.SecretGen, GRotatedAt: sec.GRotatedAt, GGrace: sec.GGrace}
	for _, r := range slots {
		uid, err := creds.UID(sec.PseudoSecret, n.ID, r.user.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("uid: %w", err)
		}
		s := bundle.NodeSlot{
			UID: uid, Slot: r.dev.Slot,
			CredGen: r.user.CredGen, CChangedAt: r.user.CChangedAt, CGrace: r.user.CGrace,
			SlotGen: r.dev.SlotGen, CdChangedAt: r.dev.CdChangedAt, CdGrace: r.dev.CdGrace,
			Interval: r.user.Interval, SoftExpiry: r.user.SoftExpiry,
		}
		ws, err := windowOf(hdr, &s, now)
		if err != nil {
			return nil, nil, fmt.Errorf("window: %w", err)
		}
		set, err := creds.InstalledSet(ws, creds.AWG)
		if err != nil {
			return nil, nil, fmt.Errorf("window: %w", err)
		}
		for _, t := range set.Tuples {
			keep[peerOf(uid, r.dev.Slot, t.CD)] = true
		}
		for _, t := range set.Tuples {
			// The current peer always; a previous peer in c_d_grace only to
			// re-lease it after a lost conflict.
			p := peerOf(uid, r.dev.Slot, t.CD)
			if _, lost := book.conflicts[p]; lost || t.CD == r.dev.SlotGen {
				wants = append(wants, want{peer: p, uid: uid})
			}
		}
	}
	slices.SortFunc(wants, func(a, b want) int { return comparePeer(a.peer, b.peer) })

	taken := make([]netip.Addr, 0, len(book.installed))
	for _, i := range book.installed {
		taken = append(taken, i.IPv4)
	}
	slices.SortFunc(taken, netip.Addr.Compare)
	pool := n.AWG.Op
	var out []LeaseAction
	for _, w := range wants {
		if _, ok := book.installed[w.peer]; ok {
			continue
		}
		a := LeaseAction{
			Kind: LeaseGrant, Node: n.ID, UID: w.uid, Slot: w.peer.D, SlotGen: w.peer.CD,
		}
		id := oplog.AwgLeaseID(n.ID, w.uid, w.peer.D, w.peer.CD)
		a.ID = id[:]
		addDep := func(h []byte, t uint64) {
			if len(h) == 32 {
				a.Deps = append(a.Deps, bytes.Clone(h))
				a.MinHLC = max(a.MinHLC, t)
			}
		}
		addDep(pool.OpHash, pool.HLC)
		if c, lost := book.conflicts[w.peer]; lost {
			a.Kind = LeaseRelocate
			if l := book.leases[c.LostTo]; l != nil {
				addDep(l.OpHash, l.HLC)
			}
			if l := book.leases[w.peer]; l != nil {
				addDep(l.OpHash, l.HLC)
			}
		}
		slices.SortFunc(a.Deps, bytes.Compare)
		a.Deps = slices.CompactFunc(a.Deps, bytes.Equal)
		addr, err := book.pool.Allocate(taken, w.uid, w.peer.D, w.peer.CD)
		if err != nil {
			return out, keep, err
		}
		a.IPv4 = addr.IPv4
		taken = append(taken, addr.IPv4)
		out = append(out, a)
	}
	return out, keep, nil
}

// releases plans tombstones for the leases of node whose peer is not in
// keep and whose winning op is at least opt.ReleaseAfter old.
func releases(st *State, node []byte, keep map[creds.Peer]bool, now int64, opt LeasePlanOptions) []LeaseAction {
	var out []LeaseAction
	for i := range st.Leases {
		l := &st.Leases[i]
		if !bytes.Equal(l.Node, node) || len(l.ID) != 32 {
			continue
		}
		if len(l.UID) == creds.UIDSize && keep[peerOf(l.UID, l.Slot, l.SlotGen)] {
			continue
		}
		if age := uint64(now) - min(unixSecFromHLC(l.HLC), uint64(now)); age < opt.ReleaseAfter { //nolint:gosec // G115: now >= 0 checked by PlanLeases
			continue
		}
		out = append(out, LeaseAction{
			Kind: LeaseRelease, ID: bytes.Clone(l.ID), Node: l.Node, UID: l.UID, Slot: l.Slot, SlotGen: l.SlotGen,
		})
	}
	return out
}

func comparePeer(a, b creds.Peer) int {
	return cmp.Or(bytes.Compare(a.UID[:], b.UID[:]), cmp.Compare(a.D, b.D), cmp.Compare(a.CD, b.CD))
}
