package compile

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// Node roles (spec/oplog §5, Node field 3).
const (
	RoleAuthority = "authority"
	RoleEntry     = "entry"
	RoleExit      = "exit"
	RoleRelay     = "relay"
)

// User statuses (spec/oplog §5, User field 2).
const (
	UserActive    = 1
	UserSuspended = 2
)

// State is the typed view of an oplog State that compile works on. Every
// list is sorted by ID; revoked and tombstoned entities are absent, and so
// are devices on the slot generation of a revoked or tombstoned device
// (retireSlots). Build it with FromOplog, or directly in tests and tools.
type State struct {
	NetworkID     []byte
	OverlayPrefix netip.Prefix // Network.overlay_prefix, zero when absent
	Nodes         []Node
	Profiles      []Profile
	Users         []User
	Devices       []Device
	Leases        []Lease
}

// Node is a decoded oplog Node entity.
type Node struct {
	ID        []byte
	Roles     []string
	Overlay   netip.Addr
	Endpoints []Endpoint
	Region    string
	Tags      []string
	Reality   *RealityPub
	Hysteria2 *Hysteria2Pub
	AWG       *AWGPub
}

// HasRole reports whether n carries role r.
func (n *Node) HasRole(r string) bool { return slices.Contains(n.Roles, r) }

// Endpoint is a public entry point of a node (spec/oplog §5 Endpoint).
type Endpoint struct {
	Ref     []byte
	Address netip.Addr
	Port    uint16
	Profile []byte
	Bucket  []byte
}

// RealityPub is the public Reality record of a node.
type RealityPub struct {
	PublicKey []byte
	ShortIDs  [][]byte
}

// Hysteria2Pub is the public Hysteria2 TLS pin of a node.
type Hysteria2Pub struct {
	CertSHA256 []byte
	PublicKey  []byte // DER SubjectPublicKeyInfo, optional
}

// AWGPub is the public AWG record of a node.
type AWGPub struct {
	PublicKey    []byte
	Pool4, Pool6 netip.Prefix
	Obfs         map[string]bundle.Scalar
	// Op is the order key of the op that won Node field 10 (the pool):
	// the anchor of the AwgLease HLC lower bound (spec/oplog §5.1). Its
	// OpHash is nil when unknown.
	Op LeaseOp
}

// Profile is a decoded TransportProfile entity.
type Profile struct {
	ID       []byte
	Protocol string
	Params   map[string]bundle.Scalar
}

// User is a decoded User entity with the metadata of its cred_gen winner and
// its plan parameters.
type User struct {
	ID         []byte
	Status     uint64 // credentials require an explicit active status
	CredGen    uint64
	CChangedAt uint64 // Unix seconds
	CGrace     uint64 // seconds
	Interval   uint64 // timer rotation interval, seconds; 0 = none
	SoftExpiry uint64 // seconds
}

// Active reports whether u may hold credentials.
func (u *User) Active() bool { return u.Status == UserActive }

// holdsSlots reports whether u's devices get slots. A plan beyond the timer
// window limit costs only its own user: bundle decoding and InstalledSet would
// otherwise fail for the whole node.
func (u *User) holdsSlots() bool {
	return u.Active() && len(u.ID) == creds.UserIDSize &&
		(u.Interval == 0 || creds.TimerWindow(u.Interval, u.SoftExpiry) <= creds.MaxTimerWindow)
}

// Device is a decoded Device entity with the metadata of its slot_gen
// winner.
type Device struct {
	ID          []byte
	User        []byte
	Slot        uint64
	SlotGen     uint64
	CdChangedAt uint64 // Unix seconds
	CdGrace     uint64 // seconds
	Manual      bool
}

// Lease is a decoded AwgLease entity with the order key of the op that won
// its ipv4 field (used to resolve address conflicts, ADR-0018).
type Lease struct {
	ID      []byte
	Node    []byte
	UID     []byte
	Slot    uint64
	SlotGen uint64
	IPv4    netip.Addr
	HLC     uint64
	Author  []byte // 32 bytes or nil
	OpHash  []byte // 32 bytes or nil
	// Deps of the winning ipv4 op and the largest HLC among them.
	Deps      [][]byte
	MaxDepHLC uint64
	// Anchored reports the HLC lower bound of spec/oplog §5.1: the winning
	// ipv4 op depends on the op that won the node's pool and is later than
	// every op it depends on. FromOplog sets it.
	Anchored bool
}

// Meta carries what oplog.State does not: metadata of winning ops and inputs
// without a v0 entity. Maps are keyed by string(entity id). Missing entries
// mean zero.
type Meta struct {
	// CredGen is the winning User.cred_gen op per user: its time and grace
	// (spec/oplog §5 "Grace fields").
	CredGen map[string]Change
	// SlotGen is the winning Device.slot_gen op per device.
	SlotGen map[string]Change
	// Leases is the order key of the winning AwgLease.ipv4 op per lease id.
	Leases map[string]LeaseOp
	// NodeAWG is the order key of the winning Node.awg op per node id.
	NodeAWG map[string]LeaseOp
	// Plans holds the timer rotation parameters per user (Plan has no v0
	// entity).
	Plans map[string]Plan
}

// Change is the moment (Unix seconds) and grace (seconds) of a generation
// change.
type Change struct {
	At    uint64
	Grace uint64
}

// LeaseOp is the order key of an op (an AwgLease op or the Node op that
// won the AWG pool) with its Deps and the largest HLC among them.
type LeaseOp struct {
	HLC       uint64
	Author    []byte
	OpHash    []byte
	Deps      [][]byte
	MaxDepHLC uint64
}

func leaseOpOf(w oplog.FieldWinner) LeaseOp {
	h := w.OpHash
	lo := LeaseOp{HLC: w.Time, Author: bytes.Clone(w.Author), OpHash: bytes.Clone(h[:]), MaxDepHLC: w.MaxDepTime}
	for _, d := range w.Deps {
		lo.Deps = append(lo.Deps, bytes.Clone(d[:]))
	}
	return lo
}

// Plan holds the timer rotation parameters of a user (CONTROL_PLANE §5.2).
type Plan struct {
	Interval   uint64
	SoftExpiry uint64
}

func unixSecFromHLC(t uint64) uint64 {
	p := hlc.FromUint64(t).Physical()
	if p <= 0 {
		return 0
	}
	return uint64(p / 1000)
}

// MetaFromOplog extracts winning-op metadata (CredGen, SlotGen, Leases) from
// st.Winners as populated by oplog.Evaluator.State (spec/oplog §5 "Grace fields").
func MetaFromOplog(st *oplog.State) Meta {
	m := Meta{
		CredGen: map[string]Change{},
		SlotGen: map[string]Change{},
		Leases:  map[string]LeaseOp{},
		NodeAWG: map[string]LeaseOp{},
		Plans:   map[string]Plan{},
	}
	if st == nil {
		return m
	}
	for ek, wf := range st.Winners {
		switch ek.Type {
		case oplog.EntityUser:
			if w, ok := wf[oplog.UserCredGen]; ok {
				var grace uint64
				if raw, has := w.Fields[oplog.UserCredGrace]; has {
					_ = cbor.Unmarshal(raw, &grace)
				}
				m.CredGen[ek.ID] = Change{At: unixSecFromHLC(w.Time), Grace: grace}
			}
		case oplog.EntityDevice:
			if w, ok := wf[oplog.DeviceSlotGen]; ok {
				var grace uint64
				if raw, has := w.Fields[oplog.DeviceSlotGrace]; has {
					_ = cbor.Unmarshal(raw, &grace)
				}
				m.SlotGen[ek.ID] = Change{At: unixSecFromHLC(w.Time), Grace: grace}
			}
		case oplog.EntityNode:
			if w, ok := wf[oplog.NodeAWG]; ok {
				m.NodeAWG[ek.ID] = leaseOpOf(w)
			}
		case oplog.EntityAwgLease:
			if w, ok := wf[oplog.AwgLeaseIPv4]; ok {
				m.Leases[ek.ID] = leaseOpOf(w)
			}
		}
	}
	return m
}

type endpointRec struct {
	Ref     []byte       `cbor:"1,keyasint"`
	Address []byte       `cbor:"2,keyasint"`
	Port    uint64       `cbor:"3,keyasint"`
	Profile []byte       `cbor:"4,keyasint"`
	Bucket  []byte       `cbor:"5,keyasint,omitempty"`
	Unknown cbor.Unknown `cbor:"-"`
}

type realityRec struct {
	PublicKey []byte       `cbor:"1,keyasint"`
	ShortIDs  [][]byte     `cbor:"2,keyasint,omitempty"`
	Unknown   cbor.Unknown `cbor:"-"`
}

type hysteria2Rec struct {
	CertSHA256 []byte       `cbor:"1,keyasint"`
	PublicKey  []byte       `cbor:"2,keyasint,omitempty"`
	Unknown    cbor.Unknown `cbor:"-"`
}

type awgRec struct {
	PublicKey []byte                   `cbor:"1,keyasint"`
	IPv4Pool  string                   `cbor:"2,keyasint,omitempty"`
	IPv6Pool  string                   `cbor:"3,keyasint,omitempty"`
	Obfs      map[string]bundle.Scalar `cbor:"4,keyasint,omitempty"`
	Unknown   cbor.Unknown             `cbor:"-"`
}

type fields map[uint64]cbor.RawMessage

// get decodes field f into v and reports whether it was present.
func (fs fields) get(f uint64, v any) (bool, error) {
	raw, ok := fs[f]
	if !ok {
		return false, nil
	}
	if err := cbor.Unmarshal(raw, v); err != nil {
		return true, fmt.Errorf("field %d: %w", f, err)
	}
	return true, nil
}

func addrFrom(b []byte) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(b)
	return a, ok
}

// FromOplog decodes st into a State. Field values in st already passed the
// oplog body checks; a value that does not decode is an error. Entities that
// lack a field compile needs (an endpoint without a profile, a lease without
// its identity or address) are kept or dropped as documented on the
// consumers; nothing here reads meta beyond copying it into the records.
func FromOplog(st *oplog.State, meta Meta) (*State, error) {
	out := &State{NetworkID: bytes.Clone(st.Network)}
	keys := make([]oplog.EntityKey, 0, len(st.Entities))
	for k := range st.Entities {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b oplog.EntityKey) int {
		if a.Type != b.Type {
			return int(a.Type) - int(b.Type)
		}
		return bytes.Compare([]byte(a.ID), []byte(b.ID))
	})
	for _, k := range keys {
		fs := fields(st.Entities[k])
		var err error
		switch k.Type {
		case oplog.EntityNetwork:
			err = decodeNetwork(out, fs)
		case oplog.EntityNode:
			var n Node
			n, err = decodeNode([]byte(k.ID), fs)
			if n.AWG != nil {
				n.AWG.Op = meta.NodeAWG[k.ID]
			}
			out.Nodes = append(out.Nodes, n)
		case oplog.EntityTransportProfile:
			p := Profile{ID: []byte(k.ID)}
			if _, err = fs.get(oplog.ProfileProtocol, &p.Protocol); err == nil {
				_, err = fs.get(oplog.ProfileParams, &p.Params)
			}
			out.Profiles = append(out.Profiles, p)
		case oplog.EntityUser:
			// A partial Put after a tombstone must not reset c to zero.
			if fs[oplog.UserCredGen] == nil {
				continue
			}
			u := User{ID: []byte(k.ID)}
			if _, err = fs.get(oplog.UserStatus, &u.Status); err == nil {
				_, err = fs.get(oplog.UserCredGen, &u.CredGen)
			}
			c := meta.CredGen[k.ID]
			u.CChangedAt, u.CGrace = c.At, c.Grace
			p := meta.Plans[k.ID]
			u.Interval, u.SoftExpiry = p.Interval, p.SoftExpiry
			out.Users = append(out.Users, u)
		case oplog.EntityDevice:
			var d Device
			d, err = decodeDevice([]byte(k.ID), fs, meta)
			if len(d.User) != 0 && fs[oplog.DeviceSlot] != nil && fs[oplog.DeviceSlotGen] != nil &&
				(d.Manual || fs[oplog.DeviceBoxKey] != nil) {
				out.Devices = append(out.Devices, d)
			}
		case oplog.EntityAwgLease:
			var l Lease
			var ok bool
			l, ok, err = decodeLease([]byte(k.ID), fs, meta)
			if ok {
				out.Leases = append(out.Leases, l)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("compile: entity %d/%x: %w", k.Type, k.ID, err)
		}
	}
	markAnchored(out)
	retireSlots(out, st)
	return out, nil
}

// Credentials omit device_id. Refuse generations held by a removed device
// and close any grace window that would reinstall the last such generation.
func retireSlots(out *State, st *oplog.State) {
	type userSlot struct {
		user string
		slot uint64
	}
	maxGen := map[userSlot]uint64{}
	for _, slots := range st.RetiredSlots {
		for _, d := range slots {
			us := userSlot{d.User, d.Slot}
			maxGen[us] = max(maxGen[us], d.SlotGen)
		}
	}
	if len(maxGen) == 0 {
		return
	}
	out.Devices = slices.DeleteFunc(out.Devices, func(d Device) bool {
		g, ok := maxGen[userSlot{string(d.User), d.Slot}]
		return ok && d.SlotGen <= g
	})
	for i := range out.Devices {
		d := &out.Devices[i]
		if g, ok := maxGen[userSlot{string(d.User), d.Slot}]; ok && d.SlotGen == g+1 {
			d.CdGrace = 0
		}
	}
}

// markAnchored sets Lease.Anchored (spec/oplog §5.1): the winning ipv4 op
// of the lease lists the op that won its node's pool in Deps, and its HLC is
// greater than the HLC of every op in its Deps. The rule that a re-lease
// also depends on both conflicting leases is a duty of the writer
// (PlanLeases) and is not checked here.
func markAnchored(st *State) {
	pools := map[string][]byte{}
	for i := range st.Nodes {
		if a := st.Nodes[i].AWG; a != nil && len(a.Op.OpHash) == 32 {
			pools[string(st.Nodes[i].ID)] = a.Op.OpHash
		}
	}
	for i := range st.Leases {
		l := &st.Leases[i]
		anchor, ok := pools[string(l.Node)]
		l.Anchored = ok && l.HLC > l.MaxDepHLC &&
			slices.ContainsFunc(l.Deps, func(d []byte) bool { return bytes.Equal(d, anchor) })
	}
}

func decodeNetwork(out *State, fs fields) error {
	var s string
	has, err := fs.get(oplog.NetworkOverlayPrefix, &s)
	if err != nil || !has {
		return err
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Errorf("overlay_prefix: %w", err)
	}
	out.OverlayPrefix = p
	return nil
}

func decodeNode(id []byte, fs fields) (Node, error) {
	n := Node{ID: id}
	var ov []byte
	var eps []endpointRec
	var r realityRec
	var h hysteria2Rec
	var a awgRec
	steps := []struct {
		f uint64
		v any
	}{
		{oplog.NodeRoles, &n.Roles}, {oplog.NodeOverlay, &ov}, {oplog.NodeEndpoints, &eps},
		{oplog.NodeRegion, &n.Region}, {oplog.NodeTags, &n.Tags},
	}
	for _, s := range steps {
		if _, err := fs.get(s.f, s.v); err != nil {
			return n, err
		}
	}
	if ov != nil {
		n.Overlay, _ = addrFrom(ov)
	}
	for _, e := range eps {
		addr, _ := addrFrom(e.Address)
		n.Endpoints = append(n.Endpoints, Endpoint{
			Ref: e.Ref, Address: addr, Port: uint16(e.Port), Profile: e.Profile, Bucket: e.Bucket, //nolint:gosec // G115: oplog checks 1..65535
		})
	}
	if has, err := fs.get(oplog.NodeReality, &r); err != nil {
		return n, err
	} else if has {
		n.Reality = &RealityPub{PublicKey: r.PublicKey, ShortIDs: r.ShortIDs}
	}
	if has, err := fs.get(oplog.NodeHysteria2, &h); err != nil {
		return n, err
	} else if has {
		n.Hysteria2 = &Hysteria2Pub{CertSHA256: h.CertSHA256, PublicKey: h.PublicKey}
	}
	if has, err := fs.get(oplog.NodeAWG, &a); err != nil {
		return n, err
	} else if has {
		p := &AWGPub{PublicKey: a.PublicKey, Obfs: a.Obfs}
		var err error
		if a.IPv4Pool != "" {
			if p.Pool4, err = netip.ParsePrefix(a.IPv4Pool); err != nil {
				return n, fmt.Errorf("awg ipv4_pool: %w", err)
			}
		}
		if a.IPv6Pool != "" {
			if p.Pool6, err = netip.ParsePrefix(a.IPv6Pool); err != nil {
				return n, fmt.Errorf("awg ipv6_pool: %w", err)
			}
		}
		n.AWG = p
	}
	return n, nil
}

func decodeDevice(id []byte, fs fields, meta Meta) (Device, error) {
	d := Device{ID: id}
	for _, s := range []struct {
		f uint64
		v any
	}{
		{oplog.DeviceUser, &d.User}, {oplog.DeviceSlot, &d.Slot},
		{oplog.DeviceSlotGen, &d.SlotGen}, {oplog.DeviceManual, &d.Manual},
	} {
		if _, err := fs.get(s.f, s.v); err != nil {
			return d, err
		}
	}
	c := meta.SlotGen[string(id)]
	d.CdChangedAt, d.CdGrace = c.At, c.Grace
	return d, nil
}

func decodeLease(id []byte, fs fields, meta Meta) (Lease, bool, error) {
	l := Lease{ID: id}
	var ip []byte
	present := 0
	for _, s := range []struct {
		f uint64
		v any
	}{
		{oplog.AwgLeaseNode, &l.Node}, {oplog.AwgLeaseUID, &l.UID}, {oplog.AwgLeaseSlot, &l.Slot},
		{oplog.AwgLeaseSlotGen, &l.SlotGen}, {oplog.AwgLeaseIPv4, &ip},
	} {
		has, err := fs.get(s.f, s.v)
		if err != nil {
			return l, false, err
		}
		if has {
			present++
		}
	}
	if present != 5 {
		return l, false, nil // a lease without identity or address pins nothing
	}
	l.IPv4, _ = addrFrom(ip)
	m := meta.Leases[string(id)]
	l.HLC, l.Author, l.OpHash = m.HLC, m.Author, m.OpHash
	l.Deps, l.MaxDepHLC = m.Deps, m.MaxDepHLC
	return l, true, nil
}

// index gives map lookups by entity id over a State without modifying it.
type index struct {
	nodes    map[string]*Node
	profiles map[string]*Profile
	users    map[string]*User
	devices  map[string]*Device
}

func newIndex(s *State) *index {
	x := &index{
		nodes: map[string]*Node{}, profiles: map[string]*Profile{},
		users: map[string]*User{}, devices: map[string]*Device{},
	}
	for i := range s.Nodes {
		x.nodes[string(s.Nodes[i].ID)] = &s.Nodes[i]
	}
	for i := range s.Profiles {
		x.profiles[string(s.Profiles[i].ID)] = &s.Profiles[i]
	}
	for i := range s.Users {
		x.users[string(s.Users[i].ID)] = &s.Users[i]
	}
	for i := range s.Devices {
		x.devices[string(s.Devices[i].ID)] = &s.Devices[i]
	}
	return x
}
