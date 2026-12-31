package compile

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/node"
)

// Caps bits of bundle.LogicalNode.Caps (spec/bundle §4.2).
const (
	CapUDP  = 1 << 0
	CapIPv6 = 1 << 1
	CapExit = 1 << 2
)

// ViewInput holds the parts of a device's view that are not in the log:
// soft state (edges, issued paths), exit classes, tactics and the probe-sink
// convention, plus the projection variant and the device's bucket.
type ViewInput struct {
	Variant     bundle.Variant
	Bucket      []byte
	Edges       []bundle.ModelEdge
	Paths       []bundle.ModelPath
	ExitClasses []bundle.ExitClass
	Tactics     bundle.Tactics
	ProbeSink   *bundle.ProbeSink
	// Gateway are the delivered gateway seats (GatewaySeats): each becomes a
	// logical exit with a path through its gateway (spec/bundle §4.2.3).
	Gateway []GatewaySeat
	// AuthorityList is the signed op of oplog's Evaluator.AuthorityList; it
	// goes into ClientView field 11 unchanged (ADR-0042). Empty omits it.
	AuthorityList []byte
}

// Model compiles the issuer's network model (bundle.Model, spec/bundle §9)
// from st and in. Nodes without an overlay address (NoIdentity) and endpoints
// that DesiredNode would skip or that carry unusable client parameters
// (Filtered) stay in the model so bundle.Project enforces bucket boundaries
// over the full model before filtering them from the projected ClientView.
func Model(st *State, in ViewInput) *bundle.Model {
	return modelWithIndex(st, newIndex(st), in)
}

func modelWithIndex(st *State, x *index, in ViewInput) *bundle.Model {
	m := &bundle.Model{
		Edges: in.Edges, Paths: slices.Clone(in.Paths), ExitClasses: in.ExitClasses,
		Tactics: in.Tactics, ProbeSink: in.ProbeSink,
	}
	for i := range st.Nodes {
		n := &st.Nodes[i]
		if !n.Overlay.IsValid() {
			if len(n.Endpoints) == 0 {
				continue
			}
			mn := bundle.ModelNode{Ref: bytes.Clone(n.ID), NoIdentity: true}
			for _, ep := range n.Endpoints {
				mn.Public = append(mn.Public, filteredEndpoint(ep))
			}
			m.Nodes = append(m.Nodes, mn)
			continue
		}
		mn := bundle.ModelNode{Ref: bytes.Clone(n.ID), Overlay: n.Overlay.AsSlice(), Region: n.Region, Tags: slices.Clone(n.Tags)}
		if n.HasRole(RoleExit) {
			mn.Caps |= CapExit
		}
		for _, ep := range n.Endpoints {
			t, kind, ok := endpointTransport(x, n, ep)
			if !ok {
				mn.Public = append(mn.Public, filteredEndpoint(ep))
				continue
			}
			if kind.Network() == node.NetworkUDP {
				mn.Caps |= CapUDP
			}
			if ep.Address.Is6() && !ep.Address.Is4In6() {
				mn.Caps |= CapIPv6
			}
			mn.Public = append(mn.Public, bundle.ModelEndpoint{
				Ref: bytes.Clone(ep.Ref), Bucket: bytes.Clone(ep.Bucket),
				Address: ep.Address.AsSlice(), Port: ep.Port, Transport: t,
			})
		}
		m.Nodes = append(m.Nodes, mn)
	}
	gatewayModel(m, in.Gateway)
	return m
}

func filteredEndpoint(ep Endpoint) bundle.ModelEndpoint {
	var addr []byte
	if ep.Address.IsValid() {
		addr = ep.Address.AsSlice()
	}
	return bundle.ModelEndpoint{
		Ref: bytes.Clone(ep.Ref), Bucket: bytes.Clone(ep.Bucket),
		Address: addr, Port: ep.Port, Filtered: true,
	}
}

func endpointTransport(x *index, n *Node, ep Endpoint) (bundle.Transport, node.TransportKind, bool) {
	p := x.profiles[string(ep.Profile)]
	if p == nil || !ep.Address.IsValid() {
		return bundle.Transport{}, "", false
	}
	kind, _, err := classify(p.Protocol, p.Params)
	if err != nil {
		return bundle.Transport{}, "", false
	}
	t, err := clientParams(n, kind, p.Protocol, p.Params)
	if err != nil {
		return bundle.Transport{}, "", false
	}
	return t, kind, true
}

// ErrNoDevice is returned when the device is unknown, revoked, has no
// active user, or its user id is not 16 bytes.
var ErrNoDevice = errors.New("compile: device has no active slot")

// deviceSlot returns the active slot of deviceID without sorting all devices
// in st. It matches activeSlots: the device's user must exist, be active and
// have a 16-byte id, and no other device of that user with a smaller id may
// claim the same slot.
func deviceSlot(st *State, x *index, deviceID []byte) (slotRec, bool) {
	dev := x.devices[string(deviceID)]
	if dev == nil {
		return slotRec{}, false
	}
	u := x.users[string(dev.User)]
	if u == nil || !u.Active() || len(u.ID) != creds.UserIDSize {
		return slotRec{}, false
	}
	for i := range st.Devices {
		other := &st.Devices[i]
		if other.Slot == dev.Slot && bytes.Equal(other.User, dev.User) && bytes.Compare(other.ID, dev.ID) < 0 {
			return slotRec{}, false
		}
	}
	return slotRec{user: u, dev: dev}, true
}

// HasNativeSlot reports whether deviceID owns an active, non-manual
// slot eligible for a sealed bundle (authority §4.4).
func (st *State) HasNativeSlot(deviceID []byte) bool {
	slot, ok := deviceSlot(st, newIndex(st), deviceID)
	return ok && !slot.dev.Manual
}

// BundleCompiler precomputes state shared across DeviceBundle calls for a
// fixed (State, IssuerSecrets, ViewInput, now). Calling Compile for each
// device produces output byte-identical to DeviceBundle without rebuilding
// indexes, active slots, AWG lease resolution or node keys per device.
type BundleCompiler struct {
	st         *State
	sec        IssuerSecrets
	credSecret []byte
	in         ViewInput
	now        int64
	x          *index
	slots      map[string]slotRec
	baseModel  *bundle.Model
	seatsByUsr map[string][]GatewaySeat
	nodeKeys   map[string][]byte
	awgBooks   map[string]*awgAddrs
}

// NewBundleCompiler prepares a BundleCompiler for compiling bundles across
// multiple devices of st at now (Unix seconds).
func NewBundleCompiler(st *State, sec IssuerSecrets, in ViewInput, now int64) (*BundleCompiler, error) {
	credSecret, ok := sec.CredSecrets[sec.SecretGen]
	if !ok {
		return nil, fmt.Errorf("compile: no cred_secret for generation %d", sec.SecretGen)
	}
	x := newIndex(st)
	active := activeSlots(st, x)
	slots := make(map[string]slotRec, len(active))
	for _, r := range active {
		slots[string(r.dev.ID)] = r
	}
	var seatsByUsr map[string][]GatewaySeat
	if len(in.Gateway) > 0 {
		seatsByUsr = make(map[string][]GatewaySeat)
		for _, g := range in.Gateway {
			if len(g.Beneficiary) > 0 {
				k := string(g.Beneficiary)
				seatsByUsr[k] = append(seatsByUsr[k], g)
			}
		}
	}
	bc := &BundleCompiler{
		st:         st,
		sec:        sec,
		credSecret: credSecret,
		in:         in,
		now:        now,
		x:          x,
		slots:      slots,
		seatsByUsr: seatsByUsr,
		nodeKeys:   make(map[string][]byte),
		awgBooks:   make(map[string]*awgAddrs),
	}
	if len(in.Gateway) == 0 {
		bc.baseModel = modelWithIndex(st, x, in)
	}
	return bc, nil
}

// Compile returns the ClientView and plaintext DeviceCreds of deviceID,
// matching DeviceBundle byte-for-byte.
func (bc *BundleCompiler) Compile(deviceID []byte) (*bundle.ClientView, *bundle.DeviceCreds, error) {
	slot, ok := bc.slots[string(deviceID)]
	if !ok {
		return nil, nil, ErrNoDevice
	}
	m := bc.baseModel
	vin := bc.in
	if m == nil {
		vin.Gateway = bc.seatsByUsr[string(slot.user.ID)]
		m = modelWithIndex(bc.st, bc.x, vin)
	}
	return bc.compileSlot(deviceID, slot, m, vin)
}

func (bc *BundleCompiler) compileSlot(deviceID []byte, slot slotRec, m *bundle.Model, vin ViewInput) (*bundle.ClientView, *bundle.DeviceCreds, error) {
	view, err := bundle.Project(m, vin.Variant, deviceID, vin.Bucket)
	if err != nil {
		return nil, nil, fmt.Errorf("compile: %w", err)
	}
	markReserve(view, vin.Gateway, slot.user.ID)
	view.AuthorityList = bytes.Clone(vin.AuthorityList)
	var s uint64
	if slot.user.Interval > 0 {
		if bc.now < 0 {
			return nil, nil, creds.ErrBadInteger
		}
		s = uint64(bc.now) / slot.user.Interval
	}
	dc := &bundle.DeviceCreds{Version: 1, DeviceID: bytes.Clone(deviceID), Creds: make([]bundle.NodeCred, 0, len(view.Entries))}
	for _, e := range view.Entries {
		_, proto, err := kindOf(e.Transport)
		if err != nil {
			return nil, nil, fmt.Errorf("compile: entry %x: %w", e.Ref, err)
		}
		nodeKeyStr := string(e.Node)
		kn, seenKey := bc.nodeKeys[nodeKeyStr]
		if !seenKey {
			kn, err = creds.NodeKey(bc.credSecret, e.Node)
			if err != nil {
				return nil, nil, fmt.Errorf("compile: node key %x: %w", e.Node, err)
			}
			bc.nodeKeys[nodeKeyStr] = kn
		}
		uid, err := creds.UID(bc.sec.PseudoSecret, e.Node, slot.user.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("compile: uid: %w", err)
		}
		timerSlot := s
		if proto == creds.AWG {
			timerSlot = 0 // AWG peers rotate only on events (ADR-0030).
		}
		raw, err := creds.Cred(kn, uid, slot.dev.Slot, slot.user.CredGen, slot.dev.SlotGen, timerSlot)
		if err != nil {
			return nil, nil, fmt.Errorf("compile: cred: %w", err)
		}
		var u16 [16]byte
		copy(u16[:], uid)
		nc := bundle.NodeCred{Target: bytes.Clone(e.Ref), User: node.FormatUserKey(u16, slot.dev.Slot)}
		if proto == creds.AWG {
			book, seen := bc.awgBooks[nodeKeyStr]
			if !seen {
				if book, err = resolveAWG(bc.x.nodes[nodeKeyStr], bc.st.Leases); err != nil {
					return nil, nil, fmt.Errorf("compile: node %x awg: %w", e.Node, err)
				}
				bc.awgBooks[nodeKeyStr] = book
			}
			v4, v6, ok := book.lookup(uid, slot.dev.Slot, slot.dev.SlotGen)
			if !ok {
				continue
			}
			if v4.IsValid() {
				nc.Addr4 = v4.AsSlice()
			}
			if v6.IsValid() {
				nc.Addr6 = v6.AsSlice()
			}
			nc.Secret, err = creds.AWGPrivateKey(raw)
			if err != nil {
				return nil, nil, fmt.Errorf("compile: cred: %w", err)
			}
			dc.Creds = append(dc.Creds, nc)
			continue
		}
		c, err := creds.Derive(raw, proto, "")
		if err != nil {
			return nil, nil, fmt.Errorf("compile: cred: %w", err)
		}
		switch proto {
		case creds.VLESS:
			nc.Secret, _ = hex.DecodeString(strings.ReplaceAll(c.UUID, "-", ""))
		case creds.Hysteria2:
			nc.Secret = []byte(c.Password)
		}
		dc.Creds = append(dc.Creds, nc)
	}
	slices.SortFunc(dc.Creds, func(a, b bundle.NodeCred) int { return bytes.Compare(a.Target, b.Target) })
	if err := bundle.CheckCreds(dc, view, deviceID); err != nil {
		return nil, nil, fmt.Errorf("compile: device creds: %w", err)
	}
	return view, dc, nil
}

// DeviceBundle compiles the ClientView and the plaintext DeviceCreds of device
// deviceID at now (Unix seconds). The view comes from bundle.Project over
// Model(st, in). The device gets one credential per entry point of its view
// for the current tuple (g, c, c_d, s), with s = floor(now / interval) under
// a timer plan and 0 otherwise; AWG entries without a pinned address get no
// credential. DeviceCreds.BundleToken is left empty (the caller adds it,
// spec/proto/authority §5.4).
func DeviceBundle(st *State, sec IssuerSecrets, deviceID []byte, in ViewInput, now int64) (*bundle.ClientView, *bundle.DeviceCreds, error) {
	x := newIndex(st)
	slot, ok := deviceSlot(st, x, deviceID)
	if !ok {
		return nil, nil, ErrNoDevice
	}
	vin := in
	vin.Gateway = seatsForUser(in.Gateway, slot.user.ID)
	credSecret, ok := sec.CredSecrets[sec.SecretGen]
	if !ok {
		return nil, nil, fmt.Errorf("compile: no cred_secret for generation %d", sec.SecretGen)
	}
	bc := &BundleCompiler{
		st:         st,
		sec:        sec,
		credSecret: credSecret,
		in:         in,
		now:        now,
		x:          x,
		nodeKeys:   make(map[string][]byte),
		awgBooks:   make(map[string]*awgAddrs),
	}
	return bc.compileSlot(deviceID, slot, modelWithIndex(st, x, vin), vin)
}
