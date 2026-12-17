package compile

import (
	"bytes"
	"encoding/base64"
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
}

// Model compiles the issuer's network model (bundle.Model, spec/bundle §9)
// from st and in. Nodes without an overlay address have no logical identity
// and are left out together with their endpoints; endpoints that DesiredNode
// would skip are left out too, so a view never names an inbound that no
// node serves.
func Model(st *State, in ViewInput) *bundle.Model {
	x := newIndex(st)
	m := &bundle.Model{
		Edges: in.Edges, Paths: in.Paths, ExitClasses: in.ExitClasses,
		Tactics: in.Tactics, ProbeSink: in.ProbeSink,
	}
	for i := range st.Nodes {
		n := &st.Nodes[i]
		if !n.Overlay.IsValid() {
			continue
		}
		mn := bundle.ModelNode{Ref: bytes.Clone(n.ID), Overlay: n.Overlay.AsSlice(), Region: n.Region, Tags: slices.Clone(n.Tags)}
		if n.HasRole(RoleExit) {
			mn.Caps |= CapExit
		}
		for _, ep := range n.Endpoints {
			t, kind, ok := endpointTransport(x, n, ep)
			if !ok {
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

// DeviceBundle compiles the ClientView and the plaintext DeviceCreds of device
// deviceID at now (Unix seconds). The view comes from bundle.Project over
// Model(st, in). The device gets one credential per entry point of its view
// for the current tuple (g, c, c_d, s), with s = floor(now / interval) under
// a timer plan and 0 otherwise; AWG entries without a pinned address get no
// credential. DeviceCreds.BundleToken is left empty (the caller adds it,
// spec/proto/authority §5.4).
func DeviceBundle(st *State, sec IssuerSecrets, deviceID []byte, in ViewInput, now int64) (*bundle.ClientView, *bundle.DeviceCreds, error) {
	x := newIndex(st)
	dev := x.devices[string(deviceID)]
	if dev == nil {
		return nil, nil, ErrNoDevice
	}
	var slot *slotRec
	for _, r := range activeSlots(st, x) {
		if bytes.Equal(r.dev.ID, deviceID) {
			slot = &r
			break
		}
	}
	if slot == nil {
		return nil, nil, ErrNoDevice
	}
	vin := in
	vin.Gateway = seatsForUser(in.Gateway, slot.user.ID)
	view, err := bundle.Project(Model(st, vin), vin.Variant, deviceID, vin.Bucket)
	if err != nil {
		return nil, nil, fmt.Errorf("compile: %w", err)
	}
	markReserve(view, vin.Gateway, slot.user.ID)
	credSecret, ok := sec.CredSecrets[sec.SecretGen]
	if !ok {
		return nil, nil, fmt.Errorf("compile: no cred_secret for generation %d", sec.SecretGen)
	}
	var s uint64
	if slot.user.Interval > 0 {
		if now < 0 {
			return nil, nil, creds.ErrBadInteger
		}
		s = uint64(now) / slot.user.Interval
	}
	dc := &bundle.DeviceCreds{Version: 1, DeviceID: bytes.Clone(deviceID), Creds: []bundle.NodeCred{}}
	awgBooks := map[string]*awgAddrs{}
	for _, e := range view.Entries {
		_, proto, err := kindOf(e.Transport)
		if err != nil {
			return nil, nil, fmt.Errorf("compile: entry %x: %w", e.Ref, err)
		}
		kn, err := creds.NodeKey(credSecret, e.Node)
		if err != nil {
			return nil, nil, fmt.Errorf("compile: node key %x: %w", e.Node, err)
		}
		uid, err := creds.UID(sec.PseudoSecret, e.Node, slot.user.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("compile: uid: %w", err)
		}
		raw, err := creds.Cred(kn, uid, slot.dev.Slot, slot.user.CredGen, slot.dev.SlotGen, s)
		if err != nil {
			return nil, nil, fmt.Errorf("compile: cred: %w", err)
		}
		c, err := creds.Derive(raw, proto, "")
		if err != nil {
			return nil, nil, fmt.Errorf("compile: cred: %w", err)
		}
		var u16 [16]byte
		copy(u16[:], uid)
		nc := bundle.NodeCred{Target: bytes.Clone(e.Ref), User: node.FormatUserKey(u16, slot.dev.Slot)}
		switch proto {
		case creds.VLESS:
			nc.Secret, _ = hex.DecodeString(strings.ReplaceAll(c.UUID, "-", ""))
		case creds.Hysteria2:
			nc.Secret = []byte(c.Password)
		case creds.AWG:
			book, seen := awgBooks[string(e.Node)]
			if !seen {
				if book, err = resolveAWG(x.nodes[string(e.Node)], st.Leases); err != nil {
					return nil, nil, fmt.Errorf("compile: node %x awg: %w", e.Node, err)
				}
				awgBooks[string(e.Node)] = book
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
			nc.Secret, _ = base64.StdEncoding.DecodeString(c.PrivateKey)
		}
		dc.Creds = append(dc.Creds, nc)
	}
	slices.SortFunc(dc.Creds, func(a, b bundle.NodeCred) int { return bytes.Compare(a.Target, b.Target) })
	if err := bundle.CheckCreds(dc, view, deviceID); err != nil {
		return nil, nil, fmt.Errorf("compile: device creds: %w", err)
	}
	return view, dc, nil
}
