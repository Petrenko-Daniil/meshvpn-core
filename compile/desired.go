package compile

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/node"
)

// Overlay is the node-to-node overlay configuration. The v0 log has no
// entity for overlay keys, ports or chains, so the caller supplies them
// (issue #7: docs/CONTROL_PLANE.md proposes the overlay_node and chain
// entities; until then operators configure them on meshd).
type Overlay struct {
	Interface string // default DefaultInterface
	MTU       uint16 // default DefaultMTU
	Obfs      node.AWGObfs
	Nodes     []OverlayNode
	Chains    []Chain
}

// OverlayNode is one node's overlay identity.
type OverlayNode struct {
	ID           []byte
	PublicKey    []byte // 32-byte X25519
	ListenPort   uint16
	Endpoint     netip.AddrPort // zero: the peer initiates
	KeepaliveSec uint16
}

// Chain sends all egress of the Entry node's inbounds through the Exit node
// (entry→exit hop, ADR-0029 §5). An entry has at most one chain.
type Chain struct {
	Entry, Exit []byte
}

// NodeInput is everything a node needs to compile its DesiredNode. A node
// never sees User or Device state: its slots come from NodeSlots.
type NodeInput struct {
	// State is the node's view: Network, its own Node, the profiles of its
	// endpoints and the Node records of its overlay peers.
	State        *State
	NodeID       []byte
	Generation   uint64   // NetworkBundle.Seq
	BundleDigest [32]byte // bundle_hash
	Slots        *bundle.NodeSlots
	NodeKeys     map[uint64][]byte // K_N[g] by generation
	Now          int64             // Unix seconds
	Overlay      *Overlay
	// ProbeSink is the network-wide probe-sink convention; it is enabled on
	// exit nodes.
	ProbeSink *bundle.ProbeSink
	// Ext are the opened NodeExtCreds of the bundle (bundle.Verified
	// ExtOutbounds): the gateway seats this node holds (ADR-0032 §6).
	Ext []*extsub.NodeExtOutbound
}

// ErrBadOverlay reports an inconsistent Overlay input.
var ErrBadOverlay = errors.New("compile: bad overlay input")

// InboundTag returns the inbound tag of an endpoint: the hex of its ref.
func InboundTag(ref []byte) string { return hex.EncodeToString(ref) }

func outboundTag(exit []byte) string { return "via-" + hex.EncodeToString(exit)[:16] }

// DesiredNodeOutput holds a compiled DesiredNode and the earliest Unix
// timestamp (> Now) at which any slot's installed credential set changes
// without new operations (0 if none).
type DesiredNodeOutput struct {
	Desired      node.DesiredNode
	NextChangeAt int64
}

// DesiredNode compiles the desired data-plane state of one node (contract
// C8). Endpoints whose profile is missing or not served by meshbox, or
// whose node lacks the public record the transport needs, are skipped.
// Every slot gets the credentials of its installed set (CONTROL_PLANE
// §5.1a, creds.InstalledSet): for AWG only the current g and c, with a
// second peer during c_d_grace. Tuples whose K_N[g] is not in NodeKeys and
// AWG peers without an address are left out; a slot left without any
// credential is not listed. The result is canonical and passes Validate.
func DesiredNode(in NodeInput) (node.DesiredNode, error) {
	out, err := DesiredNodeWithNext(in)
	return out.Desired, err
}

// DesiredNodeWithNext compiles DesiredNode and also returns the earliest
// Unix seconds (> Now) at which any slot's installed credential set changes
// without new operations (0 if none).
func DesiredNodeWithNext(in NodeInput) (DesiredNodeOutput, error) {
	var res DesiredNodeOutput
	var d node.DesiredNode
	x := newIndex(in.State)
	n := x.nodes[string(in.NodeID)]
	if n == nil || len(in.NodeID) != creds.NodeIDSize {
		return res, ErrNodeID
	}
	if in.Slots == nil {
		return res, errors.New("compile: no node slots")
	}
	d.NodeID = hex.EncodeToString(in.NodeID)
	d.Generation = in.Generation
	d.BundleDigest = in.BundleDigest

	outbound, err := compileOverlay(&d, in, x, n)
	if err != nil {
		return res, err
	}
	b := credBuilder{in: in, cache: map[credKey]creds.Credential{}}
	eps := slices.Clone(n.Endpoints)
	slices.SortFunc(eps, func(a, b Endpoint) int { return bytes.Compare(a.Ref, b.Ref) })
	for _, ep := range eps {
		p := x.profiles[string(ep.Profile)]
		if p == nil {
			continue
		}
		kind, proto, err := classify(p.Protocol, p.Params)
		if errors.Is(err, errSkip) {
			continue
		}
		params, err := serverParams(n, kind, p.Params)
		if errors.Is(err, errSkip) {
			continue
		}
		ib := node.Inbound{
			Tag: InboundTag(ep.Ref), Transport: kind, ListenPort: ep.Port,
			Params: params, Outbound: outbound,
		}
		var nextAt int64
		if ib.Users, nextAt, err = b.users(kind, proto, params); err != nil {
			return res, err
		}
		if nextAt > 0 && (res.NextChangeAt == 0 || nextAt < res.NextChangeAt) {
			res.NextChangeAt = nextAt
		}
		d.Inbounds = append(d.Inbounds, ib)
	}
	compileProbeSink(&d, in, n)
	var extNext int64
	d.ExtOutbounds, extNext = extDesired(in.Ext, in.Now)
	if extNext > 0 && (res.NextChangeAt == 0 || extNext < res.NextChangeAt) {
		res.NextChangeAt = extNext
	}
	d.Canonicalize()
	if err := d.Validate(); err != nil {
		return res, fmt.Errorf("compile: %w", err)
	}
	res.Desired = d
	return res, nil
}

type credKey struct {
	slot  int
	proto creds.Protocol
	t     creds.Tuple
}

type credBuilder struct {
	in    NodeInput
	cache map[credKey]creds.Credential
}

func (b *credBuilder) derive(i int, s *bundle.NodeSlot, proto creds.Protocol, t creds.Tuple) (creds.Credential, bool, error) {
	k := credKey{i, proto, t}
	if c, ok := b.cache[k]; ok {
		return c, true, nil
	}
	key, ok := b.in.NodeKeys[t.G]
	if !ok {
		return creds.Credential{}, false, nil
	}
	raw, err := creds.Cred(key, s.UID, s.Slot, t.C, t.CD, t.S)
	if err != nil {
		return creds.Credential{}, false, err
	}
	c, err := creds.Derive(raw, proto, "")
	if err != nil {
		return creds.Credential{}, false, err
	}
	b.cache[k] = c
	return c, true, nil
}

func (b *credBuilder) users(kind node.TransportKind, proto creds.Protocol, params node.TransportParams) ([]node.User, int64, error) {
	var out []node.User
	var nextChange int64
	ns := b.in.Slots
	for i := range ns.Slots {
		s := &ns.Slots[i]
		if len(s.UID) != creds.UIDSize {
			return nil, 0, fmt.Errorf("compile: node slot %d: uid must be 16 bytes", i)
		}
		ws, err := windowOf(ns, s, b.in.Now)
		if err != nil {
			return nil, 0, fmt.Errorf("compile: node slot %d: %w", i, err)
		}
		set, err := creds.InstalledSet(ws, proto)
		if err != nil {
			return nil, 0, fmt.Errorf("compile: node slot %d: %w", i, err)
		}
		if set.HasNext && (nextChange == 0 || set.NextChangeAt < nextChange) {
			nextChange = set.NextChangeAt
		}
		var uid [16]byte
		copy(uid[:], s.UID)
		u := node.User{Key: node.FormatUserKey(uid, s.Slot)}
		for _, t := range set.Tuples {
			c, ok, err := b.derive(i, s, proto, t)
			if err != nil {
				return nil, 0, fmt.Errorf("compile: node slot %d: %w", i, err)
			}
			if !ok {
				continue
			}
			nc := node.Credential{}
			switch kind {
			case node.RealityVision, node.XHTTP:
				nc.UUID = c.UUID
			case node.Hysteria2:
				nc.Password = c.Password
			case node.AmneziaWG:
				addrs := awgPeerAddrs(s, t.CD, params.AWG)
				if len(addrs) == 0 {
					continue
				}
				nc.AWGPublicKey, nc.AllowedAddrs = c.PublicKey, addrs
			}
			u.Creds = append(u.Creds, nc)
		}
		if len(u.Creds) > 0 {
			out = append(out, u)
		}
	}
	return out, nextChange, nil
}

// awgPeerAddrs returns the AllowedAddrs of peer (uid, d, cd) from NodeSlots,
// keeping only addresses inside the inbound's pools.
func awgPeerAddrs(s *bundle.NodeSlot, cd uint64, a *node.AWGParams) []netip.Prefix {
	for _, p := range s.AWG {
		if p.SlotGen != cd {
			continue
		}
		var out []netip.Prefix
		if v4, ok := netip.AddrFromSlice(p.IPv4); ok && a.Pool4.Contains(v4) && v4 != a.Addr4 {
			out = append(out, netip.PrefixFrom(v4, 32))
		}
		if v6, ok := netip.AddrFromSlice(p.IPv6); ok && a.Pool6.Contains(v6) && v6 != a.Addr6 {
			out = append(out, netip.PrefixFrom(v6, 128))
		}
		return out
	}
	return nil
}

func overlayPrefix(st *State, a netip.Addr) (netip.Prefix, error) {
	p := st.OverlayPrefix
	if !p.IsValid() || p.Addr().Is4() != a.Is4() || !p.Contains(a) {
		return netip.Prefix{}, fmt.Errorf("%w: overlay address %s is outside Network.overlay_prefix %s", ErrBadOverlay, a, p)
	}
	return netip.PrefixFrom(a, p.Bits()), nil
}

func hostPrefix(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// compileOverlay fills d.Overlay and d.Outbounds and returns the outbound
// tag the node's inbounds use ("" for direct egress).
func compileOverlay(d *node.DesiredNode, in NodeInput, x *index, n *Node) (string, error) {
	ov := in.Overlay
	if ov == nil || !n.Overlay.IsValid() {
		return "", nil
	}
	nodes := map[string]*OverlayNode{}
	for i := range ov.Nodes {
		nodes[string(ov.Nodes[i].ID)] = &ov.Nodes[i]
	}
	self := nodes[string(n.ID)]
	if self == nil {
		return "", nil
	}
	own, err := overlayPrefix(in.State, n.Overlay)
	if err != nil {
		return "", err
	}
	o := &node.Overlay{
		Interface: ov.Interface, ListenPort: self.ListenPort, PrivateKey: KeyOverlay,
		MTU: ov.MTU, Obfs: ov.Obfs,
	}
	if o.Interface == "" {
		o.Interface = DefaultInterface
	}
	if o.MTU == 0 {
		o.MTU = DefaultMTU
	}
	if n.Overlay.Is4() {
		o.Addr4 = own
	} else {
		o.Addr6 = own
	}
	peers := map[string]bool{}
	var exit []byte
	for _, c := range ov.Chains {
		switch {
		case bytes.Equal(c.Entry, n.ID) && bytes.Equal(c.Exit, n.ID):
			return "", fmt.Errorf("%w: chain from node %x to itself", ErrBadOverlay, n.ID)
		case bytes.Equal(c.Entry, n.ID):
			if exit != nil && !bytes.Equal(exit, c.Exit) {
				return "", fmt.Errorf("%w: entry %x has more than one exit", ErrBadOverlay, n.ID)
			}
			exit = c.Exit
			peers[string(c.Exit)] = true
		case bytes.Equal(c.Exit, n.ID):
			o.Gateway = true
			peers[string(c.Entry)] = true
		}
	}
	for id := range peers {
		pn, on := x.nodes[id], nodes[id]
		if pn == nil || on == nil || !pn.Overlay.IsValid() || len(on.PublicKey) != 32 {
			return "", fmt.Errorf("%w: chain peer %x has no overlay identity", ErrBadOverlay, []byte(id))
		}
		if _, err := overlayPrefix(in.State, pn.Overlay); err != nil {
			return "", err
		}
		o.Peers = append(o.Peers, node.OverlayPeer{
			NodeID: hex.EncodeToString(pn.ID), PublicKey: base64.StdEncoding.EncodeToString(on.PublicKey),
			Endpoint: on.Endpoint, AllowedAddrs: []netip.Prefix{hostPrefix(pn.Overlay)}, KeepaliveSec: on.KeepaliveSec,
		})
	}
	d.Overlay = o
	if exit == nil {
		return "", nil
	}
	tag := outboundTag(exit)
	d.Outbounds = []node.Outbound{{Tag: tag, Kind: node.OutboundOverlay, Peer: hex.EncodeToString(exit)}}
	return tag, nil
}

// compileProbeSink enables the probe sink on exit nodes: on ProbeSink.Address
// when it is a loopback address, and on the node's overlay address when the
// node is in the overlay. Clients on awg paths dial the overlay address,
// since a loopback address is unreachable through an IP tunnel (spec/bundle
// §4.2.1). A sink the node cannot serve stays disabled.
func compileProbeSink(d *node.DesiredNode, in NodeInput, n *Node) {
	ps := in.ProbeSink
	if ps == nil || !n.HasRole(RoleExit) || ps.Port == 0 {
		return
	}
	var addrs []netip.Addr
	if a, ok := netip.AddrFromSlice(ps.Address); ok {
		if !a.IsLoopback() {
			return
		}
		addrs = append(addrs, a)
	}
	if d.Overlay != nil && n.Overlay.IsValid() {
		addrs = append(addrs, n.Overlay)
	}
	if len(addrs) == 0 {
		return
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	addrs = slices.Compact(addrs)
	var paths []string
	for _, p := range ps.Paths {
		if slices.Contains(node.DefaultProbePaths(), p) {
			paths = append(paths, p)
		}
	}
	d.ProbeSink = node.ProbeSink{Enabled: true, Port: ps.Port, Addrs: addrs, Paths: paths}
}
