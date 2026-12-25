package compile

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
)

// Gateway delivery of external subscription seats (ADR-0032 §6,
// spec/bundle §4.2.3, spec/extsub §4.4).
//
// A seat held by one of our nodes G is delivered as:
//   - issuer side, node audience: a NodeExtOutbound for G (ExtOutbounds),
//     sealed into NetworkBundle field 16 by the caller;
//   - issuer side, device audience: a logical exit (a LogicalNode with a
//     synthetic address and a SOCKS5 inner-hop inbound) and a two-hop
//     candidate path entry G → exit (Model, ViewInput.Gateway);
//   - node side: a node.ExtOutbound in G's DesiredNode (NodeInput.Ext).

// ExtExitPort is ext_port: the port of the inner SOCKS5 hop of a gateway
// exit (spec/bundle §4.2.3).
const ExtExitPort = 1080

// ExtExitProtocol is the Transport.Protocol of the inner hop.
const ExtExitProtocol = "socks"

// Snapshot healths whose endpoints are delivered.
func deliverable(h uint8) bool { return h == extsub.HealthActive || h == extsub.HealthDegraded }

func extDigest(name string, resourceID []byte, seat uint16) crypto.Hash {
	msg := lpBytes(nil, []byte("meshvpn/v1/"+name))
	msg = lpBytes(msg, resourceID)
	msg = binary.BigEndian.AppendUint64(msg, uint64(seat))
	return crypto.Sum(msg)
}

func lpBytes(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b))) //nolint:gosec // G115: labels and resource ids are short
	return append(dst, b...)
}

// ExtExitRef returns ext_ref, the LogicalNode ref of a seat's logical exit.
func ExtExitRef(resourceID []byte, seat uint16) []byte {
	h := extDigest("ext-exit", resourceID, seat)
	return bytes.Clone(h[:16])
}

// ExtExitInboundRef returns ext_inbound, the ref of the inner-hop inbound.
func ExtExitInboundRef(resourceID []byte, seat uint16) []byte {
	h := extDigest("ext-exit-in", resourceID, seat)
	return bytes.Clone(h[:16])
}

// ExtExitPathID returns ext_path, the id of the candidate path G → exit.
func ExtExitPathID(resourceID []byte, seat uint16) []byte {
	h := extDigest("ext-exit-path", resourceID, seat)
	return bytes.Clone(h[:16])
}

// ExtExitAddr returns ext_addr = 0xfd ‖ digest[0:15], the synthetic IPv6
// destination of the inner hop.
func ExtExitAddr(resourceID []byte, seat uint16) netip.Addr {
	h := extDigest("ext-exit-addr", resourceID, seat)
	var a [16]byte
	a[0] = 0xfd
	copy(a[1:], h[:15])
	return netip.AddrFrom16(a)
}

// ExtOutboundTag returns NodeExtOutbound.OutboundTag = "ext-" ‖ hex(ext_ref).
func ExtOutboundTag(resourceID []byte, seat uint16) string {
	return "ext-" + hex.EncodeToString(ExtExitRef(resourceID, seat))
}

// GatewaySeat is one delivered gateway seat (spec/bundle §4.2.3).
type GatewaySeat struct {
	Resource    []byte // 16-byte resource_id
	Seat        uint16
	Epoch       uint64
	Gateway     []byte // node_id of the holder G
	Beneficiary []byte // user_id whose seat it is; nil = network pool
	Provider    []byte // 16-byte provider_domain_id
	ExitTrust   uint8  // Resource field 33; 0 = unknown
	NotAfter    uint64 // SeatLease not_after (Unix seconds); 0 = none
	Endpoints   []extsub.ExternalEndpoint
}

// GatewaySeats selects the delivered gateway seats (spec/bundle §4.2.3):
// the seat's current epoch is Compiled, the resource's delivery is gateway,
// the holder is a node present in st, and snaps (opened snapshots keyed by
// string(resource_id)) has a snapshot of health active or degraded with at
// least one endpoint. now is Unix seconds: a seat whose not_after has
// passed is not delivered. The result is sorted by (Resource, Seat).
func GatewaySeats(st *oplog.State, proj *oplog.SeatProjection, snaps map[string]*extsub.ExternalSubSnapshot, now uint64) ([]GatewaySeat, error) {
	if st == nil || proj == nil {
		return nil, nil
	}
	var out []GatewaySeat
	for _, sv := range proj.Seats {
		if !sv.Compiled || sv.Holder.Kind != oplog.HolderNode || sv.SeatIdx > extsub.MaxSeatIdx {
			continue
		}
		res := fields(st.Entities[oplog.EntityKey{Type: oplog.EntityResource, ID: string(sv.Resource)}])
		if res == nil {
			continue
		}
		var delivery uint64 = 1
		if _, err := res.get(oplog.ResourceDelivery, &delivery); err != nil {
			return nil, fmt.Errorf("compile: resource %x: %w", sv.Resource, err)
		}
		if delivery != 1 {
			continue
		}
		if _, ok := st.Entities[oplog.EntityKey{Type: oplog.EntityNode, ID: string(sv.Holder.ID)}]; !ok {
			continue
		}
		snap := snaps[string(sv.Resource)]
		if snap == nil || !deliverable(snap.Health) || len(snap.Endpoints) == 0 || !bytes.Equal(snap.ResourceID, sv.Resource) {
			continue
		}
		seat := uint16(sv.SeatIdx) //nolint:gosec // G115: checked against MaxSeatIdx above
		g := GatewaySeat{Resource: bytes.Clone(sv.Resource), Seat: seat, Epoch: sv.Epoch, Gateway: bytes.Clone(sv.Holder.ID)}
		var label string
		var trust uint64
		if _, err := res.get(oplog.ResourceProvider, &label); err != nil {
			return nil, fmt.Errorf("compile: resource %x provider: %w", sv.Resource, err)
		}
		if _, err := res.get(oplog.ResourceExitTrust, &trust); err != nil {
			return nil, fmt.Errorf("compile: resource %x exit_trust: %w", sv.Resource, err)
		}
		g.ExitTrust = uint8(min(trust, bundle.MaxExitTrust)) //nolint:gosec // G115: clamped to 100
		pid, err := extsub.ProviderDomainID(label, sv.Resource)
		if err != nil {
			return nil, fmt.Errorf("compile: resource %x provider id: %w", sv.Resource, err)
		}
		g.Provider = pid
		lease := fields(st.Entities[oplog.EntityKey{Type: oplog.EntitySeatLease, ID: string(sv.LeaseID)}])
		if _, err := lease.get(oplog.SeatBeneficiary, &g.Beneficiary); err != nil {
			return nil, fmt.Errorf("compile: seat lease %x: %w", sv.LeaseID, err)
		}
		if _, err := lease.get(oplog.SeatNotAfter, &g.NotAfter); err != nil {
			return nil, fmt.Errorf("compile: seat lease %x: %w", sv.LeaseID, err)
		}
		if g.NotAfter != 0 && g.NotAfter <= now {
			continue
		}
		g.Endpoints = slices.Clone(snap.Endpoints)
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b GatewaySeat) int {
		if c := bytes.Compare(a.Resource, b.Resource); c != 0 {
			return c
		}
		return int(a.Seat) - int(b.Seat)
	})
	return out, nil
}

// ExtOutbounds returns the NodeExtOutbound records of the seats that node
// nodeID holds (spec/extsub §4.4), sorted by (ResourceID, SeatIdx), ready
// for bundle.SealNodeExtCreds. AllowedUsers is derived from the beneficiary's
// active device slots via sec.PseudoSecret without exposing user_id to the
// node. bundleNotAfter is the bundle's NotAfter (HLC); a seat's earlier
// not_after replaces it.
func ExtOutbounds(seats []GatewaySeat, st *State, sec IssuerSecrets, nodeID []byte, bundleNotAfter uint64) ([]*extsub.NodeExtOutbound, error) {
	var byUser map[string][]uint64
	if st != nil {
		x := newIndex(st)
		byUser = map[string][]uint64{}
		for _, r := range activeSlots(st, x) {
			byUser[string(r.user.ID)] = append(byUser[string(r.user.ID)], r.dev.Slot)
		}
	}
	var out []*extsub.NodeExtOutbound
	for _, g := range seats {
		if !bytes.Equal(g.Gateway, nodeID) {
			continue
		}
		allowed := []string{}
		if len(g.Beneficiary) > 0 {
			if len(g.Beneficiary) != creds.UserIDSize {
				return nil, fmt.Errorf("compile: ext outbound %x/%d: beneficiary must be 16 bytes", g.Resource, g.Seat)
			}
			if len(sec.PseudoSecret) != creds.SecretSize {
				return nil, fmt.Errorf("compile: ext outbound %x/%d: missing pseudo_secret", g.Resource, g.Seat)
			}
			if st == nil {
				return nil, fmt.Errorf("compile: ext outbound %x/%d: nil state for seat with beneficiary", g.Resource, g.Seat)
			}
			uid, err := creds.UID(sec.PseudoSecret, nodeID, g.Beneficiary)
			if err != nil {
				return nil, fmt.Errorf("compile: ext outbound %x/%d: uid: %w", g.Resource, g.Seat, err)
			}
			var uidArr [16]byte
			copy(uidArr[:], uid)
			for _, slot := range byUser[string(g.Beneficiary)] {
				allowed = append(allowed, node.FormatUserKey(uidArr, slot))
			}
			slices.Sort(allowed)
		}
		na := bundleNotAfter
		if g.NotAfter != 0 {
			if t := hlc.New(int64(min(g.NotAfter, 1<<53))*1000, 0).Uint64(); t < na { //nolint:gosec // G115: clamped
				na = t
			}
		}
		o := &extsub.NodeExtOutbound{
			Version: 1, ResourceID: bytes.Clone(g.Resource), SeatIdx: g.Seat, LeaseEpoch: g.Epoch,
			Provider: bytes.Clone(g.Provider), OutboundTag: ExtOutboundTag(g.Resource, g.Seat),
			Endpoints: slices.Clone(g.Endpoints), NotAfter: na, AllowedUsers: allowed,
		}
		if err := extsub.Validate(o); err != nil {
			return nil, fmt.Errorf("compile: ext outbound %x/%d: %w", g.Resource, g.Seat, err)
		}
		out = append(out, o)
	}
	return out, nil
}

// gatewayModel adds the logical exits and paths of seats to m (spec/bundle
// §4.2.3 point 2). A seat whose gateway has no logical identity in m is left
// out. Standing is per device and is set by DeviceBundle.
func gatewayModel(m *bundle.Model, seats []GatewaySeat) {
	have := map[string]bool{}
	for _, n := range m.Nodes {
		if n.NoIdentity {
			continue
		}
		have[string(n.Ref)] = true
	}
	for _, g := range seats {
		if !have[string(g.Gateway)] {
			continue
		}
		ref := ExtExitRef(g.Resource, g.Seat)
		m.Nodes = append(m.Nodes, bundle.ModelNode{
			Ref:     ref,
			Overlay: ExtExitAddr(g.Resource, g.Seat).AsSlice(),
			Inbounds: []bundle.OverlayInbound{{
				Ref: ExtExitInboundRef(g.Resource, g.Seat), Port: ExtExitPort,
				Transport: bundle.Transport{Protocol: ExtExitProtocol},
			}},
			Caps:      CapExit | CapUDP,
			Provider:  bytes.Clone(g.Provider),
			ExitTrust: g.ExitTrust,
			Via:       bytes.Clone(g.Gateway),
		})
		m.Paths = append(m.Paths, bundle.ModelPath{
			ID: ExtExitPathID(g.Resource, g.Seat), Entry: bytes.Clone(g.Gateway), Exit: bytes.Clone(ref),
			Hops: [][]byte{bytes.Clone(ref)},
		})
	}
}

// seatsForUser returns the gateway seats assigned to userID (SeatBeneficiary).
// Seats without a beneficiary or assigned to other users are left out so
// only holders of an active seat lease see the exit and its paths.
func seatsForUser(seats []GatewaySeat, userID []byte) []GatewaySeat {
	if len(userID) == 0 || len(seats) == 0 {
		return nil
	}
	var out []GatewaySeat
	for _, g := range seats {
		if len(g.Beneficiary) > 0 && bytes.Equal(g.Beneficiary, userID) {
			out = append(out, g)
		}
	}
	return out
}

// markReserve sets Standing = reserve on the logical exits of seats whose
// beneficiary is userID (ADR-0032 §7).
func markReserve(v *bundle.ClientView, seats []GatewaySeat, userID []byte) {
	for _, g := range seats {
		if g.Beneficiary == nil || !bytes.Equal(g.Beneficiary, userID) {
			continue
		}
		ref := ExtExitRef(g.Resource, g.Seat)
		for i := range v.Nodes {
			if bytes.Equal(v.Nodes[i].Ref, ref) {
				v.Nodes[i].Standing = bundle.StandingReserve
			}
		}
	}
}

// extDesired maps the opened NodeExtCreds of a gateway node to its
// DesiredNode outbounds (node side). Records expired at now (Unix seconds)
// are left out; next is the earliest NotAfter (Unix seconds) still ahead.
func extDesired(xs []*extsub.NodeExtOutbound, now int64) (out []node.ExtOutbound, next int64) {
	for _, x := range xs {
		na := hlc.FromUint64(x.NotAfter).Physical() / 1000
		if na <= now {
			continue
		}
		if next == 0 || na < next {
			next = na
		}
		eo := node.ExtOutbound{
			Tag: x.OutboundTag, Resource: hex.EncodeToString(x.ResourceID), Seat: x.SeatIdx,
			ExitAddr: ExtExitAddr(x.ResourceID, x.SeatIdx), ExitPort: ExtExitPort, NotAfter: na,
			AllowedUsers: slices.Clone(x.AllowedUsers),
		}
		for _, e := range x.Endpoints {
			eo.Endpoints = append(eo.Endpoints, node.ExtEndpoint{
				Ref: hex.EncodeToString(e.Ref), Protocol: e.Protocol, Host: e.Host, Port: e.Port,
				Transport: scalars(e.Transport), Creds: scalars(e.Creds),
			})
		}
		out = append(out, eo)
	}
	slices.SortFunc(out, func(a, b node.ExtOutbound) int { return bytes.Compare([]byte(a.Tag), []byte(b.Tag)) })
	return out, next
}

func scalars(m map[string]extsub.Scalar) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if b, ok := v.Value().([]byte); ok {
			out[k] = bytes.Clone(b)
			continue
		}
		out[k] = v.Value()
	}
	return out
}
