package compile

import (
	"bytes"
	"encoding/hex"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/cbor"
	"meshvpn.local/spec/vectors"
)

// TestVectorsGateway checks the spec/bundle §4.2.3 derivations and the
// LogicalNode / CandidatePath bytes of a gateway exit against
// spec/vectors/bundle/gateway.json, through Model and bundle.Project.
func TestVectorsGateway(t *testing.T) {
	vectors.MustLoad(t, "bundle/gateway").Run(t, func(t *testing.T, c vectors.Case) {
		var kind string
		var res vectors.Hex
		var seat uint16
		c.MustInput(t, "kind", &kind)
		c.MustInput(t, "resource_id", &res)
		c.MustInput(t, "seat_idx", &seat)
		switch kind {
		case "derive":
			var ref, in, pid, addr vectors.Hex
			var port uint16
			var tag string
			c.MustExpect(t, "ext_ref", &ref)
			c.MustExpect(t, "ext_inbound", &in)
			c.MustExpect(t, "ext_path", &pid)
			c.MustExpect(t, "ext_addr", &addr)
			c.MustExpect(t, "ext_port", &port)
			c.MustExpect(t, "outbound_tag", &tag)
			if !bytes.Equal(ExtExitRef(res, seat), ref) || !bytes.Equal(ExtExitInboundRef(res, seat), in) ||
				!bytes.Equal(ExtExitPathID(res, seat), pid) || !bytes.Equal(ExtExitAddr(res, seat).AsSlice(), addr) ||
				port != ExtExitPort || ExtOutboundTag(res, seat) != tag {
				t.Fatalf("derivations differ")
			}
		case "records":
			var gw, prov, wantNode, wantPath vectors.Hex
			var standing, trust uint8
			c.MustInput(t, "gateway_ref", &gw)
			c.MustInput(t, "provider_domain_id", &prov)
			c.MustInput(t, "standing", &standing)
			if c.HasInput("exit_trust") {
				c.MustInput(t, "exit_trust", &trust)
			}
			c.MustExpect(t, "logical_node", &wantNode)
			c.MustExpect(t, "candidate_path", &wantPath)
			user := []byte("user-of-the-device")
			g := GatewaySeat{Resource: res, Seat: seat, Gateway: gw, Provider: prov, ExitTrust: trust}
			if standing == bundle.StandingReserve {
				g.Beneficiary = user
			}
			m := &bundle.Model{
				Nodes: []bundle.ModelNode{{Ref: gw, Overlay: []byte{100, 64, 0, 9}, Public: []bundle.ModelEndpoint{{
					Ref: []byte("ep"), Bucket: []byte("b"), Address: []byte{192, 0, 2, 9}, Port: 443,
					Transport: bundle.Transport{Protocol: "vless"},
				}}}},
				Tactics: bundle.Tactics{Switching: bundle.Switching{MaxHops: 3}},
			}
			gatewayModel(m, []GatewaySeat{g})
			v, err := bundle.Project(m, bundle.VariantLogical, []byte("dev"), []byte("b"))
			if err != nil {
				t.Fatal(err)
			}
			markReserve(v, []GatewaySeat{g}, user)
			ref := ExtExitRef(res, seat)
			var gotNode, gotPath []byte
			for _, n := range v.Nodes {
				if bytes.Equal(n.Ref, ref) {
					gotNode, _ = cbor.Marshal(n)
				}
			}
			for _, p := range v.Paths {
				if bytes.Equal(p.Exit, ref) {
					gotPath, _ = cbor.Marshal(p)
				}
			}
			if !bytes.Equal(gotNode, wantNode) || !bytes.Equal(gotPath, wantPath) {
				t.Fatalf("records:\n node %s\n want %s\n path %s\n want %s",
					hex.EncodeToString(gotNode), hex.EncodeToString(wantNode), hex.EncodeToString(gotPath), hex.EncodeToString(wantPath))
			}
		default:
			t.Fatalf("unknown kind %q", kind)
		}
	})
}
