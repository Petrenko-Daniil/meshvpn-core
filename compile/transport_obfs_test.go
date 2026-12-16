package compile

import (
	"bytes"
	"net/netip"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/node"
)

// TestClientParamsAWGObfsFromNodeOnly checks that AWG obfuscation parameters
// in a profile never reach the projected entry point: servers take them from
// Node.awg.obfs only, so a profile value would desynchronize client and server.
func TestClientParamsAWGObfsFromNodeOnly(t *testing.T) {
	profile := map[string]bundle.Scalar{
		"mtu": bundle.Uint(1360),
		"jc":  bundle.Uint(9), "Jmin": bundle.Uint(1), "jmax": bundle.Uint(2), "h1": bundle.Uint(77),
	}
	n := &Node{AWG: &AWGPub{
		PublicKey: bytes.Repeat([]byte{7}, 32),
		Pool4:     netip.MustParsePrefix("10.77.0.0/16"),
	}}

	// Plain WireGuard framing on the node: no obfs key is projected.
	tr, err := clientParams(n, node.AmneziaWG, ProtoAWG, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range append(obfsNames, "Jmin") {
		if _, ok := tr.Params[k]; ok {
			t.Fatalf("profile obfs key %q projected without node obfs: %v", k, tr.Params)
		}
	}
	if tr.Params[ParamMTU] != bundle.Uint(1360) {
		t.Fatalf("mtu = %v, want 1360", tr.Params[ParamMTU])
	}

	// Node obfs set: the node's values win over the profile's.
	n.AWG.Obfs = map[string]bundle.Scalar{
		"jc": bundle.Uint(4), "jmin": bundle.Uint(40), "jmax": bundle.Uint(70), "s1": bundle.Uint(15), "s2": bundle.Uint(30),
		"h1": bundle.Uint(11), "h2": bundle.Uint(22), "h3": bundle.Uint(33), "h4": bundle.Uint(44),
	}
	tr, err = clientParams(n, node.AmneziaWG, ProtoAWG, profile)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Params["jc"] != bundle.Uint(4) || tr.Params["h1"] != bundle.Uint(11) {
		t.Fatalf("node obfs not projected: %v", tr.Params)
	}
	if _, ok := tr.Params["Jmin"]; ok {
		t.Fatalf("mixed-case profile obfs key projected: %v", tr.Params)
	}
}
