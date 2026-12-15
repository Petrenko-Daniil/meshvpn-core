package compile

import (
	"errors"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/node"
)

// An XHTTP profile without a known mode is skipped instead of producing a
// DesiredNode that fails validation as a whole (MVP acceptance, issue #6).
func TestServerParamsXHTTPModeSkip(t *testing.T) {
	n := &Node{Reality: &RealityPub{PublicKey: make([]byte, 32), ShortIDs: [][]byte{{1, 2}}}}
	base := func(mode string) map[string]bundle.Scalar {
		p := map[string]bundle.Scalar{
			ParamSecurity: bundle.Text("reality"),
			ParamSNI:      bundle.Text("www.example.com"),
			ParamNetwork:  bundle.Text("xhttp"),
			ParamPath:     bundle.Text("/x"),
		}
		if mode != "" {
			p[ParamMode] = bundle.Text(mode)
		}
		return p
	}
	for _, mode := range []string{"", "auto", "bogus"} {
		if _, err := serverParams(n, node.XHTTP, base(mode)); !errors.Is(err, errSkip) {
			t.Fatalf("mode %q: err = %v, want errSkip", mode, err)
		}
		if _, err := clientParams(n, node.XHTTP, ProtoVLESS, base(mode)); !errors.Is(err, errSkip) {
			t.Fatalf("client mode %q: err = %v, want errSkip", mode, err)
		}
	}
	for _, mode := range []node.XHTTPMode{node.XHTTPStreamUp, node.XHTTPPacketUp} {
		tp, err := serverParams(n, node.XHTTP, base(string(mode)))
		if err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
		if tp.XHTTP == nil || tp.XHTTP.Mode != mode {
			t.Fatalf("mode %q: XHTTP = %+v", mode, tp.XHTTP)
		}
	}
}
