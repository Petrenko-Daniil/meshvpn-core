package parse_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/extsub/parse"
)

func fakeBytes(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

// TestRoundTripWithCompileSubscribe verifies that every artifact emitted by
// core/compile.Subscribe (vless:// Reality-Vision, vless:// XHTTP,
// hysteria2://, sing-box JSON profile, and AmneziaWG .conf with/without DNS)
// parses cleanly through parse.Parse with zero rejections and that the same
// endpoint gets the same Ref from a link and from the sing-box profile.
func TestRoundTripWithCompileSubscribe(t *testing.T) {
	nodeRef := fakeBytes(0x01, 8)
	refVision := []byte{0x10, 0x01}
	refXHTTP := []byte{0x10, 0x02}
	refHy2 := []byte{0x10, 0x03}
	refAWG := []byte{0x10, 0x04}

	pbkReality := fakeBytes(0x21, 32)
	sidReality := []byte{0xab, 0xcd, 0xef, 0x01}
	pinHy2 := fakeBytes(0x31, 32)
	spkiHy2 := fakeBytes(0x32, 48)
	pbkAWG := fakeBytes(0x41, 32)

	vlessSecret1 := fakeBytes(0x51, 16)
	vlessSecret2 := fakeBytes(0x52, 16)
	hy2Secret := []byte("demo-hy2-device-secret")
	awgSecret := fakeBytes(0x61, 32)

	view := &bundle.ClientView{
		Version:  1,
		DeviceID: fakeBytes(0x09, 16),
		Bucket:   []byte("default"),
		Nodes: []bundle.LogicalNode{
			{Ref: nodeRef, Region: "eu"},
		},
		Entries: []bundle.EntryPoint{
			{
				Ref:     refVision,
				Node:    nodeRef,
				Address: netip.MustParseAddr("192.0.2.10").AsSlice(),
				Port:    443,
				Transport: bundle.Transport{
					Protocol: compile.ProtoVLESS,
					Params: map[string]bundle.Scalar{
						compile.ParamSecurity: bundle.Text("reality"),
						compile.ParamSNI:      bundle.Text("vision.example.com"),
						compile.ParamFP:       bundle.Text("chrome"),
						compile.ParamFlow:     bundle.Text(compile.DefaultFlow),
						compile.ParamPBK:      bundle.Bytes(pbkReality),
						compile.ParamSID:      bundle.Bytes(sidReality),
					},
				},
			},
			{
				Ref:     refXHTTP,
				Node:    nodeRef,
				Address: netip.MustParseAddr("198.51.100.20").AsSlice(),
				Port:    8443,
				Transport: bundle.Transport{
					Protocol: compile.ProtoVLESS,
					Params: map[string]bundle.Scalar{
						compile.ParamSecurity: bundle.Text("reality"),
						compile.ParamNetwork:  bundle.Text("xhttp"),
						compile.ParamSNI:      bundle.Text("xhttp.example.com"),
						compile.ParamFP:       bundle.Text("firefox"),
						compile.ParamPath:     bundle.Text("/xhttp-edge"),
						compile.ParamMode:     bundle.Text("packet-up"),
						compile.ParamPBK:      bundle.Bytes(pbkReality),
						compile.ParamSID:      bundle.Bytes(sidReality),
					},
				},
			},
			{
				Ref:     refHy2,
				Node:    nodeRef,
				Address: netip.MustParseAddr("203.0.113.30").AsSlice(),
				Port:    8443,
				Transport: bundle.Transport{
					Protocol: compile.ProtoHysteria2,
					Params: map[string]bundle.Scalar{
						compile.ParamSNI:  bundle.Text("hy2.example.com"),
						compile.ParamPin:  bundle.Bytes(pinHy2),
						compile.ParamSPKI: bundle.Bytes(spkiHy2),
					},
				},
			},
			{
				Ref:     refAWG,
				Node:    nodeRef,
				Address: netip.MustParseAddr("192.0.2.40").AsSlice(),
				Port:    51820,
				Transport: bundle.Transport{
					Protocol: compile.ProtoAWG,
					Params: map[string]bundle.Scalar{
						compile.ParamPBK: bundle.Bytes(pbkAWG),
						compile.ParamMTU: bundle.Uint(1380),
						compile.ParamDNS: bundle.Text("192.0.2.53, 2001:db8::53"),
						"jc":             bundle.Uint(4),
						"jmin":           bundle.Uint(40),
						"jmax":           bundle.Uint(70),
						"s1":             bundle.Uint(15),
						"s2":             bundle.Uint(30),
						"h1":             bundle.Uint(101),
						"h2":             bundle.Uint(202),
						"h3":             bundle.Uint(303),
						"h4":             bundle.Uint(404),
					},
				},
			},
		},
	}
	creds := &bundle.DeviceCreds{
		Version:  1,
		DeviceID: fakeBytes(0x09, 16),
		Creds: []bundle.NodeCred{
			{Target: refVision, Secret: vlessSecret1},
			{Target: refXHTTP, Secret: vlessSecret2},
			{Target: refHy2, Secret: hy2Secret},
			{
				Target: refAWG,
				Secret: awgSecret,
				Addr4:  netip.MustParseAddr("10.77.0.2").AsSlice(),
				Addr6:  netip.MustParseAddr("fd77::2").AsSlice(),
			},
		},
	}

	sub, err := compile.Subscribe(view, creds)
	if err != nil {
		t.Fatalf("compile.Subscribe: %v", err)
	}
	if len(sub.Links) != 3 || len(sub.AWG) != 1 {
		t.Fatalf("unexpected subscribe output: %d links, %d awg, skipped=%v", len(sub.Links), len(sub.AWG), sub.Skipped)
	}

	mustParse := func(name string, body []byte, want parse.Format, n int) *parse.Result {
		t.Helper()
		r, err := parse.Parse(body, parse.Options{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.Format != want || len(r.Errors) != 0 || len(r.Endpoints) != n {
			t.Fatalf("%s: format %q, %d endpoints, errors %+v", name, r.Format, len(r.Endpoints), r.Errors)
		}
		return r
	}
	plain := []byte(strings.Join(sub.Links, "\n"))
	links := mustParse("links", plain, parse.FormatURIList, 3)
	mustParse("base64 links", []byte(base64.StdEncoding.EncodeToString(plain)), parse.FormatBase64URIList, 3)

	byKind := func(r *parse.Result) map[string]parse.Endpoint {
		m := map[string]parse.Endpoint{}
		for _, e := range r.Endpoints {
			k := string(e.Protocol)
			if e.Transport != nil {
				k += "/" + e.Transport.Type
			}
			m[k] = e
		}
		return m
	}
	lk := byKind(links)
	vision, xh, hy2 := lk["vless/tcp"], lk["vless/xhttp"], lk["hysteria2"]
	if vision.Server != "192.0.2.10" || vision.Flow != compile.DefaultFlow || vision.TLS.ShortID != hex.EncodeToString(sidReality) {
		t.Fatalf("vision link mismatch: %+v", vision)
	}
	if xh.Server != "198.51.100.20" || xh.Transport.Path != "/xhttp-edge" || xh.Transport.Mode != "packet-up" {
		t.Fatalf("xhttp link mismatch: %+v", xh)
	}
	if hy2.Server != "203.0.113.30" || hy2.Password != string(hy2Secret) ||
		len(hy2.TLS.PinSHA256) != 1 || hy2.TLS.PinSHA256[0] != hex.EncodeToString(pinHy2) {
		t.Fatalf("hy2 link mismatch: %+v", hy2)
	}

	sb := byKind(mustParse("sing-box", sub.SingBox, parse.FormatSingBoxJSON, 2))
	if a, b := parse.External(vision).Ref, parse.External(sb["vless/tcp"]).Ref; !bytes.Equal(a, b) {
		t.Fatalf("Reality-Vision Ref differs between link (%x) and sing-box (%x)", a, b)
	}
	if a, b := parse.External(hy2).Ref, parse.External(sb["hysteria2"]).Ref; !bytes.Equal(a, b) {
		t.Fatalf("Hysteria2 Ref differs between link (%x) and sing-box (%x)", a, b)
	}

	awg := mustParse("awg conf", []byte(sub.AWG[0].Conf), parse.FormatWGConf, 1).Endpoints[0]
	w := awg.WireGuard
	if awg.Protocol != parse.ProtoAWG || awg.Server != "192.0.2.40" || awg.Port != 51820 || w == nil ||
		w.PrivateKey != base64.StdEncoding.EncodeToString(awgSecret) ||
		w.PublicKey != base64.StdEncoding.EncodeToString(pbkAWG) ||
		w.MTU != 1380 || w.Keepalive != compile.AWGKeepalive || len(w.Addresses) != 2 ||
		w.Jc != 4 || w.Jmin != 40 || w.Jmax != 70 || w.S1 != 15 || w.S2 != 30 ||
		w.H1 != "101" || w.H2 != "202" || w.H3 != "303" || w.H4 != "404" {
		t.Fatalf("AWG endpoint mismatch: %+v %+v", awg, w)
	}
}
