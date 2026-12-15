package importer_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/extsub/importer"
)

// TestRoundTripWithCompileSubscribe verifies that every artifact emitted by
// core/compile.Subscribe (vless:// Reality-Vision, vless:// XHTTP,
// hysteria2://, sing-box JSON profile, and AmneziaWG .conf with/without DNS)
// imports cleanly through importer.Parse with zero rejections and consistent
// endpoint identities.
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
	spkiHash := sha256.Sum256(spkiHy2)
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

	// 1. Plain URI list round-trip.
	plainLinks := []byte(strings.Join(sub.Links, "\n"))
	linkRes, err := importer.Parse(plainLinks, importer.Options{})
	if err != nil {
		t.Fatalf("Parse plain links: %v", err)
	}
	if linkRes.Format != importer.FormatURIList {
		t.Fatalf("links Format = %q, want %q", linkRes.Format, importer.FormatURIList)
	}
	if len(linkRes.Rejected) != 0 || len(linkRes.Endpoints) != 3 {
		t.Fatalf("links got %d endpoints, %+v rejected", len(linkRes.Endpoints), linkRes.Rejected)
	}

	// 2. Base64-encoded URI list round-trip.
	b64Links := []byte(base64.StdEncoding.EncodeToString(plainLinks))
	b64Res, err := importer.Parse(b64Links, importer.Options{})
	if err != nil {
		t.Fatalf("Parse base64 links: %v", err)
	}
	if b64Res.Format != importer.FormatBase64URIList || len(b64Res.Endpoints) != 3 {
		t.Fatalf("b64 links got format=%q count=%d", b64Res.Format, len(b64Res.Endpoints))
	}

	// Check parsed fields from links.
	var linkVision, linkXHTTP, linkHy2 importer.Endpoint
	for _, ep := range linkRes.Endpoints {
		switch {
		case ep.Protocol == importer.ProtoVLESS && ep.Transport.Type == "tcp":
			linkVision = ep
		case ep.Protocol == importer.ProtoVLESS && ep.Transport.Type == "xhttp":
			linkXHTTP = ep
		case ep.Protocol == importer.ProtoHysteria2:
			linkHy2 = ep
		}
	}
	if linkVision.Server != "192.0.2.10" || linkVision.Transport.Flow != compile.DefaultFlow || linkVision.Security.ShortID != hex.EncodeToString(sidReality) {
		t.Fatalf("vision link mismatch: %+v", linkVision)
	}
	if linkXHTTP.Server != "198.51.100.20" || linkXHTTP.Transport.Path != "/xhttp-edge" || linkXHTTP.Transport.Mode != "packet-up" {
		t.Fatalf("xhttp link mismatch: %+v", linkXHTTP)
	}
	if linkHy2.Server != "203.0.113.30" || linkHy2.Credentials.Password != string(hy2Secret) || linkHy2.Security.PinSHA256 != hex.EncodeToString(pinHy2) {
		t.Fatalf("hy2 link mismatch: %+v", linkHy2)
	}

	// 3. Sing-box JSON profile round-trip.
	sbRes, err := importer.Parse(sub.SingBox, importer.Options{ContentType: "application/json"})
	if err != nil {
		t.Fatalf("Parse SingBox: %v", err)
	}
	if sbRes.Format != importer.FormatSingBox {
		t.Fatalf("SingBox Format = %q, want %q", sbRes.Format, importer.FormatSingBox)
	}
	if len(sbRes.Rejected) != 0 || len(sbRes.Endpoints) != 2 {
		t.Fatalf("SingBox got %d endpoints, %+v rejected", len(sbRes.Endpoints), sbRes.Rejected)
	}
	var sbVision, sbHy2 importer.Endpoint
	for _, ep := range sbRes.Endpoints {
		switch ep.Protocol {
		case importer.ProtoVLESS:
			sbVision = ep
		case importer.ProtoHysteria2:
			sbHy2 = ep
		}
	}
	if sbVision.Ref != linkVision.Ref {
		t.Fatalf("VLESS Reality-Vision Ref mismatch between link (%x) and sing-box (%x)", linkVision.Ref, sbVision.Ref)
	}
	wantSPKI := base64.StdEncoding.EncodeToString(spkiHash[:])
	if len(sbHy2.Security.SPKISHA256) != 1 || sbHy2.Security.SPKISHA256[0] != wantSPKI {
		t.Fatalf("sing-box Hysteria2 SPKI = %v, want [%s]", sbHy2.Security.SPKISHA256, wantSPKI)
	}

	// 4. AmneziaWG .conf round-trip (including DNS line stripping).
	awgRes, err := importer.Parse([]byte(sub.AWG[0].Conf), importer.Options{})
	if err != nil {
		t.Fatalf("Parse AWG conf: %v", err)
	}
	if awgRes.Format != importer.FormatWGConf {
		t.Fatalf("AWG Format = %q, want %q", awgRes.Format, importer.FormatWGConf)
	}
	if len(awgRes.Rejected) != 0 || len(awgRes.Endpoints) != 1 {
		t.Fatalf("AWG got %d endpoints, %+v rejected", len(awgRes.Endpoints), awgRes.Rejected)
	}
	awgEP := awgRes.Endpoints[0]
	if awgEP.Protocol != importer.ProtoAWG || awgEP.Server != "192.0.2.40" || awgEP.Port != 51820 {
		t.Fatalf("AWG endpoint mismatch: %+v", awgEP)
	}
	if awgEP.Credentials.PrivateKey != base64.StdEncoding.EncodeToString(awgSecret) ||
		awgEP.Credentials.PublicKey != base64.StdEncoding.EncodeToString(pbkAWG) {
		t.Fatalf("AWG keys mismatch: %+v", awgEP.Credentials)
	}
	if awgEP.WireGuard == nil || !awgEP.WireGuard.HasAWG ||
		awgEP.WireGuard.MTU != 1380 || awgEP.WireGuard.PersistentKeepalive != compile.AWGKeepalive ||
		awgEP.WireGuard.Jc != 4 || awgEP.WireGuard.Jmin != 40 || awgEP.WireGuard.Jmax != 70 ||
		awgEP.WireGuard.S1 != 15 || awgEP.WireGuard.S2 != 30 ||
		awgEP.WireGuard.H1 != 101 || awgEP.WireGuard.H2 != 202 || awgEP.WireGuard.H3 != 303 || awgEP.WireGuard.H4 != 404 {
		t.Fatalf("AWG params mismatch: %+v", awgEP.WireGuard)
	}
	if len(awgEP.WireGuard.Addresses) != 2 {
		t.Fatalf("AWG addresses = %v, want 2", awgEP.WireGuard.Addresses)
	}
}
