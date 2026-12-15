package importer_test

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"reflect"
	"testing"
	"unicode/utf8"

	"meshvpn.local/core/extsub/importer"
)

func FuzzParse(f *testing.F) {
	pbk := fakePBK(0x21)
	wgPriv := fakeWGKey(0x11)
	wgPub := fakeWGKey(0x22)
	ssB64 := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:demo-pass"))
	vmJSON := `{"v":"2","ps":"vm","add":"192.0.2.2","port":"443","id":"` + testUUID1 + `","aid":"0","net":"ws","path":"/w","tls":"tls"}`

	seeds := [][]byte{
		[]byte(""),
		[]byte(shareURI("vless", testUUID1+"@192.0.2.1:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&sni=example.com&fp=chrome&pbk="+pbk+"&sid=0102#v1")),
		[]byte(shareURI("vmess", base64.StdEncoding.EncodeToString([]byte(vmJSON)))),
		[]byte(shareURI("trojan", "demo-pass@192.0.2.3:443?sni=example.com#tr")),
		[]byte(shareURI("ss", ssB64+"@192.0.2.4:8388#ss")),
		[]byte(shareURI("hy2", "demo-pass@192.0.2.5:443?sni=example.com#hy2")),
		[]byte(shareURI("tuic", testUUID1+":demo-pass@192.0.2.6:443?congestion_control=bbr#tuic")),
		[]byte(shareURI("awg", url.PathEscape(wgPriv)+"@192.0.2.7:51820?publickey="+url.PathEscape(wgPub)+"&Jc=4&I1=%3Ct%3E#awg")),
		[]byte(base64.StdEncoding.EncodeToString([]byte(shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&sni=example.com")))),
		[]byte(`{"outbounds":[{"type":"vless","tag":"a","server":"192.0.2.1","server_port":443,"uuid":"` + testUUID1 + `","tls":{"enabled":true,"server_name":"example.com"}}]}`),
		[]byte(`{"outbounds":[{"protocol":"trojan","tag":"b","settings":{"servers":[{"address":"192.0.2.2","port":443,"password":"pw"}]},"streamSettings":{"network":"tcp","security":"tls"}}]}`),
		[]byte("[Interface]\nPrivateKey = " + wgPriv + "\nAddress = 10.0.0.2/32\nJc = 3\nI1 = <t>\n\n[Peer]\nPublicKey = " + wgPub + "\nEndpoint = 192.0.2.8:51820\n"),
		[]byte("proxies:\n  - name: clash\n    type: vless\n"),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		opts := importer.Options{}
		res1, err1 := importer.Parse(data, opts)
		res2, err2 := importer.Parse(data, opts)

		// Determinism invariant: two calls on equal inputs must agree identically.
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic error: %v vs %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		if !reflect.DeepEqual(res1, res2) {
			t.Fatalf("non-deterministic result")
		}

		// Output caps and structural invariants.
		if len(res1.Endpoints) > importer.DefaultMaxEndpoints {
			t.Fatalf("endpoint cap exceeded: %d > %d", len(res1.Endpoints), importer.DefaultMaxEndpoints)
		}
		for i, ep := range res1.Endpoints {
			if ep.Port == 0 {
				t.Fatalf("endpoint %d has port 0", i)
			}
			if ep.Server == "" {
				t.Fatalf("endpoint %d has empty server", i)
			}
			if ep.Security.Insecure {
				t.Fatalf("endpoint %d has Security.Insecure=true under default options", i)
			}
			if !utf8.ValidString(ep.Name) || utf8.RuneCountInString(ep.Name) > importer.DefaultMaxLabelRunes {
				t.Fatalf("endpoint %d has invalid name %q", i, ep.Name)
			}
			if ep.Protocol == importer.ProtoSOCKS5 || ep.Protocol == importer.ProtoHTTP {
				t.Fatalf("plain proxy protocol %q leaked under default options", ep.Protocol)
			}
			if i > 0 && bytes.Compare(res1.Endpoints[i-1].Ref[:], ep.Ref[:]) >= 0 {
				t.Fatalf("endpoints not strictly sorted/deduped by Ref at index %d", i)
			}
		}
	})
}
