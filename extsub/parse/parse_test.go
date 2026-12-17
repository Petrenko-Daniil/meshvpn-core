package parse

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const (
	tUUID  = "11111111-2222-4333-8444-555555555551"
	tWGKey = "ERERERERERERERERERERERERERERERERERERERERERE="
	tWGPub = "EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI="
)

func link(scheme, rest string) string { return scheme + "://" + rest }

func mustParse(t *testing.T, body string, opts Options) *Result {
	t.Helper()
	r, err := Parse([]byte(body), opts)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return r
}

func TestDefaultLimits(t *testing.T) {
	line := link("hy2", "pw@hy.example.net:443") + "\n"

	t.Run("body", func(t *testing.T) {
		_, err := Parse(bytes.Repeat([]byte("a"), DefaultMaxBodyBytes+1), Options{})
		expectDocErr(t, err, ErrResponseTooLarge)
	})
	t.Run("entries", func(t *testing.T) {
		_, err := Parse([]byte(strings.Repeat(line, DefaultMaxEntries+1)), Options{})
		expectDocErr(t, err, ErrTooManyEntries)
		r := mustParse(t, strings.Repeat(line, DefaultMaxEntries), Options{})
		if len(r.Endpoints) != 1 {
			t.Fatalf("duplicates not collapsed: %d", len(r.Endpoints))
		}
	})
	t.Run("endpoints", func(t *testing.T) {
		var b strings.Builder
		for i := range DefaultMaxEndpoints + 5 {
			fmt.Fprintf(&b, "%s\n", link("hy2", fmt.Sprintf("pw@h%d.example.net:443", i)))
		}
		r := mustParse(t, b.String(), Options{})
		if len(r.Endpoints) != DefaultMaxEndpoints || r.Truncated != 5 || r.Warnings != WarnTruncated {
			t.Fatalf("got %d endpoints, truncated %d, warnings %d", len(r.Endpoints), r.Truncated, r.Warnings)
		}
		if r.Endpoints[0].Server != "h0.example.net" {
			t.Fatalf("input order not kept: %s", r.Endpoints[0].Server)
		}
	})
	t.Run("line", func(t *testing.T) {
		long := link("hy2", "pw@hy.example.net:443?x="+strings.Repeat("a", DefaultMaxLineBytes))
		r := mustParse(t, long+"\n"+line, Options{})
		if len(r.Errors) != 1 || r.Errors[0].Code != CodeLineTooLong || len(r.Endpoints) != 1 {
			t.Fatalf("got %+v", r)
		}
	})
	t.Run("depth", func(t *testing.T) {
		deep := strings.Repeat("[", DefaultMaxDepth+1) + strings.Repeat("]", DefaultMaxDepth+1)
		_, err := Parse([]byte(deep), Options{})
		expectDocErr(t, err, ErrNestingDepth)
	})
	t.Run("label", func(t *testing.T) {
		r := mustParse(t, link("hy2", "pw@hy.example.net:443#"+strings.Repeat("x", 100)), Options{Limits: Limits{MaxLabelRunes: 5}})
		if r.Endpoints[0].Name != "xxxxx" {
			t.Fatalf("label %q", r.Endpoints[0].Name)
		}
	})
	t.Run("gzip_bomb", func(t *testing.T) {
		var buf bytes.Buffer
		zw := gzipWriter(&buf)
		if _, err := zw.Write(bytes.Repeat([]byte("a"), 1<<20)); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		_, err := Parse(buf.Bytes(), Options{Limits: Limits{MaxDecodedBytes: 1 << 16}})
		expectDocErr(t, err, ErrDecodedTooLarge)
	})
}

func TestEntries(t *testing.T) {
	vm := func(js string) string { return link("vmess", base64.StdEncoding.EncodeToString([]byte(js))) }
	cases := []struct {
		name string
		line string
		opts Options
		code string              // expected item error code, "" = accepted
		chk  func(Endpoint) bool // optional check of the accepted endpoint
	}{
		{"vless grpc default mode", link("vless", tUUID+"@a.example.net:443?security=tls&type=grpc&serviceName=s&mode=gun"), Options{}, "",
			func(e Endpoint) bool { return e.Transport.Mode == "" && e.Transport.ServiceName == "s" }},
		{"vless httpupgrade", link("vless", tUUID+"@a.example.net:443?security=tls&type=httpupgrade&path=%2Fu"), Options{}, "",
			func(e Endpoint) bool { return e.Transport.Type == "httpupgrade" && e.Transport.Path == "/u" }},
		{"vless h2 rejected", link("vless", tUUID+"@a.example.net:443?security=tls&type=h2"), Options{}, CodeUnsupportedTransport, nil},
		{"vless encryption", link("vless", tUUID+"@a.example.net:443?security=tls&encryption=mlkem"), Options{}, CodeBadParam, nil},
		{"vless bad fp", link("vless", tUUID+"@a.example.net:443?security=tls&fp=netscape"), Options{}, CodeBadParam, nil},
		{"vless bad sid", link("vless", tUUID+"@a.example.net:443?security=reality&pbk=IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI&sid=xyz"), Options{}, CodeBadParam, nil},
		{"vless bad escape", link("vless", tUUID+"@a.example.net:443?security=tls&path=%zz"), Options{}, CodeMalformedURI, nil},
		{"vless upper host", link("vless", tUUID+"@A.Example.NET.:443?security=tls"), Options{}, "",
			func(e Endpoint) bool { return e.Server == "a.example.net" }},
		{"vless idn", link("vless", tUUID+"@пример.example.net:443?security=tls"), Options{}, CodeBadHost, nil},
		{"trojan empty password", link("trojan", "@a.example.net:443"), Options{}, CodeBadCredentials, nil},
		{"trojan default tls", link("trojan", "pw@a.example.net:443"), Options{}, "",
			func(e Endpoint) bool { return e.TLS != nil && e.TLS.Security == "tls" }},
		{"trojan xhttp", link("trojan", "pw@a.example.net:443?type=xhttp"), Options{}, CodeUnsupportedTransport, nil},
		{"hy2 default port", link("hy2", "pw@a.example.net"), Options{}, "",
			func(e Endpoint) bool { return e.Port == 443 }},
		{"hy2 mport", link("hy2", "pw@a.example.net:443?mport=1000-2000"), Options{}, "",
			func(e Endpoint) bool { return e.Hysteria2.Ports == "1000-2000" }},
		{"hy2 bad range", link("hy2", "pw@a.example.net:3000-2000"), Options{}, CodeBadPort, nil},
		{"hy2 salamander no pw", link("hy2", "pw@a.example.net:443?obfs=salamander"), Options{}, CodeBadParam, nil},
		{"hy2 insecure", link("hy2", "pw@a.example.net:443?insecure=1"), Options{}, CodeInsecureTLS, nil},
		{"hy2 bad pin", link("hy2", "pw@a.example.net:443?pinSHA256=abcd"), Options{}, CodeBadParam, nil},
		{"tuic no password", link("tuic", tUUID+"@a.example.net:443"), Options{}, CodeBadCredentials, nil},
		{"tuic bad cc", link("tuic", tUUID+":pw@a.example.net:443?congestion_control=reno2"), Options{}, CodeBadParam, nil},
		{"ss legacy no host", link("ss", base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pw"))), Options{}, CodeMalformedURI, nil},
		{"ss aes-cfb", link("ss", "aes-256-cfb:pw@a.example.net:8388"), Options{}, CodeWeakCipher, nil},
		{"ss 2022 multi-user", link("ss", "2022-blake3-aes-128-gcm:RERERERERERERERERERERA%3D%3D:RERERERERERERERERERERA%3D%3D@a.example.net:8388"), Options{}, "",
			func(e Endpoint) bool { return strings.Count(e.Password, ":") == 1 }},
		{"vmess grpc", vm(`{"add":"a.example.net","port":443,"id":"` + tUUID + `","aid":0,"net":"grpc","type":"multi","path":"svc","tls":"tls"}`), Options{}, "",
			func(e Endpoint) bool {
				return e.Transport.ServiceName == "svc" && e.Transport.Mode == "multi" && e.Method == "auto"
			}},
		{"vmess cfb", vm(`{"add":"a.example.net","port":"443","id":"` + tUUID + `","scy":"aes-128-cfb"}`), Options{}, CodeWeakCipher, nil},
		{"vmess ipv6", vm(`{"add":"2001:db8::7","port":443,"id":"` + tUUID + `"}`), Options{}, "",
			func(e Endpoint) bool { return e.Server == "2001:db8::7" }},
		{"vmess deep", vm(strings.Repeat(`{"a":`, 20) + "1" + strings.Repeat("}", 20)), Options{}, CodeNestingDepth, nil},
		{"wg bad mtu", link("wireguard", tWGKey+"@a.example.net:51820?publickey="+tWGPub+"&address=10.0.0.2&mtu=100"), Options{}, CodeBadParam, nil},
		{"wg bare address", link("wireguard", tWGKey+"@a.example.net:51820?publickey="+tWGPub+"&address=10.0.0.2"), Options{}, "",
			func(e Endpoint) bool { return e.WireGuard.Addresses[0] == "10.0.0.2/32" }},
		{"wg h range", link("wireguard", tWGKey+"@a.example.net:51820?PublicKey="+tWGPub+"&address=10.0.0.2/32&H1=5-9"), Options{}, "",
			func(e Endpoint) bool { return e.Protocol == ProtoAWG && e.WireGuard.H1 == "5-9" }},
		{"wg bad h", link("wireguard", tWGKey+"@a.example.net:51820?publickey="+tWGPub+"&address=10.0.0.2/32&h1=9-5"), Options{}, CodeBadParam, nil},
		{"wg missing pub", link("wireguard", tWGKey+"@a.example.net:51820?address=10.0.0.2/32"), Options{}, CodeBadKey, nil},
		{"broadcast", link("hy2", "pw@255.255.255.255:443"), Options{}, CodeForbiddenAddress, nil},
		{"overlay v6", link("hy2", "pw@[2001:db8:ff::1]:443"), Options{ForbiddenPrefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:ff::/48")}}, CodeForbiddenAddress, nil},
		{"zone", link("hy2", "pw@[fe80::1%25eth0]:443"), Options{}, CodeForbiddenAddress, nil},
		{"unbracketed v6", link("hy2", "pw@2001:db8::1:443"), Options{}, CodeBadHost, nil},
		{"anytls", link("anytls", "pw@a.example.net:443"), Options{}, CodeUnsupportedProtocol, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := mustParse(t, c.line+"\n", c.opts)
			if c.code != "" {
				if len(r.Errors) != 1 || r.Errors[0].Code != c.code {
					t.Fatalf("errors = %+v, want %s", r.Errors, c.code)
				}
				return
			}
			if len(r.Errors) != 0 || len(r.Endpoints) != 1 {
				t.Fatalf("errors = %+v, endpoints = %d", r.Errors, len(r.Endpoints))
			}
			if c.chk != nil && !c.chk(r.Endpoints[0]) {
				t.Fatalf("check failed: %+v", r.Endpoints[0])
			}
		})
	}
}

func TestJSONShapes(t *testing.T) {
	t.Run("xray flat vless", func(t *testing.T) {
		js := `{"outbounds":[{"protocol":"vless","settings":{"address":"a.example.net","port":443,"id":"` + tUUID +
			`","encryption":"none","level":0},"streamSettings":{"security":"tls"}}]}`
		r := mustParse(t, js, Options{})
		if len(r.Endpoints) != 1 || r.Endpoints[0].Extra["settings.level"] != "0" {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("singbox wireguard peers", func(t *testing.T) {
		js := `{"type":"wireguard","tag":"w","local_address":"10.0.0.2/32","private_key":"` + tWGKey +
			`","peers":[{"server":"a.example.net","server_port":51820,"public_key":"` + tWGPub +
			`","allowed_ips":["0.0.0.0/0"],"reserved":"AQID"},{"server":"b.example.net","server_port":51820,"public_key":"` + tWGPub + `"}]}`
		r := mustParse(t, js, Options{})
		if len(r.Endpoints) != 2 || !reflect.DeepEqual(r.Endpoints[0].WireGuard.Reserved, []int{1, 2, 3}) || r.Endpoints[1].WireGuard.Reserved != nil {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("non-object elements skipped", func(t *testing.T) {
		js := `[1, "x", {"type":"direct"}]`
		r := mustParse(t, js, Options{})
		if r.Format != FormatSingBoxJSON || len(r.Endpoints) != 0 {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("trailing data", func(t *testing.T) {
		_, err := Parse([]byte(`{"outbounds":[]} {}`), Options{})
		expectDocErr(t, err, ErrInvalidJSON)
	})
	t.Run("xray reality on trojan", func(t *testing.T) {
		js := `{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"a.example.net","port":443,"password":"p"}]},"streamSettings":{"security":"reality"}}]}`
		r := mustParse(t, js, Options{})
		if len(r.Errors) != 1 || r.Errors[0].Code != CodeUnsupportedSecurity {
			t.Fatalf("%+v", r.Errors)
		}
	})
	t.Run("insecure allowed sets warning", func(t *testing.T) {
		js := `{"type":"trojan","server":"a.example.net","server_port":443,"password":"p","tls":{"enabled":true,"insecure":true}}`
		r := mustParse(t, js, Options{AllowInsecureTLS: true})
		if r.Warnings != WarnInsecureTLS || !r.Endpoints[0].TLS.Insecure {
			t.Fatalf("%+v", r)
		}
		r = mustParse(t, js, Options{})
		if len(r.Errors) != 1 || r.Errors[0].Code != CodeInsecureTLS {
			t.Fatalf("%+v", r.Errors)
		}
	})
}

func TestWGConfInterfaceError(t *testing.T) {
	conf := "[Interface]\nPrivateKey = bad\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + tWGPub +
		"\nEndpoint = a.example.net:1\n[Peer]\nPublicKey = " + tWGPub + "\nEndpoint = b.example.net:1\n"
	r := mustParse(t, conf, Options{})
	if len(r.Endpoints) != 0 || len(r.Errors) != 2 || r.Errors[1].Code != CodeBadKey || r.Errors[1].Index != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestSanitizeLabel(t *testing.T) {
	cases := map[string]string{
		"plain":                       "plain",
		"\x1b]0;title\x07after":       "after",
		"a\u200fb\u2066c":             "abc",
		"\xff\xfeok":                  "ok",
		"  \U0001F1F3\U0001F1F1 NL  ": "\U0001F1F3\U0001F1F1 NL",
		"tab\there":                   "tabhere",
	}
	for in, want := range cases {
		if got := sanitizeLabel(in, 64); got != want {
			t.Errorf("sanitizeLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDeterministic(t *testing.T) {
	body := []byte(strings.Join([]string{
		link("vless", tUUID+"@a.example.net:443?security=tls&z=1&a=2&m=3"),
		link("hy2", "pw@b.example.net:443?b=1&a=2"),
	}, "\n"))
	first := mustParse(t, string(body), Options{})
	for range 20 {
		if again := mustParse(t, string(body), Options{}); !reflect.DeepEqual(first, again) {
			t.Fatal("results differ between runs")
		}
	}
	js := `{"type":"vless","server":"a.example.net","server_port":443,"uuid":"` + tUUID +
		`","tls":{"enabled":true,"k1":1,"k2":[2],"k3":{"x":3}},"z":true,"a":null}`
	j1 := mustParse(t, js, Options{})
	for range 20 {
		if j2 := mustParse(t, js, Options{}); !reflect.DeepEqual(j1, j2) {
			t.Fatal("JSON results differ between runs")
		}
	}
	if j1.Endpoints[0].Extra["tls.k3"] != `{"x":3}` || j1.Endpoints[0].Extra["z"] != "true" || len(j1.Endpoints[0].Extra) != 4 {
		t.Fatalf("extra = %v", j1.Endpoints[0].Extra)
	}
}
