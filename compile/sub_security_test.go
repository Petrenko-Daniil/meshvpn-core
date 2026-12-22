package compile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
)

func TestSubscribeRejectsMismatchedDeviceCreds(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	viewA := out.views[string(devA)]
	credsB := out.creds[string(devB)]
	if bytes.Equal(viewA.DeviceID, credsB.DeviceID) {
		t.Fatal("fixture devices must have distinct IDs")
	}
	if _, err := Subscribe(viewA, credsB); err == nil {
		t.Fatal("Subscribe accepted another device's DeviceCreds")
	}
	if _, err := Subscribe(nil, credsB); err == nil {
		t.Fatal("Subscribe accepted nil ClientView")
	}
	if _, err := Subscribe(viewA, nil); err == nil {
		t.Fatal("Subscribe accepted nil DeviceCreds")
	}
}

func TestSubscribeInjectionResistance(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, baseCreds := out.views[string(devA)], out.creds[string(devA)]

	evilRegion := "../../eu\r\n\"'#?@&\x1b[31m\u0085\u2028\u202e-evil: injected"
	v := *baseView
	v.Nodes = slices.Clone(baseView.Nodes)
	for i := range v.Nodes {
		v.Nodes[i].Region = evilRegion
	}
	v.Entries = slices.Clone(baseView.Entries)
	c := *baseCreds
	c.Creds = slices.Clone(baseCreds.Creds)

	for i := range v.Entries {
		e := v.Entries[i]
		e.Transport.Params = maps.Clone(e.Transport.Params)
		switch e.Transport.Protocol {
		case ProtoVLESS:
			e.Transport.Params[ParamSNI] = bundle.Text("sni\r\n\"\\\u0085.example.net")
			if text(e.Transport.Params, ParamNetwork) == "xhttp" {
				e.Transport.Params[ParamPath] = bundle.Text("/p\r\n\"#?\u0085")
			}
		case ProtoHysteria2:
			e.Transport.Params[ParamSNI] = bundle.Text("hy2\r\n\"\\\u0085.example.net")
			for j := range c.Creds {
				if bytes.Equal(c.Creds[j].Target, e.Ref) {
					c.Creds[j].Secret = []byte("pw@evil.example:443/\r\n\"#\u0085")
				}
			}
		}
		v.Entries[i] = e
	}

	sub, err := Subscribe(&v, &c)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	// Share links: every link must be one line and parse cleanly with the real host intact.
	if len(sub.Links) != 3 {
		t.Fatalf("want 3 links, got %d", len(sub.Links))
	}
	for _, link := range sub.Links {
		if strings.ContainsAny(link, "\r\n") {
			t.Fatalf("share link contains raw newline: %q", link)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("share link failed url.Parse: %q: %v", link, err)
		}
		if u.Scheme == "hysteria2" {
			if strings.Contains(u.Host, "@") || strings.Contains(u.Host, "evil.example") {
				t.Fatalf("hy2 password broke URI authority parsing: host=%q link=%q", u.Host, link)
			}
			if got := u.User.Username(); got != "pw@evil.example:443/\r\n\"#\u0085" {
				t.Fatalf("hy2 password did not round-trip: got %q", got)
			}
		}
	}

	// AWG config names must not contain path separators, .., newlines, quotes, or control chars.
	if len(sub.AWG) == 0 {
		t.Fatal("fixture missing AWG entry")
	}
	for _, awg := range sub.AWG {
		if strings.Contains(awg.Name, "..") || strings.ContainsAny(awg.Name, "/\\\r\n\"'#?@&\x1b\x7f") ||
			strings.ContainsRune(awg.Name, '\u0085') || strings.ContainsRune(awg.Name, '\u2028') || strings.ContainsRune(awg.Name, '\u202e') {
			t.Fatalf("unsafe AWGConfig.Name: %q", awg.Name)
		}
	}

	// sing-box and xray must be valid JSON.
	if !json.Valid(sub.SingBox) {
		t.Fatalf("invalid sing-box JSON:\n%s", sub.SingBox)
	}
	if !json.Valid(sub.Xray) {
		t.Fatalf("invalid xray JSON:\n%s", sub.Xray)
	}

	// Clash YAML must not contain raw DEL or C1 controls (e.g. U+0085 NEL) or line separators.
	clashStr := string(sub.Clash)
	for _, r := range clashStr {
		if r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '\u2028' || r == '\u2029' {
			t.Fatalf("clash YAML contains unescaped control/line-break rune %U:\n%s", r, clashStr)
		}
	}
	if strings.Contains(clashStr, "injected") && strings.Contains(clashStr, "\n  - injected") {
		t.Fatalf("clash YAML structure broken:\n%s", clashStr)
	}

	// Double-check yamlQuote escapes DEL and C1 controls as \u00xx.
	if got := yamlQuote("a\u0085b\x7fc"); got != `"a\u0085b\u007fc"` {
		t.Fatalf("yamlQuote escaped = %q, want %q", got, `"a\u0085b\u007fc"`)
	}
	// Valid strings must remain unchanged by yamlQuote.
	if got := yamlQuote("nl-vless-reality-vision-01"); got != `"nl-vless-reality-vision-01"` {
		t.Fatalf("yamlQuote valid changed: %q", got)
	}
	if got := base64.StdEncoding.EncodeToString([]byte(strings.Join(sub.Links, "\n"))); got == "" {
		t.Fatal("empty base64 links")
	}
}

func TestAWGRejectsWrongAddressFamily(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, baseCreds := out.views[string(devA)], out.creds[string(devA)]
	awgIdx := slices.IndexFunc(baseView.Entries, func(e bundle.EntryPoint) bool { return e.Transport.Protocol == ProtoAWG })
	if awgIdx < 0 {
		t.Fatal("fixture missing AWG entry")
	}
	ref := baseView.Entries[awgIdx].Ref
	c := *baseCreds
	c.Creds = slices.Clone(baseCreds.Creds)
	for i := range c.Creds {
		if bytes.Equal(c.Creds[i].Target, ref) {
			// Put an IPv6 address in Addr4 and nothing in Addr6.
			c.Creds[i].Addr4 = netip.MustParseAddr("fd77::2").AsSlice()
			c.Creds[i].Addr6 = nil
		}
	}
	if _, err := Subscribe(baseView, &c); err == nil {
		t.Fatal("Subscribe accepted IPv6 bytes in AWG Addr4")
	}
}

func TestModelWithIndexDoesNotMutateInputPaths(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	sentinel := bundle.ModelPath{ID: []byte("sentinel-path"), Entry: nodeE, Exit: nodeX}
	backing := make([]bundle.ModelPath, 1, 4)
	backing[0] = sentinel
	in := ViewInput{
		Variant: bundle.VariantLogical,
		Bucket:  []byte("default"),
		Paths:   backing,
		Gateway: []GatewaySeat{
			{
				Resource: bytes.Repeat([]byte{0xaa}, 16),
				Seat:     1,
				Gateway:  nodeE,
				Provider: bytes.Repeat([]byte{0xbb}, 16),
			},
		},
	}
	_ = Model(st, in)
	if after := backing[:cap(backing)]; len(after) > 1 && after[1].ID != nil {
		t.Fatalf("Model mutated caller's Paths backing array: %+v", after[1])
	}
}
