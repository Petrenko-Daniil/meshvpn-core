package compile

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
)

func TestRenderSubscriptionFieldsByFormat(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	v, c := out.views[string(devA)], out.creds[string(devA)]
	sub := must(Subscribe(v, c))

	// Determinism for newly added renderers.
	again := must(Subscribe(v, c))
	if !bytes.Equal(sub.Xray, again.Xray) {
		t.Fatal("Xray output is not deterministic")
	}
	if !bytes.Equal(sub.Clash, again.Clash) {
		t.Fatal("Clash output is not deterministic")
	}

	hyEntry := v.Entries[slices.IndexFunc(v.Entries, func(e bundle.EntryPoint) bool { return e.Transport.Protocol == ProtoHysteria2 })]
	wantPin := hex.EncodeToString(bytesParam(hyEntry.Transport.Params, ParamPin))

	tests := []struct {
		format string
		check  func(t *testing.T, raw []byte)
	}{
		{
			format: "links",
			check: func(t *testing.T, raw []byte) {
				decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
				if err != nil {
					t.Fatalf("decode base64 links: %v", err)
				}
				lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
				if len(lines) != 3 {
					t.Fatalf("want 3 links, got %d: %q", len(lines), lines)
				}
				var gotVision, gotXHTTP, gotHy2 bool
				for _, l := range lines {
					u, err := url.Parse(l)
					if err != nil {
						t.Fatalf("parse link %q: %v", l, err)
					}
					q := u.Query()
					switch {
					case u.Scheme == "vless" && q.Get("type") == "tcp":
						assertHas(t, q.Get("security") == "reality", "vision link security")
						assertHas(t, q.Get("flow") == DefaultFlow, "vision link flow")
						assertHas(t, q.Get("sni") != "", "vision link sni")
						assertHas(t, q.Get("pbk") != "", "vision link pbk")
						assertHas(t, q.Get("sid") != "", "vision link sid")
						assertHas(t, q.Get("fp") != "", "vision link fp")
						gotVision = true
					case u.Scheme == "vless" && q.Get("type") == "xhttp":
						assertHas(t, q.Get("security") == "reality", "xhttp link security")
						assertHas(t, q.Get("path") == "/x7", "xhttp link path")
						assertHas(t, q.Get("mode") == "packet-up", "xhttp link mode")
						assertHas(t, q.Get("pbk") != "", "xhttp link pbk")
						gotXHTTP = true
					case u.Scheme == "hysteria2":
						assertHas(t, q.Get("pinSHA256") == wantPin, "hy2 link pinSHA256")
						assertHas(t, q.Get("sni") != "", "hy2 link sni")
						gotHy2 = true
					}
				}
				if !gotVision || !gotXHTTP || !gotHy2 {
					t.Fatalf("links missing protocol: vision=%v xhttp=%v hy2=%v", gotVision, gotXHTTP, gotHy2)
				}
			},
		},
		{
			format: "xray",
			check: func(t *testing.T, raw []byte) {
				var doc struct {
					Log       map[string]any   `json:"log"`
					Inbounds  []map[string]any `json:"inbounds"`
					Outbounds []map[string]any `json:"outbounds"`
					Routing   map[string]any   `json:"routing"`
				}
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("unmarshal xray json: %v\n%s", err, raw)
				}
				assertHas(t, doc.Log["loglevel"] == "warning", "xray log.loglevel")
				assertHas(t, len(doc.Inbounds) == 1 && doc.Inbounds[0]["protocol"] == "socks", "xray socks inbound")
				assertHas(t, doc.Routing["domainStrategy"] == "AsIs", "xray routing.domainStrategy")

				var gotVision, gotXHTTP, gotHy2, gotDirect bool
				for _, ob := range doc.Outbounds {
					proto, _ := ob["protocol"].(string)
					if proto == "freedom" {
						gotDirect = true
						continue
					}
					stream, _ := ob["streamSettings"].(map[string]any)
					settings, _ := ob["settings"].(map[string]any)
					switch proto {
					case "vless":
						vnext, _ := settings["vnext"].([]any)
						assertHas(t, len(vnext) == 1, "xray vless vnext")
						nodeObj := vnext[0].(map[string]any)
						user := nodeObj["users"].([]any)[0].(map[string]any)
						assertHas(t, nodeObj["address"] != "" && user["id"] != "" && user["encryption"] == "none", "xray vless user fields")
						rs, _ := stream["realitySettings"].(map[string]any)
						assertHas(t, stream["security"] == "reality", "xray reality security")
						assertHas(t, rs["serverName"] != "" && rs["fingerprint"] != "" && rs["publicKey"] != "" && rs["shortId"] != "", "xray realitySettings fields")
						switch stream["network"] {
						case "tcp":
							assertHas(t, user["flow"] == DefaultFlow, "xray vision flow")
							gotVision = true
						case "xhttp":
							xh, _ := stream["xhttpSettings"].(map[string]any)
							assertHas(t, xh["path"] == "/x7" && xh["mode"] == "packet-up", "xray xhttpSettings")
							gotXHTTP = true
						}
					case "hysteria":
						assertHas(t, settings["version"] == float64(2) && settings["address"] != "" && settings["port"] != nil, "xray hy2 settings")
						hs, _ := stream["hysteriaSettings"].(map[string]any)
						tls, _ := stream["tlsSettings"].(map[string]any)
						assertHas(t, stream["network"] == "hysteria" && hs["version"] == float64(2) && hs["auth"] != "", "xray hysteriaSettings")
						assertHas(t, stream["security"] == "tls" && tls["pinnedPeerCertSha256"] == wantPin, "xray hy2 tlsSettings pin")
						assertHas(t, tls["serverName"] != "", "xray hy2 serverName")
						gotHy2 = true
					case "wireguard":
						t.Fatalf("xray must not emit wireguard outbound without amneziawg obfs support: %#v", ob)
					}
				}
				if !gotVision || !gotXHTTP || !gotHy2 || !gotDirect {
					t.Fatalf("xray outbounds missing entry: vision=%v xhttp=%v hy2=%v direct=%v", gotVision, gotXHTTP, gotHy2, gotDirect)
				}
				assertNoForbiddenInsecure(t, raw)
			},
		},
		{
			format: "singbox",
			check: func(t *testing.T, raw []byte) {
				var doc struct {
					DNS       map[string]any   `json:"dns"`
					Inbounds  []map[string]any `json:"inbounds"`
					Outbounds []map[string]any `json:"outbounds"`
					Route     map[string]any   `json:"route"`
				}
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("unmarshal singbox json: %v", err)
				}
				assertHas(t, len(doc.Inbounds) == 1 && doc.Inbounds[0]["type"] == "tun", "singbox tun inbound")
				assertHas(t, doc.DNS["final"] == sbTagDNS, "singbox dns.final")
				assertHas(t, doc.Route["final"] == sbTagProxy, "singbox route.final")
				var gotVision, gotHy2 bool
				for _, ob := range doc.Outbounds {
					switch ob["type"] {
					case "vless":
						assertHas(t, ob["uuid"] != "" && ob["flow"] == DefaultFlow && ob["tls"] != nil, "singbox vless fields")
						gotVision = true
					case "hysteria2":
						tls, _ := ob["tls"].(map[string]any)
						pins, _ := tls["certificate_public_key_sha256"].([]any)
						assertHas(t, ob["password"] != "" && len(pins) == 1, "singbox hy2 fields")
						gotHy2 = true
					}
				}
				if !gotVision || !gotHy2 {
					t.Fatalf("singbox missing outbound: vision=%v hy2=%v", gotVision, gotHy2)
				}
				assertNoForbiddenInsecure(t, raw)
			},
		},
		{
			format: "clash",
			check: func(t *testing.T, raw []byte) {
				s := string(raw)
				for _, want := range []string{
					"mixed-port: 7890",
					"mode: rule",
					"dns:",
					"proxies:",
					"proxy-groups:",
					"type: select",
					"type: url-test",
					"rules:",
					"- MATCH,proxy",
					// VLESS Reality-Vision
					"type: vless",
					"network: tcp",
					`flow: "xtls-rprx-vision"`,
					"reality-opts:",
					"public-key:",
					"short-id:",
					"client-fingerprint:",
					// VLESS XHTTP
					"network: xhttp",
					"xhttp-opts:",
					`path: "/x7"`,
					`mode: "packet-up"`,
					// Hysteria2
					"type: hysteria2",
					`fingerprint: "` + wantPin + `"`,
					"alpn:",
					"- h3",
					// AmneziaWG
					"type: wireguard",
					"public-key:",
					"private-key:",
					"amnezia-wg-option:",
					"jc: 4",
					"jmin: 40",
					"jmax: 70",
					"s1: 15",
					"s2: 30",
					"h1: 11",
					"h2: 22",
					"h3: 33",
					"h4: 44",
				} {
					if !strings.Contains(s, want) {
						t.Errorf("clash output missing %q:\n%s", want, s)
					}
				}
				assertNoForbiddenInsecure(t, raw)
			},
		},
		{
			format: "awg",
			check: func(t *testing.T, raw []byte) {
				s := string(raw)
				for _, want := range []string{
					"[Interface]",
					"PrivateKey = ",
					"Address = ",
					"Jc = 4",
					"H4 = 44",
					"[Peer]",
					"PublicKey = ",
					"AllowedIPs = 0.0.0.0/0, ::/0",
					"Endpoint = ",
					"PersistentKeepalive = 25",
				} {
					if !strings.Contains(s, want) {
						t.Errorf("awg output missing %q:\n%s", want, s)
					}
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.format, func(t *testing.T) {
			raw, err := RenderSubscription(v, c, tc.format)
			if err != nil {
				t.Fatalf("RenderSubscription(%q): %v", tc.format, err)
			}
			tc.check(t, raw)
		})
	}
}

func TestXrayAndClashZeroProxyProfiles(t *testing.T) {
	xDoc := xrayProfile(nil, nil)
	xRaw, err := json.Marshal(xDoc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(xRaw), `"outboundTag":"direct"`) {
		t.Fatalf("zero-proxy xray should route to direct: %s", xRaw)
	}

	cRaw := clashProfile(nil, nil)
	cStr := string(cRaw)
	if !strings.Contains(cStr, "proxies: []\n") || strings.Contains(cStr, "url-test") || !strings.Contains(cStr, `- "DIRECT"`) {
		t.Fatalf("unexpected zero-proxy clash profile:\n%s", cStr)
	}
}

func TestRenderSubscriptionUnsupportedErrors(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, c := out.views[string(devA)], out.creds[string(devA)]

	onlyProto := func(pred func(bundle.EntryPoint) bool) *bundle.ClientView {
		v := *baseView
		v.Entries = nil
		for _, e := range baseView.Entries {
			if pred(e) {
				v.Entries = append(v.Entries, e)
			}
		}
		return &v
	}
	mutateEntry := func(pred func(bundle.EntryPoint) bool, fn func(*bundle.EntryPoint)) *bundle.ClientView {
		v := *onlyProto(pred)
		v.Entries = slices.Clone(v.Entries)
		e := v.Entries[0]
		e.Transport.Params = maps.Clone(e.Transport.Params)
		fn(&e)
		v.Entries[0] = e
		return &v
	}

	isVision := func(e bundle.EntryPoint) bool {
		return e.Transport.Protocol == ProtoVLESS && text(e.Transport.Params, ParamNetwork) == ""
	}
	isXHTTP := func(e bundle.EntryPoint) bool {
		return e.Transport.Protocol == ProtoVLESS && text(e.Transport.Params, ParamNetwork) == "xhttp"
	}
	isHy2 := func(e bundle.EntryPoint) bool {
		return e.Transport.Protocol == ProtoHysteria2
	}
	isAWG := func(e bundle.EntryPoint) bool {
		return e.Transport.Protocol == ProtoAWG
	}

	tests := []struct {
		name    string
		view    *bundle.ClientView
		format  string
		wantErr string
	}{
		{
			name:    "unknown format",
			view:    baseView,
			format:  "shadowrocket",
			wantErr: "unsupported subscription format",
		},
		{
			name:    "awg-only in xray",
			view:    onlyProto(isAWG),
			format:  "xray",
			wantErr: "amneziawg",
		},
		{
			name:    "awg-only in singbox",
			view:    onlyProto(isAWG),
			format:  "singbox",
			wantErr: "amneziawg",
		},
		{
			name:    "awg-only in links",
			view:    onlyProto(isAWG),
			format:  "links",
			wantErr: "amneziawg",
		},
		{
			name:    "xhttp-only in singbox",
			view:    onlyProto(isXHTTP),
			format:  "singbox",
			wantErr: "xhttp",
		},
		{
			name:    "hy2 without spki in singbox",
			view:    mutateEntry(isHy2, func(e *bundle.EntryPoint) { delete(e.Transport.Params, ParamSPKI) }),
			format:  "singbox",
			wantErr: "SPKI",
		},
		{
			name:    "vless-only in awg",
			view:    onlyProto(isVision),
			format:  "awg",
			wantErr: "no awg entries",
		},
		{
			name:    "hy2 salamander in xray",
			view:    mutateEntry(isHy2, func(e *bundle.EntryPoint) { e.Transport.Params[ParamObfs] = bundle.Text("salamander") }),
			format:  "xray",
			wantErr: "obfs",
		},
		{
			name:    "hy2 salamander in clash",
			view:    mutateEntry(isHy2, func(e *bundle.EntryPoint) { e.Transport.Params[ParamObfs] = bundle.Text("salamander") }),
			format:  "clash",
			wantErr: "obfs",
		},
		{
			name:    "hy2 missing pin in links",
			view:    mutateEntry(isHy2, func(e *bundle.EntryPoint) { delete(e.Transport.Params, ParamPin) }),
			format:  "links",
			wantErr: "pinSHA256",
		},
		{
			name:    "hy2 missing pin in xray",
			view:    mutateEntry(isHy2, func(e *bundle.EntryPoint) { delete(e.Transport.Params, ParamPin) }),
			format:  "xray",
			wantErr: "pinSHA256",
		},
		{
			name:    "hy2 missing pin in clash",
			view:    mutateEntry(isHy2, func(e *bundle.EntryPoint) { delete(e.Transport.Params, ParamPin) }),
			format:  "clash",
			wantErr: "pinSHA256",
		},
		{
			name:    "xhttp invalid mode in xray",
			view:    mutateEntry(isXHTTP, func(e *bundle.EntryPoint) { e.Transport.Params[ParamMode] = bundle.Text("split-bad") }),
			format:  "xray",
			wantErr: "unsupported xhttp mode",
		},
		{
			name:    "xhttp empty mode in clash",
			view:    mutateEntry(isXHTTP, func(e *bundle.EntryPoint) { delete(e.Transport.Params, ParamMode) }),
			format:  "clash",
			wantErr: "unsupported xhttp mode",
		},
		{
			name:    "vless ws network not silently treated as tcp",
			view:    mutateEntry(isVision, func(e *bundle.EntryPoint) { e.Transport.Params[ParamNetwork] = bundle.Text("ws") }),
			format:  "xray",
			wantErr: `vless network "ws" is not supported`,
		},
		{
			name:    "vless grpc network not silently treated as tcp",
			view:    mutateEntry(isVision, func(e *bundle.EntryPoint) { e.Transport.Params[ParamNetwork] = bundle.Text("grpc") }),
			format:  "clash",
			wantErr: `vless network "grpc" is not supported`,
		},
		{
			name:    "vless non-reality security",
			view:    mutateEntry(isVision, func(e *bundle.EntryPoint) { e.Transport.Params[ParamSecurity] = bundle.Text("tls") }),
			format:  "links",
			wantErr: "security=reality",
		},
		{
			name:    "unsupported protocol trojan",
			view:    mutateEntry(isVision, func(e *bundle.EntryPoint) { e.Transport.Protocol = "trojan" }),
			format:  "clash",
			wantErr: `protocol "trojan" is not served`,
		},
		{
			name:    "awg missing pbk in clash",
			view:    mutateEntry(isAWG, func(e *bundle.EntryPoint) { delete(e.Transport.Params, ParamPBK) }),
			format:  "clash",
			wantErr: "missing public key",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := RenderSubscription(tc.view, c, tc.format)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestRenderAWGMultipleEntries(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, baseCreds := out.views[string(devA)], out.creds[string(devA)]
	awgIdx := slices.IndexFunc(baseView.Entries, func(e bundle.EntryPoint) bool { return e.Transport.Protocol == ProtoAWG })
	if awgIdx < 0 {
		t.Fatal("fixture missing AWG entry")
	}
	v := *baseView
	v.Entries = slices.Clone(baseView.Entries)
	e2 := v.Entries[awgIdx]
	e2.Ref = append(slices.Clone(e2.Ref), 0x02)
	e2.Port = 51821
	e2.Transport.Params = maps.Clone(e2.Transport.Params)
	v.Entries = append(v.Entries, e2)

	credIdx := slices.IndexFunc(baseCreds.Creds, func(nc bundle.NodeCred) bool { return bytes.Equal(nc.Target, baseView.Entries[awgIdx].Ref) })
	c := *baseCreds
	c.Creds = slices.Clone(baseCreds.Creds)
	nc2 := c.Creds[credIdx]
	nc2.Target = e2.Ref
	c.Creds = append(c.Creds, nc2)

	sub := must(Subscribe(&v, &c))
	if len(sub.AWG) != 2 {
		t.Fatalf("want 2 AWG configs, got %d", len(sub.AWG))
	}

	first, err := RenderSubscription(&v, &c, "awg")
	if err != nil {
		t.Fatalf("RenderSubscription(awg): %v", err)
	}
	if n := strings.Count(string(first), "[Interface]"); n != 1 {
		t.Fatalf("RenderSubscription(awg) emitted %d [Interface] sections, want 1:\n%s", n, first)
	}
	if string(first) != sub.AWG[0].Conf {
		t.Fatalf("RenderSubscription(awg) did not return first config:\ngot:\n%s\nwant:\n%s", first, sub.AWG[0].Conf)
	}

	for i := range 2 {
		got, err := RenderAWG(&v, &c, i)
		if err != nil {
			t.Fatalf("RenderAWG(%d): %v", i, err)
		}
		if n := strings.Count(string(got), "[Interface]"); n != 1 {
			t.Fatalf("RenderAWG(%d) emitted %d [Interface] sections, want 1", i, n)
		}
		if string(got) != sub.AWG[i].Conf {
			t.Fatalf("RenderAWG(%d) mismatch:\ngot:\n%s\nwant:\n%s", i, got, sub.AWG[i].Conf)
		}
	}
	if !strings.Contains(sub.AWG[1].Conf, ":51821") {
		t.Fatalf("second AWG config missing port 51821:\n%s", sub.AWG[1].Conf)
	}

	for _, badIdx := range []int{-1, 2} {
		if _, err := RenderAWG(&v, &c, badIdx); err == nil || !strings.Contains(err.Error(), "out of range (have 2)") {
			t.Fatalf("RenderAWG(%d): want out of range error, got %v", badIdx, err)
		}
	}

	noAWG := *baseView
	noAWG.Entries = slices.DeleteFunc(slices.Clone(baseView.Entries), func(e bundle.EntryPoint) bool { return e.Transport.Protocol == ProtoAWG })
	if _, err := RenderAWG(&noAWG, baseCreds, 0); err == nil || !strings.Contains(err.Error(), "no awg entries") {
		t.Fatalf("RenderAWG on view without AWG: want no awg entries error, got %v", err)
	}
}

func TestXrayAndClashNeverEmitInsecure(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, c := out.views[string(devA)], out.creds[string(devA)]
	hyIdx := slices.IndexFunc(baseView.Entries, func(e bundle.EntryPoint) bool { return e.Transport.Protocol == ProtoHysteria2 })
	v := *baseView
	v.Entries = slices.Clone(baseView.Entries)
	e := v.Entries[hyIdx]
	e.Transport.Params = maps.Clone(e.Transport.Params)
	e.Transport.Params["insecure"] = bundle.Bool(true)
	e.Transport.Params["skip-cert-verify"] = bundle.Bool(true)
	v.Entries[hyIdx] = e

	for _, format := range []string{"links", "xray", "singbox", "clash"} {
		raw, err := RenderSubscription(&v, c, format)
		if err != nil {
			t.Fatalf("format %s: %v", format, err)
		}
		if format == "links" {
			raw, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		}
		assertNoForbiddenInsecure(t, raw)
	}
}

func TestXHTTPDefaultPathAcrossFormats(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, c := out.views[string(devA)], out.creds[string(devA)]
	xhIdx := slices.IndexFunc(baseView.Entries, func(e bundle.EntryPoint) bool {
		return e.Transport.Protocol == ProtoVLESS && text(e.Transport.Params, ParamNetwork) == "xhttp"
	})
	if xhIdx < 0 {
		t.Fatal("fixture missing XHTTP entry")
	}
	v := *baseView
	v.Entries = slices.Clone(baseView.Entries)
	e := v.Entries[xhIdx]
	e.Transport.Params = maps.Clone(e.Transport.Params)
	delete(e.Transport.Params, ParamPath)
	v.Entries[xhIdx] = e

	linksRaw, err := RenderSubscription(&v, c, "links")
	if err != nil {
		t.Fatalf("links: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(linksRaw)))
	if err != nil {
		t.Fatalf("decode links: %v", err)
	}
	var checkedLink bool
	for _, line := range strings.Split(strings.TrimSpace(string(decoded)), "\n") {
		u, err := url.Parse(line)
		if err != nil {
			t.Fatalf("parse link: %v", err)
		}
		if u.Query().Get("type") == "xhttp" {
			if got := u.Query().Get("path"); got != "/" {
				t.Fatalf("links xhttp default path = %q, want %q", got, "/")
			}
			checkedLink = true
		}
	}
	if !checkedLink {
		t.Fatal("links output missing xhttp URI")
	}

	xrayRaw, err := RenderSubscription(&v, c, "xray")
	if err != nil {
		t.Fatalf("xray: %v", err)
	}
	if !strings.Contains(string(xrayRaw), `"path": "/"`) {
		t.Fatalf("xray output missing default path \"/\":\n%s", xrayRaw)
	}

	clashRaw, err := RenderSubscription(&v, c, "clash")
	if err != nil {
		t.Fatalf("clash: %v", err)
	}
	if !strings.Contains(string(clashRaw), `path: "/"`) {
		t.Fatalf("clash output missing default path \"/\":\n%s", clashRaw)
	}
}

func assertHas(t *testing.T, cond bool, desc string) {
	t.Helper()
	if !cond {
		t.Errorf("missing or invalid field: %s", desc)
	}
}

func assertNoForbiddenInsecure(t *testing.T, raw []byte) {
	t.Helper()
	lower := strings.ToLower(string(raw))
	for _, forbid := range []string{"allowinsecure", "skip-cert-verify", `"insecure"`} {
		if strings.Contains(lower, forbid) {
			t.Fatalf("output emitted forbidden insecure directive %q:\n%s", forbid, raw)
		}
	}
}
