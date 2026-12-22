package compile

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"meshvpn.local/core/node"
)

const (
	xrayTagSocks  = "socks-in"
	xrayTagDirect = "direct"

	clashTagProxy  = "proxy"
	clashTagAuto   = "auto"
	clashTagDirect = "DIRECT"
)

// SubscriptionFormats lists the supported third-party subscription formats
// (spec/proto/authority/README.md §4.5).
var SubscriptionFormats = []string{"links", "xray", "singbox", "clash", "awg"}

func checkXHTTPMode(mode string) error {
	switch mode {
	case string(node.XHTTPStreamUp), string(node.XHTTPPacketUp), "auto":
		return nil
	default:
		return fmt.Errorf("unsupported xhttp mode %q (supported: stream-up, packet-up, auto)", mode)
	}
}

func checkHy2Pin(e entry) (string, error) {
	pin := bytesParam(e.p, ParamPin)
	if len(pin) == 0 {
		return "", fmt.Errorf("hysteria2 entry %s missing pinSHA256", e.name)
	}
	return hex.EncodeToString(pin), nil
}

// --- Xray-core JSON renderer ---

func xrayProfile(proxies []map[string]any, proxyTags []string) map[string]any {
	outbounds := make([]map[string]any, 0, len(proxies)+1)
	outbounds = append(outbounds, proxies...)
	outbounds = append(outbounds, map[string]any{
		"tag":      xrayTagDirect,
		"protocol": "freedom",
	})
	defaultTag := xrayTagDirect
	if len(proxyTags) > 0 {
		defaultTag = proxyTags[0]
	}
	return map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"inbounds": []map[string]any{
			{
				"tag":      xrayTagSocks,
				"listen":   "127.0.0.1",
				"port":     10808,
				"protocol": "socks",
				"settings": map[string]any{"udp": true, "ip": "127.0.0.1"},
			},
		},
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []map[string]any{
				{
					"type":        "field",
					"ip":          []string{"geoip:private"},
					"outboundTag": xrayTagDirect,
				},
				{
					"type":        "field",
					"inboundTag":  []string{xrayTagSocks},
					"outboundTag": defaultTag,
				},
			},
		},
	}
}

func vlessXrayOutbound(e entry, kind node.TransportKind, id string) (map[string]any, error) {
	user := map[string]any{
		"id":         id,
		"encryption": "none",
	}
	stream := map[string]any{
		"security": "reality",
		"realitySettings": map[string]any{
			"serverName":  text(e.p, ParamSNI),
			"fingerprint": orDefault(text(e.p, ParamFP), DefaultFP),
			"publicKey":   base64.RawURLEncoding.EncodeToString(bytesParam(e.p, ParamPBK)),
			"shortId":     hex.EncodeToString(bytesParam(e.p, ParamSID)),
		},
	}
	switch kind {
	case node.RealityVision:
		user["flow"] = orDefault(text(e.p, ParamFlow), DefaultFlow)
		stream["network"] = "tcp"
	case node.XHTTP:
		mode := text(e.p, ParamMode)
		if err := checkXHTTPMode(mode); err != nil {
			return nil, fmt.Errorf("xray: %w", err)
		}
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{
			"path": orDefault(text(e.p, ParamPath), "/"),
			"mode": mode,
		}
	default:
		return nil, fmt.Errorf("xray: unsupported vless transport %q", kind)
	}
	return map[string]any{
		"tag":      e.name,
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []map[string]any{
				{
					"address": e.addr.String(),
					"port":    e.port,
					"users":   []map[string]any{user},
				},
			},
		},
		"streamSettings": stream,
	}, nil
}

func hy2XrayOutbound(e entry) (map[string]any, error) {
	pin, err := checkHy2Pin(e)
	if err != nil {
		return nil, fmt.Errorf("xray: %w", err)
	}
	tlsSettings := map[string]any{
		"alpn":                 []string{"h3"},
		"pinnedPeerCertSha256": pin,
	}
	if sni := text(e.p, ParamSNI); sni != "" {
		tlsSettings["serverName"] = sni
	}
	return map[string]any{
		"tag":      e.name,
		"protocol": "hysteria",
		"settings": map[string]any{
			"version": 2,
			"address": e.addr.String(),
			"port":    e.port,
		},
		"streamSettings": map[string]any{
			"network": "hysteria",
			"hysteriaSettings": map[string]any{
				"version": 2,
				"auth":    string(e.cred.Secret),
			},
			"security":    "tls",
			"tlsSettings": tlsSettings,
		},
	}, nil
}

// --- Clash / mihomo (>= 1.19) YAML renderer ---

type clashProxy struct {
	name string
	typ  string
	// ordered key-value pairs emitted under the proxy mapping for deterministic YAML.
	lines []string
}

// yamlQuote encodes s as a double-quoted YAML 1.2 scalar using JSON string
// escaping plus \u00xx for DEL and C1 controls (including U+0085 NEL, a
// YAML 1.1 line break), preventing newlines or special characters from
// breaking structure.
func yamlQuote(s string) string {
	b, _ := json.Marshal(s)
	var out strings.Builder
	out.Grow(len(b))
	for _, r := range string(b) {
		if r >= 0x7f && r <= 0x9f {
			fmt.Fprintf(&out, `\u%04x`, r)
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

func vlessClashProxy(e entry, kind node.TransportKind, id string) (clashProxy, error) {
	p := clashProxy{name: e.name, typ: "vless"}
	p.lines = append(p.lines,
		fmt.Sprintf("name: %s", yamlQuote(e.name)),
		"type: vless",
		fmt.Sprintf("server: %s", yamlQuote(e.addr.String())),
		fmt.Sprintf("port: %d", e.port),
		fmt.Sprintf("uuid: %s", yamlQuote(id)),
		"udp: true",
		"tls: true",
	)
	switch kind {
	case node.RealityVision:
		p.lines = append(p.lines,
			"network: tcp",
			fmt.Sprintf("flow: %s", yamlQuote(orDefault(text(e.p, ParamFlow), DefaultFlow))),
		)
	case node.XHTTP:
		mode := text(e.p, ParamMode)
		if err := checkXHTTPMode(mode); err != nil {
			return clashProxy{}, fmt.Errorf("clash: %w", err)
		}
		p.lines = append(p.lines, "network: xhttp")
	default:
		return clashProxy{}, fmt.Errorf("clash: unsupported vless transport %q", kind)
	}
	if sni := text(e.p, ParamSNI); sni != "" {
		p.lines = append(p.lines, fmt.Sprintf("servername: %s", yamlQuote(sni)))
	}
	p.lines = append(p.lines,
		fmt.Sprintf("client-fingerprint: %s", yamlQuote(orDefault(text(e.p, ParamFP), DefaultFP))),
		"reality-opts:",
		fmt.Sprintf("  public-key: %s", yamlQuote(base64.RawURLEncoding.EncodeToString(bytesParam(e.p, ParamPBK)))),
		fmt.Sprintf("  short-id: %s", yamlQuote(hex.EncodeToString(bytesParam(e.p, ParamSID)))),
	)
	if kind == node.XHTTP {
		p.lines = append(p.lines,
			"xhttp-opts:",
			fmt.Sprintf("  path: %s", yamlQuote(orDefault(text(e.p, ParamPath), "/"))),
			fmt.Sprintf("  mode: %s", yamlQuote(text(e.p, ParamMode))),
		)
	}
	return p, nil
}

func hy2ClashProxy(e entry) (clashProxy, error) {
	pin, err := checkHy2Pin(e)
	if err != nil {
		return clashProxy{}, fmt.Errorf("clash: %w", err)
	}
	p := clashProxy{name: e.name, typ: "hysteria2"}
	p.lines = append(p.lines,
		fmt.Sprintf("name: %s", yamlQuote(e.name)),
		"type: hysteria2",
		fmt.Sprintf("server: %s", yamlQuote(e.addr.String())),
		fmt.Sprintf("port: %d", e.port),
		fmt.Sprintf("password: %s", yamlQuote(string(e.cred.Secret))),
	)
	if sni := text(e.p, ParamSNI); sni != "" {
		p.lines = append(p.lines, fmt.Sprintf("sni: %s", yamlQuote(sni)))
	}
	p.lines = append(p.lines,
		fmt.Sprintf("fingerprint: %s", yamlQuote(pin)),
		"alpn:",
		"  - h3",
	)
	return p, nil
}

func awgClashProxy(e entry) (clashProxy, error) {
	if len(e.cred.Secret) != 32 {
		return clashProxy{}, fmt.Errorf("clash: awg secret must be 32 bytes")
	}
	pbk := bytesParam(e.p, ParamPBK)
	if len(pbk) == 0 {
		return clashProxy{}, fmt.Errorf("clash: awg entry %s missing public key", e.name)
	}
	addr4, ok4 := netip.AddrFromSlice(e.cred.Addr4)
	ok4 = ok4 && addr4.Is4()
	addr6, ok6 := netip.AddrFromSlice(e.cred.Addr6)
	ok6 = ok6 && addr6.Is6() && !addr6.Is4In6()
	if !ok4 && !ok6 {
		return clashProxy{}, fmt.Errorf("clash: awg credential has no address")
	}
	if _, err := parseDNS(e.p); err != nil {
		return clashProxy{}, fmt.Errorf("clash: %w", err)
	}
	obfs, err := parseObfs(e.p)
	if err != nil {
		return clashProxy{}, fmt.Errorf("clash: %w", err)
	}
	mtu, _ := e.p[ParamMTU].Value().(uint64)
	p := clashProxy{name: e.name, typ: "wireguard"}
	p.lines = append(p.lines,
		fmt.Sprintf("name: %s", yamlQuote(e.name)),
		"type: wireguard",
		fmt.Sprintf("server: %s", yamlQuote(e.addr.String())),
		fmt.Sprintf("port: %d", e.port),
	)
	if ok4 {
		p.lines = append(p.lines, fmt.Sprintf("ip: %s", yamlQuote(addr4.String())))
	}
	if ok6 {
		p.lines = append(p.lines, fmt.Sprintf("ipv6: %s", yamlQuote(addr6.String())))
	}
	p.lines = append(p.lines,
		fmt.Sprintf("public-key: %s", yamlQuote(base64.StdEncoding.EncodeToString(pbk))),
		fmt.Sprintf("private-key: %s", yamlQuote(base64.StdEncoding.EncodeToString(e.cred.Secret))),
		"udp: true",
	)
	if mtu != 0 {
		p.lines = append(p.lines, fmt.Sprintf("mtu: %d", mtu))
	}
	if obfs != (node.AWGObfs{}) {
		p.lines = append(p.lines,
			"amnezia-wg-option:",
			fmt.Sprintf("  jc: %d", obfs.Jc),
			fmt.Sprintf("  jmin: %d", obfs.Jmin),
			fmt.Sprintf("  jmax: %d", obfs.Jmax),
			fmt.Sprintf("  s1: %d", obfs.S1),
			fmt.Sprintf("  s2: %d", obfs.S2),
			fmt.Sprintf("  h1: %d", obfs.H1),
			fmt.Sprintf("  h2: %d", obfs.H2),
			fmt.Sprintf("  h3: %d", obfs.H3),
			fmt.Sprintf("  h4: %d", obfs.H4),
		)
	}
	return p, nil
}

func clashProfile(proxies []clashProxy, proxyTags []string) []byte {
	var b bytes.Buffer
	b.WriteString("mixed-port: 7890\n")
	b.WriteString("allow-lan: false\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: warning\n")
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  nameserver:\n")
	fmt.Fprintf(&b, "    - %s\n", yamlQuote(DefaultTunnelDNS))
	if len(proxies) == 0 {
		b.WriteString("proxies: []\n")
	} else {
		b.WriteString("proxies:\n")
		for _, p := range proxies {
			for i, line := range p.lines {
				if i == 0 {
					fmt.Fprintf(&b, "  - %s\n", line)
				} else {
					fmt.Fprintf(&b, "    %s\n", line)
				}
			}
		}
	}
	b.WriteString("proxy-groups:\n")
	fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(clashTagProxy))
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	if len(proxyTags) > 0 {
		fmt.Fprintf(&b, "      - %s\n", yamlQuote(clashTagAuto))
		for _, tag := range proxyTags {
			fmt.Fprintf(&b, "      - %s\n", yamlQuote(tag))
		}
		fmt.Fprintf(&b, "  - name: %s\n", yamlQuote(clashTagAuto))
		b.WriteString("    type: url-test\n")
		b.WriteString("    url: \"https://www.gstatic.com/generate_204\"\n")
		b.WriteString("    interval: 180\n")
		b.WriteString("    tolerance: 50\n")
		b.WriteString("    proxies:\n")
		for _, tag := range proxyTags {
			fmt.Fprintf(&b, "      - %s\n", yamlQuote(tag))
		}
	} else {
		fmt.Fprintf(&b, "      - %s\n", yamlQuote(clashTagDirect))
	}
	b.WriteString("rules:\n")
	fmt.Fprintf(&b, "  - MATCH,%s\n", clashTagProxy)
	return b.Bytes()
}

func checkSubFormat(format string) error {
	if !slices.Contains(SubscriptionFormats, format) {
		return fmt.Errorf("compile: unsupported subscription format %q (supported: %s)", format, strings.Join(SubscriptionFormats, ", "))
	}
	return nil
}
