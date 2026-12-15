package compile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/node"
)

// Subscription is the third-party client configuration of one device
// (ADR-0031 GetSubscription). Every list follows the entry ref order of the
// view, so equal inputs give identical bytes.
type Subscription struct {
	// Links are vless:// (Reality-Vision and XHTTP) and hysteria2:// URIs.
	Links []string
	// AWG holds one wg-quick style .conf per AmneziaWG entry.
	AWG []AWGConfig
	// SingBox is a complete runnable sing-box (>= 1.13) JSON profile with a
	// tun inbound, selector/urltest groups over the VLESS Reality-Vision and
	// Hysteria2 outbounds plus direct, a tunnel DNS resolver, and route rules
	// (XHTTP is excluded because upstream sing-box has no xhttp transport; AWG
	// is delivered as .conf only).
	SingBox []byte
	// Skipped lists entries that could not be expressed for third-party
	// clients, as "<name>: <reason>".
	Skipped []string
}

// AWGConfig is one AmneziaWG configuration file.
type AWGConfig struct {
	Name string
	Conf string
}

// Defaults used in rendered third-party subscriptions.
const (
	// AWGKeepalive is the PersistentKeepalive written into AWG configs.
	AWGKeepalive = 25
	// DefaultTunnelDNS is the IP-literal DNS resolver reached through the
	// tunnel in sing-box profiles (matches docs/CLIENT.md §11.2).
	DefaultTunnelDNS = "1.1.1.1"
)

// Subscribe renders the third-party subscription of a device from its view
// and credentials (as produced by DeviceBundle). Entries without a
// credential are left out silently; entries that a third-party client
// cannot use are listed in Skipped:
//   - VLESS + XHTTP in sing-box (upstream sing-box has no xhttp transport;
//     the vless:// link is still emitted);
//   - Hysteria2 with salamander obfuscation (the obfs password is node-local,
//     never in the log or the view);
//   - Hysteria2 in sing-box without the SPKI pin (Node.hysteria2.public_key):
//     sing-box pins public keys (requires sing-box >= 1.13), not leaf
//     certificates, and insecure TLS is never emitted.
func Subscribe(v *bundle.ClientView, c *bundle.DeviceCreds) (*Subscription, error) {
	byTarget := map[string]*bundle.NodeCred{}
	for i := range c.Creds {
		byTarget[string(c.Creds[i].Target)] = &c.Creds[i]
	}
	regions := map[string]string{}
	for _, n := range v.Nodes {
		regions[string(n.Ref)] = n.Region
	}
	sub := &Subscription{}
	var proxies []map[string]any
	var proxyTags []string
	for _, e := range v.Entries {
		nc := byTarget[string(e.Ref)]
		if nc == nil {
			continue
		}
		kind, _, err := kindOf(e.Transport)
		if err != nil {
			sub.Skipped = append(sub.Skipped, fmt.Sprintf("%x: %v", e.Ref, err))
			continue
		}
		addr, ok := netip.AddrFromSlice(e.Address)
		if !ok {
			return nil, fmt.Errorf("compile: entry %x: bad address", e.Ref)
		}
		ep := entry{
			name: entryName(regions[string(e.Node)], kind, e.Ref), host: netip.AddrPortFrom(addr, e.Port),
			addr: addr, port: e.Port, p: e.Transport.Params, cred: nc,
		}
		switch kind {
		case node.RealityVision:
			id, err := uuidOf(nc.Secret)
			if err != nil {
				return nil, fmt.Errorf("compile: entry %x: %w", e.Ref, err)
			}
			sub.Links = append(sub.Links, vlessLink(ep, kind, id))
			proxies = append(proxies, vlessOutbound(ep, id))
			proxyTags = append(proxyTags, ep.name)
		case node.XHTTP:
			id, err := uuidOf(nc.Secret)
			if err != nil {
				return nil, fmt.Errorf("compile: entry %x: %w", e.Ref, err)
			}
			sub.Links = append(sub.Links, vlessLink(ep, kind, id))
			sub.Skipped = append(sub.Skipped, ep.name+": sing-box: xhttp transport is not supported by upstream sing-box")
		case node.Hysteria2:
			if text(ep.p, ParamObfs) != "" {
				sub.Skipped = append(sub.Skipped, ep.name+": hysteria2 obfs password is not available to clients")
				continue
			}
			sub.Links = append(sub.Links, hy2Link(ep))
			if ob, ok := hy2Outbound(ep); ok {
				proxies = append(proxies, ob)
				proxyTags = append(proxyTags, ep.name)
			} else {
				sub.Skipped = append(sub.Skipped, ep.name+": sing-box: no hysteria2 SPKI pin")
			}
		case node.AmneziaWG:
			conf, err := awgConf(ep)
			if err != nil {
				return nil, fmt.Errorf("compile: entry %x: %w", e.Ref, err)
			}
			sub.AWG = append(sub.AWG, AWGConfig{Name: ep.name, Conf: conf})
		}
	}
	doc, err := json.MarshalIndent(singBoxProfile(proxies, proxyTags), "", "  ")
	if err != nil {
		return nil, fmt.Errorf("compile: sing-box: %w", err)
	}
	sub.SingBox = append(doc, '\n')
	return sub, nil
}

const (
	sbTagTUN    = "tun-in"
	sbTagProxy  = "proxy"
	sbTagAuto   = "auto"
	sbTagDirect = "direct"
	sbTagDNS    = "tunnel"
)

func singBoxProfile(proxies []map[string]any, proxyTags []string) map[string]any {
	outbounds := make([]map[string]any, 0, len(proxies)+3)
	dnsServer := map[string]any{
		"type":        "tcp",
		"tag":         sbTagDNS,
		"server":      DefaultTunnelDNS,
		"server_port": 53,
	}
	if len(proxyTags) > 0 {
		selTags := make([]string, 0, len(proxyTags)+1)
		selTags = append(selTags, sbTagAuto)
		selTags = append(selTags, proxyTags...)
		outbounds = append(outbounds,
			map[string]any{
				"type":      "selector",
				"tag":       sbTagProxy,
				"outbounds": selTags,
				"default":   sbTagAuto,
			},
			map[string]any{
				"type":      "urltest",
				"tag":       sbTagAuto,
				"outbounds": proxyTags,
				"url":       "https://www.gstatic.com/generate_204",
				"interval":  "3m",
				"tolerance": 50,
			},
		)
		outbounds = append(outbounds, proxies...)
		dnsServer["detour"] = sbTagProxy
	} else {
		outbounds = append(outbounds, map[string]any{
			"type":      "selector",
			"tag":       sbTagProxy,
			"outbounds": []string{sbTagDirect},
			"default":   sbTagDirect,
		})
	}
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  sbTagDirect,
	})
	return map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{
			"servers": []map[string]any{dnsServer},
			"final":   sbTagDNS,
		},
		"inbounds": []map[string]any{
			{
				"type":         "tun",
				"tag":          sbTagTUN,
				"address":      []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
				"auto_route":   true,
				"strict_route": true,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"auto_detect_interface": true,
			"rules": []map[string]any{
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"},
				{"ip_is_private": true, "action": "route", "outbound": sbTagDirect},
			},
			"final": sbTagProxy,
		},
	}
}

type entry struct {
	name string
	host netip.AddrPort
	addr netip.Addr
	port uint16
	p    map[string]bundle.Scalar
	cred *bundle.NodeCred
}

func entryName(region string, kind node.TransportKind, ref []byte) string {
	n := string(kind) + "-" + hex.EncodeToString(ref)
	if region != "" {
		n = region + "-" + n
	}
	return n
}

func bytesParam(p map[string]bundle.Scalar, k string) []byte {
	b, _ := p[k].Value().([]byte)
	return b
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func uuidOf(b []byte) (string, error) {
	if len(b) != 16 {
		return "", fmt.Errorf("vless secret must be 16 bytes")
	}
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

func vlessLink(e entry, kind node.TransportKind, id string) string {
	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("security", "reality")
	q.Set("sni", text(e.p, ParamSNI))
	q.Set("fp", orDefault(text(e.p, ParamFP), DefaultFP))
	q.Set("pbk", base64.RawURLEncoding.EncodeToString(bytesParam(e.p, ParamPBK)))
	q.Set("sid", hex.EncodeToString(bytesParam(e.p, ParamSID)))
	if kind == node.XHTTP {
		q.Set("type", "xhttp")
		q.Set("path", text(e.p, ParamPath))
		q.Set("mode", text(e.p, ParamMode))
	} else {
		q.Set("type", "tcp")
		q.Set("flow", orDefault(text(e.p, ParamFlow), DefaultFlow))
	}
	return "vless://" + id + "@" + e.host.String() + "?" + q.Encode() + "#" + url.PathEscape(e.name)
}

func vlessOutbound(e entry, id string) map[string]any {
	return map[string]any{
		"type": "vless", "tag": e.name, "server": e.addr.String(), "server_port": e.port, "uuid": id,
		"flow": orDefault(text(e.p, ParamFlow), DefaultFlow),
		"tls": map[string]any{
			"enabled": true, "server_name": text(e.p, ParamSNI),
			"utls": map[string]any{"enabled": true, "fingerprint": orDefault(text(e.p, ParamFP), DefaultFP)},
			"reality": map[string]any{
				"enabled":    true,
				"public_key": base64.RawURLEncoding.EncodeToString(bytesParam(e.p, ParamPBK)),
				"short_id":   hex.EncodeToString(bytesParam(e.p, ParamSID)),
			},
		},
	}
}

func hy2Link(e entry) string {
	q := url.Values{}
	if sni := text(e.p, ParamSNI); sni != "" {
		q.Set("sni", sni)
	}
	q.Set("pinSHA256", hex.EncodeToString(bytesParam(e.p, ParamPin)))
	return "hysteria2://" + url.PathEscape(string(e.cred.Secret)) + "@" + e.host.String() + "/?" + q.Encode() +
		"#" + url.PathEscape(e.name)
}

func hy2Outbound(e entry) (map[string]any, bool) {
	spki := bytesParam(e.p, ParamSPKI)
	if len(spki) == 0 {
		return nil, false
	}
	pin := sha256.Sum256(spki)
	tls := map[string]any{
		"enabled": true, "alpn": []string{"h3"},
		"certificate_public_key_sha256": []string{base64.StdEncoding.EncodeToString(pin[:])},
	}
	if sni := text(e.p, ParamSNI); sni != "" {
		tls["server_name"] = sni
	}
	return map[string]any{
		"type": "hysteria2", "tag": e.name, "server": e.addr.String(), "server_port": e.port,
		"password": string(e.cred.Secret), "tls": tls,
	}, true
}

// awgConf renders a wg-quick style AmneziaWG v1.0 configuration.
//
// DNS is emitted when the view entry supplies ParamDNS ("dns") in
// Transport.Params. When absent, DNS is omitted: bundle.ClientView has no
// dedicated tunnel-resolver field yet, and meshd/meshbox does not run a DNS
// listener on the AWG host-1 server tunnel address, so pointing DNS at host 1
// would break resolution.
//
// Only AWG v1.0 obfuscation parameters (Jc, Jmin, Jmax, S1, S2, H1-H4) are
// emitted; v1.5/v2.0 parameters (S3, S4, I1-I5) are ignored by parseObfs.
func awgConf(e entry) (string, error) {
	if len(e.cred.Secret) != 32 {
		return "", fmt.Errorf("awg secret must be 32 bytes")
	}
	var addrs []string
	if a, ok := netip.AddrFromSlice(e.cred.Addr4); ok {
		addrs = append(addrs, netip.PrefixFrom(a, 32).String())
	}
	if a, ok := netip.AddrFromSlice(e.cred.Addr6); ok {
		addrs = append(addrs, netip.PrefixFrom(a, 128).String())
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("awg credential has no address")
	}
	dnsAddrs, err := parseDNS(e.p)
	if err != nil {
		return "", err
	}
	obfs, err := parseObfs(e.p)
	if err != nil {
		return "", err
	}
	mtu, _ := e.p[ParamMTU].Value().(uint64)
	var b bytes.Buffer
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\n", base64.StdEncoding.EncodeToString(e.cred.Secret), strings.Join(addrs, ", "))
	if len(dnsAddrs) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dnsAddrs, ", "))
	}
	if mtu != 0 {
		fmt.Fprintf(&b, "MTU = %d\n", mtu)
	}
	if obfs != (node.AWGObfs{}) {
		fmt.Fprintf(&b, "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\nH1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n",
			obfs.Jc, obfs.Jmin, obfs.Jmax, obfs.S1, obfs.S2, obfs.H1, obfs.H2, obfs.H3, obfs.H4)
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s\nPersistentKeepalive = %d\n",
		base64.StdEncoding.EncodeToString(bytesParam(e.p, ParamPBK)), e.host, AWGKeepalive)
	return b.String(), nil
}

func parseDNS(p map[string]bundle.Scalar) ([]string, error) {
	v, ok := p[ParamDNS]
	if !ok {
		return nil, nil
	}
	raw, ok := v.Value().(string)
	if !ok {
		return nil, fmt.Errorf("awg dns: must be a string")
	}
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		s := strings.TrimSpace(part)
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("awg dns: invalid address %q", s)
		}
		out = append(out, addr.String())
	}
	return out, nil
}
