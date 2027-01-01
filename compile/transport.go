package compile

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/node"
)

// TransportProfile parameter names (spec/oplog TransportProfile.params).
// The same names, plus the node's public parameters, appear in
// bundle.Transport.Params of the projected entry points; the names follow the
// spec/vectors/bundle conventions.
const (
	ParamSecurity = "security" // "reality" (VLESS)
	ParamSNI      = "sni"      // TLS server name
	ParamDest     = "dest"     // Reality camouflage target host:port; server-only, never projected
	ParamFlow     = "flow"     // VLESS flow, default "xtls-rprx-vision" for Reality-Vision
	ParamNetwork  = "network"  // "xhttp" selects VLESS + XHTTP
	ParamPath     = "path"     // XHTTP path
	ParamMode     = "mode"     // XHTTP mode: "stream-up" or "packet-up"
	ParamFP       = "fp"       // uTLS client fingerprint, default "chrome" for REALITY
	ParamObfs     = "obfs"     // Hysteria2 obfuscation: "" or "salamander"
	ParamMTU      = "mtu"      // AWG MTU, default DefaultMTU
	ParamDNS      = "dns"      // AWG tunnel DNS resolver IP literal(s), comma-separated; optional

	// Public node parameters added at projection.
	ParamPBK  = "pbk"  // bytes: Reality or AWG server public key
	ParamSID  = "sid"  // bytes: Reality short id (the first of Node.reality.short_ids)
	ParamPin  = "pin"  // bytes: SHA-256 of the Hysteria2 certificate DER
	ParamSPKI = "spki" // bytes: Hysteria2 DER SubjectPublicKeyInfo (optional)
)

// Protocol names of TransportProfile.protocol served by meshbox.
const (
	ProtoVLESS     = "vless"
	ProtoHysteria2 = "hysteria2"
	ProtoAWG       = "awg"
)

// Defaults.
const (
	DefaultFlow      = "xtls-rprx-vision"
	DefaultFP        = "chrome"
	DefaultMTU       = 1420
	DefaultInterface = "mesh0"
)

// Node-local key references used in compiled DesiredNodes (`meshd
// init-keys` creates the material under these names).
const (
	KeyReality      node.KeyRef = "reality/0"
	KeyHysteria2TLS node.KeyRef = "hy2/tls"
	KeyHysteria2Obf node.KeyRef = "hy2/obfs"
	KeyAWG          node.KeyRef = "awg/0"
	KeyOverlay      node.KeyRef = "overlay/0"
)

// errSkip marks an endpoint that cannot be served or issued; callers skip it.
var errSkip = errors.New("compile: endpoint skipped")

func text(p map[string]bundle.Scalar, k string) string {
	s, _ := p[k].Value().(string)
	return s
}

// hostPort joins a host and a port the way net.JoinHostPort does, without
// importing package net (determinism rule: core/compile has no network access).
func hostPort(host, port string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

// classify returns the server transport of a profile.
func classify(protocol string, params map[string]bundle.Scalar) (node.TransportKind, creds.Protocol, error) {
	switch protocol {
	case ProtoVLESS:
		if text(params, ParamSecurity) != "reality" {
			return "", "", fmt.Errorf("%w: vless needs security=reality", errSkip)
		}
		switch net := text(params, ParamNetwork); net {
		case "", "tcp":
			return node.RealityVision, creds.VLESS, nil
		case "xhttp":
			return node.XHTTP, creds.VLESS, nil
		default:
			return "", "", fmt.Errorf("%w: vless network %q is not supported", errSkip, net)
		}
	case ProtoHysteria2:
		return node.Hysteria2, creds.Hysteria2, nil
	case ProtoAWG:
		return node.AmneziaWG, creds.AWG, nil
	}
	return "", "", fmt.Errorf("%w: protocol %q is not served", errSkip, protocol)
}

// kindOf classifies a projected bundle.Transport.
func kindOf(t bundle.Transport) (node.TransportKind, creds.Protocol, error) {
	return classify(t.Protocol, t.Params)
}

// realityFingerprints are the uTLS presets verified to complete a REALITY
// handshake against the pinned Xray (engine/meshbox xray_utls_test.go, commit
// b1c3264). edge, qq, ios, 360 and android fail there and are refused. Empty
// means DefaultFP. random and randomized are accepted, but uTLS may pick any
// preset, including the failing ones, so they are not guaranteed to work.
var realityFingerprints = []string{
	"chrome", "chrome_155", "chrome_psk", "chrome_psk_shuffle",
	"chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk",
	"firefox", "safari", "random", "randomized",
}

// ValidRealityFingerprint reports whether fp may be used with REALITY: one of
// realityFingerprints, or empty (DefaultFP). Used by meshctl and when
// compiling client configurations.
func ValidRealityFingerprint(fp string) bool {
	return fp == "" || slices.Contains(realityFingerprints, fp)
}

// realityFingerprintErr returns an errSkip-wrapped error for an invalid
// ParamFP on a VLESS REALITY endpoint.
func realityFingerprintErr(kind node.TransportKind, params map[string]bundle.Scalar) error {
	if kind != node.RealityVision && kind != node.XHTTP {
		return nil
	}
	v, present := params[ParamFP]
	if !present {
		return nil
	}
	fp, ok := v.Value().(string)
	if !ok {
		return fmt.Errorf("%w: reality fingerprint must be text", errSkip)
	}
	if !ValidRealityFingerprint(fp) {
		return fmt.Errorf("%w: reality fingerprint %q is not verified with REALITY (use one of %s)",
			errSkip, fp, strings.Join(realityFingerprints, ", "))
	}
	return nil
}

// Client-projected TransportProfile parameter whitelists (spec/bundle §4.2.2,
// client/pathconf, compile/sub*.go). Unknown keys, fingerprint aliases, and
// server-only parameters (such as Reality dest) are never emitted to ClientView.
var (
	realityVisionClientKeys = []string{ParamSecurity, ParamSNI, ParamFlow}
	xhttpClientKeys         = []string{ParamNetwork, ParamSecurity, ParamSNI, ParamPath, ParamMode}
	hysteria2ClientKeys     = []string{ParamSNI, ParamObfs}
	awgClientKeys           = []string{ParamDNS}
)

func pickParams(src map[string]bundle.Scalar, keys ...string) map[string]bundle.Scalar {
	dst := make(map[string]bundle.Scalar, len(keys)+2)
	for _, k := range keys {
		if v, ok := src[k]; ok {
			dst[k] = v
		}
	}
	return dst
}

func addRealityClientParams(dst map[string]bundle.Scalar, n *Node, src map[string]bundle.Scalar) {
	if fp := text(src, ParamFP); fp != "" {
		dst[ParamFP] = bundle.Text(fp)
	}
	dst[ParamPBK] = bundle.Bytes(n.Reality.PublicKey)
	dst[ParamSID] = bundle.Bytes(n.Reality.ShortIDs[0])
}

// obfsNames maps lowercase obfs parameter names to AWGObfs fields.
var obfsNames = []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"}

// parseObfs reads AWG obfuscation parameters; names are matched without
// case, unknown names are ignored, values must be unsigned integers.
func parseObfs(m map[string]bundle.Scalar) (node.AWGObfs, error) {
	var o node.AWGObfs
	vals := map[string]uint64{}
	for k, v := range m {
		name := strings.ToLower(k)
		if !slices.Contains(obfsNames, name) {
			continue
		}
		u, ok := v.Value().(uint64)
		if !ok {
			return o, fmt.Errorf("awg obfs %s: not an unsigned integer", k)
		}
		vals[name] = u
	}
	u16 := func(n string) (uint16, error) {
		if vals[n] > math.MaxUint16 {
			return 0, fmt.Errorf("awg obfs %s out of range", n)
		}
		return uint16(vals[n]), nil //nolint:gosec // G115: range checked above
	}
	u32 := func(n string) (uint32, error) {
		if vals[n] > math.MaxUint32 {
			return 0, fmt.Errorf("awg obfs %s out of range", n)
		}
		return uint32(vals[n]), nil //nolint:gosec // G115: range checked above
	}
	var err error
	for _, f := range []struct {
		n string
		p *uint16
	}{{"jc", &o.Jc}, {"jmin", &o.Jmin}, {"jmax", &o.Jmax}, {"s1", &o.S1}, {"s2", &o.S2}} {
		if *f.p, err = u16(f.n); err != nil {
			return o, err
		}
	}
	for _, f := range []struct {
		n string
		p *uint32
	}{{"h1", &o.H1}, {"h2", &o.H2}, {"h3", &o.H3}, {"h4", &o.H4}} {
		if *f.p, err = u32(f.n); err != nil {
			return o, err
		}
	}
	return o, nil
}

func obfsParams(o node.AWGObfs) map[string]bundle.Scalar {
	if o == (node.AWGObfs{}) {
		return nil
	}
	return map[string]bundle.Scalar{
		"jc": bundle.Uint(uint64(o.Jc)), "jmin": bundle.Uint(uint64(o.Jmin)), "jmax": bundle.Uint(uint64(o.Jmax)),
		"s1": bundle.Uint(uint64(o.S1)), "s2": bundle.Uint(uint64(o.S2)),
		"h1": bundle.Uint(uint64(o.H1)), "h2": bundle.Uint(uint64(o.H2)),
		"h3": bundle.Uint(uint64(o.H3)), "h4": bundle.Uint(uint64(o.H4)),
	}
}

func mtuOf(p map[string]bundle.Scalar) (uint16, error) {
	v, ok := p[ParamMTU]
	if !ok {
		return DefaultMTU, nil
	}
	u, ok := v.Value().(uint64)
	if !ok || u < 1280 || u > 1500 {
		return 0, fmt.Errorf("%w: mtu must be an integer 1280..1500", errSkip)
	}
	return uint16(u), nil
}

// awgServerAddrs returns the server tunnel addresses: host 1 of each pool
// (reserved for the server by ADR-0018).
func awgServerAddrs(a *AWGPub) (v4, v6 netip.Addr) {
	if a.Pool4.IsValid() {
		v4 = a.Pool4.Masked().Addr().Next()
	}
	if a.Pool6.IsValid() {
		v6 = a.Pool6.Masked().Addr().Next()
	}
	return v4, v6
}

// serverParams builds the inbound parameters of an endpoint.
func serverParams(n *Node, kind node.TransportKind, params map[string]bundle.Scalar) (node.TransportParams, error) {
	var tp node.TransportParams
	switch kind {
	case node.RealityVision, node.XHTTP:
		if n.Reality == nil || len(n.Reality.ShortIDs) == 0 {
			return tp, fmt.Errorf("%w: node has no reality record with short ids", errSkip)
		}
		sni := text(params, ParamSNI)
		if sni == "" {
			return tp, fmt.Errorf("%w: reality needs sni", errSkip)
		}
		dest := text(params, ParamDest)
		if dest == "" {
			dest = hostPort(sni, "443")
		}
		r := &node.RealityParams{Dest: dest, ServerNames: []string{sni}, PrivateKey: KeyReality}
		for _, s := range n.Reality.ShortIDs {
			r.ShortIDs = append(r.ShortIDs, fmt.Sprintf("%x", s))
		}
		tp.Reality = r
		if kind == node.XHTTP {
			mode := node.XHTTPMode(text(params, ParamMode))
			if mode != node.XHTTPStreamUp && mode != node.XHTTPPacketUp {
				// One bad profile must not invalidate the whole DesiredNode.
				return tp, fmt.Errorf("%w: xhttp mode %q unknown", errSkip, mode)
			}
			path := text(params, ParamPath)
			if path == "" {
				path = "/" // same default as the client (spec/bundle)
			}
			// Mirrors node.validXHTTP: a malformed path skips this endpoint only.
			if !strings.HasPrefix(path, "/") || len(path) > 256 || strings.ContainsAny(path, " ?#") || strings.ContainsFunc(path, unicode.IsControl) {
				return tp, fmt.Errorf("%w: xhttp path is malformed", errSkip)
			}
			tp.XHTTP = &node.XHTTPParams{Path: path, Mode: mode}
		}
	case node.Hysteria2:
		if n.Hysteria2 == nil {
			return tp, fmt.Errorf("%w: node has no hysteria2 record", errSkip)
		}
		h := &node.Hysteria2Params{Cert: KeyHysteria2TLS}
		switch o := text(params, ParamObfs); o {
		case "":
		case string(node.Hysteria2ObfsSalamander):
			h.Obfs, h.ObfsPassword = node.Hysteria2ObfsSalamander, KeyHysteria2Obf
		default:
			return tp, fmt.Errorf("%w: hysteria2 obfs %q unknown", errSkip, o)
		}
		tp.Hysteria2 = h
	case node.AmneziaWG:
		if n.AWG == nil || (!n.AWG.Pool4.IsValid() && !n.AWG.Pool6.IsValid()) {
			return tp, fmt.Errorf("%w: node has no awg record with a pool", errSkip)
		}
		mtu, err := mtuOf(params)
		if err != nil {
			return tp, err
		}
		obfs, err := parseObfs(n.AWG.Obfs)
		if err != nil {
			return tp, fmt.Errorf("%w: %w", errSkip, err)
		}
		v4, v6 := awgServerAddrs(n.AWG)
		tp.AWG = &node.AWGParams{
			PrivateKey: KeyAWG, Pool4: n.AWG.Pool4, Pool6: n.AWG.Pool6,
			Addr4: v4, Addr6: v6, MTU: mtu, Obfs: obfs,
		}
	}
	return tp, nil
}

// clientParams builds the projected bundle.Transport of an endpoint: only the
// whitelisted client-facing profile parameters plus the node's public
// parameters. Server-only parameters (such as Reality dest) and unknown keys
// never reach the client output.
func clientParams(n *Node, kind node.TransportKind, protocol string, params map[string]bundle.Scalar) (bundle.Transport, error) {
	if _, err := serverParams(n, kind, params); err != nil {
		return bundle.Transport{}, err
	}
	if err := realityFingerprintErr(kind, params); err != nil {
		return bundle.Transport{}, err
	}
	var p map[string]bundle.Scalar
	switch kind {
	case node.RealityVision:
		p = pickParams(params, realityVisionClientKeys...)
		addRealityClientParams(p, n, params)
	case node.XHTTP:
		p = pickParams(params, xhttpClientKeys...)
		addRealityClientParams(p, n, params)
	case node.Hysteria2:
		p = pickParams(params, hysteria2ClientKeys...)
		p[ParamPin] = bundle.Bytes(n.Hysteria2.CertSHA256)
		if len(n.Hysteria2.PublicKey) > 0 {
			p[ParamSPKI] = bundle.Bytes(n.Hysteria2.PublicKey)
		}
	case node.AmneziaWG:
		p = pickParams(params, awgClientKeys...)
		p[ParamPBK] = bundle.Bytes(n.AWG.PublicKey)
		mtu, _ := mtuOf(params)
		p[ParamMTU] = bundle.Uint(uint64(mtu))
		// The obfuscation parameters come from Node.awg.obfs only (the server
		// side, serverParams, never reads them from the profile): a profile
		// value must not reach clients.
		obfs, _ := parseObfs(n.AWG.Obfs)
		maps.Copy(p, obfsParams(obfs))
	default:
		p = map[string]bundle.Scalar{}
	}
	return bundle.Transport{Protocol: protocol, Params: p}, nil
}
