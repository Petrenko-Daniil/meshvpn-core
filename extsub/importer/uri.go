package importer

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

var allowedSSCiphers = map[string]bool{
	"aes-128-gcm":                   true,
	"aes-256-gcm":                   true,
	"chacha20-ietf-poly1305":        true,
	"xchacha20-ietf-poly1305":       true,
	"2022-blake3-aes-128-gcm":       true,
	"2022-blake3-aes-256-gcm":       true,
	"2022-blake3-chacha20-poly1305": true,
}

var allowedVMessCiphers = map[string]bool{
	"auto":              true,
	"aes-128-gcm":       true,
	"chacha20-poly1305": true,
	"none":              true,
	"zero":              true,
}

var allowedVLESSFlows = map[string]bool{
	"":                        true,
	"xtls-rprx-vision":        true,
	"xtls-rprx-vision-udp443": true,
}

var allowedXHTTPModes = map[string]bool{
	"":           true,
	"auto":       true,
	"packet-up":  true,
	"stream-up":  true,
	"stream-one": true,
}

var allowedGRPCModes = map[string]bool{
	"":      true,
	"gun":   true,
	"multi": true,
}

var allowedTUICCongestion = map[string]bool{
	"":         true,
	"bbr":      true,
	"cubic":    true,
	"new_reno": true,
}

var allowedTUICUDPRelay = map[string]bool{
	"":       true,
	"native": true,
	"quic":   true,
}

// parseURI dispatches one trimmed non-empty URI line to its scheme parser.
func parseURI(line string, opts Options) (Endpoint, string, error) {
	schemeEnd := strings.Index(line, "://")
	if schemeEnd <= 0 {
		return Endpoint{}, "", fmt.Errorf("invalid URI: missing scheme")
	}
	scheme := strings.ToLower(line[:schemeEnd])
	rest := line[schemeEnd+3:]
	if rest == "" {
		return Endpoint{}, "", fmt.Errorf("empty %s URI", scheme)
	}

	switch scheme {
	case "vless":
		return parseVLESSURI(rest, opts)
	case "vmess":
		return parseVMessURI(rest, opts)
	case "trojan":
		return parseTrojanURI(rest, opts)
	case "ss":
		return parseSSURI(rest, opts)
	case "hysteria2", "hy2":
		return parseHysteria2URI(rest, opts)
	case "tuic":
		return parseTUICURI(rest, opts)
	case "wireguard", "wg":
		return parseWireGuardURI(rest, false, opts)
	case "awg":
		return parseWireGuardURI(rest, true, opts)
	case "socks", "socks5":
		if !opts.AllowPlainProxies {
			return Endpoint{}, "", fmt.Errorf("plain proxy scheme %q is disabled", scheme)
		}
		return parseSOCKSURI(rest, opts)
	case "http", "https":
		if !opts.AllowPlainProxies {
			return Endpoint{}, "", fmt.Errorf("plain proxy scheme %q is disabled", scheme)
		}
		return parseHTTPProxyURI(scheme, rest, opts)
	default:
		return Endpoint{}, "", fmt.Errorf("unsupported URI scheme %q", scheme)
	}
}

type parsedURI struct {
	userinfo string
	host     string
	port     uint16
	path     string
	query    map[string]string // lowercased keys -> unescaped values
	name     string
}

// splitStandardURI splits "<userinfo>@<host>:<port>[/<path>][?<query>][#<frag>]".
// If requireUserinfo is false, userinfo may be omitted.
func splitStandardURI(rest string, requireUserinfo bool, opts Options) (parsedURI, error) {
	var out parsedURI

	// Extract fragment first.
	body := rest
	if hash := strings.IndexByte(body, '#'); hash >= 0 {
		frag := body[hash+1:]
		if unesc, err := url.PathUnescape(frag); err == nil {
			frag = unesc
		}
		out.name = sanitizeName(frag, opts.maxLabelRunes())
		body = body[:hash]
	}

	// Extract query string.
	var rawQuery string
	if q := strings.IndexByte(body, '?'); q >= 0 {
		rawQuery = body[q+1:]
		body = body[:q]
	}

	// Split authority and path.
	authority := body
	if slash := strings.IndexByte(body, '/'); slash >= 0 {
		authority = body[:slash]
		out.path = body[slash:]
	}

	// Split userinfo and host:port on the LAST '@' (userinfo may contain
	// unescaped '@' in some legacy generators).
	hostport := authority
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		out.userinfo = authority[:at]
		hostport = authority[at+1:]
	} else if requireUserinfo {
		return out, fmt.Errorf("missing userinfo before '@'")
	}

	rawHost, port, err := splitHostPort(hostport)
	if err != nil {
		return out, err
	}
	host, err := validateServer(rawHost, opts)
	if err != nil {
		return out, err
	}
	out.host = host
	out.port = port

	if rawQuery != "" {
		qm, err := parseStrictQuery(rawQuery)
		if err != nil {
			return out, err
		}
		out.query = qm
	} else {
		out.query = map[string]string{}
	}
	return out, nil
}

// parseStrictQuery parses a query string into lowercased keys, preserving
// literal '+' (needed for unescaped base64 keys in wireguard/vless URIs)
// while decoding %XX escapes and rejecting conflicting duplicate keys.
func parseStrictQuery(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		kRaw, vRaw, hasEq := strings.Cut(pair, "=")
		kUnesc, err := url.PathUnescape(kRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid percent-encoding in query key")
		}
		key := strings.ToLower(strings.TrimSpace(kUnesc))
		if key == "" {
			return nil, fmt.Errorf("empty query parameter name")
		}
		var val string
		if hasEq {
			vUnesc, err := url.PathUnescape(vRaw)
			if err != nil {
				return nil, fmt.Errorf("invalid percent-encoding in query parameter %q", key)
			}
			val = vUnesc
		}
		if prev, exists := out[key]; exists && prev != val {
			return nil, fmt.Errorf("conflicting duplicate query parameter %q", key)
		}
		out[key] = val
	}
	return out, nil
}

func normalizeTransportType(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "tcp", "raw":
		return "tcp", nil
	case "ws", "websocket":
		return "ws", nil
	case "grpc":
		return "grpc", nil
	case "httpupgrade":
		return "httpupgrade", nil
	case "xhttp", "splithttp":
		return "xhttp", nil
	case "h2", "http":
		return "h2", nil
	default:
		return "", fmt.Errorf("unsupported transport type %q", raw)
	}
}

func checkInsecureFlag(q map[string]string, opts Options) (bool, error) {
	insecure := false
	for _, k := range []string{"allowinsecure", "insecure", "allow_insecure"} {
		if v, ok := q[k]; ok {
			b, err := parseBoolStrict(v)
			if err != nil {
				return false, fmt.Errorf("%s: %w", k, err)
			}
			if b {
				insecure = true
			}
		}
	}
	if insecure && !opts.AllowInsecure {
		return true, fmt.Errorf("insecure TLS (allowInsecure/insecure) is disabled")
	}
	return insecure, nil
}

func parseVLESSURI(rest string, opts Options) (Endpoint, string, error) {
	p, err := splitStandardURI(rest, true, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	if p.path != "" && p.path != "/" {
		return Endpoint{}, p.name, fmt.Errorf("unexpected URI path %q", p.path)
	}
	user, err := url.PathUnescape(p.userinfo)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("invalid userinfo encoding")
	}
	uuid, err := validateUUID(user)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("vless uuid: %w", err)
	}

	allowedKeys := map[string]bool{
		"encryption":     true,
		"security":       true,
		"type":           true,
		"host":           true,
		"path":           true,
		"headertype":     true,
		"servicename":    true,
		"authority":      true,
		"mode":           true,
		"sni":            true,
		"fp":             true,
		"pbk":            true,
		"sid":            true,
		"spx":            true,
		"alpn":           true,
		"flow":           true,
		"allowinsecure":  true,
		"insecure":       true,
		"pinsha256":      true,
		"pcs":            true,
		"packetencoding": true,
	}
	for _, k := range slices.Sorted(maps.Keys(p.query)) {
		if !allowedKeys[k] {
			return Endpoint{}, p.name, fmt.Errorf("unknown vless parameter %q", k)
		}
	}

	enc := strings.ToLower(strings.TrimSpace(p.query["encryption"]))
	if enc == "" {
		enc = "none"
	}
	if enc != "none" {
		return Endpoint{}, p.name, fmt.Errorf("unsupported vless encryption %q", enc)
	}

	secType := strings.ToLower(strings.TrimSpace(p.query["security"]))
	if secType == "" {
		secType = "none"
	}
	switch secType {
	case "none", "tls", "reality":
	default:
		return Endpoint{}, p.name, fmt.Errorf("unsupported vless security %q", secType)
	}

	netType, err := normalizeTransportType(p.query["type"])
	if err != nil {
		return Endpoint{}, p.name, err
	}

	flow := strings.ToLower(strings.TrimSpace(p.query["flow"]))
	if !allowedVLESSFlows[flow] {
		return Endpoint{}, p.name, fmt.Errorf("unsupported vless flow %q", flow)
	}
	if flow != "" && (netType != "tcp" || secType == "none") {
		return Endpoint{}, p.name, fmt.Errorf("vless flow %q requires tcp with tls or reality", flow)
	}

	tr, err := buildStreamTransport(netType, p.query["host"], p.query["path"], p.query["servicename"], p.query["authority"], p.query["mode"], p.query["headertype"])
	if err != nil {
		return Endpoint{}, p.name, err
	}
	tr.Flow = flow
	tr.Encryption = enc

	sec, err := buildStreamSecurity(secType, p.query, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}

	ep := Endpoint{
		Name:        p.name,
		Protocol:    ProtoVLESS,
		Server:      p.host,
		Port:        p.port,
		Credentials: Credentials{UUID: uuid},
		Transport:   tr,
		Security:    sec,
	}
	ep.Ref = computeRef(&ep)
	return ep, p.name, nil
}

func buildStreamTransport(netType, host, path, serviceName, authority, mode, headerType string) (Transport, error) {
	tr := Transport{Type: netType}

	var err error
	if host != "" {
		if tr.Host, err = validateCleanText(strings.TrimSpace(host), 255); err != nil {
			return tr, fmt.Errorf("transport host: %w", err)
		}
	}
	if tr.Host == "" && authority != "" {
		if tr.Host, err = validateCleanText(strings.TrimSpace(authority), 255); err != nil {
			return tr, fmt.Errorf("grpc authority: %w", err)
		}
	}
	if path != "" {
		if tr.Path, err = validateCleanText(path, 512); err != nil {
			return tr, fmt.Errorf("transport path: %w", err)
		}
	}
	if serviceName != "" {
		if tr.ServiceName, err = validateCleanText(strings.TrimSpace(serviceName), 255); err != nil {
			return tr, fmt.Errorf("grpc serviceName: %w", err)
		}
	}

	ht := strings.ToLower(strings.TrimSpace(headerType))
	m := strings.ToLower(strings.TrimSpace(mode))

	switch netType {
	case "tcp":
		switch ht {
		case "", "none":
		case "http":
			tr.HeaderType = "http"
		default:
			return tr, fmt.Errorf("unsupported tcp headerType %q", headerType)
		}
		if m != "" {
			return tr, fmt.Errorf("unexpected mode %q for tcp transport", mode)
		}
	case "grpc":
		if tr.ServiceName == "" && tr.Path != "" {
			tr.ServiceName = strings.TrimPrefix(tr.Path, "/")
			tr.Path = ""
		}
		if !allowedGRPCModes[m] {
			return tr, fmt.Errorf("unsupported grpc mode %q", mode)
		}
		tr.Mode = m
		if ht != "" && ht != "none" && ht != "gun" && ht != "multi" {
			return tr, fmt.Errorf("unsupported grpc headerType %q", headerType)
		}
		if tr.Mode == "" && (ht == "gun" || ht == "multi") {
			tr.Mode = ht
		}
	case "xhttp":
		if !allowedXHTTPModes[m] {
			return tr, fmt.Errorf("unsupported xhttp mode %q", mode)
		}
		tr.Mode = m
		if ht != "" && ht != "none" {
			return tr, fmt.Errorf("unsupported headerType %q for xhttp", headerType)
		}
	case "ws", "httpupgrade", "h2":
		if m != "" {
			return tr, fmt.Errorf("unexpected mode %q for %s transport", mode, netType)
		}
		if ht != "" && ht != "none" {
			return tr, fmt.Errorf("unsupported headerType %q for %s", headerType, netType)
		}
	}
	return tr, nil
}

func buildStreamSecurity(secType string, q map[string]string, opts Options) (Security, error) {
	sec := Security{Type: secType}

	insecure, err := checkInsecureFlag(q, opts)
	if err != nil {
		return sec, err
	}
	sec.Insecure = insecure

	sniRaw := q["sni"]
	if sniRaw == "" {
		sniRaw = q["peer"]
	}
	if sec.SNI, err = validateSNI(sniRaw); err != nil {
		return sec, err
	}
	if sec.Fingerprint, err = validateFingerprint(q["fp"]); err != nil {
		return sec, err
	}
	if sec.ALPN, err = parseALPN(q["alpn"]); err != nil {
		return sec, err
	}

	pinRaw := q["pinsha256"]
	if pinRaw == "" {
		pinRaw = q["pcs"]
	}
	if pinRaw != "" {
		if sec.PinSHA256, err = normalizePinSHA256(pinRaw); err != nil {
			return sec, err
		}
	}

	switch secType {
	case "none":
		if q["pbk"] != "" || q["sid"] != "" {
			return sec, fmt.Errorf("reality parameters present with security=none")
		}
	case "tls":
		if q["pbk"] != "" || q["sid"] != "" {
			return sec, fmt.Errorf("reality parameters present with security=tls")
		}
	case "reality":
		if q["pbk"] == "" {
			return sec, fmt.Errorf("reality requires pbk (public key)")
		}
		if sec.SNI == "" {
			return sec, fmt.Errorf("reality requires sni")
		}
		if sec.PublicKey, err = normalizeRealityPBK(q["pbk"]); err != nil {
			return sec, fmt.Errorf("reality pbk: %w", err)
		}
		if sec.ShortID, err = normalizeRealitySID(q["sid"]); err != nil {
			return sec, err
		}
		if q["spx"] != "" {
			if sec.SpiderX, err = validateCleanText(q["spx"], 255); err != nil {
				return sec, fmt.Errorf("reality spx: %w", err)
			}
		}
	}
	return sec, nil
}

func parseTrojanURI(rest string, opts Options) (Endpoint, string, error) {
	p, err := splitStandardURI(rest, true, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	if p.path != "" && p.path != "/" {
		return Endpoint{}, p.name, fmt.Errorf("unexpected URI path %q", p.path)
	}
	pass, err := url.PathUnescape(p.userinfo)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("invalid password encoding")
	}
	if pass == "" {
		return Endpoint{}, p.name, fmt.Errorf("trojan requires non-empty password")
	}
	if _, err := validateCleanText(pass, 512); err != nil {
		return Endpoint{}, p.name, fmt.Errorf("trojan password: %w", err)
	}

	allowedKeys := map[string]bool{
		"security":      true,
		"type":          true,
		"host":          true,
		"path":          true,
		"headertype":    true,
		"servicename":   true,
		"authority":     true,
		"mode":          true,
		"sni":           true,
		"peer":          true,
		"fp":            true,
		"pbk":           true,
		"sid":           true,
		"spx":           true,
		"alpn":          true,
		"allowinsecure": true,
		"insecure":      true,
		"pinsha256":     true,
		"pcs":           true,
	}
	for _, k := range slices.Sorted(maps.Keys(p.query)) {
		if !allowedKeys[k] {
			return Endpoint{}, p.name, fmt.Errorf("unknown trojan parameter %q", k)
		}
	}

	secType := strings.ToLower(strings.TrimSpace(p.query["security"]))
	if secType == "" {
		secType = "tls"
	}
	if secType != "tls" && secType != "reality" {
		return Endpoint{}, p.name, fmt.Errorf("trojan requires security=tls or security=reality, got %q", secType)
	}

	netType, err := normalizeTransportType(p.query["type"])
	if err != nil {
		return Endpoint{}, p.name, err
	}
	tr, err := buildStreamTransport(netType, p.query["host"], p.query["path"], p.query["servicename"], p.query["authority"], p.query["mode"], p.query["headertype"])
	if err != nil {
		return Endpoint{}, p.name, err
	}
	sec, err := buildStreamSecurity(secType, p.query, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}

	ep := Endpoint{
		Name:        p.name,
		Protocol:    ProtoTrojan,
		Server:      p.host,
		Port:        p.port,
		Credentials: Credentials{Password: pass},
		Transport:   tr,
		Security:    sec,
	}
	ep.Ref = computeRef(&ep)
	return ep, p.name, nil
}

func parseVMessURI(rest string, opts Options) (Endpoint, string, error) {
	// Standard vmess:// carries base64-encoded JSON.
	rawB64 := strings.TrimSpace(rest)
	var fallbackName string
	if hash := strings.IndexByte(rawB64, '#'); hash >= 0 {
		frag := rawB64[hash+1:]
		if unesc, err := url.PathUnescape(frag); err == nil {
			frag = unesc
		}
		fallbackName = sanitizeName(frag, opts.maxLabelRunes())
		rawB64 = rawB64[:hash]
	}

	decoded, err := decodeBase64Flexible([]byte(rawB64), opts.maxLineBytes()*2)
	if err != nil {
		return Endpoint{}, fallbackName, fmt.Errorf("vmess base64: %w", err)
	}
	if err := checkJSONDepth(decoded, opts.maxNestingDepth()); err != nil {
		return Endpoint{}, fallbackName, fmt.Errorf("vmess JSON: %w", err)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(decoded, &fields); err != nil {
		return Endpoint{}, fallbackName, fmt.Errorf("vmess JSON: %w", err)
	}

	name := fallbackName
	if rawPS, ok := fields["ps"]; ok {
		if ps, err := decodeFlexString(rawPS); err == nil {
			if s := sanitizeName(ps, opts.maxLabelRunes()); s != "" {
				name = s
			}
		}
	}

	allowedFields := map[string]bool{
		"v":                true,
		"ps":               true,
		"add":              true,
		"port":             true,
		"id":               true,
		"aid":              true,
		"scy":              true,
		"net":              true,
		"type":             true,
		"host":             true,
		"path":             true,
		"tls":              true,
		"sni":              true,
		"alpn":             true,
		"fp":               true,
		"allowinsecure":    true,
		"insecure":         true,
		"skip-cert-verify": true,
		"verify_cert":      true,
	}
	lowerFields := make(map[string]json.RawMessage, len(fields))
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		v := fields[k]
		lk := strings.ToLower(k)
		if !allowedFields[lk] {
			return Endpoint{}, name, fmt.Errorf("unknown vmess JSON field %q", k)
		}
		lowerFields[lk] = v
	}

	if rawV, ok := lowerFields["v"]; ok {
		vs, err := decodeFlexString(rawV)
		if err != nil {
			return Endpoint{}, name, fmt.Errorf("vmess v: %w", err)
		}
		vs = strings.TrimSpace(vs)
		if vs != "" && vs != "2" {
			return Endpoint{}, name, fmt.Errorf("unsupported vmess version %q", vs)
		}
	}

	addStr, err := decodeFlexString(lowerFields["add"])
	if err != nil {
		return Endpoint{}, name, fmt.Errorf("vmess add: %w", err)
	}
	server, err := validateServer(addStr, opts)
	if err != nil {
		return Endpoint{}, name, fmt.Errorf("vmess add: %w", err)
	}

	portInt, err := decodeFlexInt(lowerFields["port"])
	if err != nil {
		return Endpoint{}, name, fmt.Errorf("vmess port: %w", err)
	}
	port, err := validatePortInt(portInt)
	if err != nil {
		return Endpoint{}, name, fmt.Errorf("vmess port: %w", err)
	}

	idStr, err := decodeFlexString(lowerFields["id"])
	if err != nil {
		return Endpoint{}, name, fmt.Errorf("vmess id: %w", err)
	}
	uuid, err := validateUUID(idStr)
	if err != nil {
		return Endpoint{}, name, fmt.Errorf("vmess id: %w", err)
	}

	if rawAid, ok := lowerFields["aid"]; ok {
		aid, err := decodeFlexInt(rawAid)
		if err != nil {
			return Endpoint{}, name, fmt.Errorf("vmess aid: %w", err)
		}
		if aid != 0 {
			return Endpoint{}, name, fmt.Errorf("legacy vmess alterId=%d is not allowed (must be 0)", aid)
		}
	}

	scy := "auto"
	if rawScy, ok := lowerFields["scy"]; ok {
		s, err := decodeFlexString(rawScy)
		if err != nil {
			return Endpoint{}, name, fmt.Errorf("vmess scy: %w", err)
		}
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			scy = s
		}
	}
	if !allowedVMessCiphers[scy] {
		return Endpoint{}, name, fmt.Errorf("unsupported vmess cipher %q", scy)
	}

	netRaw, _ := decodeFlexString(lowerFields["net"])
	netType, err := normalizeTransportType(netRaw)
	if err != nil {
		return Endpoint{}, name, err
	}
	hostStr, _ := decodeFlexString(lowerFields["host"])
	pathStr, _ := decodeFlexString(lowerFields["path"])
	typeStr, _ := decodeFlexString(lowerFields["type"])

	var svcName, mode, headerType string
	if netType == "grpc" {
		svcName = pathStr
		pathStr = ""
		mode = typeStr
	} else {
		headerType = typeStr
	}
	tr, err := buildStreamTransport(netType, hostStr, pathStr, svcName, "", mode, headerType)
	if err != nil {
		return Endpoint{}, name, err
	}

	tlsRaw, _ := decodeFlexString(lowerFields["tls"])
	secType := strings.ToLower(strings.TrimSpace(tlsRaw))
	if secType == "" || secType == "none" {
		secType = "none"
	} else if secType != "tls" {
		return Endpoint{}, name, fmt.Errorf("unsupported vmess tls value %q", tlsRaw)
	}

	insecure := false
	for _, k := range []string{"allowinsecure", "insecure", "skip-cert-verify"} {
		if raw, ok := lowerFields[k]; ok {
			b, err := decodeFlexBool(raw)
			if err != nil {
				return Endpoint{}, name, fmt.Errorf("vmess %s: %w", k, err)
			}
			if b {
				insecure = true
			}
		}
	}
	if rawVC, ok := lowerFields["verify_cert"]; ok {
		b, err := decodeFlexBool(rawVC)
		if err != nil {
			return Endpoint{}, name, fmt.Errorf("vmess verify_cert: %w", err)
		}
		if !b {
			insecure = true
		}
	}
	if insecure && !opts.AllowInsecure {
		return Endpoint{}, name, fmt.Errorf("insecure TLS (allowInsecure) is disabled")
	}

	sniRaw, _ := decodeFlexString(lowerFields["sni"])
	sni, err := validateSNI(sniRaw)
	if err != nil {
		return Endpoint{}, name, err
	}
	fpRaw, _ := decodeFlexString(lowerFields["fp"])
	fp, err := validateFingerprint(fpRaw)
	if err != nil {
		return Endpoint{}, name, err
	}
	alpnRaw, _ := decodeFlexString(lowerFields["alpn"])
	alpn, err := parseALPN(alpnRaw)
	if err != nil {
		return Endpoint{}, name, err
	}

	ep := Endpoint{
		Name:     name,
		Protocol: ProtoVMess,
		Server:   server,
		Port:     port,
		Credentials: Credentials{
			UUID:   uuid,
			Method: scy,
		},
		Transport: tr,
		Security: Security{
			Type:        secType,
			SNI:         sni,
			ALPN:        alpn,
			Fingerprint: fp,
			Insecure:    insecure,
		},
	}
	ep.Ref = computeRef(&ep)
	return ep, name, nil
}

func parseSSURI(rest string, opts Options) (Endpoint, string, error) {
	// Extract optional #remark first.
	body := rest
	var name string
	if hash := strings.IndexByte(body, '#'); hash >= 0 {
		frag := body[hash+1:]
		if unesc, err := url.PathUnescape(frag); err == nil {
			frag = unesc
		}
		name = sanitizeName(frag, opts.maxLabelRunes())
		body = body[:hash]
	}

	var rawQuery string
	if q := strings.IndexByte(body, '?'); q >= 0 {
		rawQuery = body[q+1:]
		body = body[:q]
	}

	var method, password, rawHost string
	var port uint16

	if at := strings.LastIndexByte(body, '@'); at >= 0 {
		// SIP002 form: <base64(method:password)>@<host>:<port>[/]
		// or plain <method>:<password>@<host>:<port>[/] (common for SS-2022).
		userinfo := body[:at]
		hostpart := strings.TrimSuffix(body[at+1:], "/")
		if strings.ContainsRune(hostpart, '/') {
			return Endpoint{}, name, fmt.Errorf("unexpected path in ss URI")
		}
		var err error
		rawHost, port, err = splitHostPort(hostpart)
		if err != nil {
			return Endpoint{}, name, err
		}

		unesc, err := url.PathUnescape(userinfo)
		if err != nil {
			return Endpoint{}, name, fmt.Errorf("invalid ss userinfo encoding")
		}
		if strings.ContainsRune(unesc, ':') {
			method, password, _ = strings.Cut(unesc, ":")
		} else {
			dec, err := decodeBase64Flexible([]byte(userinfo), opts.maxLineBytes())
			if err != nil {
				return Endpoint{}, name, fmt.Errorf("ss SIP002 userinfo base64: %w", err)
			}
			var ok bool
			method, password, ok = strings.Cut(string(dec), ":")
			if !ok {
				return Endpoint{}, name, fmt.Errorf("ss userinfo missing ':' separator")
			}
		}
	} else {
		// Legacy form: ss://<base64(method:password@host:port)>
		b64 := strings.TrimSuffix(body, "/")
		dec, err := decodeBase64Flexible([]byte(b64), opts.maxLineBytes())
		if err != nil {
			return Endpoint{}, name, fmt.Errorf("ss legacy base64: %w", err)
		}
		decoded := string(dec)
		atIdx := strings.LastIndexByte(decoded, '@')
		if atIdx < 0 {
			return Endpoint{}, name, fmt.Errorf("ss legacy payload missing '@'")
		}
		var ok bool
		method, password, ok = strings.Cut(decoded[:atIdx], ":")
		if !ok {
			return Endpoint{}, name, fmt.Errorf("ss legacy payload missing ':'")
		}
		rawHost, port, err = splitHostPort(decoded[atIdx+1:])
		if err != nil {
			return Endpoint{}, name, err
		}
	}

	server, err := validateServer(rawHost, opts)
	if err != nil {
		return Endpoint{}, name, err
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if !allowedSSCiphers[method] {
		return Endpoint{}, name, fmt.Errorf("unsupported or weak shadowsocks cipher %q", method)
	}
	if password == "" {
		return Endpoint{}, name, fmt.Errorf("shadowsocks requires non-empty password")
	}
	if _, err := validateCleanText(password, 512); err != nil {
		return Endpoint{}, name, fmt.Errorf("shadowsocks password: %w", err)
	}

	if rawQuery != "" {
		qm, err := parseStrictQuery(rawQuery)
		if err != nil {
			return Endpoint{}, name, err
		}
		for _, k := range slices.Sorted(maps.Keys(qm)) {
			v := qm[k]
			switch k {
			case "plugin":
				if strings.TrimSpace(v) != "" {
					return Endpoint{}, name, fmt.Errorf("shadowsocks SIP003 plugins are not supported")
				}
			case "uot":
				if _, err := parseBoolStrict(v); err != nil {
					return Endpoint{}, name, fmt.Errorf("ss uot: %w", err)
				}
			default:
				return Endpoint{}, name, fmt.Errorf("unknown shadowsocks parameter %q", k)
			}
		}
	}

	ep := Endpoint{
		Name:     name,
		Protocol: ProtoShadowsocks,
		Server:   server,
		Port:     port,
		Credentials: Credentials{
			Method:   method,
			Password: password,
		},
		Transport: Transport{Type: "tcp"},
		Security:  Security{Type: "none"},
	}
	ep.Ref = computeRef(&ep)
	return ep, name, nil
}

func parseHysteria2URI(rest string, opts Options) (Endpoint, string, error) {
	p, err := splitStandardURI(rest, true, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	if p.path != "" && p.path != "/" {
		return Endpoint{}, p.name, fmt.Errorf("unexpected URI path %q", p.path)
	}
	auth, err := url.PathUnescape(p.userinfo)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("invalid hysteria2 auth encoding")
	}
	if auth == "" {
		return Endpoint{}, p.name, fmt.Errorf("hysteria2 requires non-empty password")
	}
	if _, err := validateCleanText(auth, 512); err != nil {
		return Endpoint{}, p.name, fmt.Errorf("hysteria2 auth: %w", err)
	}

	allowedKeys := map[string]bool{
		"sni":           true,
		"insecure":      true,
		"allowinsecure": true,
		"pinsha256":     true,
		"obfs":          true,
		"obfs-password": true,
		"mport":         true,
		"ports":         true,
		"up":            true,
		"upmbps":        true,
		"down":          true,
		"downmbps":      true,
		"alpn":          true,
	}
	for _, k := range slices.Sorted(maps.Keys(p.query)) {
		if !allowedKeys[k] {
			return Endpoint{}, p.name, fmt.Errorf("unknown hysteria2 parameter %q", k)
		}
	}

	insecure, err := checkInsecureFlag(p.query, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	sni, err := validateSNI(p.query["sni"])
	if err != nil {
		return Endpoint{}, p.name, err
	}
	pin, err := normalizePinSHA256(p.query["pinsha256"])
	if err != nil {
		return Endpoint{}, p.name, err
	}
	alpn, err := parseALPN(p.query["alpn"])
	if err != nil {
		return Endpoint{}, p.name, err
	}

	obfs := strings.ToLower(strings.TrimSpace(p.query["obfs"]))
	obfsPass := p.query["obfs-password"]
	switch obfs {
	case "", "none":
		obfs = ""
		if obfsPass != "" {
			return Endpoint{}, p.name, fmt.Errorf("hysteria2 obfs-password set without obfs")
		}
	case "salamander":
		if obfsPass == "" {
			return Endpoint{}, p.name, fmt.Errorf("hysteria2 salamander obfs requires obfs-password")
		}
		if _, err := validateCleanText(obfsPass, 512); err != nil {
			return Endpoint{}, p.name, fmt.Errorf("hysteria2 obfs-password: %w", err)
		}
	default:
		return Endpoint{}, p.name, fmt.Errorf("unsupported hysteria2 obfs %q", obfs)
	}

	portsRaw := p.query["mport"]
	if portsRaw == "" {
		portsRaw = p.query["ports"]
	}
	ports, err := validatePortRangeSpec(portsRaw)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("hysteria2 ports: %w", err)
	}

	upRaw := p.query["up"]
	if upRaw == "" {
		upRaw = p.query["upmbps"]
	}
	upMbps, err := parseMbps(upRaw)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("hysteria2 up: %w", err)
	}
	downRaw := p.query["down"]
	if downRaw == "" {
		downRaw = p.query["downmbps"]
	}
	downMbps, err := parseMbps(downRaw)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("hysteria2 down: %w", err)
	}

	ep := Endpoint{
		Name:        p.name,
		Protocol:    ProtoHysteria2,
		Server:      p.host,
		Port:        p.port,
		Credentials: Credentials{Password: auth},
		Transport: Transport{
			Type:     "quic",
			Obfs:     obfs,
			ObfsPass: obfsPass,
			Ports:    ports,
			UpMbps:   upMbps,
			DownMbps: downMbps,
		},
		Security: Security{
			Type:      "tls",
			SNI:       sni,
			ALPN:      alpn,
			PinSHA256: pin,
			Insecure:  insecure,
		},
	}
	ep.Ref = computeRef(&ep)
	return ep, p.name, nil
}

func parseTUICURI(rest string, opts Options) (Endpoint, string, error) {
	p, err := splitStandardURI(rest, true, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	if p.path != "" && p.path != "/" {
		return Endpoint{}, p.name, fmt.Errorf("unexpected URI path %q", p.path)
	}
	userRaw, err := url.PathUnescape(p.userinfo)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("invalid tuic userinfo encoding")
	}
	uuidRaw, pass, hasColon := strings.Cut(userRaw, ":")
	if !hasColon {
		return Endpoint{}, p.name, fmt.Errorf("tuic userinfo must be uuid:password")
	}
	uuid, err := validateUUID(uuidRaw)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("tuic uuid: %w", err)
	}
	if pass == "" {
		return Endpoint{}, p.name, fmt.Errorf("tuic requires non-empty password")
	}
	if _, err := validateCleanText(pass, 512); err != nil {
		return Endpoint{}, p.name, fmt.Errorf("tuic password: %w", err)
	}

	allowedKeys := map[string]bool{
		"sni":                true,
		"alpn":               true,
		"congestion_control": true,
		"udp_relay_mode":     true,
		"disable_sni":        true,
		"reduce_rtt":         true,
		"zero_rtt_handshake": true,
		"allow_insecure":     true,
		"allowinsecure":      true,
		"insecure":           true,
		"version":            true,
	}
	for _, k := range slices.Sorted(maps.Keys(p.query)) {
		if !allowedKeys[k] {
			return Endpoint{}, p.name, fmt.Errorf("unknown tuic parameter %q", k)
		}
	}

	if v := strings.TrimSpace(p.query["version"]); v != "" && v != "5" {
		return Endpoint{}, p.name, fmt.Errorf("unsupported tuic version %q (only v5 supported)", v)
	}

	insecure, err := checkInsecureFlag(p.query, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	disableSNI, err := parseBoolStrict(p.query["disable_sni"])
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("tuic disable_sni: %w", err)
	}
	sni, err := validateSNI(p.query["sni"])
	if err != nil {
		return Endpoint{}, p.name, err
	}
	if disableSNI {
		sni = ""
	}
	alpn, err := parseALPN(p.query["alpn"])
	if err != nil {
		return Endpoint{}, p.name, err
	}

	cc := strings.ToLower(strings.TrimSpace(p.query["congestion_control"]))
	if !allowedTUICCongestion[cc] {
		return Endpoint{}, p.name, fmt.Errorf("unsupported tuic congestion_control %q", cc)
	}
	udpMode := strings.ToLower(strings.TrimSpace(p.query["udp_relay_mode"]))
	if !allowedTUICUDPRelay[udpMode] {
		return Endpoint{}, p.name, fmt.Errorf("unsupported tuic udp_relay_mode %q", udpMode)
	}

	zeroRTT := false
	for _, k := range []string{"reduce_rtt", "zero_rtt_handshake"} {
		if v, ok := p.query[k]; ok {
			b, err := parseBoolStrict(v)
			if err != nil {
				return Endpoint{}, p.name, fmt.Errorf("tuic %s: %w", k, err)
			}
			if b {
				zeroRTT = true
			}
		}
	}

	ep := Endpoint{
		Name:     p.name,
		Protocol: ProtoTUIC,
		Server:   p.host,
		Port:     p.port,
		Credentials: Credentials{
			UUID:     uuid,
			Password: pass,
		},
		Transport: Transport{
			Type:       "quic",
			Congestion: cc,
			UDPRelay:   udpMode,
			ZeroRTT:    zeroRTT,
		},
		Security: Security{
			Type:     "tls",
			SNI:      sni,
			ALPN:     alpn,
			Insecure: insecure,
		},
	}
	ep.Ref = computeRef(&ep)
	return ep, p.name, nil
}

func parseWireGuardURI(rest string, isAWGScheme bool, opts Options) (Endpoint, string, error) {
	p, err := splitStandardURI(rest, true, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	if p.path != "" && p.path != "/" {
		return Endpoint{}, p.name, fmt.Errorf("unexpected URI path %q", p.path)
	}
	privRaw, err := url.PathUnescape(p.userinfo)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("invalid wireguard private key encoding")
	}
	privKey, err := normalizeWGKey(privRaw)
	if err != nil {
		return Endpoint{}, p.name, fmt.Errorf("wireguard private key: %w", err)
	}

	wg := &WireGuardParams{HasAWG: isAWGScheme}
	var pubKey, psk string

	for _, k := range slices.Sorted(maps.Keys(p.query)) {
		v := p.query[k]
		switch k {
		case "publickey":
			pubKey, err = normalizeWGKey(v)
			if err != nil {
				return Endpoint{}, p.name, fmt.Errorf("wireguard publickey: %w", err)
			}
		case "presharedkey", "psk":
			if v != "" {
				psk, err = normalizeWGKey(v)
				if err != nil {
					return Endpoint{}, p.name, fmt.Errorf("wireguard presharedkey: %w", err)
				}
			}
		case "address":
			wg.Addresses, err = parseCIDRList(v)
			if err != nil {
				return Endpoint{}, p.name, fmt.Errorf("wireguard address: %w", err)
			}
		case "mtu":
			if v != "" {
				u, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
				if err != nil {
					return Endpoint{}, p.name, fmt.Errorf("wireguard mtu: %w", err)
				}
				wg.MTU, err = validateMTU(u)
				if err != nil {
					return Endpoint{}, p.name, err
				}
			}
		case "reserved":
			if v != "" {
				wg.Reserved, err = parseReserved(v)
				if err != nil {
					return Endpoint{}, p.name, fmt.Errorf("wireguard reserved: %w", err)
				}
				wg.HasReserved = true
			}
		case "keepalive", "persistentkeepalive":
			if v != "" {
				u, err := strconv.ParseUint(strings.TrimSpace(v), 10, 16)
				if err != nil {
					return Endpoint{}, p.name, fmt.Errorf("wireguard keepalive: %w", err)
				}
				wg.PersistentKeepalive = uint16(u)
			}
		default:
			if handled, err := applyAWGParam(wg, k, v); handled {
				if err != nil {
					return Endpoint{}, p.name, err
				}
			} else {
				return Endpoint{}, p.name, fmt.Errorf("unknown wireguard parameter %q", k)
			}
		}
	}

	if pubKey == "" {
		return Endpoint{}, p.name, fmt.Errorf("wireguard requires publickey parameter")
	}
	if err := validateAWGObfs(wg); err != nil {
		return Endpoint{}, p.name, err
	}

	proto := ProtoWireGuard
	if wg.HasAWG {
		proto = ProtoAWG
	}
	ep := Endpoint{
		Name:     p.name,
		Protocol: proto,
		Server:   p.host,
		Port:     p.port,
		Credentials: Credentials{
			PrivateKey:   privKey,
			PublicKey:    pubKey,
			PresharedKey: psk,
		},
		Transport: Transport{Type: "udp"},
		Security:  Security{Type: "none"},
		WireGuard: wg,
	}
	ep.Ref = computeRef(&ep)
	return ep, p.name, nil
}

// applyAWGParam handles AWG v1.0 (Jc/Jmin/Jmax/S1/S2/H1-H4) and v1.5/v2
// (S3/S4/I1-I5) parameters. Returns handled=true if key is a known AWG key.
func applyAWGParam(wg *WireGuardParams, key, val string) (bool, error) {
	lk := strings.ToLower(strings.TrimSpace(key))
	v := strings.TrimSpace(val)
	switch lk {
	case "jc", "jmin", "jmax", "s1", "s2":
		u, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return true, fmt.Errorf("awg %s: invalid uint16 %q", lk, val)
		}
		wg.HasAWG = true
		switch lk {
		case "jc":
			wg.Jc = uint16(u)
		case "jmin":
			wg.Jmin = uint16(u)
		case "jmax":
			wg.Jmax = uint16(u)
		case "s1":
			wg.S1 = uint16(u)
		case "s2":
			wg.S2 = uint16(u)
		}
		return true, nil
	case "h1", "h2", "h3", "h4":
		u, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return true, fmt.Errorf("awg %s: invalid uint32 %q", lk, val)
		}
		wg.HasAWG = true
		switch lk {
		case "h1":
			wg.H1 = uint32(u)
		case "h2":
			wg.H2 = uint32(u)
		case "h3":
			wg.H3 = uint32(u)
		case "h4":
			wg.H4 = uint32(u)
		}
		return true, nil
	case "s3", "s4", "i1", "i2", "i3", "i4", "i5":
		clean, err := validateCleanText(v, 1024)
		if err != nil {
			return true, fmt.Errorf("awg %s: %w", lk, err)
		}
		wg.HasAWG = true
		if wg.RawAWGParams == nil {
			wg.RawAWGParams = make(map[string]string)
		}
		wg.RawAWGParams[strings.ToUpper(lk)] = clean
		return true, nil
	default:
		return false, nil
	}
}

func validateAWGObfs(wg *WireGuardParams) error {
	if wg.Jmax > 0 && wg.Jmin > wg.Jmax {
		return fmt.Errorf("awg Jmin (%d) exceeds Jmax (%d)", wg.Jmin, wg.Jmax)
	}
	return nil
}

func parseSOCKSURI(rest string, opts Options) (Endpoint, string, error) {
	p, err := splitStandardURI(rest, false, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	if p.path != "" && p.path != "/" {
		return Endpoint{}, p.name, fmt.Errorf("unexpected path in socks URI")
	}
	if len(p.query) > 0 {
		return Endpoint{}, p.name, fmt.Errorf("unexpected query parameters in socks URI")
	}

	var user, pass string
	if p.userinfo != "" {
		unesc, err := url.PathUnescape(p.userinfo)
		if err != nil {
			return Endpoint{}, p.name, fmt.Errorf("invalid socks userinfo encoding")
		}
		if u, pw, ok := strings.Cut(unesc, ":"); ok {
			user, pass = u, pw
		} else if dec, err := decodeBase64Flexible([]byte(p.userinfo), 512); err == nil {
			if u, pw, ok := strings.Cut(string(dec), ":"); ok {
				user, pass = u, pw
			} else {
				user = unesc
			}
		} else {
			user = unesc
		}
		if _, err := validateCleanText(user, 256); err != nil {
			return Endpoint{}, p.name, fmt.Errorf("socks username: %w", err)
		}
		if _, err := validateCleanText(pass, 256); err != nil {
			return Endpoint{}, p.name, fmt.Errorf("socks password: %w", err)
		}
	}

	ep := Endpoint{
		Name:     p.name,
		Protocol: ProtoSOCKS5,
		Server:   p.host,
		Port:     p.port,
		Credentials: Credentials{
			Username: user,
			Password: pass,
		},
		Transport: Transport{Type: "tcp"},
		Security:  Security{Type: "none"},
	}
	ep.Ref = computeRef(&ep)
	return ep, p.name, nil
}

func parseHTTPProxyURI(scheme, rest string, opts Options) (Endpoint, string, error) {
	p, err := splitStandardURI(rest, false, opts)
	if err != nil {
		return Endpoint{}, p.name, err
	}
	if p.path != "" && p.path != "/" {
		return Endpoint{}, p.name, fmt.Errorf("HTTP proxy URI must not contain a URL path")
	}
	if len(p.query) > 0 {
		return Endpoint{}, p.name, fmt.Errorf("HTTP proxy URI must not contain query parameters")
	}

	var user, pass string
	if p.userinfo != "" {
		unesc, err := url.PathUnescape(p.userinfo)
		if err != nil {
			return Endpoint{}, p.name, fmt.Errorf("invalid http proxy userinfo encoding")
		}
		if u, pw, ok := strings.Cut(unesc, ":"); ok {
			user, pass = u, pw
		} else {
			user = unesc
		}
		if _, err := validateCleanText(user, 256); err != nil {
			return Endpoint{}, p.name, fmt.Errorf("http proxy username: %w", err)
		}
		if _, err := validateCleanText(pass, 256); err != nil {
			return Endpoint{}, p.name, fmt.Errorf("http proxy password: %w", err)
		}
	}

	secType := "none"
	if scheme == "https" {
		secType = "tls"
	}
	ep := Endpoint{
		Name:     p.name,
		Protocol: ProtoHTTP,
		Server:   p.host,
		Port:     p.port,
		Credentials: Credentials{
			Username: user,
			Password: pass,
		},
		Transport: Transport{Type: "tcp"},
		Security:  Security{Type: secType},
	}
	ep.Ref = computeRef(&ep)
	return ep, p.name, nil
}

// Flexible JSON primitive decoders used for VMess JSON links where port/aid/v
// may be encoded as either JSON strings or numbers.
func decodeFlexString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String(), nil
	}
	return "", fmt.Errorf("expected string or number")
}

func decodeFlexInt(raw json.RawMessage) (int, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, nil
		}
		return strconv.Atoi(s)
	}
	return 0, fmt.Errorf("expected integer or numeric string")
}

func decodeFlexBool(raw json.RawMessage) (bool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return false, nil
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		if n == 0 {
			return false, nil
		}
		if n == 1 {
			return true, nil
		}
		return false, fmt.Errorf("invalid boolean int %d", n)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return parseBoolStrict(s)
	}
	return false, fmt.Errorf("expected boolean")
}
