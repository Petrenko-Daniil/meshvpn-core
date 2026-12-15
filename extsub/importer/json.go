package importer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// checkJSONDepth scans raw JSON bytes and rejects container nesting deeper
// than maxDepth before encoding/json recurses.
func checkJSONDepth(data []byte, maxDepth int) error {
	depth := 0
	inString := false
	escaped := false
	for _, b := range data {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return fmt.Errorf("%w (depth > %d)", ErrNestingDepth, maxDepth)
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return fmt.Errorf("%w: unmatched closing bracket", ErrInvalidJSON)
			}
		}
	}
	if inString || depth != 0 {
		return fmt.Errorf("%w: truncated or unbalanced JSON", ErrInvalidJSON)
	}
	return nil
}

// checkForbiddenJSONKeys recursively inspects a decoded JSON value inside an
// outbound for forbidden keys: filesystem paths (*_path, certificateFile,
// keyFile), detour/dialerProxy chaining, and remote providers.
func checkForbiddenJSONKeys(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	switch trimmed[0] {
	case '{':
		var m map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return err
		}
		for _, k := range slices.Sorted(maps.Keys(m)) {
			v := m[k]
			lk := strings.ToLower(k)
			if lk == "proxy-providers" || lk == "rule-providers" {
				return fmt.Errorf("remote provider key %q is forbidden", k)
			}
			if strings.HasSuffix(lk, "_path") || lk == "certificatefile" || lk == "keyfile" {
				if s, err := decodeFlexString(v); err != nil || strings.TrimSpace(s) != "" {
					return fmt.Errorf("filesystem path option %q is forbidden", k)
				}
			}
			if lk == "detour" || lk == "dialerproxy" {
				if s, err := decodeFlexString(v); err != nil || strings.TrimSpace(s) != "" {
					return fmt.Errorf("outbound chaining via %q is forbidden", k)
				}
			}
			if err := checkForbiddenJSONKeys(v); err != nil {
				return err
			}
		}
	case '[':
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		for _, elem := range arr {
			if err := checkForbiddenJSONKeys(elem); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseJSONDocument(trimmed []byte, opts Options) (*Result, error) {
	if err := checkJSONDepth(trimmed, opts.maxNestingDepth()); err != nil {
		return nil, err
	}

	var rawOutbounds []json.RawMessage
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rawOutbounds); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidJSON, err)
		}
	} else {
		var top map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &top); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidJSON, err)
		}
		for _, k := range slices.Sorted(maps.Keys(top)) {
			lk := strings.ToLower(k)
			if lk == "proxy-providers" || lk == "rule-providers" {
				return nil, fmt.Errorf("%w: %q is not allowed", ErrRemoteInclude, k)
			}
		}
		if _, hasProxies := top["proxies"]; hasProxies {
			if _, hasOutbounds := top["outbounds"]; !hasOutbounds {
				return nil, fmt.Errorf("%w: clash JSON/YAML proxies format is not supported", ErrUnsupportedFormat)
			}
		}
		if rawOB, ok := top["outbounds"]; ok {
			if err := json.Unmarshal(rawOB, &rawOutbounds); err != nil {
				return nil, fmt.Errorf("%w: outbounds must be an array", ErrInvalidJSON)
			}
		} else if _, hasType := top["type"]; hasType {
			rawOutbounds = []json.RawMessage{trimmed}
		} else if _, hasProto := top["protocol"]; hasProto {
			rawOutbounds = []json.RawMessage{trimmed}
		} else {
			return nil, fmt.Errorf("%w: JSON document has no outbounds array", ErrUnsupportedFormat)
		}
	}

	maxEntries := opts.maxRawEntries()
	if len(rawOutbounds) > maxEntries {
		return nil, fmt.Errorf("%w (%d > %d)", ErrTooManyEntries, len(rawOutbounds), maxEntries)
	}

	var (
		candidates  []Endpoint
		rejected    []Rejected
		seenSingBox bool
		seenXray    bool
		rawEntries  int
	)

	for idx, rawOB := range rawOutbounds {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(rawOB, &obj); err != nil {
			rejected = append(rejected, Rejected{
				Index:  idx,
				Kind:   "outbound",
				Reason: "outbound is not a JSON object",
			})
			continue
		}

		tag, _ := decodeFlexString(obj["tag"])
		name := sanitizeName(tag, opts.maxLabelRunes())

		_, hasProto := obj["protocol"]
		_, hasType := obj["type"]

		if hasProto && !hasType {
			seenXray = true
			protoStr, err := decodeFlexString(obj["protocol"])
			if err != nil {
				rejected = append(rejected, Rejected{Index: idx, Kind: "outbound", Name: name, Reason: "invalid xray protocol"})
				continue
			}
			protoStr = strings.ToLower(strings.TrimSpace(protoStr))
			if isIgnoredXrayProtocol(protoStr) {
				continue
			}
			if err := checkForbiddenJSONKeys(rawOB); err != nil {
				rejected = append(rejected, Rejected{Index: idx, Kind: "outbound", Name: name, Reason: err.Error()})
				continue
			}
			eps, err := parseXrayOutbound(obj, protoStr, name, opts)
			if err != nil {
				rejected = append(rejected, Rejected{Index: idx, Kind: "outbound", Name: name, Reason: err.Error()})
				continue
			}
			rawEntries += len(eps)
			if rawEntries > maxEntries {
				return nil, fmt.Errorf("%w (%d > %d)", ErrTooManyEntries, rawEntries, maxEntries)
			}
			candidates = append(candidates, eps...)
			continue
		}

		if hasType {
			seenSingBox = true
			typeStr, err := decodeFlexString(obj["type"])
			if err != nil {
				rejected = append(rejected, Rejected{Index: idx, Kind: "outbound", Name: name, Reason: "invalid sing-box outbound type"})
				continue
			}
			typeStr = strings.ToLower(strings.TrimSpace(typeStr))
			if isIgnoredSingBoxType(typeStr) {
				continue
			}
			if err := checkForbiddenJSONKeys(rawOB); err != nil {
				rejected = append(rejected, Rejected{Index: idx, Kind: "outbound", Name: name, Reason: err.Error()})
				continue
			}
			rawEntries++
			if rawEntries > maxEntries {
				return nil, fmt.Errorf("%w (%d > %d)", ErrTooManyEntries, rawEntries, maxEntries)
			}
			ep, err := parseSingBoxOutbound(obj, typeStr, name, opts)
			if err != nil {
				rejected = append(rejected, Rejected{Index: idx, Kind: "outbound", Name: name, Reason: err.Error()})
				continue
			}
			candidates = append(candidates, ep)
			continue
		}

		rejected = append(rejected, Rejected{
			Index:  idx,
			Kind:   "outbound",
			Name:   name,
			Reason: "outbound missing type or protocol field",
		})
	}

	format := FormatSingBox
	if seenXray && !seenSingBox {
		format = FormatXray
	}
	return finalizeResult(format, candidates, rejected, opts), nil
}

func isIgnoredSingBoxType(t string) bool {
	switch t {
	case "direct", "block", "dns", "selector", "urltest":
		return true
	default:
		return false
	}
}

func isIgnoredXrayProtocol(p string) bool {
	switch p {
	case "freedom", "blackhole", "dns", "loopback":
		return true
	default:
		return false
	}
}

// --- sing-box JSON outbound parser ---

func checkUnknownJSONKeys(obj map[string]json.RawMessage, allowed map[string]bool, scope string) error {
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		if !allowed[k] {
			return fmt.Errorf("unknown %s field %q", scope, k)
		}
	}
	return nil
}

// commonSingBoxDialKeys are harmless dial/socket hint keys tolerated on
// sing-box proxy outbounds (detour and bind_interface are explicitly excluded).
var commonSingBoxDialKeys = map[string]bool{
	"type":            true,
	"tag":             true,
	"server":          true,
	"server_port":     true,
	"network":         true,
	"tcp_fast_open":   true,
	"tcp_multi_path":  true,
	"udp_fragment":    true,
	"connect_timeout": true,
	"domain_strategy": true,
	"domain_resolver": true,
}

func mergeAllowed(base map[string]bool, extra ...string) map[string]bool {
	out := make(map[string]bool, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for _, k := range extra {
		out[k] = true
	}
	return out
}

func parseSingBoxOutbound(obj map[string]json.RawMessage, typ, name string, opts Options) (Endpoint, error) {
	switch typ {
	case "vless":
		return parseSingBoxVLESS(obj, name, opts)
	case "vmess":
		return parseSingBoxVMess(obj, name, opts)
	case "trojan":
		return parseSingBoxTrojan(obj, name, opts)
	case "shadowsocks":
		return parseSingBoxShadowsocks(obj, name, opts)
	case "hysteria2":
		return parseSingBoxHysteria2(obj, name, opts)
	case "tuic":
		return parseSingBoxTUIC(obj, name, opts)
	case "wireguard":
		return parseSingBoxWireGuard(obj, name, opts)
	case "socks":
		if !opts.AllowPlainProxies {
			return Endpoint{}, fmt.Errorf("plain proxy outbound %q is disabled", typ)
		}
		return parseSingBoxSOCKS(obj, name, opts)
	case "http":
		if !opts.AllowPlainProxies {
			return Endpoint{}, fmt.Errorf("plain proxy outbound %q is disabled", typ)
		}
		return parseSingBoxHTTP(obj, name, opts)
	default:
		return Endpoint{}, fmt.Errorf("unsupported sing-box outbound type %q", typ)
	}
}

func parseSingBoxServerPort(obj map[string]json.RawMessage, opts Options) (string, uint16, error) {
	srvRaw, err := decodeFlexString(obj["server"])
	if err != nil {
		return "", 0, fmt.Errorf("server: %w", err)
	}
	server, err := validateServer(srvRaw, opts)
	if err != nil {
		return "", 0, err
	}
	portInt, err := decodeFlexInt(obj["server_port"])
	if err != nil {
		return "", 0, fmt.Errorf("server_port: %w", err)
	}
	port, err := validatePortInt(portInt)
	if err != nil {
		return "", 0, err
	}
	return server, port, nil
}

func parseSingBoxTLS(raw json.RawMessage, requireTLS bool, opts Options) (Security, error) {
	sec := Security{Type: "none"}
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		if requireTLS {
			return sec, fmt.Errorf("TLS configuration is required")
		}
		return sec, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return sec, fmt.Errorf("tls: %w", err)
	}
	allowed := map[string]bool{
		"enabled":                       true,
		"disable_sni":                   true,
		"server_name":                   true,
		"insecure":                      true,
		"alpn":                          true,
		"min_version":                   true,
		"max_version":                   true,
		"utls":                          true,
		"reality":                       true,
		"certificate_public_key_sha256": true,
	}
	if err := checkUnknownJSONKeys(m, allowed, "sing-box tls"); err != nil {
		return sec, err
	}

	enabled := false
	if rawEn, ok := m["enabled"]; ok {
		var err error
		enabled, err = decodeFlexBool(rawEn)
		if err != nil {
			return sec, fmt.Errorf("tls.enabled: %w", err)
		}
	} else if requireTLS {
		// In sing-box, hysteria2/tuic/trojan tls objects imply enabled unless
		// explicitly set to false.
		enabled = true
	}

	if !enabled {
		if requireTLS {
			return sec, fmt.Errorf("TLS must be enabled")
		}
		return sec, nil
	}

	sec.Type = "tls"

	if rawIns, ok := m["insecure"]; ok {
		ins, err := decodeFlexBool(rawIns)
		if err != nil {
			return sec, fmt.Errorf("tls.insecure: %w", err)
		}
		sec.Insecure = ins
		if ins && !opts.AllowInsecure {
			return sec, fmt.Errorf("insecure TLS (tls.insecure=true) is disabled")
		}
	}

	disableSNI := false
	if rawDis, ok := m["disable_sni"]; ok {
		var err error
		disableSNI, err = decodeFlexBool(rawDis)
		if err != nil {
			return sec, fmt.Errorf("tls.disable_sni: %w", err)
		}
	}

	if rawSNI, ok := m["server_name"]; ok && !disableSNI {
		sniRaw, err := decodeFlexString(rawSNI)
		if err != nil {
			return sec, fmt.Errorf("tls.server_name: %w", err)
		}
		if sec.SNI, err = validateSNI(sniRaw); err != nil {
			return sec, err
		}
	}

	if rawALPN, ok := m["alpn"]; ok && string(bytes.TrimSpace(rawALPN)) != "null" {
		var alpnList []string
		if err := json.Unmarshal(rawALPN, &alpnList); err != nil {
			return sec, fmt.Errorf("tls.alpn: %w", err)
		}
		var err error
		if sec.ALPN, err = validateALPNList(alpnList); err != nil {
			return sec, err
		}
	}

	if rawSPKI, ok := m["certificate_public_key_sha256"]; ok && string(bytes.TrimSpace(rawSPKI)) != "null" {
		var pins []string
		if err := json.Unmarshal(rawSPKI, &pins); err != nil {
			return sec, fmt.Errorf("tls.certificate_public_key_sha256: %w", err)
		}
		if len(pins) > 8 {
			return sec, fmt.Errorf("too many SPKI pins")
		}
		for _, p := range pins {
			norm, err := normalizeSPKIPin(p)
			if err != nil {
				return sec, fmt.Errorf("tls.certificate_public_key_sha256: %w", err)
			}
			sec.SPKISHA256 = append(sec.SPKISHA256, norm)
		}
	}

	if rawUTLS, ok := m["utls"]; ok && string(bytes.TrimSpace(rawUTLS)) != "null" {
		var u struct {
			Enabled     bool   `json:"enabled"`
			Fingerprint string `json:"fingerprint"`
		}
		if err := json.Unmarshal(rawUTLS, &u); err != nil {
			return sec, fmt.Errorf("tls.utls: %w", err)
		}
		if u.Enabled {
			var err error
			if sec.Fingerprint, err = validateFingerprint(u.Fingerprint); err != nil {
				return sec, err
			}
		}
	}

	if rawReal, ok := m["reality"]; ok && string(bytes.TrimSpace(rawReal)) != "null" {
		var r struct {
			Enabled   bool   `json:"enabled"`
			PublicKey string `json:"public_key"`
			ShortID   string `json:"short_id"`
		}
		if err := json.Unmarshal(rawReal, &r); err != nil {
			return sec, fmt.Errorf("tls.reality: %w", err)
		}
		if r.Enabled {
			sec.Type = "reality"
			if r.PublicKey == "" {
				return sec, fmt.Errorf("reality requires public_key")
			}
			if sec.SNI == "" {
				return sec, fmt.Errorf("reality requires server_name")
			}
			var err error
			if sec.PublicKey, err = normalizeRealityPBK(r.PublicKey); err != nil {
				return sec, fmt.Errorf("reality public_key: %w", err)
			}
			if sec.ShortID, err = normalizeRealitySID(r.ShortID); err != nil {
				return sec, err
			}
		}
	}

	return sec, nil
}

func parseSingBoxTransport(raw json.RawMessage) (Transport, error) {
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return Transport{Type: "tcp"}, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return Transport{}, fmt.Errorf("transport: %w", err)
	}
	allowed := map[string]bool{
		"type":                   true,
		"host":                   true,
		"path":                   true,
		"headers":                true,
		"service_name":           true,
		"mode":                   true,
		"method":                 true,
		"max_early_data":         true,
		"early_data_header_name": true,
		"idle_timeout":           true,
		"ping_timeout":           true,
		"permit_without_stream":  true,
	}
	if err := checkUnknownJSONKeys(m, allowed, "sing-box transport"); err != nil {
		return Transport{}, err
	}
	tRaw, err := decodeFlexString(m["type"])
	if err != nil {
		return Transport{}, fmt.Errorf("transport.type: %w", err)
	}
	netType, err := normalizeTransportType(tRaw)
	if err != nil {
		return Transport{}, err
	}

	var host string
	if rawHost, ok := m["host"]; ok && string(bytes.TrimSpace(rawHost)) != "null" {
		if s, err := decodeFlexString(rawHost); err == nil {
			host = s
		} else {
			var hosts []string
			if err := json.Unmarshal(rawHost, &hosts); err != nil {
				return Transport{}, fmt.Errorf("transport.host: expected string or string array")
			}
			if len(hosts) > 0 {
				host = hosts[0]
			}
		}
	}
	pathStr, _ := decodeFlexString(m["path"])
	svcName, _ := decodeFlexString(m["service_name"])
	modeStr, _ := decodeFlexString(m["mode"])

	var headers map[string]string
	if rawHdr, ok := m["headers"]; ok && string(bytes.TrimSpace(rawHdr)) != "null" {
		headers, host, err = parseTransportHeaders(rawHdr, host)
		if err != nil {
			return Transport{}, err
		}
	}

	tr, err := buildStreamTransport(netType, host, pathStr, svcName, "", modeStr, "")
	if err != nil {
		return Transport{}, err
	}
	tr.Headers = headers
	return tr, nil
}

func parseTransportHeaders(raw json.RawMessage, existingHost string) (map[string]string, string, error) {
	var hm map[string]json.RawMessage
	if err := json.Unmarshal(raw, &hm); err != nil {
		return nil, existingHost, fmt.Errorf("transport.headers: %w", err)
	}
	if len(hm) > 16 {
		return nil, existingHost, fmt.Errorf("too many transport headers")
	}
	host := existingHost
	out := make(map[string]string)
	for _, k := range slices.Sorted(maps.Keys(hm)) {
		v := hm[k]
		val, err := decodeFlexString(v)
		if err != nil {
			var arr []string
			if err2 := json.Unmarshal(v, &arr); err2 != nil || len(arr) == 0 {
				return nil, host, fmt.Errorf("transport header %q: invalid value", k)
			}
			val = arr[0]
		}
		cleanVal, err := validateCleanText(strings.TrimSpace(val), 255)
		if err != nil {
			return nil, host, fmt.Errorf("transport header %q: %w", k, err)
		}
		if strings.EqualFold(k, "Host") {
			if host == "" {
				host = cleanVal
			}
			continue
		}
		if _, err := validateCleanText(k, 64); err != nil {
			return nil, host, fmt.Errorf("transport header name: %w", err)
		}
		out[k] = cleanVal
	}
	if len(out) == 0 {
		out = nil
	}
	return out, host, nil
}

func parseSingBoxVLESS(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys, "uuid", "flow", "packet_encoding", "tls", "transport")
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box vless"); err != nil {
		return Endpoint{}, err
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	uuidRaw, err := decodeFlexString(obj["uuid"])
	if err != nil {
		return Endpoint{}, fmt.Errorf("vless uuid: %w", err)
	}
	uuid, err := validateUUID(uuidRaw)
	if err != nil {
		return Endpoint{}, fmt.Errorf("vless uuid: %w", err)
	}
	flowRaw, _ := decodeFlexString(obj["flow"])
	flow := strings.ToLower(strings.TrimSpace(flowRaw))
	if !allowedVLESSFlows[flow] {
		return Endpoint{}, fmt.Errorf("unsupported vless flow %q", flow)
	}
	tr, err := parseSingBoxTransport(obj["transport"])
	if err != nil {
		return Endpoint{}, err
	}
	sec, err := parseSingBoxTLS(obj["tls"], false, opts)
	if err != nil {
		return Endpoint{}, err
	}
	if flow != "" && (tr.Type != "tcp" || sec.Type == "none") {
		return Endpoint{}, fmt.Errorf("vless flow %q requires tcp with tls or reality", flow)
	}
	tr.Flow = flow
	tr.Encryption = "none"

	ep := Endpoint{
		Name:        name,
		Protocol:    ProtoVLESS,
		Server:      server,
		Port:        port,
		Credentials: Credentials{UUID: uuid},
		Transport:   tr,
		Security:    sec,
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

func parseSingBoxVMess(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys, "uuid", "security", "alter_id", "global_padding", "authenticated_length", "packet_encoding", "tls", "transport")
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box vmess"); err != nil {
		return Endpoint{}, err
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	uuidRaw, err := decodeFlexString(obj["uuid"])
	if err != nil {
		return Endpoint{}, fmt.Errorf("vmess uuid: %w", err)
	}
	uuid, err := validateUUID(uuidRaw)
	if err != nil {
		return Endpoint{}, fmt.Errorf("vmess uuid: %w", err)
	}
	if rawAid, ok := obj["alter_id"]; ok {
		aid, err := decodeFlexInt(rawAid)
		if err != nil {
			return Endpoint{}, fmt.Errorf("vmess alter_id: %w", err)
		}
		if aid != 0 {
			return Endpoint{}, fmt.Errorf("legacy vmess alter_id=%d is not allowed (must be 0)", aid)
		}
	}
	method := "auto"
	if rawSec, ok := obj["security"]; ok {
		s, err := decodeFlexString(rawSec)
		if err != nil {
			return Endpoint{}, fmt.Errorf("vmess security: %w", err)
		}
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			method = s
		}
	}
	if !allowedVMessCiphers[method] {
		return Endpoint{}, fmt.Errorf("unsupported vmess cipher %q", method)
	}
	tr, err := parseSingBoxTransport(obj["transport"])
	if err != nil {
		return Endpoint{}, err
	}
	sec, err := parseSingBoxTLS(obj["tls"], false, opts)
	if err != nil {
		return Endpoint{}, err
	}

	ep := Endpoint{
		Name:        name,
		Protocol:    ProtoVMess,
		Server:      server,
		Port:        port,
		Credentials: Credentials{UUID: uuid, Method: method},
		Transport:   tr,
		Security:    sec,
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

func parseSingBoxTrojan(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys, "password", "tls", "transport")
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box trojan"); err != nil {
		return Endpoint{}, err
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	pass, err := decodeFlexString(obj["password"])
	if err != nil || pass == "" {
		return Endpoint{}, fmt.Errorf("trojan requires non-empty password")
	}
	if _, err := validateCleanText(pass, 512); err != nil {
		return Endpoint{}, fmt.Errorf("trojan password: %w", err)
	}
	tr, err := parseSingBoxTransport(obj["transport"])
	if err != nil {
		return Endpoint{}, err
	}
	sec, err := parseSingBoxTLS(obj["tls"], true, opts)
	if err != nil {
		return Endpoint{}, err
	}

	ep := Endpoint{
		Name:        name,
		Protocol:    ProtoTrojan,
		Server:      server,
		Port:        port,
		Credentials: Credentials{Password: pass},
		Transport:   tr,
		Security:    sec,
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

func parseSingBoxShadowsocks(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys, "method", "password", "plugin", "plugin_opts", "udp_over_tcp")
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box shadowsocks"); err != nil {
		return Endpoint{}, err
	}
	if rawPlug, ok := obj["plugin"]; ok {
		if s, err := decodeFlexString(rawPlug); err != nil || strings.TrimSpace(s) != "" {
			return Endpoint{}, fmt.Errorf("shadowsocks SIP003 plugins are not supported")
		}
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	methodRaw, err := decodeFlexString(obj["method"])
	if err != nil {
		return Endpoint{}, fmt.Errorf("shadowsocks method: %w", err)
	}
	method := strings.ToLower(strings.TrimSpace(methodRaw))
	if !allowedSSCiphers[method] {
		return Endpoint{}, fmt.Errorf("unsupported or weak shadowsocks cipher %q", method)
	}
	pass, err := decodeFlexString(obj["password"])
	if err != nil || pass == "" {
		return Endpoint{}, fmt.Errorf("shadowsocks requires non-empty password")
	}
	if _, err := validateCleanText(pass, 512); err != nil {
		return Endpoint{}, fmt.Errorf("shadowsocks password: %w", err)
	}

	ep := Endpoint{
		Name:        name,
		Protocol:    ProtoShadowsocks,
		Server:      server,
		Port:        port,
		Credentials: Credentials{Method: method, Password: pass},
		Transport:   Transport{Type: "tcp"},
		Security:    Security{Type: "none"},
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

func parseSingBoxHysteria2(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys, "server_ports", "hop_interval", "up_mbps", "down_mbps", "obfs", "password", "tls")
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box hysteria2"); err != nil {
		return Endpoint{}, err
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	pass, err := decodeFlexString(obj["password"])
	if err != nil || pass == "" {
		return Endpoint{}, fmt.Errorf("hysteria2 requires non-empty password")
	}
	if _, err := validateCleanText(pass, 512); err != nil {
		return Endpoint{}, fmt.Errorf("hysteria2 password: %w", err)
	}
	sec, err := parseSingBoxTLS(obj["tls"], true, opts)
	if err != nil {
		return Endpoint{}, err
	}

	tr := Transport{Type: "quic"}
	if rawObfs, ok := obj["obfs"]; ok && string(bytes.TrimSpace(rawObfs)) != "null" {
		var o struct {
			Type     string `json:"type"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(rawObfs, &o); err != nil {
			return Endpoint{}, fmt.Errorf("hysteria2 obfs: %w", err)
		}
		ot := strings.ToLower(strings.TrimSpace(o.Type))
		switch ot {
		case "":
			if o.Password != "" {
				return Endpoint{}, fmt.Errorf("hysteria2 obfs password set without type")
			}
		case "salamander":
			if o.Password == "" {
				return Endpoint{}, fmt.Errorf("hysteria2 salamander requires password")
			}
			if _, err := validateCleanText(o.Password, 512); err != nil {
				return Endpoint{}, fmt.Errorf("hysteria2 obfs password: %w", err)
			}
			tr.Obfs = ot
			tr.ObfsPass = o.Password
		default:
			return Endpoint{}, fmt.Errorf("unsupported hysteria2 obfs %q", o.Type)
		}
	}

	if rawSP, ok := obj["server_ports"]; ok && string(bytes.TrimSpace(rawSP)) != "null" {
		var sp []string
		if err := json.Unmarshal(rawSP, &sp); err != nil {
			if s, err2 := decodeFlexString(rawSP); err2 == nil {
				sp = []string{s}
			} else {
				return Endpoint{}, fmt.Errorf("hysteria2 server_ports: %w", err)
			}
		}
		converted := make([]string, 0, len(sp))
		for _, item := range sp {
			converted = append(converted, strings.ReplaceAll(item, ":", "-"))
		}
		tr.Ports, err = validatePortRangeSpec(strings.Join(converted, ","))
		if err != nil {
			return Endpoint{}, fmt.Errorf("hysteria2 server_ports: %w", err)
		}
	}

	if rawUp, ok := obj["up_mbps"]; ok {
		u, err := decodeFlexInt(rawUp)
		if err != nil || u < 0 || u > 1000000 {
			return Endpoint{}, fmt.Errorf("hysteria2 up_mbps out of range")
		}
		tr.UpMbps = uint32(u) //nolint:gosec // G115: range checked above
	}
	if rawDown, ok := obj["down_mbps"]; ok {
		d, err := decodeFlexInt(rawDown)
		if err != nil || d < 0 || d > 1000000 {
			return Endpoint{}, fmt.Errorf("hysteria2 down_mbps out of range")
		}
		tr.DownMbps = uint32(d) //nolint:gosec // G115: range checked above
	}

	ep := Endpoint{
		Name:        name,
		Protocol:    ProtoHysteria2,
		Server:      server,
		Port:        port,
		Credentials: Credentials{Password: pass},
		Transport:   tr,
		Security:    sec,
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

func parseSingBoxTUIC(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys, "uuid", "password", "congestion_control", "udp_relay_mode", "udp_over_stream", "zero_rtt_handshake", "heartbeat", "tls")
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box tuic"); err != nil {
		return Endpoint{}, err
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	uuidRaw, err := decodeFlexString(obj["uuid"])
	if err != nil {
		return Endpoint{}, fmt.Errorf("tuic uuid: %w", err)
	}
	uuid, err := validateUUID(uuidRaw)
	if err != nil {
		return Endpoint{}, fmt.Errorf("tuic uuid: %w", err)
	}
	pass, err := decodeFlexString(obj["password"])
	if err != nil || pass == "" {
		return Endpoint{}, fmt.Errorf("tuic requires non-empty password")
	}
	if _, err := validateCleanText(pass, 512); err != nil {
		return Endpoint{}, fmt.Errorf("tuic password: %w", err)
	}
	ccRaw, _ := decodeFlexString(obj["congestion_control"])
	cc := strings.ToLower(strings.TrimSpace(ccRaw))
	if !allowedTUICCongestion[cc] {
		return Endpoint{}, fmt.Errorf("unsupported tuic congestion_control %q", cc)
	}
	udpRaw, _ := decodeFlexString(obj["udp_relay_mode"])
	udpMode := strings.ToLower(strings.TrimSpace(udpRaw))
	if !allowedTUICUDPRelay[udpMode] {
		return Endpoint{}, fmt.Errorf("unsupported tuic udp_relay_mode %q", udpMode)
	}
	zeroRTT := false
	if rawZR, ok := obj["zero_rtt_handshake"]; ok {
		zeroRTT, err = decodeFlexBool(rawZR)
		if err != nil {
			return Endpoint{}, fmt.Errorf("tuic zero_rtt_handshake: %w", err)
		}
	}
	sec, err := parseSingBoxTLS(obj["tls"], true, opts)
	if err != nil {
		return Endpoint{}, err
	}

	ep := Endpoint{
		Name:        name,
		Protocol:    ProtoTUIC,
		Server:      server,
		Port:        port,
		Credentials: Credentials{UUID: uuid, Password: pass},
		Transport: Transport{
			Type:       "quic",
			Congestion: cc,
			UDPRelay:   udpMode,
			ZeroRTT:    zeroRTT,
		},
		Security: sec,
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

func parseSingBoxWireGuard(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys,
		"local_address", "private_key", "peer_public_key", "pre_shared_key",
		"reserved", "mtu", "workers", "system_interface", "interface_name",
		"jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
		"h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
	)
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box wireguard"); err != nil {
		return Endpoint{}, err
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	privRaw, err := decodeFlexString(obj["private_key"])
	if err != nil {
		return Endpoint{}, fmt.Errorf("wireguard private_key: %w", err)
	}
	privKey, err := normalizeWGKey(privRaw)
	if err != nil {
		return Endpoint{}, fmt.Errorf("wireguard private_key: %w", err)
	}
	pubRaw, err := decodeFlexString(obj["peer_public_key"])
	if err != nil {
		return Endpoint{}, fmt.Errorf("wireguard peer_public_key: %w", err)
	}
	pubKey, err := normalizeWGKey(pubRaw)
	if err != nil {
		return Endpoint{}, fmt.Errorf("wireguard peer_public_key: %w", err)
	}
	var psk string
	if rawPSK, ok := obj["pre_shared_key"]; ok {
		s, err := decodeFlexString(rawPSK)
		if err != nil {
			return Endpoint{}, fmt.Errorf("wireguard pre_shared_key: %w", err)
		}
		if s != "" {
			psk, err = normalizeWGKey(s)
			if err != nil {
				return Endpoint{}, fmt.Errorf("wireguard pre_shared_key: %w", err)
			}
		}
	}

	wg := &WireGuardParams{}
	if rawAddrs, ok := obj["local_address"]; ok && string(bytes.TrimSpace(rawAddrs)) != "null" {
		var addrs []string
		if err := json.Unmarshal(rawAddrs, &addrs); err != nil {
			return Endpoint{}, fmt.Errorf("wireguard local_address: %w", err)
		}
		wg.Addresses, err = parseCIDRSlice(addrs)
		if err != nil {
			return Endpoint{}, err
		}
	}
	if rawMTU, ok := obj["mtu"]; ok {
		m, err := decodeFlexInt(rawMTU)
		if err != nil {
			return Endpoint{}, fmt.Errorf("wireguard mtu: %w", err)
		}
		if m != 0 {
			if m < 0 {
				return Endpoint{}, fmt.Errorf("wireguard mtu must be positive")
			}
			wg.MTU, err = validateMTU(uint64(m))
			if err != nil {
				return Endpoint{}, err
			}
		}
	}
	if rawRes, ok := obj["reserved"]; ok && string(bytes.TrimSpace(rawRes)) != "null" {
		res, err := decodeJSONReserved(rawRes)
		if err != nil {
			return Endpoint{}, fmt.Errorf("wireguard reserved: %w", err)
		}
		wg.Reserved = res
		wg.HasReserved = true
	}

	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4", "s3", "s4", "i1", "i2", "i3", "i4", "i5"} {
		if rawV, ok := obj[k]; ok && string(bytes.TrimSpace(rawV)) != "null" {
			s, err := decodeFlexString(rawV)
			if err != nil {
				return Endpoint{}, fmt.Errorf("awg %s: %w", k, err)
			}
			if _, err := applyAWGParam(wg, k, s); err != nil {
				return Endpoint{}, err
			}
		}
	}
	if err := validateAWGObfs(wg); err != nil {
		return Endpoint{}, err
	}

	proto := ProtoWireGuard
	if wg.HasAWG {
		proto = ProtoAWG
	}
	ep := Endpoint{
		Name:        name,
		Protocol:    proto,
		Server:      server,
		Port:        port,
		Credentials: Credentials{PrivateKey: privKey, PublicKey: pubKey, PresharedKey: psk},
		Transport:   Transport{Type: "udp"},
		Security:    Security{Type: "none"},
		WireGuard:   wg,
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

func parseSingBoxSOCKS(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys, "version", "username", "password")
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box socks"); err != nil {
		return Endpoint{}, err
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	if rawVer, ok := obj["version"]; ok {
		v, err := decodeFlexString(rawVer)
		if err != nil {
			return Endpoint{}, fmt.Errorf("socks version: %w", err)
		}
		if v != "" && v != "5" {
			return Endpoint{}, fmt.Errorf("unsupported socks version %q (only SOCKS5 supported)", v)
		}
	}
	user, _ := decodeFlexString(obj["username"])
	pass, _ := decodeFlexString(obj["password"])
	if _, err := validateCleanText(user, 256); err != nil {
		return Endpoint{}, fmt.Errorf("socks username: %w", err)
	}
	if _, err := validateCleanText(pass, 256); err != nil {
		return Endpoint{}, fmt.Errorf("socks password: %w", err)
	}

	ep := Endpoint{
		Name:        name,
		Protocol:    ProtoSOCKS5,
		Server:      server,
		Port:        port,
		Credentials: Credentials{Username: user, Password: pass},
		Transport:   Transport{Type: "tcp"},
		Security:    Security{Type: "none"},
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

func parseSingBoxHTTP(obj map[string]json.RawMessage, name string, opts Options) (Endpoint, error) {
	allowed := mergeAllowed(commonSingBoxDialKeys, "username", "password", "path", "headers", "tls")
	if err := checkUnknownJSONKeys(obj, allowed, "sing-box http"); err != nil {
		return Endpoint{}, err
	}
	server, port, err := parseSingBoxServerPort(obj, opts)
	if err != nil {
		return Endpoint{}, err
	}
	user, _ := decodeFlexString(obj["username"])
	pass, _ := decodeFlexString(obj["password"])
	if _, err := validateCleanText(user, 256); err != nil {
		return Endpoint{}, fmt.Errorf("http username: %w", err)
	}
	if _, err := validateCleanText(pass, 256); err != nil {
		return Endpoint{}, fmt.Errorf("http password: %w", err)
	}
	sec, err := parseSingBoxTLS(obj["tls"], false, opts)
	if err != nil {
		return Endpoint{}, err
	}

	ep := Endpoint{
		Name:        name,
		Protocol:    ProtoHTTP,
		Server:      server,
		Port:        port,
		Credentials: Credentials{Username: user, Password: pass},
		Transport:   Transport{Type: "tcp"},
		Security:    sec,
	}
	ep.Ref = computeRef(&ep)
	return ep, nil
}

// --- Xray JSON outbound parser ---

func parseXrayOutbound(obj map[string]json.RawMessage, proto, name string, opts Options) ([]Endpoint, error) {
	allowedTop := map[string]bool{
		"tag":            true,
		"protocol":       true,
		"settings":       true,
		"streamSettings": true,
		"mux":            true,
		"proxySettings":  true,
		"sendThrough":    true,
	}
	if err := checkUnknownJSONKeys(obj, allowedTop, "xray outbound"); err != nil {
		return nil, err
	}
	if rawPS, ok := obj["proxySettings"]; ok && string(bytes.TrimSpace(rawPS)) != "null" {
		var ps struct {
			Tag string `json:"tag"`
		}
		if err := json.Unmarshal(rawPS, &ps); err != nil {
			return nil, fmt.Errorf("xray proxySettings: %w", err)
		}
		if strings.TrimSpace(ps.Tag) != "" {
			return nil, fmt.Errorf("xray proxySettings.tag chaining is forbidden")
		}
	}

	switch proto {
	case "vless":
		return parseXrayVLESS(obj, name, opts)
	case "vmess":
		return parseXrayVMess(obj, name, opts)
	case "trojan":
		return parseXrayTrojan(obj, name, opts)
	case "shadowsocks":
		return parseXrayShadowsocks(obj, name, opts)
	case "wireguard":
		return parseXrayWireGuard(obj, name, opts)
	case "socks":
		if !opts.AllowPlainProxies {
			return nil, fmt.Errorf("plain proxy outbound %q is disabled", proto)
		}
		return parseXraySOCKSOrHTTP(obj, ProtoSOCKS5, name, opts)
	case "http":
		if !opts.AllowPlainProxies {
			return nil, fmt.Errorf("plain proxy outbound %q is disabled", proto)
		}
		return parseXraySOCKSOrHTTP(obj, ProtoHTTP, name, opts)
	default:
		return nil, fmt.Errorf("unsupported xray outbound protocol %q", proto)
	}
}

func parseXrayStreamSettings(raw json.RawMessage, requireTLS bool, opts Options) (Transport, Security, error) {
	tr := Transport{Type: "tcp"}
	sec := Security{Type: "none"}
	if len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		if requireTLS {
			return tr, sec, fmt.Errorf("TLS streamSettings required")
		}
		return tr, sec, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return tr, sec, fmt.Errorf("streamSettings: %w", err)
	}
	allowed := map[string]bool{
		"network":             true,
		"security":            true,
		"tlsSettings":         true,
		"realitySettings":     true,
		"tcpSettings":         true,
		"rawSettings":         true,
		"wsSettings":          true,
		"grpcSettings":        true,
		"httpupgradeSettings": true,
		"xhttpSettings":       true,
		"splithttpSettings":   true,
		"httpSettings":        true,
		"sockopt":             true,
	}
	if err := checkUnknownJSONKeys(m, allowed, "xray streamSettings"); err != nil {
		return tr, sec, err
	}

	netRaw, _ := decodeFlexString(m["network"])
	netType, err := normalizeTransportType(netRaw)
	if err != nil {
		return tr, sec, err
	}

	var host, path, svcName, authority, mode, headerType string
	var headers map[string]string

	switch netType {
	case "tcp":
		rawTCP := m["tcpSettings"]
		if len(rawTCP) == 0 {
			rawTCP = m["rawSettings"]
		}
		if len(rawTCP) > 0 && string(bytes.TrimSpace(rawTCP)) != "null" {
			var ts struct {
				Header struct {
					Type string `json:"type"`
				} `json:"header"`
			}
			if err := json.Unmarshal(rawTCP, &ts); err != nil {
				return tr, sec, fmt.Errorf("tcpSettings: %w", err)
			}
			headerType = ts.Header.Type
		}
	case "ws":
		if rawWS := m["wsSettings"]; len(rawWS) > 0 && string(bytes.TrimSpace(rawWS)) != "null" {
			var ws struct {
				Path    string          `json:"path"`
				Host    string          `json:"host"`
				Headers json.RawMessage `json:"headers"`
			}
			if err := json.Unmarshal(rawWS, &ws); err != nil {
				return tr, sec, fmt.Errorf("wsSettings: %w", err)
			}
			path, host = ws.Path, ws.Host
			if len(ws.Headers) > 0 && string(bytes.TrimSpace(ws.Headers)) != "null" {
				headers, host, err = parseTransportHeaders(ws.Headers, host)
				if err != nil {
					return tr, sec, err
				}
			}
		}
	case "grpc":
		if rawG := m["grpcSettings"]; len(rawG) > 0 && string(bytes.TrimSpace(rawG)) != "null" {
			var gs struct {
				ServiceName string `json:"serviceName"`
				Authority   string `json:"authority"`
				MultiMode   bool   `json:"multiMode"`
			}
			if err := json.Unmarshal(rawG, &gs); err != nil {
				return tr, sec, fmt.Errorf("grpcSettings: %w", err)
			}
			svcName = gs.ServiceName
			authority = gs.Authority
			if gs.MultiMode {
				mode = "multi"
			}
		}
	case "httpupgrade":
		if rawHU := m["httpupgradeSettings"]; len(rawHU) > 0 && string(bytes.TrimSpace(rawHU)) != "null" {
			var hu struct {
				Path    string          `json:"path"`
				Host    string          `json:"host"`
				Headers json.RawMessage `json:"headers"`
			}
			if err := json.Unmarshal(rawHU, &hu); err != nil {
				return tr, sec, fmt.Errorf("httpupgradeSettings: %w", err)
			}
			path, host = hu.Path, hu.Host
			if len(hu.Headers) > 0 && string(bytes.TrimSpace(hu.Headers)) != "null" {
				headers, host, err = parseTransportHeaders(hu.Headers, host)
				if err != nil {
					return tr, sec, err
				}
			}
		}
	case "xhttp":
		rawXH := m["xhttpSettings"]
		if len(rawXH) == 0 {
			rawXH = m["splithttpSettings"]
		}
		if len(rawXH) > 0 && string(bytes.TrimSpace(rawXH)) != "null" {
			var xh struct {
				Path    string          `json:"path"`
				Host    string          `json:"host"`
				Mode    string          `json:"mode"`
				Headers json.RawMessage `json:"headers"`
			}
			if err := json.Unmarshal(rawXH, &xh); err != nil {
				return tr, sec, fmt.Errorf("xhttpSettings: %w", err)
			}
			path, host, mode = xh.Path, xh.Host, xh.Mode
			if len(xh.Headers) > 0 && string(bytes.TrimSpace(xh.Headers)) != "null" {
				headers, host, err = parseTransportHeaders(xh.Headers, host)
				if err != nil {
					return tr, sec, err
				}
			}
		}
	case "h2":
		if rawH2 := m["httpSettings"]; len(rawH2) > 0 && string(bytes.TrimSpace(rawH2)) != "null" {
			var hs struct {
				Path string          `json:"path"`
				Host json.RawMessage `json:"host"`
			}
			if err := json.Unmarshal(rawH2, &hs); err != nil {
				return tr, sec, fmt.Errorf("httpSettings: %w", err)
			}
			path = hs.Path
			if len(hs.Host) > 0 && string(bytes.TrimSpace(hs.Host)) != "null" {
				if s, err := decodeFlexString(hs.Host); err == nil {
					host = s
				} else {
					var hosts []string
					if err := json.Unmarshal(hs.Host, &hosts); err != nil {
						return tr, sec, fmt.Errorf("httpSettings.host: expected string or array")
					}
					if len(hosts) > 0 {
						host = hosts[0]
					}
				}
			}
		}
	}

	tr, err = buildStreamTransport(netType, host, path, svcName, authority, mode, headerType)
	if err != nil {
		return tr, sec, err
	}
	tr.Headers = headers

	secRaw, _ := decodeFlexString(m["security"])
	secType := strings.ToLower(strings.TrimSpace(secRaw))
	if secType == "" {
		secType = "none"
	}
	switch secType {
	case "none":
		if requireTLS {
			return tr, sec, fmt.Errorf("TLS or Reality security is required")
		}
		sec.Type = "none"
	case "tls":
		sec.Type = "tls"
		if rawTLS := m["tlsSettings"]; len(rawTLS) > 0 && string(bytes.TrimSpace(rawTLS)) != "null" {
			var ts struct {
				ServerName    string   `json:"serverName"`
				ALPN          []string `json:"alpn"`
				AllowInsecure bool     `json:"allowInsecure"`
				Fingerprint   string   `json:"fingerprint"`
				PinnedChain   string   `json:"pinnedPeerCertificateChainSha256"`
				PinnedCert    string   `json:"pinnedPeerCertSha256"`
			}
			if err := json.Unmarshal(rawTLS, &ts); err != nil {
				return tr, sec, fmt.Errorf("tlsSettings: %w", err)
			}
			if ts.AllowInsecure && !opts.AllowInsecure {
				return tr, sec, fmt.Errorf("insecure TLS (tlsSettings.allowInsecure=true) is disabled")
			}
			sec.Insecure = ts.AllowInsecure
			if sec.SNI, err = validateSNI(ts.ServerName); err != nil {
				return tr, sec, err
			}
			if sec.ALPN, err = validateALPNList(ts.ALPN); err != nil {
				return tr, sec, err
			}
			if sec.Fingerprint, err = validateFingerprint(ts.Fingerprint); err != nil {
				return tr, sec, err
			}
			pinRaw := ts.PinnedCert
			if pinRaw == "" {
				pinRaw = ts.PinnedChain
			}
			if pinRaw != "" {
				if sec.PinSHA256, err = normalizePinSHA256(pinRaw); err != nil {
					return tr, sec, err
				}
			}
		}
	case "reality":
		sec.Type = "reality"
		rawReal := m["realitySettings"]
		if len(rawReal) == 0 || string(bytes.TrimSpace(rawReal)) == "null" {
			return tr, sec, fmt.Errorf("realitySettings is required")
		}
		var rs struct {
			ServerName  string `json:"serverName"`
			Fingerprint string `json:"fingerprint"`
			PublicKey   string `json:"publicKey"`
			ShortID     string `json:"shortId"`
			SpiderX     string `json:"spiderX"`
		}
		if err := json.Unmarshal(rawReal, &rs); err != nil {
			return tr, sec, fmt.Errorf("realitySettings: %w", err)
		}
		if rs.PublicKey == "" {
			return tr, sec, fmt.Errorf("realitySettings requires publicKey")
		}
		if rs.ServerName == "" {
			return tr, sec, fmt.Errorf("realitySettings requires serverName")
		}
		if sec.SNI, err = validateSNI(rs.ServerName); err != nil {
			return tr, sec, err
		}
		if sec.Fingerprint, err = validateFingerprint(rs.Fingerprint); err != nil {
			return tr, sec, err
		}
		if sec.PublicKey, err = normalizeRealityPBK(rs.PublicKey); err != nil {
			return tr, sec, fmt.Errorf("realitySettings.publicKey: %w", err)
		}
		if sec.ShortID, err = normalizeRealitySID(rs.ShortID); err != nil {
			return tr, sec, err
		}
		if rs.SpiderX != "" {
			if sec.SpiderX, err = validateCleanText(rs.SpiderX, 255); err != nil {
				return tr, sec, fmt.Errorf("realitySettings.spiderX: %w", err)
			}
		}
	default:
		return tr, sec, fmt.Errorf("unsupported xray security %q", secType)
	}

	return tr, sec, nil
}

func parseXrayVLESS(obj map[string]json.RawMessage, name string, opts Options) ([]Endpoint, error) {
	var settings struct {
		Vnext []struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
			Users   []struct {
				ID         string `json:"id"`
				Encryption string `json:"encryption"`
				Flow       string `json:"flow"`
			} `json:"users"`
		} `json:"vnext"`
	}
	if err := json.Unmarshal(obj["settings"], &settings); err != nil {
		return nil, fmt.Errorf("xray vless settings: %w", err)
	}
	if len(settings.Vnext) == 0 {
		return nil, fmt.Errorf("xray vless settings.vnext is empty")
	}
	tr, sec, err := parseXrayStreamSettings(obj["streamSettings"], false, opts)
	if err != nil {
		return nil, err
	}

	var out []Endpoint
	for _, vn := range settings.Vnext {
		server, err := validateServer(vn.Address, opts)
		if err != nil {
			return nil, err
		}
		port, err := validatePortInt(vn.Port)
		if err != nil {
			return nil, err
		}
		if len(vn.Users) == 0 {
			return nil, fmt.Errorf("xray vless vnext has no users")
		}
		for _, u := range vn.Users {
			uuid, err := validateUUID(u.ID)
			if err != nil {
				return nil, fmt.Errorf("xray vless uuid: %w", err)
			}
			enc := strings.ToLower(strings.TrimSpace(u.Encryption))
			if enc == "" {
				enc = "none"
			}
			if enc != "none" {
				return nil, fmt.Errorf("unsupported xray vless encryption %q", enc)
			}
			flow := strings.ToLower(strings.TrimSpace(u.Flow))
			if !allowedVLESSFlows[flow] {
				return nil, fmt.Errorf("unsupported xray vless flow %q", flow)
			}
			if flow != "" && (tr.Type != "tcp" || sec.Type == "none") {
				return nil, fmt.Errorf("vless flow %q requires tcp with tls or reality", flow)
			}
			trCopy := tr
			trCopy.Flow = flow
			trCopy.Encryption = enc
			ep := Endpoint{
				Name:        name,
				Protocol:    ProtoVLESS,
				Server:      server,
				Port:        port,
				Credentials: Credentials{UUID: uuid},
				Transport:   trCopy,
				Security:    sec,
			}
			ep.Ref = computeRef(&ep)
			out = append(out, ep)
		}
	}
	return out, nil
}

func parseXrayVMess(obj map[string]json.RawMessage, name string, opts Options) ([]Endpoint, error) {
	var settings struct {
		Vnext []struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
			Users   []struct {
				ID       string `json:"id"`
				AlterID  int    `json:"alterId"`
				Security string `json:"security"`
			} `json:"users"`
		} `json:"vnext"`
	}
	if err := json.Unmarshal(obj["settings"], &settings); err != nil {
		return nil, fmt.Errorf("xray vmess settings: %w", err)
	}
	if len(settings.Vnext) == 0 {
		return nil, fmt.Errorf("xray vmess settings.vnext is empty")
	}
	tr, sec, err := parseXrayStreamSettings(obj["streamSettings"], false, opts)
	if err != nil {
		return nil, err
	}

	var out []Endpoint
	for _, vn := range settings.Vnext {
		server, err := validateServer(vn.Address, opts)
		if err != nil {
			return nil, err
		}
		port, err := validatePortInt(vn.Port)
		if err != nil {
			return nil, err
		}
		if len(vn.Users) == 0 {
			return nil, fmt.Errorf("xray vmess vnext has no users")
		}
		for _, u := range vn.Users {
			uuid, err := validateUUID(u.ID)
			if err != nil {
				return nil, fmt.Errorf("xray vmess uuid: %w", err)
			}
			if u.AlterID != 0 {
				return nil, fmt.Errorf("legacy vmess alterId=%d is not allowed (must be 0)", u.AlterID)
			}
			method := strings.ToLower(strings.TrimSpace(u.Security))
			if method == "" {
				method = "auto"
			}
			if !allowedVMessCiphers[method] {
				return nil, fmt.Errorf("unsupported xray vmess cipher %q", method)
			}
			ep := Endpoint{
				Name:        name,
				Protocol:    ProtoVMess,
				Server:      server,
				Port:        port,
				Credentials: Credentials{UUID: uuid, Method: method},
				Transport:   tr,
				Security:    sec,
			}
			ep.Ref = computeRef(&ep)
			out = append(out, ep)
		}
	}
	return out, nil
}

func parseXrayTrojan(obj map[string]json.RawMessage, name string, opts Options) ([]Endpoint, error) {
	var settings struct {
		Servers []struct {
			Address  string `json:"address"`
			Port     int    `json:"port"`
			Password string `json:"password"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(obj["settings"], &settings); err != nil {
		return nil, fmt.Errorf("xray trojan settings: %w", err)
	}
	if len(settings.Servers) == 0 {
		return nil, fmt.Errorf("xray trojan settings.servers is empty")
	}
	tr, sec, err := parseXrayStreamSettings(obj["streamSettings"], true, opts)
	if err != nil {
		return nil, err
	}

	var out []Endpoint
	for _, s := range settings.Servers {
		server, err := validateServer(s.Address, opts)
		if err != nil {
			return nil, err
		}
		port, err := validatePortInt(s.Port)
		if err != nil {
			return nil, err
		}
		if s.Password == "" {
			return nil, fmt.Errorf("xray trojan requires non-empty password")
		}
		if _, err := validateCleanText(s.Password, 512); err != nil {
			return nil, fmt.Errorf("xray trojan password: %w", err)
		}
		ep := Endpoint{
			Name:        name,
			Protocol:    ProtoTrojan,
			Server:      server,
			Port:        port,
			Credentials: Credentials{Password: s.Password},
			Transport:   tr,
			Security:    sec,
		}
		ep.Ref = computeRef(&ep)
		out = append(out, ep)
	}
	return out, nil
}

func parseXrayShadowsocks(obj map[string]json.RawMessage, name string, opts Options) ([]Endpoint, error) {
	var settings struct {
		Servers []struct {
			Address  string `json:"address"`
			Port     int    `json:"port"`
			Method   string `json:"method"`
			Password string `json:"password"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(obj["settings"], &settings); err != nil {
		return nil, fmt.Errorf("xray shadowsocks settings: %w", err)
	}
	if len(settings.Servers) == 0 {
		return nil, fmt.Errorf("xray shadowsocks settings.servers is empty")
	}
	var out []Endpoint
	for _, s := range settings.Servers {
		server, err := validateServer(s.Address, opts)
		if err != nil {
			return nil, err
		}
		port, err := validatePortInt(s.Port)
		if err != nil {
			return nil, err
		}
		method := strings.ToLower(strings.TrimSpace(s.Method))
		if !allowedSSCiphers[method] {
			return nil, fmt.Errorf("unsupported or weak shadowsocks cipher %q", method)
		}
		if s.Password == "" {
			return nil, fmt.Errorf("shadowsocks requires non-empty password")
		}
		if _, err := validateCleanText(s.Password, 512); err != nil {
			return nil, fmt.Errorf("shadowsocks password: %w", err)
		}
		ep := Endpoint{
			Name:        name,
			Protocol:    ProtoShadowsocks,
			Server:      server,
			Port:        port,
			Credentials: Credentials{Method: method, Password: s.Password},
			Transport:   Transport{Type: "tcp"},
			Security:    Security{Type: "none"},
		}
		ep.Ref = computeRef(&ep)
		out = append(out, ep)
	}
	return out, nil
}

func parseXrayWireGuard(obj map[string]json.RawMessage, name string, opts Options) ([]Endpoint, error) {
	var settings struct {
		SecretKey string          `json:"secretKey"`
		Address   []string        `json:"address"`
		MTU       int             `json:"mtu"`
		Reserved  json.RawMessage `json:"reserved"`
		Peers     []struct {
			PublicKey    string `json:"publicKey"`
			PreSharedKey string `json:"preSharedKey"`
			Endpoint     string `json:"endpoint"`
			KeepAlive    int    `json:"keepAlive"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(obj["settings"], &settings); err != nil {
		return nil, fmt.Errorf("xray wireguard settings: %w", err)
	}
	privKey, err := normalizeWGKey(settings.SecretKey)
	if err != nil {
		return nil, fmt.Errorf("xray wireguard secretKey: %w", err)
	}
	addrs, err := parseCIDRSlice(settings.Address)
	if err != nil {
		return nil, err
	}
	var mtu uint16
	if settings.MTU != 0 {
		if settings.MTU < 0 {
			return nil, fmt.Errorf("wireguard mtu must be positive")
		}
		mtu, err = validateMTU(uint64(settings.MTU))
		if err != nil {
			return nil, err
		}
	}
	var reserved [3]uint8
	hasReserved := false
	if len(settings.Reserved) > 0 && string(bytes.TrimSpace(settings.Reserved)) != "null" {
		reserved, err = decodeJSONReserved(settings.Reserved)
		if err != nil {
			return nil, fmt.Errorf("xray wireguard reserved: %w", err)
		}
		hasReserved = true
	}
	if len(settings.Peers) == 0 {
		return nil, fmt.Errorf("xray wireguard settings.peers is empty")
	}

	var out []Endpoint
	for _, peer := range settings.Peers {
		pubKey, err := normalizeWGKey(peer.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("xray wireguard peer.publicKey: %w", err)
		}
		var psk string
		if peer.PreSharedKey != "" {
			psk, err = normalizeWGKey(peer.PreSharedKey)
			if err != nil {
				return nil, fmt.Errorf("xray wireguard peer.preSharedKey: %w", err)
			}
		}
		rawHost, port, err := splitHostPort(peer.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("xray wireguard peer.endpoint: %w", err)
		}
		server, err := validateServer(rawHost, opts)
		if err != nil {
			return nil, err
		}
		var keepalive uint16
		if peer.KeepAlive < 0 || peer.KeepAlive > 65535 {
			return nil, fmt.Errorf("xray wireguard keepAlive out of range")
		}
		keepalive = uint16(peer.KeepAlive) //nolint:gosec // G115: range checked above

		wg := &WireGuardParams{
			Addresses:           append([]netip.Prefix(nil), addrs...),
			MTU:                 mtu,
			Reserved:            reserved,
			HasReserved:         hasReserved,
			PersistentKeepalive: keepalive,
		}
		ep := Endpoint{
			Name:        name,
			Protocol:    ProtoWireGuard,
			Server:      server,
			Port:        port,
			Credentials: Credentials{PrivateKey: privKey, PublicKey: pubKey, PresharedKey: psk},
			Transport:   Transport{Type: "udp"},
			Security:    Security{Type: "none"},
			WireGuard:   wg,
		}
		ep.Ref = computeRef(&ep)
		out = append(out, ep)
	}
	return out, nil
}

func parseXraySOCKSOrHTTP(obj map[string]json.RawMessage, proto Protocol, name string, opts Options) ([]Endpoint, error) {
	var settings struct {
		Servers []struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
			Users   []struct {
				User string `json:"user"`
				Pass string `json:"pass"`
			} `json:"users"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(obj["settings"], &settings); err != nil {
		return nil, fmt.Errorf("xray %s settings: %w", proto, err)
	}
	if len(settings.Servers) == 0 {
		return nil, fmt.Errorf("xray %s settings.servers is empty", proto)
	}
	var out []Endpoint
	for _, s := range settings.Servers {
		server, err := validateServer(s.Address, opts)
		if err != nil {
			return nil, err
		}
		port, err := validatePortInt(s.Port)
		if err != nil {
			return nil, err
		}
		var user, pass string
		if len(s.Users) > 0 {
			user, pass = s.Users[0].User, s.Users[0].Pass
			if _, err := validateCleanText(user, 256); err != nil {
				return nil, fmt.Errorf("%s user: %w", proto, err)
			}
			if _, err := validateCleanText(pass, 256); err != nil {
				return nil, fmt.Errorf("%s pass: %w", proto, err)
			}
		}
		ep := Endpoint{
			Name:        name,
			Protocol:    proto,
			Server:      server,
			Port:        port,
			Credentials: Credentials{Username: user, Password: pass},
			Transport:   Transport{Type: "tcp"},
			Security:    Security{Type: "none"},
		}
		ep.Ref = computeRef(&ep)
		out = append(out, ep)
	}
	return out, nil
}

func parseCIDRSlice(addrs []string) ([]netip.Prefix, error) {
	if len(addrs) > 16 {
		return nil, fmt.Errorf("too many WireGuard addresses")
	}
	out := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		pfx, err := parseSingleCIDR(a)
		if err != nil {
			return nil, err
		}
		out = append(out, pfx)
	}
	return out, nil
}

func decodeJSONReserved(raw json.RawMessage) ([3]uint8, error) {
	var out [3]uint8
	var ints []int
	if err := json.Unmarshal(raw, &ints); err == nil {
		if len(ints) != 3 {
			return out, fmt.Errorf("reserved array must have 3 elements")
		}
		for i, v := range ints {
			if v < 0 || v > 255 {
				return out, fmt.Errorf("reserved byte %d out of range", v)
			}
			out[i] = uint8(v) //nolint:gosec // G115: range checked above
		}
		return out, nil
	}
	s, err := decodeFlexString(raw)
	if err != nil {
		return out, fmt.Errorf("reserved must be 3-byte array or base64 string")
	}
	return parseReserved(s)
}
