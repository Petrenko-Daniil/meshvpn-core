package parse

import (
	"bytes"
	"net/url"
	"strconv"
	"strings"
)

// uriParts is a share link split without net/url, which is too strict for
// real-world links (unescaped '+', '/', base64 userinfo).
type uriParts struct {
	user    string
	hasUser bool
	host    string // as written, brackets kept
	port    string
	frag    string
	query   *query
}

// query is an ordered, first-wins view of a query string that remembers
// which keys were interpreted, so the rest can be kept as extra.
type query struct {
	keys []string
	vals map[string]string
	used map[string]bool
}

func parseQuery(raw string, lowerKeys bool) (*query, error) {
	q := &query{vals: map[string]string{}, used: map[string]bool{}}
	if raw == "" {
		return q, nil
	}
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		k, err := url.PathUnescape(k)
		if err != nil {
			return nil, fail(CodeMalformedURI, "bad escape in query key")
		}
		v, err = url.PathUnescape(v)
		if err != nil {
			return nil, fail(CodeMalformedURI, "bad escape in query value")
		}
		if lowerKeys {
			k = strings.ToLower(k)
		}
		if _, dup := q.vals[k]; dup {
			continue
		}
		q.keys = append(q.keys, k)
		q.vals[k] = v
	}
	return q, nil
}

func (q *query) get(k string) string {
	q.used[k] = true
	return q.vals[k]
}

// first returns the value of the first present key among aliases.
func (q *query) first(keys ...string) string {
	for _, k := range keys {
		q.used[k] = true
	}
	for _, k := range keys {
		if v, ok := q.vals[k]; ok {
			return v
		}
	}
	return ""
}

func (q *query) extra() map[string]string {
	var m map[string]string
	for _, k := range q.keys {
		if q.used[k] {
			continue
		}
		if m == nil {
			m = map[string]string{}
		}
		m[k] = q.vals[k]
	}
	return m
}

func splitURI(rest string, lowerKeys bool) (uriParts, error) {
	var u uriParts
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		u.frag, rest = rest[i+1:], rest[:i]
	}
	head, rawQuery, _ := strings.Cut(rest, "?")
	if at := strings.LastIndexByte(head, '@'); at >= 0 {
		user, err := url.PathUnescape(head[:at])
		if err != nil {
			return u, fail(CodeMalformedURI, "bad escape in userinfo")
		}
		u.user, u.hasUser, head = user, true, head[at+1:]
	}
	if i := strings.IndexByte(head, '/'); i >= 0 {
		head = head[:i]
	}
	var err error
	if u.host, u.port, err = splitHostPort(head); err != nil {
		return u, err
	}
	if u.query, err = parseQuery(rawQuery, lowerKeys); err != nil {
		return u, err
	}
	return u, nil
}

func (p *parser) label(frag string) string {
	if s, err := url.PathUnescape(frag); err == nil {
		frag = s
	}
	return sanitizeLabel(frag, p.lim.MaxLabelRunes)
}

// endpointAddr validates host and port; defPort is used when port is empty
// (0 = port required).
func (p *parser) endpointAddr(host, port string, defPort uint16) (string, uint16, error) {
	h, err := checkHost(host, p.opts.ForbiddenPrefixes)
	if err != nil {
		return "", 0, err
	}
	if port == "" {
		if defPort == 0 {
			return "", 0, fail(CodeBadPort, "missing port")
		}
		return h, defPort, nil
	}
	n, err := parsePort(port)
	return h, n, err
}

func (p *parser) parseURI(line string) (Endpoint, string, error) {
	scheme := schemeOf(line)
	if scheme == "" {
		return Endpoint{}, "", fail(CodeNotURI, "no scheme")
	}
	rest := line[len(scheme)+3:]
	if scheme == "vmess" {
		return p.parseVMessURI(rest)
	}
	name := ""
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		name = p.label(rest[i+1:])
	}
	var (
		ep  Endpoint
		err error
	)
	switch scheme {
	case "vless", "trojan", "hysteria2", "hy2", "tuic":
		var u uriParts
		if u, err = splitURI(rest, false); err == nil {
			switch scheme {
			case "vless":
				ep, err = p.vlessURI(u)
			case "trojan":
				ep, err = p.trojanURI(u)
			case "tuic":
				ep, err = p.tuicURI(u)
			default:
				ep, err = p.hy2URI(u)
			}
		}
	case "ss":
		ep, err = p.ssURI(rest)
	case "wireguard", "wg", "awg":
		var u uriParts
		if u, err = splitURI(rest, true); err == nil {
			ep, err = p.wgURI(u, scheme == "awg")
		}
	default:
		err = fail(CodeUnsupportedProtocol, "scheme %q", scheme)
	}
	if err != nil {
		return Endpoint{}, name, err
	}
	ep.Name = name
	return ep, name, nil
}

var (
	vlessTransports  = map[string]bool{"tcp": true, "ws": true, "grpc": true, "httpupgrade": true, "xhttp": true}
	trojanTransports = map[string]bool{"tcp": true, "ws": true, "grpc": true}
	vmessTransports  = vlessTransports
)

// normTransport builds a Transport from raw values and checks it.
func normTransport(typ, host, path, service, mode, header string, allowed map[string]bool) (*Transport, error) {
	typ = strings.ToLower(strings.TrimSpace(typ))
	switch typ {
	case "", "raw":
		typ = "tcp"
	case "splithttp":
		typ = "xhttp"
	}
	if !allowed[typ] {
		return nil, fail(CodeUnsupportedTransport, "transport %q", typ)
	}
	header = strings.ToLower(header)
	if header == "none" {
		header = ""
	}
	if header != "" && header != "http" {
		return nil, fail(CodeBadParam, "header type %q", header)
	}
	mode = strings.TrimSpace(mode)
	switch {
	case typ == "grpc" && mode == "gun", typ == "xhttp" && mode == "auto":
		mode = ""
	case typ == "grpc" && mode != "" && mode != "multi":
		return nil, fail(CodeBadParam, "grpc mode %q", mode)
	case typ == "xhttp" && mode != "" && mode != "packet-up" && mode != "stream-up" && mode != "stream-one":
		return nil, fail(CodeBadParam, "xhttp mode %q", mode)
	}
	for _, s := range []string{host, path, service} {
		if err := cleanText(s); err != nil {
			return nil, err
		}
	}
	return &Transport{Type: typ, Host: host, Path: path, ServiceName: service, Mode: mode, HeaderType: header}, nil
}

func uriTransport(q *query, allowed map[string]bool) (*Transport, error) {
	return normTransport(q.get("type"), q.get("host"), q.get("path"), q.get("serviceName"),
		q.get("mode"), q.get("headerType"), allowed)
}

// tlsCommon fills SNI, ALPN, fingerprint and the insecure flag.
func (p *parser) tlsCommon(t *TLS, sniV, alpnV, fpV string, insecure bool) error {
	var err error
	if t.SNI, err = sni(sniV); err != nil {
		return err
	}
	if t.ALPN, err = splitALPN(alpnV); err != nil {
		return err
	}
	if t.Fingerprint, err = fingerprint(fpV); err != nil {
		return err
	}
	if insecure {
		if !p.opts.AllowInsecureTLS {
			return fail(CodeInsecureTLS, "certificate verification disabled")
		}
		t.Insecure = true
	}
	return nil
}

func insecureFlag(v string) (bool, error) {
	b, ok := parseBool(v)
	if !ok {
		return false, fail(CodeBadParam, "bad boolean %q", v)
	}
	return b, nil
}

// uriSecurity parses security=tls|reality|none. It returns nil for none.
func (p *parser) uriSecurity(q *query, def string, allowReality bool) (*TLS, error) {
	sec := strings.ToLower(q.get("security"))
	if sec == "" {
		sec = def
	}
	switch sec {
	case "", "none":
		return nil, nil
	case "tls", "reality":
	default:
		return nil, fail(CodeUnsupportedSecurity, "security %q", sec)
	}
	if sec == "reality" && !allowReality {
		return nil, fail(CodeUnsupportedSecurity, "reality")
	}
	insecure, err := insecureFlag(q.first("allowInsecure", "insecure", "allow_insecure"))
	if err != nil {
		return nil, err
	}
	t := &TLS{Security: sec}
	if err := p.tlsCommon(t, q.get("sni"), q.get("alpn"), q.get("fp"), insecure); err != nil {
		return nil, err
	}
	if sec == "reality" {
		if err := realityParams(t, q.get("pbk"), q.get("sid"), q.get("spx")); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func realityParams(t *TLS, pbk, sid, spx string) error {
	var err error
	if t.PublicKey, err = realityKey(pbk); err != nil {
		return err
	}
	if t.ShortID, err = shortID(sid); err != nil {
		return err
	}
	if err := cleanText(spx); err != nil {
		return err
	}
	t.SpiderX = spx
	return nil
}

func checkFlow(f string) error {
	switch f {
	case "", "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		return nil
	}
	return fail(CodeBadParam, "flow %q", f)
}

func (p *parser) vlessURI(u uriParts) (Endpoint, error) {
	ep := Endpoint{Protocol: ProtoVLESS}
	var err error
	if ep.Server, ep.Port, err = p.endpointAddr(u.host, u.port, 0); err != nil {
		return ep, err
	}
	if ep.UUID, err = canonicalUUID(u.user); err != nil {
		return ep, err
	}
	q := u.query
	if enc := q.get("encryption"); enc != "" && enc != "none" {
		return ep, fail(CodeBadParam, "vless encryption %q", enc)
	}
	if ep.TLS, err = p.uriSecurity(q, "", true); err != nil {
		return ep, err
	}
	if ep.TLS == nil {
		return ep, fail(CodeNoTLS, "vless without tls or reality")
	}
	if ep.Transport, err = uriTransport(q, vlessTransports); err != nil {
		return ep, err
	}
	ep.Flow = q.get("flow")
	if err := checkFlow(ep.Flow); err != nil {
		return ep, err
	}
	ep.Extra = q.extra()
	return ep, nil
}

func (p *parser) trojanURI(u uriParts) (Endpoint, error) {
	ep := Endpoint{Protocol: ProtoTrojan}
	var err error
	if ep.Server, ep.Port, err = p.endpointAddr(u.host, u.port, 0); err != nil {
		return ep, err
	}
	if u.user == "" || cleanText(u.user) != nil {
		return ep, fail(CodeBadCredentials, "empty or invalid password")
	}
	ep.Password = u.user
	q := u.query
	if ep.TLS, err = p.uriSecurity(q, "tls", false); err != nil {
		return ep, err
	}
	if ep.TLS == nil {
		return ep, fail(CodeNoTLS, "trojan without tls")
	}
	if ep.Transport, err = uriTransport(q, trojanTransports); err != nil {
		return ep, err
	}
	ep.Extra = q.extra()
	return ep, nil
}

// portSpec validates "443,20000-30000" and returns its first port.
func portSpec(s string) (uint16, error) {
	var first uint16
	for i, tok := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(tok, "-")
		a, err := parsePort(lo)
		if err != nil {
			return 0, err
		}
		if isRange {
			b, err := parsePort(hi)
			if err != nil || b < a {
				return 0, fail(CodeBadPort, "bad port range %q", tok)
			}
		}
		if i == 0 {
			first = a
		}
	}
	return first, nil
}

func (p *parser) hy2URI(u uriParts) (Endpoint, error) {
	ep := Endpoint{Protocol: ProtoHysteria2}
	h := &Hysteria2{}
	port := u.port
	if strings.ContainsAny(port, ",-") {
		h.Ports, port = port, ""
	}
	var err error
	if ep.Server, ep.Port, err = p.endpointAddr(u.host, port, 443); err != nil {
		return ep, err
	}
	if h.Ports != "" {
		if ep.Port, err = portSpec(h.Ports); err != nil {
			return ep, err
		}
	}
	q := u.query
	if mp := q.get("mport"); mp != "" && h.Ports == "" {
		if _, err := portSpec(mp); err != nil {
			return ep, err
		}
		h.Ports = mp
	}
	if u.user == "" || cleanText(u.user) != nil {
		return ep, fail(CodeBadCredentials, "empty or invalid auth")
	}
	ep.Password = u.user
	if err := hy2Obfs(h, q.get("obfs"), q.get("obfs-password")); err != nil {
		return ep, err
	}
	insecure, err := insecureFlag(q.get("insecure"))
	if err != nil {
		return ep, err
	}
	t := &TLS{Security: "tls"}
	if err := p.tlsCommon(t, q.get("sni"), q.get("alpn"), "", insecure); err != nil {
		return ep, err
	}
	if pin := q.get("pinSHA256"); pin != "" {
		v, err := pinSHA256(pin)
		if err != nil {
			return ep, err
		}
		t.PinSHA256 = []string{v}
	}
	ep.TLS = t
	if *h != (Hysteria2{}) {
		ep.Hysteria2 = h
	}
	ep.Extra = q.extra()
	return ep, nil
}

func hy2Obfs(h *Hysteria2, typ, pw string) error {
	switch typ {
	case "":
		return nil
	case "salamander":
		if pw == "" || cleanText(pw) != nil {
			return fail(CodeBadParam, "salamander without password")
		}
		h.Obfs, h.ObfsPassword = typ, pw
		return nil
	}
	return fail(CodeBadParam, "obfs %q", typ)
}

func tuicParams(cc, relay string) (*TUIC, error) {
	switch cc {
	case "", "bbr", "cubic", "new_reno":
	default:
		return nil, fail(CodeBadParam, "congestion control %q", cc)
	}
	switch relay {
	case "", "native", "quic":
	default:
		return nil, fail(CodeBadParam, "udp relay mode %q", relay)
	}
	if cc == "" && relay == "" {
		return nil, nil
	}
	return &TUIC{CongestionControl: cc, UDPRelayMode: relay}, nil
}

func (p *parser) tuicURI(u uriParts) (Endpoint, error) {
	ep := Endpoint{Protocol: ProtoTUIC}
	var err error
	if ep.Server, ep.Port, err = p.endpointAddr(u.host, u.port, 0); err != nil {
		return ep, err
	}
	id, pw, _ := strings.Cut(u.user, ":")
	if ep.UUID, err = canonicalUUID(id); err != nil {
		return ep, err
	}
	if pw == "" || cleanText(pw) != nil {
		return ep, fail(CodeBadCredentials, "empty or invalid password")
	}
	ep.Password = pw
	q := u.query
	if ep.TUIC, err = tuicParams(q.get("congestion_control"), q.get("udp_relay_mode")); err != nil {
		return ep, err
	}
	insecure, err := insecureFlag(q.first("allow_insecure", "insecure", "allowInsecure"))
	if err != nil {
		return ep, err
	}
	t := &TLS{Security: "tls"}
	if err := p.tlsCommon(t, q.get("sni"), q.get("alpn"), "", insecure); err != nil {
		return ep, err
	}
	ep.TLS = t
	ep.Extra = q.extra()
	return ep, nil
}

var ssCiphers = map[string]int{ // value: 2022 key length, 0 for classic AEAD
	"aes-128-gcm":                   0,
	"aes-192-gcm":                   0,
	"aes-256-gcm":                   0,
	"chacha20-ietf-poly1305":        0,
	"xchacha20-ietf-poly1305":       0,
	"2022-blake3-aes-128-gcm":       16,
	"2022-blake3-aes-256-gcm":       32,
	"2022-blake3-chacha20-poly1305": 32,
}

// ssCredentials normalizes a Shadowsocks method and password.
func ssCredentials(method, password string) (string, string, error) {
	method = strings.ToLower(strings.TrimSpace(method))
	if method == "chacha20-poly1305" {
		method = "chacha20-ietf-poly1305"
	}
	keyLen, ok := ssCiphers[method]
	if !ok {
		return "", "", fail(CodeWeakCipher, "cipher %q", method)
	}
	if password == "" || cleanText(password) != nil {
		return "", "", fail(CodeBadCredentials, "empty or invalid password")
	}
	if keyLen > 0 {
		for _, k := range strings.Split(password, ":") {
			b, ok := decodeB64Any(k)
			if !ok || len(b) != keyLen {
				return "", "", fail(CodeBadCredentials, "2022 key must be %d bytes", keyLen)
			}
		}
	}
	return method, password, nil
}

func (p *parser) ssURI(rest string) (Endpoint, error) {
	ep := Endpoint{Protocol: ProtoShadowsocks}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	head, _, _ := strings.Cut(rest, "?")
	var userinfo, hostport string
	if at := strings.LastIndexByte(head, '@'); at >= 0 {
		u, err := splitURI(rest, false)
		if err != nil {
			return ep, err
		}
		if plugin := u.query.get("plugin"); plugin != "" {
			return ep, fail(CodeSIP003Plugin, "plugin %q", plugin)
		}
		ep.Extra = u.query.extra()
		userinfo = u.user
		if !strings.Contains(userinfo, ":") {
			dec, ok := decodeB64Any(userinfo)
			if !ok {
				return ep, fail(CodeMalformedURI, "bad base64 userinfo")
			}
			userinfo = string(dec)
		}
		var err2 error
		if ep.Server, ep.Port, err2 = p.endpointAddr(u.host, u.port, 0); err2 != nil {
			return ep, err2
		}
	} else {
		dec, ok := decodeB64Any(strings.TrimSuffix(head, "/"))
		if !ok {
			return ep, fail(CodeMalformedURI, "bad legacy base64")
		}
		s := string(dec)
		at := strings.LastIndexByte(s, '@')
		if at < 0 {
			return ep, fail(CodeMalformedURI, "legacy link without host")
		}
		userinfo, hostport = s[:at], s[at+1:]
		h, port, err := splitHostPort(hostport)
		if err != nil {
			return ep, err
		}
		if ep.Server, ep.Port, err = p.endpointAddr(h, port, 0); err != nil {
			return ep, err
		}
	}
	method, pw, ok := strings.Cut(userinfo, ":")
	if !ok {
		return ep, fail(CodeMalformedURI, "userinfo without method")
	}
	var err error
	ep.Method, ep.Password, err = ssCredentials(method, pw)
	return ep, err
}

var vmessCiphers = map[string]bool{
	"auto": true, "aes-128-gcm": true, "chacha20-poly1305": true, "none": true, "zero": true,
}

func vmessMethod(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		s = "auto"
	}
	if !vmessCiphers[s] {
		return "", fail(CodeWeakCipher, "vmess security %q", s)
	}
	return s, nil
}

func (p *parser) parseVMessURI(rest string) (Endpoint, string, error) {
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	raw, ok := decodeB64Any(strings.TrimSpace(rest))
	if !ok {
		return Endpoint{}, "", fail(CodeMalformedURI, "vmess payload is not base64")
	}
	raw = bytes.TrimSpace(raw)
	switch checkDepth(raw, p.lim.MaxDepth) {
	case "":
	case ErrNestingDepth:
		return Endpoint{}, "", fail(CodeNestingDepth, "vmess json")
	default:
		return Endpoint{}, "", fail(CodeMalformedURI, "vmess payload is not JSON")
	}
	o, err := newObj(raw, "")
	if err != nil {
		return Endpoint{}, "", fail(CodeMalformedURI, "vmess payload is not an object")
	}
	name := sanitizeLabel(o.str("ps"), p.lim.MaxLabelRunes)
	ep, err := p.vmessFromObj(o)
	if err != nil {
		return Endpoint{}, name, err
	}
	ep.Name = name
	return ep, name, nil
}

func (p *parser) vmessFromObj(o *obj) (Endpoint, error) {
	ep := Endpoint{Protocol: ProtoVMess}
	o.str("v")
	port, err := o.flexInt("port")
	if err != nil {
		return ep, fail(CodeBadPort, "bad port")
	}
	host := o.str("add")
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if ep.Server, ep.Port, err = p.endpointAddr(host, strconv.FormatInt(port, 10), 0); err != nil {
		return ep, err
	}
	if ep.UUID, err = canonicalUUID(o.str("id")); err != nil {
		return ep, err
	}
	aid, err := o.flexInt("aid")
	if err != nil {
		return ep, fail(CodeBadParam, "bad aid")
	}
	if aid != 0 {
		return ep, fail(CodeVMessAlterID, "alterId %d", aid)
	}
	if ep.Method, err = vmessMethod(o.str("scy")); err != nil {
		return ep, err
	}
	net, typ := o.str("net"), o.str("type")
	mode, header := "", typ
	if strings.EqualFold(net, "grpc") {
		mode, header = typ, ""
	}
	if ep.Transport, err = normTransport(net, o.str("host"), o.str("path"), "", mode, header, vmessTransports); err != nil {
		return ep, err
	}
	if ep.Transport.Type == "grpc" {
		ep.Transport.ServiceName, ep.Transport.Path = ep.Transport.Path, ""
	}
	sec, sniV, alpnV, fpV := strings.ToLower(o.str("tls")), o.str("sni"), o.str("alpn"), o.str("fp")
	switch sec {
	case "", "none":
	case "tls":
		ep.TLS = &TLS{Security: "tls"}
		if err := p.tlsCommon(ep.TLS, sniV, alpnV, fpV, false); err != nil {
			return ep, err
		}
	default:
		return ep, fail(CodeUnsupportedSecurity, "vmess security %q", sec)
	}
	ep.Extra = o.extra()
	return ep, nil
}

// wgURI parses wireguard://, wg:// and awg:// links.
func (p *parser) wgURI(u uriParts, awg bool) (Endpoint, error) {
	ep := Endpoint{Protocol: ProtoWireGuard}
	var err error
	if ep.Server, ep.Port, err = p.endpointAddr(u.host, u.port, 0); err != nil {
		return ep, err
	}
	wg := &WireGuard{}
	if wg.PrivateKey, err = wgKey(u.user); err != nil {
		return ep, err
	}
	q := u.query
	pub := q.first("publickey", "public_key", "peer_public_key")
	if wg.PublicKey, err = wgKey(pub); err != nil {
		return ep, err
	}
	if psk := q.first("presharedkey", "preshared_key"); psk != "" {
		if wg.PresharedKey, err = wgKey(psk); err != nil {
			return ep, err
		}
	}
	addr := q.first("address", "ip")
	if addr == "" {
		return ep, fail(CodeBadParam, "missing address")
	}
	if err := wgAddresses(wg, addr); err != nil {
		return ep, err
	}
	for _, k := range q.keys {
		switch k {
		case "publickey", "public_key", "peer_public_key", "presharedkey", "preshared_key", "address", "ip":
			continue
		}
		handled, err := applyWGParam(wg, k, q.vals[k])
		if err != nil {
			return ep, err
		}
		if handled {
			q.used[k] = true
		}
	}
	if awg || wg.hasAWG() {
		ep.Protocol = ProtoAWG
	}
	ep.WireGuard = wg
	ep.Extra = q.extra()
	return ep, nil
}

func wgAddresses(wg *WireGuard, list string) error {
	for _, a := range strings.Split(list, ",") {
		if strings.TrimSpace(a) == "" {
			continue
		}
		c, err := parseCIDR(a)
		if err != nil {
			return err
		}
		wg.Addresses = append(wg.Addresses, c)
	}
	if len(wg.Addresses) == 0 {
		return fail(CodeBadParam, "missing address")
	}
	return nil
}

// applyWGParam applies one lowercase key shared by links and .conf files.
func applyWGParam(wg *WireGuard, k, v string) (bool, error) {
	v = strings.TrimSpace(v)
	u16 := func(dst *uint16, lowest uint64) (bool, error) {
		n, ok := parseUint(v, 65535)
		if !ok || n < lowest {
			return true, fail(CodeBadParam, "%s=%q", k, v)
		}
		*dst = uint16(n) //nolint:gosec // bounded by parseUint
		return true, nil
	}
	hdr := func(dst *string) (bool, error) {
		lo, hi, isRange := strings.Cut(v, "-")
		a, ok := parseUint(lo, 1<<32-1)
		if ok && isRange {
			var b uint64
			b, ok = parseUint(hi, 1<<32-1)
			ok = ok && b >= a
		}
		if !ok {
			return true, fail(CodeBadParam, "%s=%q", k, v)
		}
		*dst = v
		return true, nil
	}
	text := func(dst *string) (bool, error) {
		if v == "" || len(v) > 4096 || !printableText(v) {
			return true, fail(CodeBadParam, "%s", k)
		}
		*dst = v
		return true, nil
	}
	switch k {
	case "mtu":
		return u16(&wg.MTU, 576)
	case "keepalive", "persistentkeepalive":
		return u16(&wg.Keepalive, 0)
	case "reserved":
		parts := strings.Split(v, ",")
		if len(parts) != 3 {
			return true, fail(CodeBadParam, "reserved needs 3 bytes")
		}
		wg.Reserved = make([]int, 3)
		for i, s := range parts {
			n, ok := parseUint(s, 255)
			if !ok {
				return true, fail(CodeBadParam, "reserved byte %q", s)
			}
			wg.Reserved[i] = int(n) //nolint:gosec // bounded by parseUint
		}
		return true, nil
	case "jc":
		return u16(&wg.Jc, 0)
	case "jmin":
		return u16(&wg.Jmin, 0)
	case "jmax":
		return u16(&wg.Jmax, 0)
	case "s1":
		return u16(&wg.S1, 0)
	case "s2":
		return u16(&wg.S2, 0)
	case "h1":
		return hdr(&wg.H1)
	case "h2":
		return hdr(&wg.H2)
	case "h3":
		return hdr(&wg.H3)
	case "h4":
		return hdr(&wg.H4)
	case "i1":
		return text(&wg.I1)
	case "i2":
		return text(&wg.I2)
	case "i3":
		return text(&wg.I3)
	case "i4":
		return text(&wg.I4)
	case "i5":
		return text(&wg.I5)
	}
	return false, nil
}
