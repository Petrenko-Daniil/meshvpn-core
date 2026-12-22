package parse

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
)

// checkDepth verifies that data is exactly one JSON value with at most
// max nested containers. It returns "" or a document error code.
func checkDepth(data []byte, maxDepth int) string {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	depth := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ErrInvalidJSON
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > maxDepth {
					return ErrNestingDepth
				}
			default:
				depth--
			}
		}
		if depth == 0 && dec.More() {
			return ErrInvalidJSON
		}
	}
	if depth != 0 {
		return ErrInvalidJSON
	}
	return ""
}

// obj is a JSON object that tracks which keys were interpreted, so that the
// rest can be kept as extra.
type obj struct {
	m        map[string]json.RawMessage
	keys     []string
	used     map[string]bool
	prefix   string
	children []*obj
}

func newObj(raw []byte, prefix string) (*obj, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, fail(CodeMalformedURI, "not a JSON object")
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return &obj{m: m, keys: keys, used: map[string]bool{}, prefix: prefix}, nil
}

func (o *obj) has(k string) bool {
	v, ok := o.m[k]
	return ok && string(v) != "null"
}

func (o *obj) raw(k string) (json.RawMessage, bool) {
	o.used[k] = true
	v, ok := o.m[k]
	if !ok || string(v) == "null" {
		return nil, false
	}
	return v, true
}

// str returns a string value, or "" when absent or not a string.
func (o *obj) str(k string) string {
	v, ok := o.raw(k)
	if !ok {
		return ""
	}
	var s string
	if json.Unmarshal(v, &s) != nil {
		return ""
	}
	return s
}

// flexInt accepts a JSON integer or a decimal string; absent is 0.
func (o *obj) flexInt(k string) (int64, error) {
	v, ok := o.raw(k)
	if !ok {
		return 0, nil
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, nil
		}
	} else {
		s = string(v)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fail(CodeBadParam, "%s is not an integer", k)
	}
	return n, nil
}

func (o *obj) boolean(k string) (bool, error) {
	v, ok := o.raw(k)
	if !ok {
		return false, nil
	}
	var b bool
	if json.Unmarshal(v, &b) == nil {
		return b, nil
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		if b, ok := parseBool(s); ok {
			return b, nil
		}
	}
	return false, fail(CodeBadParam, "%s is not a boolean", k)
}

func (o *obj) sub(k string) (*obj, error) {
	v, ok := o.raw(k)
	if !ok {
		return nil, nil
	}
	c, err := newObj(v, o.prefix+k+".")
	if err != nil {
		return nil, fail(CodeBadParam, "%s is not an object", k)
	}
	o.children = append(o.children, c)
	return c, nil
}

func (o *obj) arr(k string) ([]json.RawMessage, error) {
	v, ok := o.raw(k)
	if !ok {
		return nil, nil
	}
	var a []json.RawMessage
	if json.Unmarshal(v, &a) != nil {
		return nil, fail(CodeBadParam, "%s is not an array", k)
	}
	return a, nil
}

// strList accepts a string or an array of strings.
func (o *obj) strList(k string) ([]string, error) {
	v, ok := o.raw(k)
	if !ok {
		return nil, nil
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		return []string{s}, nil
	}
	var a []string
	if json.Unmarshal(v, &a) != nil {
		return nil, fail(CodeBadParam, "%s is not a string list", k)
	}
	return a, nil
}

func (o *obj) intList(k string) ([]int64, error) {
	v, ok := o.raw(k)
	if !ok {
		return nil, nil
	}
	var a []int64
	if json.Unmarshal(v, &a) != nil {
		return nil, fail(CodeBadParam, "%s is not an integer list", k)
	}
	return a, nil
}

func (o *obj) collect(m map[string]string) {
	for _, k := range o.keys {
		if o.used[k] {
			continue
		}
		v := o.m[k]
		if string(v) == "null" {
			continue
		}
		var s string
		if json.Unmarshal(v, &s) != nil {
			var buf bytes.Buffer
			if json.Compact(&buf, v) == nil {
				s = buf.String()
			} else {
				s = string(v)
			}
		}
		m[o.prefix+k] = s
	}
	for _, c := range o.children {
		c.collect(m)
	}
}

// extra returns the uninterpreted keys of o and its sub-objects.
func (o *obj) extra() map[string]string {
	m := map[string]string{}
	o.collect(m)
	if len(m) == 0 {
		return nil
	}
	return m
}

func mergeExtra(ms ...map[string]string) map[string]string {
	var out map[string]string
	for _, m := range ms {
		for k, v := range m {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

// scanForbidden walks a JSON value for chaining and filesystem keys.
func scanForbidden(raw json.RawMessage) error {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	chain, path := false, false
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, c := range t {
				lk := strings.ToLower(k)
				switch {
				case lk == "detour" || lk == "proxysettings" || lk == "dialerproxy" || lk == "dialer-proxy":
					if c != nil && c != "" {
						chain = true
					}
				case strings.HasSuffix(lk, "_path") || lk == "certificatefile" || lk == "keyfile" || lk == "certificate_file" || lk == "key_file":
					if c != nil && c != "" {
						path = true
					}
				}
				walk(c)
			}
		case []any:
			for _, c := range t {
				walk(c)
			}
		}
	}
	walk(v)
	switch {
	case chain:
		return fail(CodeChaining, "outbound chaining")
	case path:
		return fail(CodeFilePath, "filesystem path option")
	}
	return nil
}

var remoteIncludeKeys = []string{"providers", "outbound_providers", "proxy-providers", "rule-providers"}

var (
	singboxIgnored = map[string]bool{"selector": true, "urltest": true, "direct": true, "block": true, "dns": true}
	xrayIgnored    = map[string]bool{"freedom": true, "blackhole": true, "dns": true, "loopback": true}
)

func (p *parser) parseJSON(data []byte) error {
	if code := checkDepth(data, p.lim.MaxDepth); code != "" {
		return docErr(code, "")
	}
	var top any
	if err := json.Unmarshal(data, &top); err != nil {
		return docErr(ErrInvalidJSON, "")
	}
	var outbounds []json.RawMessage
	addConfig := func(m map[string]any, raw json.RawMessage) error {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if slices.Contains(remoteIncludeKeys, strings.ToLower(k)) {
				return docErr(ErrRemoteInclude, "key %q", k)
			}
		}
		if _, ok := m["outbounds"]; ok {
			var c struct {
				Outbounds []json.RawMessage `json:"outbounds"`
			}
			if json.Unmarshal(raw, &c) != nil {
				return docErr(ErrUnknownFormat, "outbounds is not an array")
			}
			outbounds = append(outbounds, c.Outbounds...)
			return nil
		}
		if _, ok := m["type"]; ok {
			outbounds = append(outbounds, raw)
		} else if _, ok := m["protocol"]; ok {
			outbounds = append(outbounds, raw)
		}
		return nil
	}
	switch t := top.(type) {
	case map[string]any:
		if err := addConfig(t, data); err != nil {
			return err
		}
	case []any:
		var elems []json.RawMessage
		_ = json.Unmarshal(data, &elems)
		for i, e := range t {
			if m, ok := e.(map[string]any); ok {
				if err := addConfig(m, elems[i]); err != nil {
					return err
				}
			}
		}
	}
	if len(outbounds) == 0 {
		return docErr(ErrUnknownFormat, "no outbounds")
	}
	for i, raw := range outbounds {
		if err := p.countEntry(); err != nil {
			return err
		}
		p.parseOutbound(i, raw)
	}
	if p.res.Format == "" {
		p.res.Format = FormatSingBoxJSON
	}
	return nil
}

func (p *parser) parseOutbound(index int, raw json.RawMessage) {
	o, err := newObj(raw, "")
	if err != nil {
		p.addErr("outbound", index, "", fail(CodeMalformedURI, "outbound is not an object"))
		return
	}
	name := sanitizeLabel(o.str("tag"), p.lim.MaxLabelRunes)
	var (
		eps     []Endpoint
		singbox = o.has("type")
	)
	if !singbox && !o.has("protocol") {
		p.addErr("outbound", index, name, fail(CodeUnsupportedProtocol, "outbound without type"))
		return
	}
	if p.res.Format == "" {
		p.res.Format = FormatXrayJSON
		if singbox {
			p.res.Format = FormatSingBoxJSON
		}
	}
	if singbox {
		typ := o.str("type")
		if singboxIgnored[typ] {
			return
		}
		if err = scanForbidden(raw); err == nil {
			eps, err = p.singboxOutbound(o, typ)
		}
	} else {
		proto := o.str("protocol")
		if xrayIgnored[proto] {
			return
		}
		if err = scanForbidden(raw); err == nil {
			eps, err = p.xrayOutbound(o, proto)
		}
	}
	if err != nil {
		p.addErr("outbound", index, name, err)
		return
	}
	for i := range eps {
		eps[i].Name = name
	}
	p.res.Endpoints = append(p.res.Endpoints, eps...)
}

func (p *parser) jsonAddr(host string, port int64) (string, uint16, error) {
	h, err := checkHost(host, p.opts.ForbiddenPrefixes)
	if err != nil {
		return "", 0, err
	}
	n, err := portFromInt(port)
	return h, n, err
}

// ---------------------------------------------------------------------------
// sing-box

func (p *parser) singboxOutbound(o *obj, typ string) ([]Endpoint, error) {
	if typ == "wireguard" {
		return p.singboxWireGuard(o)
	}
	ep := Endpoint{}
	port, err := o.flexInt("server_port")
	if err != nil {
		return nil, fail(CodeBadPort, "server_port")
	}
	switch typ {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic":
	default:
		return nil, fail(CodeUnsupportedProtocol, "type %q", typ)
	}
	if ep.Server, ep.Port, err = p.jsonAddr(o.str("server"), port); err != nil {
		return nil, err
	}
	switch typ {
	case "vless":
		ep.Protocol = ProtoVLESS
		if ep.UUID, err = canonicalUUID(o.str("uuid")); err != nil {
			return nil, err
		}
		ep.Flow = o.str("flow")
		if err = checkFlow(ep.Flow); err != nil {
			return nil, err
		}
		if ep.TLS, err = p.singboxTLS(o, true); err != nil {
			return nil, err
		}
		if ep.TLS == nil {
			return nil, fail(CodeNoTLS, "vless without tls")
		}
		ep.Transport, err = singboxTransport(o, vlessTransports)
	case "vmess":
		ep.Protocol = ProtoVMess
		if ep.UUID, err = canonicalUUID(o.str("uuid")); err != nil {
			return nil, err
		}
		aid, err := o.flexInt("alter_id")
		if err != nil {
			return nil, err
		}
		if aid != 0 {
			return nil, fail(CodeVMessAlterID, "alter_id %d", aid)
		}
		if ep.Method, err = vmessMethod(o.str("security")); err != nil {
			return nil, err
		}
		if ep.TLS, err = p.singboxTLS(o, false); err != nil {
			return nil, err
		}
		ep.Transport, err = singboxTransport(o, vmessTransports)
		if err != nil {
			return nil, err
		}
	case "trojan":
		ep.Protocol = ProtoTrojan
		if ep.Password = o.str("password"); ep.Password == "" || cleanText(ep.Password) != nil {
			return nil, fail(CodeBadCredentials, "password")
		}
		if ep.TLS, err = p.singboxTLS(o, false); err != nil {
			return nil, err
		}
		if ep.TLS == nil {
			return nil, fail(CodeNoTLS, "trojan without tls")
		}
		ep.Transport, err = singboxTransport(o, trojanTransports)
	case "shadowsocks":
		ep.Protocol = ProtoShadowsocks
		if pl := o.str("plugin"); pl != "" {
			return nil, fail(CodeSIP003Plugin, "plugin %q", pl)
		}
		ep.Method, ep.Password, err = ssCredentials(o.str("method"), o.str("password"))
	case "hysteria2":
		ep.Protocol = ProtoHysteria2
		err = p.singboxHy2(o, &ep)
	case "tuic":
		ep.Protocol = ProtoTUIC
		if ep.UUID, err = canonicalUUID(o.str("uuid")); err != nil {
			return nil, err
		}
		if ep.Password = o.str("password"); ep.Password == "" || cleanText(ep.Password) != nil {
			return nil, fail(CodeBadCredentials, "password")
		}
		if ep.TUIC, err = tuicParams(o.str("congestion_control"), o.str("udp_relay_mode")); err != nil {
			return nil, err
		}
		ep.TLS, err = p.singboxTLSAlways(o)
	}
	if err != nil {
		return nil, err
	}
	ep.Extra = o.extra()
	return []Endpoint{ep}, nil
}

func (p *parser) singboxHy2(o *obj, ep *Endpoint) error {
	h := &Hysteria2{}
	ports, err := o.strList("server_ports")
	if err != nil {
		return err
	}
	var specs []string
	for _, s := range ports {
		spec := strings.ReplaceAll(s, ":", "-")
		if _, err := portSpec(spec); err != nil {
			return err
		}
		specs = append(specs, spec)
	}
	h.Ports = strings.Join(specs, ",")
	if ep.Password = o.str("password"); ep.Password == "" || cleanText(ep.Password) != nil {
		return fail(CodeBadCredentials, "password")
	}
	ob, err := o.sub("obfs")
	if err != nil {
		return err
	}
	if ob != nil {
		if err := hy2Obfs(h, ob.str("type"), ob.str("password")); err != nil {
			return err
		}
	}
	if *h != (Hysteria2{}) {
		ep.Hysteria2 = h
	}
	ep.TLS, err = p.singboxTLSAlways(o)
	return err
}

// singboxTLSAlways is for QUIC protocols that always use TLS.
func (p *parser) singboxTLSAlways(o *obj) (*TLS, error) {
	t, err := p.singboxTLS(o, false)
	if err != nil {
		return nil, err
	}
	if t == nil {
		t = &TLS{Security: "tls"}
	}
	if t.Security != "tls" {
		return nil, fail(CodeUnsupportedSecurity, "reality on a QUIC protocol")
	}
	return t, nil
}

func (p *parser) singboxTLS(o *obj, allowReality bool) (*TLS, error) {
	to, err := o.sub("tls")
	if err != nil || to == nil {
		return nil, err
	}
	enabled, err := to.boolean("enabled")
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	insecure, err := to.boolean("insecure")
	if err != nil {
		return nil, err
	}
	alpn, err := to.strList("alpn")
	if err != nil {
		return nil, err
	}
	fp := ""
	if u, err := to.sub("utls"); err != nil {
		return nil, err
	} else if u != nil {
		if on, err := u.boolean("enabled"); err != nil {
			return nil, err
		} else if on {
			fp = u.str("fingerprint")
			if fp == "" {
				fp = "chrome"
			}
		}
	}
	t := &TLS{Security: "tls"}
	if err := p.tlsCommon(t, to.str("server_name"), strings.Join(alpn, ","), fp, insecure); err != nil {
		return nil, err
	}
	r, err := to.sub("reality")
	if err != nil {
		return nil, err
	}
	if r != nil {
		on, err := r.boolean("enabled")
		if err != nil {
			return nil, err
		}
		if on {
			if !allowReality {
				return nil, fail(CodeUnsupportedSecurity, "reality")
			}
			t.Security = "reality"
			if err := realityParams(t, r.str("public_key"), r.str("short_id"), ""); err != nil {
				return nil, err
			}
		}
	}
	return t, nil
}

func headerHost(h *obj) (string, error) {
	if h == nil {
		return "", nil
	}
	hosts, err := h.strList("Host")
	if err != nil || len(hosts) == 0 {
		return "", err
	}
	return hosts[0], nil
}

func singboxTransport(o *obj, allowed map[string]bool) (*Transport, error) {
	t, err := o.sub("transport")
	if err != nil {
		return nil, err
	}
	if t == nil {
		return normTransport("tcp", "", "", "", "", "", allowed)
	}
	typ := t.str("type")
	var host, path, svc string
	switch typ {
	case "ws", "httpupgrade":
		path = t.str("path")
		h, err := t.sub("headers")
		if err != nil {
			return nil, err
		}
		if host, err = headerHost(h); err != nil {
			return nil, err
		}
		if v := t.str("host"); v != "" {
			host = v
		}
	case "grpc":
		svc = t.str("service_name")
	}
	return normTransport(typ, host, path, svc, "", "", allowed)
}

func reservedFrom(o *obj, k string) ([]int, error) {
	v, ok := o.m[k]
	if !ok || string(v) == "null" {
		o.used[k] = true
		return nil, nil
	}
	if ints, err := o.intList(k); err == nil {
		if len(ints) != 3 {
			return nil, fail(CodeBadParam, "reserved needs 3 bytes")
		}
		out := make([]int, 3)
		for i, n := range ints {
			if n < 0 || n > 255 {
				return nil, fail(CodeBadParam, "reserved byte %d", n)
			}
			out[i] = int(n)
		}
		return out, nil
	}
	b, ok := decodeB64Any(o.str(k))
	if !ok || len(b) != 3 {
		return nil, fail(CodeBadParam, "reserved")
	}
	return []int{int(b[0]), int(b[1]), int(b[2])}, nil
}

func (p *parser) singboxWireGuard(o *obj) ([]Endpoint, error) {
	base := &WireGuard{}
	var err error
	if base.PrivateKey, err = wgKey(o.str("private_key")); err != nil {
		return nil, err
	}
	addrs, err := o.strList("local_address")
	if err != nil {
		return nil, err
	}
	if err := wgAddresses(base, strings.Join(addrs, ",")); err != nil {
		return nil, err
	}
	if mtu, err := o.flexInt("mtu"); err != nil {
		return nil, err
	} else if mtu != 0 {
		if _, err := applyWGParam(base, "mtu", strconv.FormatInt(mtu, 10)); err != nil {
			return nil, err
		}
	}
	type peer struct {
		o    *obj
		srv  string
		port int64
		pub  string
		psk  string
		res  []int
	}
	var peers []peer
	rawPeers, err := o.arr("peers")
	if err != nil {
		return nil, err
	}
	if len(rawPeers) == 0 {
		pr := peer{o: o, srv: o.str("server"), pub: o.str("peer_public_key"), psk: o.str("pre_shared_key")}
		if pr.port, err = o.flexInt("server_port"); err != nil {
			return nil, err
		}
		if pr.res, err = reservedFrom(o, "reserved"); err != nil {
			return nil, err
		}
		peers = append(peers, pr)
	}
	for _, rp := range rawPeers {
		po, err := newObj(rp, "peers.")
		if err != nil {
			return nil, err
		}
		pr := peer{o: po, srv: po.str("server"), pub: po.str("public_key"), psk: po.str("pre_shared_key")}
		if pr.port, err = po.flexInt("server_port"); err != nil {
			return nil, err
		}
		if pr.res, err = reservedFrom(po, "reserved"); err != nil {
			return nil, err
		}
		po.used["allowed_ips"] = true
		peers = append(peers, pr)
	}
	var eps []Endpoint
	for _, pr := range peers {
		ep := Endpoint{Protocol: ProtoWireGuard}
		if ep.Server, ep.Port, err = p.jsonAddr(pr.srv, pr.port); err != nil {
			return nil, err
		}
		wg := *base
		wg.Addresses = slices.Clone(base.Addresses)
		if wg.PublicKey, err = wgKey(pr.pub); err != nil {
			return nil, err
		}
		if pr.psk != "" {
			if wg.PresharedKey, err = wgKey(pr.psk); err != nil {
				return nil, err
			}
		}
		wg.Reserved = pr.res
		ep.WireGuard = &wg
		eps = append(eps, ep)
	}
	extra := o.extra()
	for i := range eps {
		if len(rawPeers) > 0 {
			eps[i].Extra = mergeExtra(extra, peers[i].o.extra())
		} else {
			eps[i].Extra = extra
		}
	}
	return eps, nil
}

// ---------------------------------------------------------------------------
// Xray

func (p *parser) xrayOutbound(o *obj, proto string) ([]Endpoint, error) {
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks":
	case "wireguard":
		return p.xrayWireGuard(o)
	default:
		return nil, fail(CodeUnsupportedProtocol, "protocol %q", proto)
	}
	settings, err := o.sub("settings")
	if err != nil {
		return nil, err
	}
	if settings == nil {
		return nil, fail(CodeMalformedURI, "missing settings")
	}
	allowed := vlessTransports
	if proto == "trojan" {
		allowed = trojanTransports
	}
	tr, tlsv, err := p.xrayStream(o, allowed, proto == "vless")
	if err != nil {
		return nil, err
	}
	if tlsv == nil && (proto == "vless" || proto == "trojan") {
		return nil, fail(CodeNoTLS, "%s without tls", proto)
	}
	type item struct {
		ep     Endpoint
		extras []*obj
	}
	var items []item
	build := func(srv *obj, user *obj) error {
		ep := Endpoint{Transport: tr, TLS: tlsv}
		port, err := srv.flexInt("port")
		if err != nil {
			return fail(CodeBadPort, "port")
		}
		if ep.Server, ep.Port, err = p.jsonAddr(srv.str("address"), port); err != nil {
			return err
		}
		switch proto {
		case "vless":
			ep.Protocol = ProtoVLESS
			if ep.UUID, err = canonicalUUID(user.str("id")); err != nil {
				return err
			}
			if enc := user.str("encryption"); enc != "" && enc != "none" {
				return fail(CodeBadParam, "vless encryption %q", enc)
			}
			ep.Flow = user.str("flow")
			if err := checkFlow(ep.Flow); err != nil {
				return err
			}
		case "vmess":
			ep.Protocol = ProtoVMess
			if ep.UUID, err = canonicalUUID(user.str("id")); err != nil {
				return err
			}
			aid, err := user.flexInt("alterId")
			if err != nil {
				return err
			}
			if aid != 0 {
				return fail(CodeVMessAlterID, "alterId %d", aid)
			}
			if ep.Method, err = vmessMethod(user.str("security")); err != nil {
				return err
			}
		case "trojan":
			ep.Protocol = ProtoTrojan
			if ep.Password = srv.str("password"); ep.Password == "" || cleanText(ep.Password) != nil {
				return fail(CodeBadCredentials, "password")
			}
		case "shadowsocks":
			ep.Protocol = ProtoShadowsocks
			ep.Transport, ep.TLS = nil, nil
			if ep.Method, ep.Password, err = ssCredentials(srv.str("method"), srv.str("password")); err != nil {
				return err
			}
		}
		ex := []*obj{srv}
		if user != srv {
			ex = append(ex, user)
		}
		items = append(items, item{ep: ep, extras: ex})
		return nil
	}
	switch proto {
	case "vless", "vmess":
		vnext, err := settings.arr("vnext")
		if err != nil {
			return nil, err
		}
		if vnext == nil {
			if err := build(settings, settings); err != nil { // flat form
				return nil, err
			}
			break
		}
		for _, rv := range vnext {
			srv, err := newObj(rv, "settings.vnext.")
			if err != nil {
				return nil, err
			}
			users, err := srv.arr("users")
			if err != nil {
				return nil, err
			}
			if len(users) == 0 {
				return nil, fail(CodeBadCredentials, "no users")
			}
			for _, ru := range users {
				u, err := newObj(ru, "settings.vnext.users.")
				if err != nil {
					return nil, err
				}
				if err := build(srv, u); err != nil {
					return nil, err
				}
			}
		}
	default:
		servers, err := settings.arr("servers")
		if err != nil {
			return nil, err
		}
		if servers == nil {
			if err := build(settings, settings); err != nil {
				return nil, err
			}
			break
		}
		for _, rs := range servers {
			srv, err := newObj(rs, "settings.servers.")
			if err != nil {
				return nil, err
			}
			if err := build(srv, srv); err != nil {
				return nil, err
			}
		}
	}
	base := o.extra()
	out := make([]Endpoint, 0, len(items))
	for _, it := range items {
		ex := []map[string]string{base}
		for _, x := range it.extras {
			if x != settings {
				ex = append(ex, x.extra())
			}
		}
		it.ep.Extra = mergeExtra(ex...)
		out = append(out, it.ep)
	}
	return out, nil
}

func (p *parser) xrayStream(o *obj, allowed map[string]bool, allowReality bool) (*Transport, *TLS, error) {
	s, err := o.sub("streamSettings")
	if err != nil {
		return nil, nil, err
	}
	if s == nil {
		t, err := normTransport("tcp", "", "", "", "", "", allowed)
		return t, nil, err
	}
	network := strings.ToLower(s.str("network"))
	var host, path, svc, mode, header string
	sub := func(k string) (*obj, error) { return s.sub(k) }
	switch network {
	case "", "tcp", "raw":
		name := "tcpSettings"
		if network == "raw" {
			name = "rawSettings"
		}
		ts, err := sub(name)
		if err != nil {
			return nil, nil, err
		}
		if ts != nil {
			h, err := ts.sub("header")
			if err != nil {
				return nil, nil, err
			}
			if h != nil {
				header = h.str("type")
			}
		}
	case "ws", "httpupgrade":
		ws, err := sub(network + "Settings")
		if err != nil {
			return nil, nil, err
		}
		if ws != nil {
			path, host = ws.str("path"), ws.str("host")
			h, err := ws.sub("headers")
			if err != nil {
				return nil, nil, err
			}
			if hh, err := headerHost(h); err != nil {
				return nil, nil, err
			} else if host == "" {
				host = hh
			}
		}
	case "grpc":
		g, err := sub("grpcSettings")
		if err != nil {
			return nil, nil, err
		}
		if g != nil {
			svc = g.str("serviceName")
			multi, err := g.boolean("multiMode")
			if err != nil {
				return nil, nil, err
			}
			if multi {
				mode = "multi"
			}
		}
	case "xhttp", "splithttp":
		x, err := sub(network + "Settings")
		if err != nil {
			return nil, nil, err
		}
		if x != nil {
			path, host, mode = x.str("path"), x.str("host"), x.str("mode")
		}
	}
	tr, err := normTransport(network, host, path, svc, mode, header, allowed)
	if err != nil {
		return nil, nil, err
	}
	var t *TLS
	switch sec := strings.ToLower(s.str("security")); sec {
	case "", "none":
	case "tls":
		ts, err := sub("tlsSettings")
		if err != nil {
			return nil, nil, err
		}
		t = &TLS{Security: "tls"}
		if ts == nil {
			break
		}
		insecure, err := ts.boolean("allowInsecure")
		if err != nil {
			return nil, nil, err
		}
		alpn, err := ts.strList("alpn")
		if err != nil {
			return nil, nil, err
		}
		if err := p.tlsCommon(t, ts.str("serverName"), strings.Join(alpn, ","), ts.str("fingerprint"), insecure); err != nil {
			return nil, nil, err
		}
	case "reality":
		if !allowReality {
			return nil, nil, fail(CodeUnsupportedSecurity, "reality")
		}
		rs, err := sub("realitySettings")
		if err != nil {
			return nil, nil, err
		}
		if rs == nil {
			return nil, nil, fail(CodeBadKey, "reality without settings")
		}
		t = &TLS{Security: "reality"}
		if err := p.tlsCommon(t, rs.str("serverName"), "", rs.str("fingerprint"), false); err != nil {
			return nil, nil, err
		}
		if err := realityParams(t, rs.str("publicKey"), rs.str("shortId"), rs.str("spiderX")); err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, fail(CodeUnsupportedSecurity, "security %q", sec)
	}
	return tr, t, nil
}

func (p *parser) xrayWireGuard(o *obj) ([]Endpoint, error) {
	s, err := o.sub("settings")
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, fail(CodeMalformedURI, "missing settings")
	}
	base := &WireGuard{}
	if base.PrivateKey, err = wgKey(s.str("secretKey")); err != nil {
		return nil, err
	}
	addrs, err := s.strList("address")
	if err != nil {
		return nil, err
	}
	if err := wgAddresses(base, strings.Join(addrs, ",")); err != nil {
		return nil, err
	}
	if mtu, err := s.flexInt("mtu"); err != nil {
		return nil, err
	} else if mtu != 0 {
		if _, err := applyWGParam(base, "mtu", strconv.FormatInt(mtu, 10)); err != nil {
			return nil, err
		}
	}
	if base.Reserved, err = reservedFrom(s, "reserved"); err != nil {
		return nil, err
	}
	rawPeers, err := s.arr("peers")
	if err != nil {
		return nil, err
	}
	if len(rawPeers) == 0 {
		return nil, fail(CodeMalformedURI, "no peers")
	}
	type built struct {
		ep Endpoint
		po *obj
	}
	var bs []built
	for _, rp := range rawPeers {
		po, err := newObj(rp, "settings.peers.")
		if err != nil {
			return nil, err
		}
		h, port, err := splitHostPort(po.str("endpoint"))
		if err != nil {
			return nil, err
		}
		ep := Endpoint{Protocol: ProtoWireGuard}
		if ep.Server, ep.Port, err = p.endpointAddr(h, port, 0); err != nil {
			return nil, err
		}
		wg := *base
		wg.Addresses = slices.Clone(base.Addresses)
		if wg.PublicKey, err = wgKey(po.str("publicKey")); err != nil {
			return nil, err
		}
		if psk := po.str("preSharedKey"); psk != "" {
			if wg.PresharedKey, err = wgKey(psk); err != nil {
				return nil, err
			}
		}
		ka, err := po.flexInt("keepAlive")
		if err != nil {
			return nil, err
		}
		if ka != 0 {
			if _, err := applyWGParam(&wg, "keepalive", strconv.FormatInt(ka, 10)); err != nil {
				return nil, err
			}
		}
		po.used["allowedIPs"] = true
		ep.WireGuard = &wg
		bs = append(bs, built{ep, po})
	}
	base2 := o.extra()
	out := make([]Endpoint, 0, len(bs))
	for _, b := range bs {
		b.ep.Extra = mergeExtra(base2, b.po.extra())
		out = append(out, b.ep)
	}
	return out, nil
}
