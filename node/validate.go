package node

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var (
	// ErrInvalidNode indicates a DesiredNode failed Validate.
	ErrInvalidNode = errors.New("node: invalid desired node")
	// ErrEngineClosed is returned when operating on a closed ServerEngine.
	ErrEngineClosed = errors.New("node: server engine closed")
	// ErrApplyPartial is wrapped by Apply errors when the engine could not
	// restore the previous state after a failed listener change; the running
	// state is then unspecified until the next successful Apply.
	ErrApplyPartial = errors.New("node: apply failed and rollback was incomplete")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidNode, fmt.Sprintf(format, args...))
}

// Valid reports whether r has the KeyRef syntax.
func (r KeyRef) Valid() bool {
	return isCharset(string(r), 128, "._:/-")
}

// Validate checks every structural, syntactic and uniqueness invariant of d.
// Errors wrap ErrInvalidNode and never contain secret values. Rules:
//   - NodeID and overlay peer ids: 64 lowercase hex; tags: 1..64 bytes of
//     [A-Za-z0-9._-], unique among inbounds and outbounds;
//   - listeners unique per (network, address, port), an unspecified address
//     conflicting with every address; the overlay listens on UDP;
//   - Params set exactly as TransportParams requires and each struct valid;
//   - users strictly sorted by Key in ParseUserKey form; each user has a
//     non-empty Creds strictly sorted by Credential.Compare; credential
//     identities unique across the inbound;
//   - credential syntax per transport (canonical UUID, password, 32-byte
//     base64 AWG keys, /32 and /128 AWG addresses inside the pools, not the
//     server address, unique across the inbound);
//   - AWG pools, the overlay networks and overlay routes do not overlap;
//   - overlay peers, routes and outbounds reference existing peers;
//   - ProbeSink as documented on the type; disabled means zero settings.
func (d DesiredNode) Validate() error {
	if !isNodeID(d.NodeID) {
		return invalid("node_id must be 64 lowercase hex")
	}
	v := validator{d: d, tags: map[string]struct{}{}}
	if d.Overlay != nil {
		if err := v.overlay(*d.Overlay); err != nil {
			return err
		}
	}
	for i, out := range d.Outbounds {
		if err := v.outbound(i, out); err != nil {
			return err
		}
	}
	for i, in := range d.Inbounds {
		if err := v.inbound(i, in); err != nil {
			return err
		}
	}
	for i, x := range d.ExtOutbounds {
		if i > 0 && strings.Compare(d.ExtOutbounds[i-1].Tag, x.Tag) >= 0 {
			return invalid("ext_outbounds not strictly sorted by tag")
		}
		if err := v.extOutbound(i, x); err != nil {
			return err
		}
	}
	if err := v.overlaps(); err != nil {
		return err
	}
	return v.probeSink(d.ProbeSink)
}

type listener struct {
	network string
	addr    netip.Addr
	port    uint16
	owner   string
}

func (a listener) conflicts(b listener) bool {
	if a.network != b.network || a.port != b.port {
		return false
	}
	wild := func(x netip.Addr) bool { return !x.IsValid() || x.IsUnspecified() }
	return wild(a.addr) || wild(b.addr) || a.addr == b.addr
}

type ownedPrefix struct {
	p     netip.Prefix
	owner string
}

type validator struct {
	d         DesiredNode
	tags      map[string]struct{}
	listeners []listener
	nets      []ownedPrefix // AWG pools, overlay networks and routes
}

func (v *validator) tag(kind string, i int, tag string) error {
	if !validTag(tag) {
		return invalid("%s[%d]: tag must be 1..64 bytes of [A-Za-z0-9._-]", kind, i)
	}
	if _, dup := v.tags[tag]; dup {
		return invalid("duplicate tag %q", tag)
	}
	v.tags[tag] = struct{}{}
	return nil
}

func (v *validator) listen(l listener) error {
	if l.port == 0 {
		return invalid("%s: listen port must be non-zero", l.owner)
	}
	for _, o := range v.listeners {
		if o.conflicts(l) {
			return invalid("%s: %s port %d conflicts with %s", l.owner, l.network, l.port, o.owner)
		}
	}
	v.listeners = append(v.listeners, l)
	return nil
}

func (v *validator) ownOverlayAddr(a netip.Addr) bool {
	o := v.d.Overlay
	return o != nil && a.IsValid() && (a == o.Addr4.Addr() || a == o.Addr6.Addr())
}

func (v *validator) outbound(i int, out Outbound) error {
	if err := v.tag("outbound", i, out.Tag); err != nil {
		return err
	}
	switch out.Kind {
	case OutboundDirect:
		if out.Peer != "" {
			return invalid("outbound %q: direct outbound has a peer", out.Tag)
		}
	case OutboundOverlay:
		if !v.hasPeer(out.Peer) {
			return invalid("outbound %q: overlay peer is not in Overlay.Peers", out.Tag)
		}
	default:
		return invalid("outbound %q: unknown kind %q", out.Tag, out.Kind)
	}
	return nil
}

func (v *validator) hasPeer(id string) bool {
	if v.d.Overlay == nil || id == "" {
		return false
	}
	_, ok := slices.BinarySearchFunc(v.d.Overlay.Peers, id, func(p OverlayPeer, id string) int {
		return strings.Compare(p.NodeID, id)
	})
	return ok
}

func (v *validator) inbound(i int, in Inbound) error {
	if err := v.tag("inbound", i, in.Tag); err != nil {
		return err
	}
	if !in.Transport.Valid() {
		return invalid("inbound %q: unknown transport %q", in.Tag, in.Transport)
	}
	if a := in.ListenAddr; a.IsValid() {
		if a.Is4In6() || a.Zone() != "" {
			return invalid("inbound %q: listen addr must be plain IPv4 or IPv6", in.Tag)
		}
		if o := v.d.Overlay; o != nil && inPrefixNet(o.Addr4, o.Addr6, a) && !v.ownOverlayAddr(a) {
			return invalid("inbound %q: listen addr in the overlay network is not the node's overlay address", in.Tag)
		}
	}
	owner := fmt.Sprintf("inbound %q", in.Tag)
	if err := v.listen(listener{in.Transport.Network(), in.ListenAddr, in.ListenPort, owner}); err != nil {
		return err
	}
	if in.Outbound != "" && !slices.ContainsFunc(v.d.Outbounds, func(o Outbound) bool { return o.Tag == in.Outbound }) {
		return invalid("inbound %q: unknown outbound %q", in.Tag, in.Outbound)
	}
	if err := v.params(in); err != nil {
		return err
	}
	return v.users(in)
}

func (v *validator) params(in Inbound) error {
	p := in.Params
	want := [4]bool{
		in.Transport == RealityVision || in.Transport == XHTTP,
		in.Transport == XHTTP,
		in.Transport == Hysteria2,
		in.Transport == AmneziaWG,
	}
	have := [4]bool{p.Reality != nil, p.XHTTP != nil, p.Hysteria2 != nil, p.AWG != nil}
	if want != have {
		return invalid("inbound %q: params do not match transport %s", in.Tag, in.Transport)
	}
	var err error
	switch {
	case p.AWG != nil:
		err = validAWGParams(*p.AWG)
		if err == nil {
			if p.AWG.Pool4.IsValid() {
				v.nets = append(v.nets, ownedPrefix{p.AWG.Pool4, "inbound " + in.Tag})
			}
			if p.AWG.Pool6.IsValid() {
				v.nets = append(v.nets, ownedPrefix{p.AWG.Pool6, "inbound " + in.Tag})
			}
		}
	case p.Hysteria2 != nil:
		err = validHysteria2(*p.Hysteria2)
	default:
		err = validReality(*p.Reality)
		if err == nil && p.XHTTP != nil {
			err = validXHTTP(*p.XHTTP)
		}
	}
	if err != nil {
		return invalid("inbound %q: %v", in.Tag, err)
	}
	return nil
}

func validReality(r RealityParams) error {
	host, port, err := net.SplitHostPort(r.Dest)
	if err != nil || !validPort(port) || (!isDNSName(host) && !isIPLiteral(host)) {
		return errors.New("reality dest must be host:port")
	}
	if len(r.ServerNames) == 0 || !strictlySorted(r.ServerNames) {
		return errors.New("reality server_names must be non-empty and strictly sorted")
	}
	for _, n := range r.ServerNames {
		if !isDNSName(n) {
			return fmt.Errorf("reality server name %q is not a lowercase DNS name", n)
		}
	}
	if !r.PrivateKey.Valid() {
		return errors.New("reality private key ref is invalid")
	}
	if len(r.ShortIDs) == 0 || !strictlySorted(r.ShortIDs) {
		return errors.New("reality short_ids must be non-empty and strictly sorted")
	}
	for _, s := range r.ShortIDs {
		if len(s) < 2 || len(s) > 16 || len(s)%2 != 0 || !isLowerHex(s) {
			return fmt.Errorf("reality short id %q must be 1..8 bytes of lowercase hex", s)
		}
	}
	return nil
}

func validXHTTP(x XHTTPParams) error {
	if !strings.HasPrefix(x.Path, "/") || len(x.Path) > 256 || strings.ContainsAny(x.Path, " ?#") || hasControl(x.Path) {
		return errors.New("xhttp path must start with / and contain no spaces, ? or #")
	}
	if x.Mode != XHTTPStreamUp && x.Mode != XHTTPPacketUp {
		return fmt.Errorf("xhttp mode %q is unknown", x.Mode)
	}
	return nil
}

func validHysteria2(h Hysteria2Params) error {
	if !h.Cert.Valid() {
		return errors.New("hysteria2 cert ref is invalid")
	}
	switch h.Obfs {
	case Hysteria2ObfsNone:
		if h.ObfsPassword != "" {
			return errors.New("hysteria2 obfs password ref set without obfs")
		}
	case Hysteria2ObfsSalamander:
		if !h.ObfsPassword.Valid() {
			return errors.New("hysteria2 obfs password ref is invalid")
		}
	default:
		return fmt.Errorf("hysteria2 obfs %q is unknown", h.Obfs)
	}
	return nil
}

func validAWGParams(a AWGParams) error {
	if !a.PrivateKey.Valid() {
		return errors.New("awg private key ref is invalid")
	}
	if !a.Pool4.IsValid() && !a.Pool6.IsValid() {
		return errors.New("awg needs pool4 or pool6")
	}
	if err := validPool(a.Pool4, a.Addr4, true); err != nil {
		return err
	}
	if err := validPool(a.Pool6, a.Addr6, false); err != nil {
		return err
	}
	if err := validMTU(a.MTU); err != nil {
		return err
	}
	return validObfs(a.Obfs)
}

func validPool(pool netip.Prefix, server netip.Addr, v4 bool) error {
	fam := map[bool]string{true: "pool4", false: "pool6"}[v4]
	if !pool.IsValid() {
		if server.IsValid() {
			return fmt.Errorf("awg server address set without %s", fam)
		}
		return nil
	}
	maxBits := 126
	if v4 {
		maxBits = 30
	}
	if pool.Addr().Is4() != v4 || pool.Addr().Is4In6() || pool != pool.Masked() || pool.Bits() < 8 || pool.Bits() > maxBits {
		return fmt.Errorf("awg %s must be a masked prefix of its family with 8..%d bits", fam, maxBits)
	}
	if !pool.Contains(server) || server == pool.Addr() {
		return fmt.Errorf("awg server address must be a host inside %s", fam)
	}
	return nil
}

func validMTU(mtu uint16) error {
	if mtu < 1280 || mtu > 1500 {
		return errors.New("mtu must be 1280..1500")
	}
	return nil
}

func validObfs(o AWGObfs) error {
	if o.Jc > 128 {
		return errors.New("awg jc must be ≤ 128")
	}
	if o.Jc > 0 && (o.Jmax == 0 || o.Jmax > 1280 || o.Jmin > o.Jmax) {
		return errors.New("awg junk sizes need 0 < jmax ≤ 1280 and jmin ≤ jmax")
	}
	if o.S1 > 1132 || o.S2 > 1188 || o.S1+56 == o.S2 {
		return errors.New("awg s1 ≤ 1132, s2 ≤ 1188 and s1+56 ≠ s2 required")
	}
	h := []uint32{o.H1, o.H2, o.H3, o.H4}
	if h[0]|h[1]|h[2]|h[3] == 0 {
		return nil
	}
	slices.Sort(h)
	if h[0] < 5 || h[0] == h[1] || h[1] == h[2] || h[2] == h[3] {
		return errors.New("awg h1..h4 must be all zero or distinct and ≥ 5")
	}
	return nil
}

func (v *validator) users(in Inbound) error {
	ids := make(map[string]string)
	addrs := make(map[netip.Addr]string)
	for i, u := range in.Users {
		if _, _, err := ParseUserKey(u.Key); err != nil {
			return invalid("inbound %q: user[%d]: %v", in.Tag, i, err)
		}
		if i > 0 && in.Users[i-1].Key >= u.Key {
			return invalid("inbound %q: users not strictly sorted by key at %q", in.Tag, u.Key)
		}
		if len(u.Creds) == 0 {
			return invalid("inbound %q: user %q: no credentials", in.Tag, u.Key)
		}
		for j, c := range u.Creds {
			if j > 0 && u.Creds[j-1].Compare(c) >= 0 {
				return invalid("inbound %q: user %q: creds not strictly sorted or duplicated", in.Tag, u.Key)
			}
			if err := validCred(in, c); err != nil {
				return invalid("inbound %q: user %q: cred[%d]: %v", in.Tag, u.Key, j, err)
			}
			id := c.UUID + c.Password + c.AWGPublicKey // exactly one is set
			if prev, dup := ids[id]; dup {
				return invalid("inbound %q: user %q: cred[%d] already used by %q", in.Tag, u.Key, j, prev)
			}
			ids[id] = u.Key
			for _, p := range c.AllowedAddrs {
				if prev, dup := addrs[p.Addr()]; dup {
					return invalid("inbound %q: awg address %s used by %q and %q", in.Tag, p.Addr(), prev, u.Key)
				}
				addrs[p.Addr()] = u.Key
			}
		}
	}
	return nil
}

func validCred(in Inbound, c Credential) error {
	awgSet := c.AWGPublicKey != "" || c.AWGPresharedKey != "" || len(c.AllowedAddrs) > 0
	switch in.Transport {
	case RealityVision, XHTTP:
		if !isUUID(c.UUID) {
			return errors.New("uuid must be canonical lowercase 8-4-4-4-12 hex")
		}
		if c.Password != "" || awgSet {
			return errors.New("only uuid may be set")
		}
	case Hysteria2:
		if len(c.Password) == 0 || len(c.Password) > 255 || hasControl(c.Password) {
			return errors.New("password must be 1..255 bytes without control characters")
		}
		if c.UUID != "" || awgSet {
			return errors.New("only password may be set")
		}
	case AmneziaWG:
		if c.UUID != "" || c.Password != "" {
			return errors.New("uuid and password must be empty")
		}
		if !isWGKey(c.AWGPublicKey) {
			return errors.New("awg public key must be base64 of 32 bytes")
		}
		if c.AWGPresharedKey != "" && !isWGKey(c.AWGPresharedKey) {
			return errors.New("awg preshared key must be base64 of 32 bytes")
		}
		a := in.Params.AWG
		return validHostAddrs(c.AllowedAddrs, func(p netip.Prefix) bool {
			pool, server := a.Pool6, a.Addr6
			if p.Addr().Is4() {
				pool, server = a.Pool4, a.Addr4
			}
			return pool.IsValid() && pool.Contains(p.Addr()) && p.Addr() != server && p.Addr() != pool.Addr()
		})
	}
	return nil
}

// validHostAddrs checks one /32 and/or one /128 prefix, each accepted by ok.
func validHostAddrs(ps []netip.Prefix, ok func(netip.Prefix) bool) error {
	if len(ps) == 0 || len(ps) > 2 {
		return errors.New("allowed addrs need one /32 and/or one /128")
	}
	var seen4, seen6 bool
	for _, p := range ps {
		a := p.Addr()
		switch {
		case !p.IsValid() || a.Is4In6() || a.Zone() != "":
			return fmt.Errorf("allowed addr %s is invalid", p)
		case a.Is4() && p.Bits() == 32 && !seen4:
			seen4 = true
		case a.Is6() && p.Bits() == 128 && !seen6:
			seen6 = true
		default:
			return fmt.Errorf("allowed addr %s must be the only /32 or /128 of its family", p)
		}
		if !ok(p) {
			return fmt.Errorf("allowed addr %s is outside its network or reserved", p)
		}
	}
	return nil
}

func (v *validator) overlay(o Overlay) error {
	if o.Interface == "." || o.Interface == ".." || !isCharset(o.Interface, 15, "_.-") {
		return invalid("overlay: interface must be 1..15 bytes of [A-Za-z0-9_.-]")
	}
	if err := v.listen(listener{NetworkUDP, netip.Addr{}, o.ListenPort, "overlay"}); err != nil {
		return err
	}
	if !o.PrivateKey.Valid() {
		return invalid("overlay: private key ref is invalid")
	}
	if !o.Addr4.IsValid() && !o.Addr6.IsValid() {
		return invalid("overlay: needs addr4 or addr6")
	}
	for _, p := range []netip.Prefix{o.Addr4, o.Addr6} {
		if !p.IsValid() {
			continue
		}
		maxBits := 126
		if p.Addr().Is4() {
			maxBits = 30
		}
		if (p == o.Addr4) != p.Addr().Is4() || p.Addr().Is4In6() || p.Addr().Zone() != "" ||
			p.Bits() < 8 || p.Bits() > maxBits || p.Addr() == p.Masked().Addr() {
			return invalid("overlay: address %s must be a host address with an 8..%d bit network of its family", p, maxBits)
		}
		v.nets = append(v.nets, ownedPrefix{p.Masked(), "overlay network"})
	}
	if err := validMTU(o.MTU); err != nil {
		return invalid("overlay: %v", err)
	}
	if err := validObfs(o.Obfs); err != nil {
		return invalid("overlay: %v", err)
	}
	keys := make(map[string]struct{}, len(o.Peers))
	addrs := make(map[netip.Addr]string)
	for i, p := range o.Peers {
		if !isNodeID(p.NodeID) || p.NodeID == v.d.NodeID {
			return invalid("overlay: peer[%d]: node_id must be 64 lowercase hex and not this node", i)
		}
		if i > 0 && o.Peers[i-1].NodeID >= p.NodeID {
			return invalid("overlay: peers not strictly sorted by node_id at peer[%d]", i)
		}
		if !isWGKey(p.PublicKey) {
			return invalid("overlay: peer[%d]: public key must be base64 of 32 bytes", i)
		}
		if _, dup := keys[p.PublicKey]; dup {
			return invalid("overlay: peer[%d]: duplicate public key", i)
		}
		keys[p.PublicKey] = struct{}{}
		if e := p.Endpoint; e != (netip.AddrPort{}) && (!e.IsValid() || e.Port() == 0 || e.Addr().IsUnspecified() || e.Addr().Is4In6()) {
			return invalid("overlay: peer[%d]: endpoint must be a concrete ip:port", i)
		}
		err := validHostAddrs(p.AllowedAddrs, func(h netip.Prefix) bool {
			own := o.Addr6
			if h.Addr().Is4() {
				own = o.Addr4
			}
			return own.IsValid() && own.Masked().Contains(h.Addr()) && h.Addr() != own.Addr() && h.Addr() != own.Masked().Addr()
		})
		if err != nil {
			return invalid("overlay: peer[%d]: %v", i, err)
		}
		for _, h := range p.AllowedAddrs {
			if prev, dup := addrs[h.Addr()]; dup {
				return invalid("overlay: address %s used by peers %s and %s", h.Addr(), prev, p.NodeID)
			}
			addrs[h.Addr()] = p.NodeID
		}
	}
	for i, r := range o.Routes {
		if !r.Dst.IsValid() || r.Dst != r.Dst.Masked() || r.Dst.Bits() == 0 || r.Dst.Addr().Is4In6() {
			return invalid("overlay: route[%d]: dst must be a masked, non-default prefix", i)
		}
		if i > 0 && comparePrefix(o.Routes[i-1].Dst, r.Dst) >= 0 {
			return invalid("overlay: routes not strictly sorted at route[%d]", i)
		}
		if !v.hasPeer(r.Via) {
			return invalid("overlay: route[%d]: via is not in Overlay.Peers", i)
		}
		v.nets = append(v.nets, ownedPrefix{r.Dst, fmt.Sprintf("overlay route %s", r.Dst)})
	}
	return nil
}

// overlaps rejects any overlap between AWG pools, overlay networks and
// overlay routes.
func (v *validator) overlaps() error {
	for i, a := range v.nets {
		for _, b := range v.nets[:i] {
			if a.p.Overlaps(b.p) {
				return invalid("%s (%s) overlaps %s (%s)", a.owner, a.p, b.owner, b.p)
			}
		}
	}
	return nil
}

func (v *validator) probeSink(p ProbeSink) error {
	if !p.Enabled {
		if p.Port != 0 || len(p.Addrs) != 0 || len(p.Paths) != 0 {
			return invalid("probe_sink: disabled sink must have no settings")
		}
		return nil
	}
	if p.Port == 0 {
		return invalid("probe_sink: port must be non-zero")
	}
	if len(p.Addrs) == 0 {
		return invalid("probe_sink: needs at least one address")
	}
	for i, a := range p.Addrs {
		if i > 0 && p.Addrs[i-1].Compare(a) >= 0 {
			return invalid("probe_sink: addrs not strictly sorted")
		}
		if (!a.IsLoopback() || a.Is4In6() || a.Zone() != "") && !v.ownOverlayAddr(a) {
			return invalid("probe_sink: address %s is neither loopback nor the node's overlay address", a)
		}
	}
	if !strictlySorted(p.Paths) {
		return invalid("probe_sink: paths not strictly sorted")
	}
	for _, path := range p.Paths {
		if !slices.Contains(DefaultProbePaths(), path) {
			return invalid("probe_sink: unknown path %q", path)
		}
	}
	return nil
}

// --- syntax helpers ---

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func validTag(s string) bool {
	return isCharset(s, 64, "._-")
}

func isCharset(s string, maxLen int, extra string) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) && strings.IndexByte(extra, s[i]) < 0 {
			return false
		}
	}
	return true
}

func isNodeID(s string) bool { return len(s) == 64 && isLowerHex(s) }

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
		} else if !isLowerHex(s[i : i+1]) {
			return false
		}
	}
	return true
}

func isWGKey(s string) bool {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func isDNSName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func isIPLiteral(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

func validPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

func strictlySorted(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] >= s[i] {
			return false
		}
	}
	return true
}

func inPrefixNet(p4, p6 netip.Prefix, a netip.Addr) bool {
	return (p4.IsValid() && p4.Masked().Contains(a)) || (p6.IsValid() && p6.Masked().Contains(a))
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func netipAddrCompare(a, b netip.Addr) int { return a.Compare(b) }
