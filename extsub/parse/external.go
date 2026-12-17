package parse

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/blake2b"

	"meshvpn.local/core/extsub"
)

// RefLen is the length of ExternalEndpoint.Ref (dedup_key[0:16]).
const RefLen = 16

// External converts a normalized endpoint into the snapshot record
// (spec/extsub/README.md §4.3) and sets Ref = dedup_key[0:16].
func External(e Endpoint) extsub.ExternalEndpoint {
	x := extsub.ExternalEndpoint{
		Label:     e.Name,
		Protocol:  string(e.Protocol),
		Host:      e.Server,
		Port:      e.Port,
		Transport: map[string]extsub.Scalar{},
		Creds:     map[string]extsub.Scalar{},
	}
	text := func(m map[string]extsub.Scalar, k, v string) {
		if v != "" {
			m[k] = extsub.Text(v)
		}
	}
	num := func(k string, v uint64) {
		if v != 0 {
			x.Transport[k] = extsub.Uint(v)
		}
	}
	list := func(k string, v []string) { text(x.Transport, k, strings.Join(v, ",")) }

	text(x.Creds, "uuid", e.UUID)
	text(x.Creds, "password", e.Password)
	text(x.Creds, "method", e.Method)
	t := x.Transport
	text(t, "flow", e.Flow)
	if tr := e.Transport; tr != nil {
		text(t, "transport.type", tr.Type)
		text(t, "transport.host", tr.Host)
		text(t, "transport.path", tr.Path)
		text(t, "transport.service_name", tr.ServiceName)
		text(t, "transport.mode", tr.Mode)
		text(t, "transport.header_type", tr.HeaderType)
	}
	if s := e.TLS; s != nil {
		text(t, "tls.security", s.Security)
		text(t, "tls.sni", s.SNI)
		list("tls.alpn", s.ALPN)
		text(t, "tls.fingerprint", s.Fingerprint)
		text(t, "tls.public_key", s.PublicKey)
		text(t, "tls.short_id", s.ShortID)
		text(t, "tls.spider_x", s.SpiderX)
		list("tls.pin_sha256", s.PinSHA256)
		if s.Insecure {
			t["tls.insecure"] = extsub.Bool(true)
		}
	}
	if h := e.Hysteria2; h != nil {
		text(t, "hysteria2.obfs", h.Obfs)
		text(x.Creds, "obfs_password", h.ObfsPassword)
		text(t, "hysteria2.ports", h.Ports)
	}
	if u := e.TUIC; u != nil {
		text(t, "tuic.congestion_control", u.CongestionControl)
		text(t, "tuic.udp_relay_mode", u.UDPRelayMode)
	}
	if w := e.WireGuard; w != nil {
		text(x.Creds, "private_key", w.PrivateKey)
		text(x.Creds, "public_key", w.PublicKey)
		text(x.Creds, "psk", w.PresharedKey)
		list("wireguard.addresses", w.Addresses)
		num("wireguard.mtu", uint64(w.MTU))
		rs := make([]string, len(w.Reserved))
		for i, r := range w.Reserved {
			rs[i] = strconv.Itoa(r)
		}
		list("wireguard.reserved", rs)
		num("wireguard.keepalive", uint64(w.Keepalive))
		num("wireguard.jc", uint64(w.Jc))
		num("wireguard.jmin", uint64(w.Jmin))
		num("wireguard.jmax", uint64(w.Jmax))
		num("wireguard.s1", uint64(w.S1))
		num("wireguard.s2", uint64(w.S2))
		for _, kv := range [][2]string{{"h1", w.H1}, {"h2", w.H2}, {"h3", w.H3}, {"h4", w.H4},
			{"i1", w.I1}, {"i2", w.I2}, {"i3", w.I3}, {"i4", w.I4}, {"i5", w.I5}} {
			text(t, "wireguard."+kv[0], kv[1])
		}
	}
	if len(x.Transport) == 0 {
		x.Transport = nil
	}
	k := DedupKey(x)
	x.Ref = k[:RefLen]
	return x
}

// DedupKey computes dedup_key of an ExternalEndpoint (spec/extsub §4.3).
func DedupKey(x extsub.ExternalEndpoint) [32]byte {
	str := func(k string) string {
		if v, ok := x.Transport[k].Value().(string); ok {
			return v
		}
		return ""
	}
	pathOrSID := str("transport.path")
	if pathOrSID == "" {
		pathOrSID = str("transport.service_name")
	}
	if pathOrSID == "" {
		pathOrSID = str("tls.short_id")
	}
	ch := CredHash(x.Creds)
	msg := label("ext-endpoint")
	msg = lp(msg, []byte(x.Protocol))
	msg = lp(msg, []byte(x.Host))
	msg = binary.BigEndian.AppendUint64(msg, uint64(x.Port))
	msg = lp(msg, []byte(str("transport.type")))
	msg = lp(msg, []byte(str("tls.sni")))
	msg = lp(msg, []byte(pathOrSID))
	msg = lp(msg, ch[:])
	return blake2b.Sum256(msg)
}

// CredHash computes cred_hash over the text entries of Creds in ascending
// byte order of the key (spec/extsub §4.3).
func CredHash(creds map[string]extsub.Scalar) [32]byte {
	keys := make([]string, 0, len(creds))
	for k := range creds {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	msg := label("ext-cred")
	for _, k := range keys {
		v, _ := creds[k].Value().(string)
		msg = lp(lp(msg, []byte(k)), []byte(v))
	}
	return blake2b.Sum256(msg)
}

// ExternalEndpoints converts the accepted endpoints of r, sorts them by Ref
// (stable) and keeps the first endpoint of every Ref.
func ExternalEndpoints(r *Result) []extsub.ExternalEndpoint {
	out := make([]extsub.ExternalEndpoint, 0, len(r.Endpoints))
	for _, e := range r.Endpoints {
		out = append(out, External(e))
	}
	slices.SortStableFunc(out, func(a, b extsub.ExternalEndpoint) int { return bytes.Compare(a.Ref, b.Ref) })
	return slices.CompactFunc(out, func(a, b extsub.ExternalEndpoint) bool { return bytes.Equal(a.Ref, b.Ref) })
}

func lp(dst, b []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b))) //nolint:gosec // G115: a longer field only weakens deduplication, it cannot collide across protocols
	return append(dst, b...)
}

func label(name string) []byte { return lp(nil, []byte("meshvpn/v1/"+name)) }
