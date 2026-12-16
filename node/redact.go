package node

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
)

const redacted = "[redacted]"

func mark(s string) string {
	if s == "" {
		return ""
	}
	return redacted
}

// String formats c with UUID, Password and AWGPresharedKey redacted.
func (c Credential) String() string {
	var b strings.Builder
	b.WriteString("Credential{")
	sep := ""
	add := func(k, v string) {
		if v != "" {
			b.WriteString(sep + k + "=" + v)
			sep = " "
		}
	}
	add("uuid", mark(c.UUID))
	add("password", mark(c.Password))
	add("awg_public_key", c.AWGPublicKey)
	add("awg_psk", mark(c.AWGPresharedKey))
	if len(c.AllowedAddrs) > 0 {
		add("allowed_addrs", fmt.Sprint(c.AllowedAddrs))
	}
	b.WriteString("}")
	return b.String()
}

// GoString redacts like String, so %#v never prints secrets.
func (c Credential) GoString() string { return c.String() }

// LogValue implements slog.LogValuer with secrets redacted.
func (c Credential) LogValue() slog.Value {
	var attrs []slog.Attr
	if c.UUID != "" {
		attrs = append(attrs, slog.String("uuid", redacted))
	}
	if c.Password != "" {
		attrs = append(attrs, slog.String("password", redacted))
	}
	if c.AWGPublicKey != "" {
		attrs = append(attrs, slog.String("awg_public_key", c.AWGPublicKey))
	}
	if c.AWGPresharedKey != "" {
		attrs = append(attrs, slog.String("awg_psk", redacted))
	}
	if len(c.AllowedAddrs) > 0 {
		attrs = append(attrs, slog.Any("allowed_addrs", c.AllowedAddrs))
	}
	return slog.GroupValue(attrs...)
}

// String summarizes d without any credential material: node id, generation,
// digest prefix, and per inbound its tag, transport, listener and slot count.
func (d DesiredNode) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "DesiredNode{node=%s gen=%d digest=%s inbounds=[", d.NodeID, d.Generation, hex.EncodeToString(d.BundleDigest[:4]))
	for i, in := range d.Inbounds {
		if i > 0 {
			b.WriteString(" ")
		}
		fmt.Fprintf(&b, "%s(%s %s/%d users=%d creds=%d)", in.Tag, in.Transport, in.Transport.Network(), in.ListenPort, len(in.Users), countCreds(in))
	}
	b.WriteString("]")
	if d.Overlay != nil {
		fmt.Fprintf(&b, " overlay=%s(peers=%d routes=%d)", d.Overlay.Interface, len(d.Overlay.Peers), len(d.Overlay.Routes))
	}
	fmt.Fprintf(&b, " outbounds=%d ext_outbounds=%d probe_sink=%t}", len(d.Outbounds), len(d.ExtOutbounds), d.ProbeSink.Enabled)
	return b.String()
}

// GoString redacts like String, so %#v never prints secrets.
func (d DesiredNode) GoString() string { return d.String() }

// LogValue implements slog.LogValuer without any credential material.
func (d DesiredNode) LogValue() slog.Value {
	users, creds := 0, 0
	for _, in := range d.Inbounds {
		users += len(in.Users)
		creds += countCreds(in)
	}
	attrs := []slog.Attr{
		slog.String("node_id", d.NodeID),
		slog.Uint64("generation", d.Generation),
		slog.String("digest", hex.EncodeToString(d.BundleDigest[:])),
		slog.Int("inbounds", len(d.Inbounds)),
		slog.Int("users", users),
		slog.Int("creds", creds),
		slog.Int("outbounds", len(d.Outbounds)),
		slog.Int("ext_outbounds", len(d.ExtOutbounds)),
		slog.Bool("probe_sink", d.ProbeSink.Enabled),
	}
	if d.Overlay != nil {
		attrs = append(attrs, slog.Int("overlay_peers", len(d.Overlay.Peers)))
	}
	return slog.GroupValue(attrs...)
}

func countCreds(in Inbound) int {
	n := 0
	for _, u := range in.Users {
		n += len(u.Creds)
	}
	return n
}
