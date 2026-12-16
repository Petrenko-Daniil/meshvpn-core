package bundle

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
)

const redacted = "[redacted]"

// String formats c with Secret redacted.
func (c NodeCred) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "NodeCred{target=%x", c.Target)
	if len(c.Secret) > 0 {
		b.WriteString(" secret=" + redacted)
	}
	if c.User != "" {
		fmt.Fprintf(&b, " user=%q", c.User)
	}
	if len(c.Addr4) > 0 {
		fmt.Fprintf(&b, " addr4=%x", c.Addr4)
	}
	if len(c.Addr6) > 0 {
		fmt.Fprintf(&b, " addr6=%x", c.Addr6)
	}
	if c.NotAfter != 0 {
		fmt.Fprintf(&b, " not_after=%d", c.NotAfter)
	}
	b.WriteByte('}')
	return b.String()
}

// GoString redacts like String, so %#v never prints Secret.
func (c NodeCred) GoString() string { return c.String() }

// LogValue implements slog.LogValuer with Secret redacted.
func (c NodeCred) LogValue() slog.Value {
	attrs := []slog.Attr{slog.String("target", hex.EncodeToString(c.Target))}
	if len(c.Secret) > 0 {
		attrs = append(attrs, slog.String("secret", redacted))
	}
	if c.User != "" {
		attrs = append(attrs, slog.String("user", c.User))
	}
	if len(c.Addr4) > 0 {
		attrs = append(attrs, slog.String("addr4", hex.EncodeToString(c.Addr4)))
	}
	if len(c.Addr6) > 0 {
		attrs = append(attrs, slog.String("addr6", hex.EncodeToString(c.Addr6)))
	}
	if c.NotAfter != 0 {
		attrs = append(attrs, slog.Uint64("not_after", c.NotAfter))
	}
	return slog.GroupValue(attrs...)
}

// String formats c without credential secrets or BundleToken.
func (c DeviceCreds) String() string {
	if len(c.BundleToken) > 0 {
		return fmt.Sprintf("DeviceCreds{version=%d device_id=%x creds=%d bundle_token=%s}",
			c.Version, c.DeviceID, len(c.Creds), redacted)
	}
	return fmt.Sprintf("DeviceCreds{version=%d device_id=%x creds=%d}", c.Version, c.DeviceID, len(c.Creds))
}

// GoString redacts like String, so %#v never prints secrets or BundleToken.
func (c DeviceCreds) GoString() string { return c.String() }

// LogValue implements slog.LogValuer with secrets and BundleToken redacted.
func (c DeviceCreds) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.Uint64("version", uint64(c.Version)),
		slog.String("device_id", hex.EncodeToString(c.DeviceID)),
		slog.Int("creds", len(c.Creds)),
	}
	if len(c.BundleToken) > 0 {
		attrs = append(attrs, slog.String("bundle_token", redacted))
	}
	return slog.GroupValue(attrs...)
}

// String formats nk with K_N[g] redacted.
func (nk NodeKey) String() string {
	return fmt.Sprintf("NodeKey{generation=%d key=%s}", nk.Generation, redacted)
}

// GoString redacts like String, so %#v never prints K_N[g].
func (nk NodeKey) GoString() string { return nk.String() }

// LogValue implements slog.LogValuer with K_N[g] redacted.
func (nk NodeKey) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("generation", nk.Generation),
		slog.String("key", redacted),
	)
}

// String formats r with BoxKey redacted.
func (r Recipient) String() string {
	if len(r.BoxKey) > 0 {
		return fmt.Sprintf("Recipient{network_id=%x kind=%d id=%x box_key=%s}",
			r.NetworkID, r.Kind, r.ID, redacted)
	}
	return fmt.Sprintf("Recipient{network_id=%x kind=%d id=%x}", r.NetworkID, r.Kind, r.ID)
}

// GoString redacts like String, so %#v never prints BoxKey.
func (r Recipient) GoString() string { return r.String() }

// LogValue implements slog.LogValuer with BoxKey redacted.
func (r Recipient) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("network_id", hex.EncodeToString(r.NetworkID)),
		slog.Uint64("kind", uint64(r.Kind)),
		slog.String("id", hex.EncodeToString(r.ID)),
	}
	if len(r.BoxKey) > 0 {
		attrs = append(attrs, slog.String("box_key", redacted))
	}
	return slog.GroupValue(attrs...)
}

// String summarizes v without credential or key material.
func (v Verified) String() string {
	hasSlots := v.Bundle != nil && v.Bundle.NodeSlots != nil
	return fmt.Sprintf("Verified{result=%s bundle_hash=%x chain_head=%x issuer=%x creds=%t node_keys=%d node_slots=%t ext_outbounds=%d}",
		v.Result, v.BundleHash[:4], v.ChainHead[:4], v.Issuer[:4], v.Creds != nil, len(v.NodeKeys), hasSlots, len(v.ExtOutbounds))
}

// GoString redacts like String, so %#v never prints credential or key material.
func (v Verified) GoString() string { return v.String() }

// LogValue implements slog.LogValuer without credential or key material.
func (v Verified) LogValue() slog.Value {
	hasSlots := v.Bundle != nil && v.Bundle.NodeSlots != nil
	return slog.GroupValue(
		slog.String("result", v.Result),
		slog.String("bundle_hash", hex.EncodeToString(v.BundleHash[:])),
		slog.String("chain_head", hex.EncodeToString(v.ChainHead[:])),
		slog.String("issuer", hex.EncodeToString(v.Issuer[:])),
		slog.Bool("has_creds", v.Creds != nil),
		slog.Int("node_keys", len(v.NodeKeys)),
		slog.Bool("has_node_slots", hasSlots),
		slog.Int("ext_outbounds", len(v.ExtOutbounds)),
	)
}

// String summarizes f without credential secrets or BundleToken.
func (f ViewFixture) String() string {
	return fmt.Sprintf("ViewFixture{version=%d device_id=%x entries=%d nodes=%d creds=%s}",
		f.Version, f.View.DeviceID, len(f.View.Entries), len(f.View.Nodes), f.Creds.String())
}

// GoString redacts like String, so %#v never prints secrets.
func (f ViewFixture) GoString() string { return f.String() }

// LogValue implements slog.LogValuer with credential secrets redacted.
func (f ViewFixture) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("version", uint64(f.Version)),
		slog.String("device_id", hex.EncodeToString(f.View.DeviceID)),
		slog.Int("entries", len(f.View.Entries)),
		slog.Int("nodes", len(f.View.Nodes)),
		slog.Any("creds", f.Creds),
	)
}

// String summarizes ns by generation, grace window and slot count.
func (ns NodeSlots) String() string {
	return fmt.Sprintf("NodeSlots{secret_gen=%d g_rotated_at=%d g_grace=%d slots=%d}",
		ns.SecretGen, ns.GRotatedAt, ns.GGrace, len(ns.Slots))
}

// GoString formats like String for compact %#v output.
func (ns NodeSlots) GoString() string { return ns.String() }

// LogValue implements slog.LogValuer with summary attributes for NodeSlots.
func (ns NodeSlots) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("secret_gen", ns.SecretGen),
		slog.Uint64("g_rotated_at", ns.GRotatedAt),
		slog.Uint64("g_grace", ns.GGrace),
		slog.Int("slots", len(ns.Slots)),
	)
}
