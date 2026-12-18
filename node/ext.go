package node

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
)

// ExtOutbound is the provider egress of one gateway seat (ADR-0032 §6,
// spec/bundle §4.2.3): the node dials the external provider for every
// connection that a client sends, inside one of this node's client inbounds,
// to (ExitAddr, ExitPort) — the inner SOCKS5 hop of the seat's logical exit.
// The engine runs one outbound per seat, from the first endpoint it supports,
// and never accepts the inner hop from anywhere but its client inbounds.
//
// Endpoint credentials are secrets: ExtOutbound redacts them in String,
// GoString and LogValue.
type ExtOutbound struct {
	// Tag is NodeExtOutbound.OutboundTag, unique among inbounds and outbounds.
	Tag string
	// Resource is the 16-byte resource_id as 32 lowercase hex characters.
	Resource string
	// Seat is the seat index (0..65534).
	Seat uint16
	// ExitAddr and ExitPort are the synthetic destination of the inner hop
	// (ext_addr, ext_port). ExitAddr is never assigned to an interface.
	ExitAddr netip.Addr
	ExitPort uint16
	// Endpoints are the provider endpoints of the seat in Ref order.
	Endpoints []ExtEndpoint
	// NotAfter is the Unix second after which the outbound must be gone;
	// 0 means no limit beyond the bundle.
	NotAfter int64
	// AllowedUsers lists canonical engine user keys "<uid_N hex>:<d decimal>"
	// permitted to use this seat, sorted strictly ascending bytewise. Empty
	// means no user may use the seat (fail-closed).
	AllowedUsers []string
}

// ExtEndpoint is one provider endpoint (spec/extsub ExternalEndpoint).
// Transport and Creds values are string, uint64, bool or []byte.
type ExtEndpoint struct {
	Ref       string // 16-byte ref as 32 lowercase hex characters
	Protocol  string
	Host      string
	Port      uint16
	Transport map[string]any
	Creds     map[string]any
}

func (v *validator) extOutbound(i int, x ExtOutbound) error {
	if err := v.tag("ext_outbound", i, x.Tag); err != nil {
		return err
	}
	if len(x.Resource) != 32 || !isLowerHex(x.Resource) {
		return invalid("ext_outbound %q: resource must be 32 lowercase hex", x.Tag)
	}
	if x.Seat > 65534 {
		return invalid("ext_outbound %q: seat above 65534", x.Tag)
	}
	if !x.ExitAddr.IsValid() || x.ExitAddr.Zone() != "" || x.ExitPort == 0 {
		return invalid("ext_outbound %q: exit address and port required", x.Tag)
	}
	if len(x.Endpoints) == 0 {
		return invalid("ext_outbound %q: no endpoints", x.Tag)
	}
	if x.NotAfter < 0 {
		return invalid("ext_outbound %q: negative not_after", x.Tag)
	}
	for j, u := range x.AllowedUsers {
		if _, _, err := ParseUserKey(u); err != nil {
			return invalid("ext_outbound %q allowed_users[%d]: %v", x.Tag, j, err)
		}
		if j > 0 && x.AllowedUsers[j-1] >= u {
			return invalid("ext_outbound %q: allowed_users not strictly sorted", x.Tag)
		}
	}
	for j, e := range x.Endpoints {
		if e.Protocol == "" || e.Host == "" || e.Port == 0 {
			return invalid("ext_outbound %q endpoint %d: protocol, host and port required", x.Tag, j)
		}
		if j > 0 && strings.Compare(x.Endpoints[j-1].Ref, e.Ref) >= 0 {
			return invalid("ext_outbound %q: endpoints not strictly sorted by ref", x.Tag)
		}
		for _, m := range []map[string]any{e.Transport, e.Creds} {
			for k, val := range m {
				switch val.(type) {
				case string, uint64, bool, []byte:
				default:
					return invalid("ext_outbound %q endpoint %d: value of %q has type %T", x.Tag, j, k, val)
				}
			}
		}
	}
	for _, o := range v.d.ExtOutbounds[:i] {
		if o.ExitAddr == x.ExitAddr && o.ExitPort == x.ExitPort {
			return invalid("ext_outbound %q: exit address and port reused", x.Tag)
		}
	}
	return nil
}

func (x ExtOutbound) clone() ExtOutbound {
	x.AllowedUsers = slices.Clone(x.AllowedUsers)
	x.Endpoints = cloneSlice(x.Endpoints, func(e ExtEndpoint) ExtEndpoint {
		e.Transport = cloneScalars(e.Transport)
		e.Creds = cloneScalars(e.Creds)
		return e
	})
	return x
}

func cloneScalars(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if b, ok := v.([]byte); ok {
			v = slices.Clone(b)
		}
		out[k] = v
	}
	return out
}

// String summarizes x without credentials or endpoint addresses.
func (x ExtOutbound) String() string {
	protos := make([]string, len(x.Endpoints))
	for i, e := range x.Endpoints {
		protos[i] = e.Protocol
	}
	return fmt.Sprintf("ExtOutbound{tag=%s seat=%d endpoints=%v allowed_users=%d}", x.Tag, x.Seat, protos, len(x.AllowedUsers))
}

// GoString redacts like String.
func (x ExtOutbound) GoString() string { return x.String() }

// LogValue implements slog.LogValuer without credentials or addresses.
func (x ExtOutbound) LogValue() slog.Value {
	return slog.GroupValue(slog.String("tag", x.Tag), slog.Int("seat", int(x.Seat)), slog.Int("endpoints", len(x.Endpoints)), slog.Int("allowed_users", len(x.AllowedUsers)))
}

// String redacts the endpoint: protocol and port only.
func (e ExtEndpoint) String() string {
	return fmt.Sprintf("ExtEndpoint{ref=%s protocol=%s port=%d}", e.Ref, e.Protocol, e.Port)
}

// GoString redacts like String.
func (e ExtEndpoint) GoString() string { return e.String() }

// LogValue implements slog.LogValuer without credentials.
func (e ExtEndpoint) LogValue() slog.Value {
	return slog.GroupValue(slog.String("ref", e.Ref), slog.String("protocol", e.Protocol), slog.Int("port", int(e.Port)))
}
