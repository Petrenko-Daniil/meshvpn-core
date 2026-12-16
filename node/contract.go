// Package node defines contract C8 (docs/ARCHITECTURE.md §3–4): the
// engine-agnostic desired node state and the in-process ServerEngine
// interface between the node daemon (meshd) and the server data-plane engine
// (meshbox, ADR-0029).
//
// This package contains only pure data types and standard library dependencies;
// it never imports engine/ so core/ and engine/ remain decoupled.
//
// Secrets: the only secrets carried inline are per-user credentials
// (Credential.UUID, Credential.Password, Credential.AWGPresharedKey). Node
// private keys, TLS keys and shared transport secrets are carried only by
// reference (KeyRef) and resolved by meshd on the node. Credential and
// DesiredNode implement redacting String/GoString/LogValue; never log these
// values through other means.
package node

import (
	"context"
	"net/netip"
	"time"
)

// RevocationSLA is the maximum time between a successful ServerEngine.Apply
// and the termination of every live session that the new DesiredNode no
// longer authorizes (see ServerEngine.Apply).
const RevocationSLA = 2 * time.Second

// TransportKind identifies a server inbound transport supported by meshbox.
type TransportKind string

// Server transports required by ADR-0029.
const (
	RealityVision TransportKind = "reality-vision"
	XHTTP         TransportKind = "xhttp" // VLESS + XHTTP over TCP/H2 + Reality
	Hysteria2     TransportKind = "hysteria2"
	AmneziaWG     TransportKind = "awg"
)

// Network names returned by TransportKind.Network.
const (
	NetworkTCP = "tcp"
	NetworkUDP = "udp"
)

// Valid reports whether k is one of the known server transport kinds.
func (k TransportKind) Valid() bool {
	switch k {
	case RealityVision, XHTTP, Hysteria2, AmneziaWG:
		return true
	default:
		return false
	}
}

// Network returns the socket network the transport listens on ("tcp" or
// "udp"), or "" for an unknown kind. Listen ports are unique per
// (network, address, port), so Reality on TCP/443 and Hysteria2 on UDP/443
// can coexist.
func (k TransportKind) Network() string {
	switch k {
	case RealityVision, XHTTP:
		return NetworkTCP
	case Hysteria2, AmneziaWG:
		return NetworkUDP
	default:
		return ""
	}
}

// KeyRef names node-local key material (private keys, TLS certificate/key
// pairs, shared transport secrets) created by `meshd init-keys` or the node
// config. The material itself never appears in DesiredNode. Syntax: 1..128
// bytes of [A-Za-z0-9._:/-], for example "reality/0" or "hy2/tls".
type KeyRef string

// DesiredNode is the complete desired data-plane configuration of one server
// node, compiled deterministically from a NetworkBundle. Call Canonicalize
// before Validate when building it from unordered sources.
type DesiredNode struct {
	// NodeID is the 32-byte node_id as 64 lowercase hex characters.
	NodeID string
	// Generation is the monotonic bundle counter (NetworkBundle.Seq) this
	// desired state was compiled from.
	Generation uint64
	// BundleDigest is the 32-byte digest (bundle_hash) of the source bundle.
	BundleDigest [32]byte
	// Inbounds lists all client-facing proxy/tunnel inbounds.
	Inbounds []Inbound
	// Overlay is the node-to-node AmneziaWG interface used for inter-node
	// hops (entry→exit, sprint-5 plan §7 p.5); nil means no overlay.
	Overlay *Overlay
	// Outbounds lists named egress paths for connections terminated by
	// inbounds. Empty means a single implicit direct egress.
	Outbounds []Outbound
	// ProbeSink configures the in-engine probe-sink HTTP target.
	ProbeSink ProbeSink
	// ExtOutbounds are the provider egresses of the gateway seats this node
	// holds (ADR-0032 §6), sorted by Tag.
	ExtOutbounds []ExtOutbound `json:",omitempty"`
}

// Inbound describes one server listener and its authorized device slots.
type Inbound struct {
	// Tag uniquely names the inbound among inbounds and outbounds and appears
	// in SessionInfo.Inbound.
	Tag string
	// Transport selects the server protocol and framing.
	Transport TransportKind
	// ListenAddr is the bind address; the zero Addr binds all addresses.
	// An address inside the overlay network must be the node's own overlay
	// address.
	ListenAddr netip.Addr
	// ListenPort is the port to bind on Transport.Network(); unique per
	// (network, address, port), where an unspecified address conflicts with
	// every address.
	ListenPort uint16
	// Params holds the typed transport parameters for Transport.
	Params TransportParams
	// Outbound is the tag of the egress used by connections from this
	// inbound; empty selects the implicit direct egress. Connections whose
	// destination lies inside the overlay always go through the overlay.
	Outbound string
	// Users lists authorized device slots, strictly sorted by Key.
	Users []User
}

// User is one authorized device slot on an inbound.
type User struct {
	// Key is the slot key `<uid_N hex>:<d decimal>` (ADR-0030 §1, see
	// FormatUserKey), unique within an inbound.
	Key string
	// Creds is the installed credential set of the slot (CONTROL_PLANE §5.1a
	// installed_set): one or more credentials, strictly sorted by
	// Credential.Compare. Several credentials coexist during grace windows.
	// Every credential identity (UUID, Hysteria2 password, AWG public key)
	// is unique across the whole inbound.
	Creds []Credential
}

// Credential holds one derived protocol-specific credential of a slot.
// Exactly the fields of the inbound's transport are set:
//   - RealityVision, XHTTP: UUID;
//   - Hysteria2: Password;
//   - AmneziaWG: AWGPublicKey, AllowedAddrs and optionally AWGPresharedKey.
//
// UUID, Password and AWGPresharedKey are secrets: Credential redacts them in
// String, GoString and LogValue.
type Credential struct {
	// UUID is the VLESS user UUID in canonical lowercase 8-4-4-4-12 form.
	UUID string
	// Password is the Hysteria2 authentication password (1..255 bytes, no
	// control characters).
	Password string
	// AWGPublicKey is the standard-base64 32-byte X25519 peer public key.
	AWGPublicKey string
	// AWGPresharedKey is an optional standard-base64 32-byte preshared key.
	AWGPresharedKey string
	// AllowedAddrs is the peer's tunnel addresses: one /32 IPv4 and/or one
	// /128 IPv6, inside the inbound's pools.
	AllowedAddrs []netip.Prefix
}

// ProbeSink configures the probe-sink HTTP target that clients reach through
// a proxy or tunnel (ClientView.ProbeSink, ADR-0030 §4). The engine serves it
// in-process: a proxied connection to any of Addrs on Port is answered by the
// sink, so it binds no host socket and does not take part in port
// uniqueness. When ClientView.ProbeSink.address is omitted clients target the
// exit's overlay address, so Addrs then must include it.
type ProbeSink struct {
	Enabled bool
	// Port is the in-tunnel HTTP port (ClientView.ProbeSink.port).
	Port uint16
	// Addrs are the answered destination addresses, strictly sorted: loopback
	// addresses and/or the node's own overlay addresses.
	Addrs []netip.Addr
	// Paths is the served path set, strictly sorted; empty means
	// DefaultProbePaths. Only paths from DefaultProbePaths are allowed.
	Paths []string
}

// Probe-sink paths (ADR-0030 §4): GET /generate_204 → 204; GET /ping → 200
// "ok\n"; GET /bytes/<n> → n bytes (n ≤ 256 MiB); GET /hold?seconds=S&rate=B →
// a continuous stream for stall detection.
const (
	ProbePathBytes       = "/bytes/<n>"
	ProbePathGenerate204 = "/generate_204"
	ProbePathHold        = "/hold"
	ProbePathPing        = "/ping"
)

// DefaultProbePaths returns the ClientView default probe path set, sorted.
func DefaultProbePaths() []string {
	return []string{ProbePathBytes, ProbePathGenerate204, ProbePathHold, ProbePathPing}
}

// AddrFamily identifies the IP address family of a remote client endpoint.
// SessionInfo stores only the family, never client IP addresses or ports.
type AddrFamily string

// Address families reported in SessionInfo.
const (
	AddrFamilyIPv4    AddrFamily = "ipv4"
	AddrFamilyIPv6    AddrFamily = "ipv6"
	AddrFamilyUnknown AddrFamily = "unknown"
)

// SessionInfo describes one live session on the server engine.
//
// Privacy invariant: SessionInfo must never store or expose client IP
// addresses or source ports — only the user slot key, inbound tag, and
// remote IP address family.
type SessionInfo struct {
	UserKey      string     // uid_N:d
	Inbound      string     // inbound tag
	RemoteFamily AddrFamily // ipv4, ipv6, or unknown; no client IPs stored
}

// ServerEngine is contract C8 (docs/ARCHITECTURE.md §3): the in-process
// control boundary implemented by meshbox (via an adapter in server/ or
// engine/) and driven by meshd.
type ServerEngine interface {
	// Apply converges the running engine in-process to desired without
	// restarting the process or disrupting unaffected users. desired must
	// pass Validate; otherwise Apply returns an ErrInvalidNode error and
	// changes nothing.
	//
	// Semantics:
	//   - Idempotent: applying an equal DesiredNode succeeds as a no-op.
	//   - User changes are atomic: the slot and credential sets of all kept
	//     inbounds switch together, or not at all on error.
	//   - Listener changes (inbounds, Overlay, Outbounds) are best-effort
	//     with rollback. An inbound whose Tag, Transport, Network, ListenAddr
	//     and ListenPort are unchanged keeps its listener and live sessions;
	//     its Params are updated in place. New listeners are bound before old
	//     ones are closed. If a step fails, the engine restores the previous
	//     DesiredNode and returns the error; if the restore also fails, the
	//     error wraps ErrApplyPartial and the caller must retry Apply.
	//   - Revocation SLA: within RevocationSLA after Apply returns, the
	//     engine terminates every live session that desired no longer
	//     authorizes: sessions of a removed inbound, all sessions of a Key
	//     removed from an inbound, and sessions authenticated by a
	//     credential no longer in its slot's Creds (not Equal to any member).
	//     Sessions of credentials that remain in the set survive, which is
	//     what makes grace windows work.
	Apply(ctx context.Context, desired DesiredNode) error

	// KillSessions forcibly terminates all live sessions for userKey (uid_N:d)
	// across all inbounds and returns the number of terminated sessions.
	KillSessions(ctx context.Context, userKey string) (int, error)

	// Sessions returns a snapshot of currently active sessions without client
	// IP addresses or ports.
	Sessions(ctx context.Context) ([]SessionInfo, error)

	// Close stops the engine, closes all listeners and active sessions, and
	// releases resources.
	Close() error
}
