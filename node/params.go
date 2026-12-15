package node

import "net/netip"

// TransportParams holds the typed parameters of one inbound. Exactly the
// structs required by the inbound's transport are set:
//   - RealityVision: Reality;
//   - XHTTP: Reality and XHTTP;
//   - Hysteria2: Hysteria2;
//   - AmneziaWG: AWG.
type TransportParams struct {
	Reality   *RealityParams
	XHTTP     *XHTTPParams
	Hysteria2 *Hysteria2Params
	AWG       *AWGParams
}

// RealityParams configures the Reality TLS camouflage layer.
type RealityParams struct {
	// Dest is the camouflage target as host:port, e.g. "www.example.com:443".
	Dest string
	// ServerNames are the accepted SNI values: lowercase DNS names, strictly
	// sorted, at least one.
	ServerNames []string
	// PrivateKey references the node-local X25519 Reality private key; the
	// public half is published as oplog Node.reality.public_key.
	PrivateKey KeyRef
	// ShortIDs are the accepted short ids, each 1..8 bytes encoded as
	// lowercase hex (2..16 characters, even length), strictly sorted, at
	// least one. Same set as oplog Node.reality.short_ids.
	ShortIDs []string
}

// XHTTPMode is the XHTTP upload mode.
type XHTTPMode string

// XHTTP upload modes supported by the meshbox server (sprint-5 plan §7 p.4).
const (
	XHTTPStreamUp XHTTPMode = "stream-up"
	XHTTPPacketUp XHTTPMode = "packet-up"
)

// XHTTPParams configures the XHTTP framing (over TCP/H2 + Reality).
type XHTTPParams struct {
	// Path is the HTTP path prefix; it starts with "/" and has no spaces.
	Path string
	// Mode is the upload mode.
	Mode XHTTPMode
}

// Hysteria2ObfsKind selects Hysteria2 packet obfuscation.
type Hysteria2ObfsKind string

// Hysteria2 obfuscation kinds.
const (
	Hysteria2ObfsNone       Hysteria2ObfsKind = ""
	Hysteria2ObfsSalamander Hysteria2ObfsKind = "salamander"
)

// Hysteria2Params configures a Hysteria2 inbound.
type Hysteria2Params struct {
	// Cert references the node-local TLS certificate and key pair; its
	// SHA-256 is published as oplog Node.hysteria2.cert_sha256.
	Cert KeyRef
	// Obfs selects obfuscation; ObfsPassword references its shared password
	// and is set if and only if Obfs is not Hysteria2ObfsNone.
	Obfs         Hysteria2ObfsKind
	ObfsPassword KeyRef
}

// AWGObfs holds the AmneziaWG obfuscation parameters (oplog Node.awg.obfs).
// The zero value means plain WireGuard framing. Constraints follow
// amneziawg-go: Jc ≤ 128; if Jc > 0 then 0 < Jmax ≤ 1280 and Jmin ≤ Jmax;
// S1 ≤ 1132; S2 ≤ 1188; S1+56 ≠ S2; H1..H4 are either all zero or pairwise
// distinct and ≥ 5.
type AWGObfs struct {
	Jc, Jmin, Jmax uint16
	S1, S2         uint16
	H1, H2, H3, H4 uint32
}

// AWGParams configures a client-facing AmneziaWG inbound.
type AWGParams struct {
	// PrivateKey references the node-local X25519 interface private key; the
	// public half is published as oplog Node.awg.public_key.
	PrivateKey KeyRef
	// Pool4 and Pool6 are the masked client address pools (oplog
	// Node.awg.ipv4_pool / ipv6_pool); at least one is set.
	Pool4, Pool6 netip.Prefix
	// Addr4 and Addr6 are the server tunnel addresses, set if and only if the
	// pool of the same family is set, and inside it.
	Addr4, Addr6 netip.Addr
	// MTU is the tunnel MTU, 1280..1500.
	MTU uint16
	// Obfs holds the obfuscation parameters.
	Obfs AWGObfs
}

// Overlay is the node-to-node AmneziaWG interface. Client traffic reaches
// another node's overlay address (for example an exit's inbound bound to its
// overlay address) through it, without nested TLS.
type Overlay struct {
	// Interface is the interface name: 1..15 bytes of [A-Za-z0-9_.-].
	Interface string
	// ListenPort is the UDP port; it takes part in port uniqueness with an
	// unspecified address.
	ListenPort uint16
	// PrivateKey references the node-local overlay X25519 private key.
	PrivateKey KeyRef
	// Addr4 and Addr6 are the node's own overlay addresses with the length of
	// the overlay network (e.g. 10.250.0.1/24); at least one is set.
	Addr4, Addr6 netip.Prefix
	// MTU is the tunnel MTU, 1280..1500.
	MTU uint16
	// Obfs holds the obfuscation parameters shared by all overlay peers.
	Obfs AWGObfs
	// Gateway makes this node forward and masquerade traffic that overlay
	// peers send through it to the Internet (exit role).
	Gateway bool
	// Peers are the other nodes, strictly sorted by NodeID.
	Peers []OverlayPeer
	// Routes are extra prefixes routed into the overlay via a peer, strictly
	// sorted by Dst and non-overlapping.
	Routes []OverlayRoute
}

// OverlayPeer is one remote node on the overlay.
type OverlayPeer struct {
	// NodeID is the peer's node_id as 64 lowercase hex characters.
	NodeID string
	// PublicKey is the standard-base64 32-byte X25519 overlay public key.
	PublicKey string
	// Endpoint is the peer's public UDP endpoint; the zero value means the
	// peer initiates the handshake.
	Endpoint netip.AddrPort
	// AllowedAddrs are the peer's overlay addresses: one /32 IPv4 and/or one
	// /128 IPv6 inside the overlay network.
	AllowedAddrs []netip.Prefix
	// KeepaliveSec is the persistent keepalive interval; 0 disables it.
	KeepaliveSec uint16
}

// OverlayRoute routes Dst into the overlay via the peer Via (a NodeID).
type OverlayRoute struct {
	Dst netip.Prefix
	Via string
}

// OutboundKind selects how an outbound leaves the node.
type OutboundKind string

// Outbound kinds.
const (
	// OutboundDirect dials destinations from the host network.
	OutboundDirect OutboundKind = "direct"
	// OutboundOverlay sends traffic through the overlay to the Peer node,
	// which must act as Overlay.Gateway (entry→exit hop).
	OutboundOverlay OutboundKind = "overlay"
)

// Outbound is a named egress path selected by Inbound.Outbound.
type Outbound struct {
	// Tag is unique among inbounds and outbounds.
	Tag  string
	Kind OutboundKind
	// Peer is the overlay peer NodeID for OutboundOverlay; empty otherwise.
	Peer string
}
