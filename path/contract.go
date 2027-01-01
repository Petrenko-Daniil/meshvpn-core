// Package path is the client's path engine: a pure, deterministic decision
// kernel that chooses a path (a chain of hops) for every new connection,
// tracks path readiness and tells the dataplane what to probe and what to
// close (plan v3 §2.2–2.3, CLIENT.md §3–4).
//
// This file is contract C10 (ARCHITECTURE §3): the types shared by core/path
// and the client engine (client/engine, ADR-0023). core/path never imports the
// engine; the engine implements Dataplane and calls Decider. Everything here
// is plain data so that core/sim can drive the kernel with scripted events.
package path

import (
	"context"
	"errors"
	"time"
)

// PathID names a candidate path: hop sequence plus the client→entry transport.
// It is stable across bundle updates as long as the hops and transport are.
type PathID string //nolint:revive // name fixed by contract C10 (CLIENT.md 3.4)

// ConnID names one application connection carried by the dataplane.
type ConnID uint64

// SocketID names one outer transport socket (client → first hop).
type SocketID uint64

// ProbeID names one probe started by Dataplane.Probe.
type ProbeID uint64

// ReasonCode explains a decision or an action; `meshvpn explain` shows it.
type ReasonCode string

// Reason codes used by the kernel and the dataplane. New codes may be added;
// consumers must treat unknown codes as opaque text.
const (
	ReasonPrimary      ReasonCode = "primary"       // best healthy path of the class
	ReasonBackup       ReasonCode = "backup"        // primary is suspect/failed
	ReasonExitPinned   ReasonCode = "exit-pinned"   // soft exit pinning for the destination
	ReasonUpgrade      ReasonCode = "upgrade"       // a better path held its gain long enough
	ReasonDialFailed   ReasonCode = "dial-failed"   // hard failure: RST, handshake error, connect timeout
	ReasonStall        ReasonCode = "stall"         // outer socket or connection made no progress
	ReasonLatency      ReasonCode = "latency"       // latency regression over the window
	ReasonProbeFailed  ReasonCode = "probe-failed"  // confirming probe failed
	ReasonRecovered    ReasonCode = "recovered"     // stability window passed
	ReasonNoPath       ReasonCode = "no-path"       // nothing satisfies the hard constraints
	ReasonPathsChanged ReasonCode = "paths-changed" // candidate set replaced
	ReasonClosed       ReasonCode = "closed"        // normal end of a connection by either side
)

// TrafficClass selects the cost function and policy (ROUTING §8.2).
type TrafficClass string

// Traffic classes.
const (
	ClassInteractive TrafficClass = "interactive" // short requests, web
	ClassBulk        TrafficClass = "bulk"        // downloads
	ClassRealtime    TrafficClass = "realtime"    // calls, games (needs UDP)
	ClassSticky      TrafficClass = "sticky"      // banks, social: exit changes are costly
)

// Network is the L4 protocol of a connection.
type Network string

// Networks.
const (
	NetTCP Network = "tcp"
	NetUDP Network = "udp"
)

// ConnMeta describes a new connection at decision time. Destination is the
// eTLD+1 (or the IP literal) only: per-destination history never leaves the
// device (plan v3 §2.3, privacy).
type ConnMeta struct {
	Conn        ConnID
	Network     Network
	Destination string
	Class       TrafficClass
}

// Decision is the kernel's answer for one new connection.
type Decision struct {
	// Path is the path to dial first. Empty with Reject set means no path.
	Path PathID
	// Backup, if non-empty, is dialed in parallel after HedgeDelay when the
	// first dial has not completed (hedged dial, S10: needed for ≤1 s).
	Backup     PathID
	HedgeDelay time.Duration
	Reason     ReasonCode
	Reject     bool
}

// Decider is implemented by core/path and called by the engine's `mesh`
// outbound for every new connection. It must not block or do I/O.
// Implementations need not be safe for concurrent use: the agent loop
// serialises Route, Observe and Tick (one lock around the kernel).
type Decider interface {
	Route(m ConnMeta) Decision
}

// Hop is one hop of a path as the dataplane needs it to build an outbound.
// Transport details are opaque to the kernel: it compares and costs paths
// by PathID, class constraints and observations only.
type Hop struct {
	Node      string // logical node id (ClientView), never a public address
	Transport string // transport profile id for the client→first-hop edge; empty for inner hops
}

// PathSpec is a path the dataplane must be ready to carry.
type PathSpec struct { //nolint:revive // name fixed by contract C10 (CLIENT.md 3.4)
	ID       PathID
	Hops     []Hop
	CarryUDP bool // false if any hop cannot carry UDP (e.g. naive)
	Warm     bool // keep one warm connection to the entry (warm standby)
	// Domain names the failure domains of the client→entry edge. The zero
	// value is valid (callers written before failure domains): the entry endpoint then
	// defaults to the entry node id and the other keys are unknown.
	Domain Domain
}

// Domain describes what a censor sees of the client→entry edge of a path.
// Paths that share a key tend to fail together: an address block hits every
// path to the endpoint, a per-protocol freeze every path with the same
// endpoint and L4 protocol, an SNI block every path with that camouflage
// name, a fingerprint block every path of the transport family.
//
// All keys are opaque to the kernel: it only compares them for equality
// (SharedDomains) and never reports them, so the dataplane may pass digests
// instead of addresses. An empty key is unknown and is never shared.
type Domain struct {
	// Endpoint is the entry address or host name as dialled (IP or host).
	// Empty means the entry node id (Hops[0].Node).
	Endpoint string
	// L4 is the outer transport protocol (tcp | udp). It is counted only
	// together with Endpoint: "all TCP" is not a failure domain.
	L4 Network
	// Family is the transport family: reality, xhttp, hysteria2, ...
	Family string
	// SNI is the camouflage name: TLS or QUIC SNI, or the HTTP host.
	SNI string
}

// SharedDomains returns how many failure domains two paths share, 0–4: the
// entry endpoint, the endpoint with the same L4 protocol, the transport
// family and the camouflage name. The kernel uses it as a distance: after a
// failure the backup comes from the path sharing the fewest domains with it.
func SharedDomains(a, b PathSpec) int {
	n := 0
	ea, eb := a.endpoint(), b.endpoint()
	if ea != "" && ea == eb {
		n++
		if a.Domain.L4 != "" && a.Domain.L4 == b.Domain.L4 {
			n++
		}
	}
	if a.Domain.Family != "" && a.Domain.Family == b.Domain.Family {
		n++
	}
	if a.Domain.SNI != "" && a.Domain.SNI == b.Domain.SNI {
		n++
	}
	return n
}

func (s PathSpec) endpoint() string {
	if s.Domain.Endpoint != "" {
		return s.Domain.Endpoint
	}
	if len(s.Hops) > 0 {
		return s.Hops[0].Node
	}
	return ""
}

// ProbeKind selects the probe depth.
type ProbeKind int

const (
	// ProbeLight is a small request to the exit's /generate_204 inside the path.
	ProbeLight ProbeKind = iota
	// ProbeDeep downloads at least DeepBytes (≥64 KiB, S10: freezes hit after ~16 KiB).
	ProbeDeep
)

// ProbeSpec bounds one probe. Timeout is independent from the hedge delay
// (S10 lesson: sharing them made probes fail under load). The dataplane must
// honour Timeout: a deep probe that confirms a suspected freeze gets a short
// one derived from the path's RTT, and a result after it is a failure.
type ProbeSpec struct {
	// ID is chosen by the kernel and unique per kernel instance. The
	// dataplane must echo it in ProbeResult.Probe (and should return it from
	// Dataplane.Probe): the kernel matches a result to the probe it asked
	// for and ignores results of probes it no longer waits for (lost,
	// superseded), so a late answer cannot complete a newer probe.
	ID        ProbeID
	Kind      ProbeKind
	Timeout   time.Duration
	DeepBytes uint32
	// NewHandshake allows a new TLS handshake to the entry. When false the
	// probe must ride an already open connection to the entry (probe
	// budget): the dataplane's kept probe connection of the path, or, while
	// the path carries connections or is warm, a probe connection the
	// dataplane opens once and keeps (a multiplexing transport rides the
	// open outer connection). With nothing open the result is CauseNoConn.
	// A probe that rides an open connection does not see handshakes being
	// dropped (a silent ClientHello drop): the kernel asks for a new
	// handshake when the handshake is what it tests (dial-failed,
	// dial-slow).
	NewHandshake bool
	// Egress asks a deep probe to also get an answer from beyond the exit.
	// The probe target lives on the exit itself, so a path whose exit cannot
	// reach the internet (or that silently drops the application's traffic
	// behind it) passes every other check. The kernel sets it when
	// application traffic goes unanswered, and until the path passes it.
	Egress bool
}

// Event is an observation from the dataplane. Exactly one pointer field is
// set. At is filled by the agent loop from the injected Clock, not by the
// engine, so that core/sim can replay the same stream.
type Event struct {
	At          time.Time
	ConnOpened  *ConnOpened
	ConnSample  *ConnSample
	SocketInfo  *SocketSample
	ConnClosed  *ConnClosed
	DialFailed  *DialFailed
	ProbeResult *ProbeResult
	UDPSilent   *UDPSilent
}

// UDPSilent reports that the application UDP flows of Path kept sending for
// Wait without one packet back. UDP flows are not tracked connections: many
// never get a reply on a working path, so this only asks for a check.
type UDPSilent struct {
	Path PathID
	Wait time.Duration
}

// ConnOpened reports that a connection was established over Path (after the dial).
type ConnOpened struct {
	Conn     ConnID
	Path     PathID
	DialTime time.Duration
	Hedged   bool // the backup won the hedged dial
}

// ConnSample is a periodic snapshot of one application connection.
type ConnSample struct {
	Conn             ConnID
	Path             PathID
	TxBytes, RxBytes uint64
	LastRx           time.Time // zero if nothing received yet
	PendingSince     time.Time // first write not followed by a read; zero if none
}

// SocketSample is a snapshot of an outer socket (Linux TCP_INFO). It is blind
// on pure downloads (S10): the kernel must not rely on it alone.
type SocketSample struct {
	Socket     SocketID
	Path       PathID
	Unacked    uint32
	LastAckAgo time.Duration
	RTT        time.Duration
	Retrans    uint32
}

// ConnClosed reports that the connection ended (either side, or Dataplane.Close).
type ConnClosed struct {
	Conn   ConnID
	Path   PathID
	Reason ReasonCode
}

// DialFailed is a hard failure on one path.
type DialFailed struct {
	Conn    ConnID
	Path    PathID
	Elapsed time.Duration
	Cause   string // rst | handshake | timeout | other
}

// ProbeResult is the outcome of Dataplane.Probe.
type ProbeResult struct {
	Probe ProbeID // ProbeSpec.ID of the probe this answers
	Path  PathID
	Kind  ProbeKind
	OK    bool
	RTT   time.Duration // time to first byte
	Bytes uint32
	Cause string // empty when OK; CauseNoConn is not a path failure
}

// CauseNoConn is the ProbeResult.Cause of a probe with NewHandshake=false
// when no connection to the entry is open: the probe fails at once without
// touching the network, and the kernel does not count it against the path.
const CauseNoConn = "no-conn"

// CauseNoEgress is the ProbeResult.Cause of a probe with Egress set whose
// probe target answered while nothing beyond the exit did.
const CauseNoEgress = "no-egress"

// Closed, address-free probe failure stage codes (spec/telemetry/README.md).
// They use hyphens only (never underscores) so deployed authorities accept
// them unchanged. Path-state logic treats all of them identically to any
// other non-OK failure except CauseNoConn and CauseNoEgress.
const (
	CauseTCPTimeout       = "tcp-timeout"
	CauseTCPRefused       = "tcp-refused"
	CauseTCPReset         = "tcp-reset"
	CauseHandshakeTimeout = "handshake-timeout"
	CauseHandshakeFailed  = "handshake-failed"
	CauseNoResponse       = "no-response"
	CauseCutAfter16KB     = "cut-after-16kb"
	CauseUnexpectedEOF    = "unexpected-eof"
)

// ErrUnsupported is returned by Dataplane.Migrate until milestone D.
var ErrUnsupported = errors.New("path: operation not supported by this dataplane")

// Dataplane is implemented by the client engine (contract C10). All methods
// are safe for concurrent use.
type Dataplane interface {
	// EnsurePaths materialises hop instances for these paths and releases
	// the ones not listed. Idempotent; must not break connections on kept paths.
	EnsurePaths(ctx context.Context, paths []PathSpec) error
	// Probe starts a probe over a path; the result arrives as an Event.
	Probe(ctx context.Context, path PathID, spec ProbeSpec) (ProbeID, error)
	// CloseConn terminates one connection; the application side sees EOF/RST.
	CloseConn(conn ConnID, reason ReasonCode) error
	// ClosePath terminates every connection currently carried by the path.
	ClosePath(path PathID, reason ReasonCode) error
	// Migrate moves a live connection to another path without the application
	// noticing. Returns ErrUnsupported until milestone D (resumable session).
	Migrate(conn ConnID, to PathID) error
	// Events delivers observations. The channel is closed on shutdown.
	Events() <-chan Event
}
