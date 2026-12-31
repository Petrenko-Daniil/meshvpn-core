package sync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/env"
	"meshvpn.local/core/env/rpc"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// RPC message type tags over env/rpc.
const (
	rpcMsgSubmitOp   byte = 1
	rpcMsgSyncDigest byte = 2
	rpcMsgSyncOps    byte = 3
	rpcMsgHealth     byte = 4
	rpcOnewayNotify  byte = 1
)

// NodeConfig configures an authority Node running on env.Env (both in
// deterministic simulation and production datagram-RPC deployments).
type NodeConfig struct {
	NetworkID          chain.Hash
	AuthorityID        [32]byte
	Peers              []env.NodeID // authorized peer IDs on the authenticated env.Network
	InitialAUMs        [][]byte
	SyncIntervalMs     int64
	RequestTimeoutMs   int64
	SyncOpsTimeoutMs   int64
	RateLimiter        *RateLimiter
	IncludeStateDigest bool
}

// maxWithheldReports bounds Node.withheld so repeated withholding by a peer
// cannot grow memory without limit.
const maxWithheldReports = 256

// Node combines an Authority, Store, PeerSession reconciler, and rpc.Endpoint
// over an injected env.Env. It satisfies sim.Node.
type Node struct {
	cfg       NodeConfig
	env       env.Env
	store     *MemStore
	auth      *Authority
	ep        *rpc.Endpoint
	hlc       *hlc.Clock
	peers     []env.NodeID
	inFlight  map[env.NodeID]bool
	withheld  []Result
	negCache  *NegativeCache
	syncTimer env.Timer
	stopped   bool
	startErr  error
}

// NewNode constructs an authority Node with the given config. Call Start(e)
// to boot it against an env.Env.
func NewNode(cfg NodeConfig) *Node {
	if cfg.SyncIntervalMs <= 0 {
		cfg.SyncIntervalMs = DefaultSyncIntervalMs
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = DefaultRequestTimeoutMs
	}
	if cfg.SyncOpsTimeoutMs <= 0 {
		cfg.SyncOpsTimeoutMs = DefaultSyncOpsTimeoutMs
	}
	peers := slices.Clone(cfg.Peers)
	slices.Sort(peers)
	return &Node{
		cfg:      cfg,
		peers:    peers,
		inFlight: map[env.NodeID]bool{},
	}
}

// Start initializes storage, RPC handlers, and the periodic anti-entropy loop.
// A failed load leaves the node offline. See StartError for the cause.
func (n *Node) Start(e env.Env) {
	n.Stop()
	if n.ep != nil {
		n.env.Network.Handle(nil)
	}
	n.env = e
	n.inFlight = map[env.NodeID]bool{}
	n.auth, n.store, n.ep, n.negCache = nil, nil, nil, nil
	// Falling back to an empty store would discard both revocations and
	// the operator's pin, including on a failed restart.
	st, err := n.openStore(e.Storage)
	n.startErr = err
	if err != nil {
		return
	}
	n.stopped = false
	n.store = st
	n.negCache = NewNegativeCache(DefaultNegativeCacheCap)
	n.hlc = hlc.NewClock(e.Clock.Now)
	n.auth = NewAuthority(AuthorityConfig{
		NetworkID:          n.cfg.NetworkID,
		AuthorityID:        n.cfg.AuthorityID,
		Store:              n.store,
		Clock:              e.Clock,
		HLC:                n.hlc,
		RateLimiter:        n.cfg.RateLimiter,
		NegCache:           n.negCache,
		IncludeStateDigest: n.cfg.IncludeStateDigest,
		OnAccepted: func(oplog.Hash) {
			n.notifyPeers()
		},
	})
	n.ep = rpc.New(e)
	n.ep.Serve(n.handleRPC)
	n.ep.HandleOneway(n.handleOneway)
	n.scheduleNextSync()
}

func (n *Node) openStore(storage env.Storage) (*MemStore, error) {
	st, err := OpenStorageStore(storage)
	if err != nil {
		return nil, err
	}
	id, ok := st.NetworkID()
	if !ok && len(n.cfg.InitialAUMs) > 0 {
		// Check the bootstrap Genesis before writing it to a fresh store.
		genesis, err := chain.Decode(n.cfg.InitialAUMs[0])
		if err != nil {
			return nil, err
		}
		id, err = genesis.Hash()
		if err != nil {
			return nil, err
		}
		ok = true
	}
	if ok && id != n.cfg.NetworkID {
		return nil, ErrWrongNetwork
	}
	if _, err := st.AddAUMsAtomic(n.cfg.InitialAUMs); err != nil {
		return nil, err
	}
	return st, nil
}

// StartError reports the most recent startup failure, or nil on success.
func (n *Node) StartError() error { return n.startErr }

// Authority returns the node's Authority handler.
func (n *Node) Authority() *Authority { return n.auth }

// Store returns the node's Store.
func (n *Node) Store() *MemStore { return n.store }

// Endpoint returns the underlying rpc.Endpoint.
func (n *Node) Endpoint() *rpc.Endpoint { return n.ep }

// WithheldReports returns any Results in which a peer withheld ops/AUMs.
func (n *Node) WithheldReports() []Result { return slices.Clone(n.withheld) }

// NegativeCache returns the node's bounded negative cache for failed op copies.
func (n *Node) NegativeCache() *NegativeCache { return n.negCache }

// SubmitLocal submits a signed Op (and optional AUMs) directly to this node's
// Authority as an admin caller, triggering peer sync notification on accept.
func (n *Node) SubmitLocal(op []byte, aums [][]byte) (*SubmitOpResponse, error) {
	if n.stopped || n.auth == nil {
		return nil, ErrUnavailable
	}
	req := &SubmitOpRequest{
		Version:   ProtocolVersion,
		NetworkID: bytes.Clone(n.cfg.NetworkID[:]),
		Op:        op,
		AUMs:      aums,
	}
	return n.auth.SubmitOp(Caller{Role: CallerAdmin, ID: string(n.env.Network.Self())}, req)
}

// TriggerSync immediately starts a reconciliation session with every peer that
// does not already have one in flight.
func (n *Node) TriggerSync() {
	if n.stopped {
		return
	}
	for _, p := range n.peers {
		if p == n.env.Network.Self() || n.inFlight[p] {
			continue
		}
		n.startPeerSync(p)
	}
}

func (n *Node) notifyPeers() {
	for _, p := range n.peers {
		if p == n.env.Network.Self() {
			continue
		}
		n.ep.Send(p, []byte{rpcOnewayNotify})
	}
}

// Stop cancels the periodic anti-entropy timer and prevents rescheduling.
func (n *Node) Stop() {
	n.stopped = true
	if n.syncTimer != nil {
		n.syncTimer.Stop()
		n.syncTimer = nil
	}
}

func (n *Node) scheduleNextSync() {
	if n.stopped {
		return
	}
	jitter := int64(n.env.Rand.IntN(max(1, int(n.cfg.SyncIntervalMs/5))))
	n.syncTimer = n.env.Clock.AfterFunc(n.cfg.SyncIntervalMs+jitter, func() {
		if n.stopped {
			return
		}
		n.TriggerSync()
		n.scheduleNextSync()
	})
}

func (n *Node) startPeerSync(peer env.NodeID) {
	n.inFlight[peer] = true
	tr := &nodeTransport{node: n, ep: n.ep}
	ps := NewPeerSession(n.cfg.NetworkID, peer, n.store, tr).WithNegativeCache(n.negCache)
	ps.Start(func(res Result) {
		if n.ep != tr.ep {
			return
		}
		delete(n.inFlight, peer)
		if len(res.WithheldIDs) > 0 {
			n.withheld = append(n.withheld, res)
			if len(n.withheld) > maxWithheldReports {
				n.withheld = slices.Delete(n.withheld, 0, len(n.withheld)-maxWithheldReports)
			}
		}
	})
}

func (n *Node) handleOneway(from env.NodeID, msg []byte) {
	if n.stopped {
		return
	}
	if _, ok := slices.BinarySearch(n.peers, from); !ok {
		return
	}
	if len(msg) > 0 && msg[0] == rpcOnewayNotify && !n.inFlight[from] {
		n.startPeerSync(from)
	}
}

func (n *Node) handleRPC(from env.NodeID, req []byte, reply func([]byte)) {
	if n.stopped || len(req) == 0 {
		return
	}
	caller := Caller{Role: CallerAnonymous, ID: string(from)}
	if _, ok := slices.BinarySearch(n.peers, from); ok {
		caller.Role = CallerPeerAuthority
	} else if req[0] != rpcMsgHealth {
		status, body := encodeErrResp(ErrUnauthorized)
		reply(frameRPCResponse(status, body))
		return
	}
	var status int
	var body []byte
	switch req[0] {
	case rpcMsgSubmitOp:
		status, body = n.auth.HandleSubmitOpRaw(caller, req[1:])
	case rpcMsgSyncDigest:
		status, body = n.auth.HandleSyncDigestRaw(caller, req[1:])
	case rpcMsgSyncOps:
		status, body = n.auth.HandleSyncOpsRaw(caller, req[1:])
	case rpcMsgHealth:
		status, body = n.auth.HandleHealthRaw(caller)
	default:
		status, body = encodeErrResp(fail(CodeBadFormat, HTTPStatusBadRequest, "unknown rpc message type"))
	}
	reply(frameRPCResponse(status, body))
}

func frameRPCResponse(status int, body []byte) []byte {
	out := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(out[:2], uint16(status)) //nolint:gosec // G115: HTTP status fits in uint16
	copy(out[2:], body)
	return out
}

func unframeRPCResponse(raw []byte) (int, []byte, error) {
	if len(raw) < 2 {
		return 0, nil, fail(CodeBadCBOR, HTTPStatusBadRequest, "truncated rpc frame")
	}
	status := int(binary.BigEndian.Uint16(raw[:2]))
	return status, raw[2:], nil
}

// Keep outstanding calls bound to the endpoint that started the session.
// A timeout from before a restart must not retry against the new replica.
type nodeTransport struct {
	node *Node
	ep   *rpc.Endpoint
}

func (t *nodeTransport) active() bool {
	return t.ep != nil && t.node.ep == t.ep && !t.node.stopped
}

func (t *nodeTransport) SyncDigest(peer env.NodeID, req *SyncDigestRequest, cb func(*SyncDigestResponse, error)) {
	if !t.active() {
		cb(nil, ErrUnavailable)
		return
	}
	raw, err := req.Encode()
	if err != nil {
		cb(nil, err)
		return
	}
	frame := make([]byte, 1+len(raw))
	frame[0] = rpcMsgSyncDigest
	copy(frame[1:], raw)
	t.ep.Call(peer, frame, t.node.cfg.RequestTimeoutMs, func(respBytes []byte, callErr error) {
		if !t.active() {
			cb(nil, ErrUnavailable)
			return
		}
		if callErr != nil {
			cb(nil, callErr)
			return
		}
		status, body, err := unframeRPCResponse(respBytes)
		if err != nil {
			cb(nil, err)
			return
		}
		if status != HTTPStatusOK {
			cb(nil, decodeRemoteError(status, body))
			return
		}
		resp, err := DecodeSyncDigestResponse(body)
		cb(resp, err)
	})
}

func (t *nodeTransport) SyncOps(peer env.NodeID, req *SyncOpsRequest, cb func(*SyncOpsResponse, error)) {
	if !t.active() {
		cb(nil, ErrUnavailable)
		return
	}
	raw, err := req.Encode()
	if err != nil {
		cb(nil, err)
		return
	}
	frame := make([]byte, 1+len(raw))
	frame[0] = rpcMsgSyncOps
	copy(frame[1:], raw)
	t.ep.Call(peer, frame, t.node.cfg.SyncOpsTimeoutMs, func(respBytes []byte, callErr error) {
		if !t.active() {
			cb(nil, ErrUnavailable)
			return
		}
		if callErr != nil {
			cb(nil, callErr)
			return
		}
		status, body, err := unframeRPCResponse(respBytes)
		if err != nil {
			cb(nil, err)
			return
		}
		if status != HTTPStatusOK {
			cb(nil, decodeRemoteError(status, body))
			return
		}
		resp, err := DecodeSyncOpsResponse(body)
		cb(resp, err)
	})
}

func decodeRemoteError(status int, body []byte) error {
	er, err := DecodeErrorResponse(body)
	if err != nil {
		return errors.Join(fail(CodeBadCBOR, status, "malformed error response"), err)
	}
	return &Error{Code: er.Code, Detail: er.Detail, HTTPStatus: status}
}
