// Package rpc adds request/response calls with correlation IDs and
// timeouts on top of the datagram env.Network, so that sync protocols
// shaped like CONTROL_PLANE §8 (Offer -> Chain / Log / Snapshot) can be
// written once and run both in the simulator and in production.
//
// Semantics are those of a lossy network, made explicit:
//   - A call completes exactly once: with the first matching response, or
//     with ErrTimeout when its timer fires first. Responses that arrive
//     after the timeout are dropped and counted (Stats.Late); duplicates
//     and responses nobody waits for are dropped and counted too.
//   - Requests may be lost, duplicated or delivered after the caller gave
//     up, so handlers must be idempotent or deduplicate themselves.
//   - The timeout is measured on the caller's env.Clock and fixed when
//     Call is made (see env.Clock.AfterFunc).
//
// Like everything written against env, an Endpoint is used from the
// node's single logical thread only and does not start goroutines.
package rpc

import (
	"encoding/binary"
	"errors"

	"meshvpn.local/core/env"
)

// ErrTimeout is passed to a call's callback when no response arrived in
// time.
var ErrTimeout = errors.New("rpc: timeout")

// Frame kinds, the first byte of every datagram sent by an Endpoint.
const (
	kindOneway   byte = 1
	kindRequest  byte = 2
	kindResponse byte = 3
)

// lateWindow is how many timed-out call IDs are remembered to tell late
// responses apart from unmatched ones. Only the counters depend on it.
const lateWindow = 1024

// Callback receives the outcome of a call: a response or ErrTimeout.
type Callback func(resp []byte, err error)

// ServeFunc handles a request. It must call reply at most once, now or
// later (e.g. from a timer); further calls are ignored. Not calling it
// makes the caller time out.
type ServeFunc func(from env.NodeID, req []byte, reply func(resp []byte))

// Stats counts what an Endpoint dropped or completed.
type Stats struct {
	Calls     uint64 // calls made
	OK        uint64 // calls completed with a response
	Timeouts  uint64 // calls completed with ErrTimeout
	Late      uint64 // responses for calls that had already timed out
	Unmatched uint64 // other responses nobody waited for (duplicates, strangers)
	Malformed uint64 // undecodable frames
	NoHandler uint64 // requests or one-way messages with no handler set
}

type call struct {
	to    env.NodeID
	cb    Callback
	timer env.Timer
}

// Endpoint multiplexes calls, served requests and one-way messages over
// one env.Network.
type Endpoint struct {
	e       env.Env
	next    uint64
	pending map[uint64]*call // looked up only, never iterated
	late    map[uint64]env.NodeID
	lateIDs []uint64 // FIFO of keys in late, for eviction
	serve   ServeFunc
	oneway  env.Handler
	stats   Stats
}

// New creates an Endpoint and installs it as e.Network's handler. The
// first correlation ID is drawn from e.Rand, so IDs of a restarted node
// do not collide with responses still in flight to its previous
// incarnation.
func New(e env.Env) *Endpoint {
	ep := &Endpoint{
		e:       e,
		next:    e.Rand.Uint64(),
		pending: map[uint64]*call{},
		late:    map[uint64]env.NodeID{},
	}
	e.Network.Handle(ep.receive)
	return ep
}

// Serve sets the request handler, replacing any previous one.
func (ep *Endpoint) Serve(h ServeFunc) { ep.serve = h }

// HandleOneway sets the handler for one-way messages sent with Send.
func (ep *Endpoint) HandleOneway(h env.Handler) { ep.oneway = h }

// Send sends a one-way message (no response, no timeout).
func (ep *Endpoint) Send(to env.NodeID, msg []byte) {
	ep.e.Network.Send(to, frame(kindOneway, 0, msg))
}

// Call sends req to node to and arranges for cb to be called exactly
// once: with the response, or with ErrTimeout after timeout ms of local
// time. timeout must be positive. cb is never called from within Call.
func (ep *Endpoint) Call(to env.NodeID, req []byte, timeout int64, cb Callback) {
	if timeout <= 0 {
		panic("rpc: Call with non-positive timeout")
	}
	ep.next++
	id := ep.next
	c := &call{to: to, cb: cb}
	ep.pending[id] = c
	ep.stats.Calls++
	c.timer = ep.e.Clock.AfterFunc(timeout, func() {
		if ep.pending[id] != c {
			return
		}
		delete(ep.pending, id)
		ep.rememberLate(id, to)
		ep.stats.Timeouts++
		cb(nil, ErrTimeout)
	})
	ep.e.Network.Send(to, frame(kindRequest, id, req))
}

// Pending returns the number of calls waiting for a response.
func (ep *Endpoint) Pending() int { return len(ep.pending) }

// Stats returns the counters.
func (ep *Endpoint) Stats() Stats { return ep.stats }

func (ep *Endpoint) rememberLate(id uint64, to env.NodeID) {
	if len(ep.lateIDs) == lateWindow {
		delete(ep.late, ep.lateIDs[0])
		ep.lateIDs = ep.lateIDs[1:]
	}
	ep.late[id] = to
	ep.lateIDs = append(ep.lateIDs, id)
}

func frame(kind byte, id uint64, payload []byte) []byte {
	b := make([]byte, 0, 1+binary.MaxVarintLen64+len(payload))
	b = append(b, kind)
	if kind != kindOneway {
		b = binary.AppendUvarint(b, id)
	}
	return append(b, payload...)
}

func (ep *Endpoint) receive(from env.NodeID, msg []byte) {
	if len(msg) == 0 {
		ep.stats.Malformed++
		return
	}
	kind, rest := msg[0], msg[1:]
	if kind == kindOneway {
		if ep.oneway == nil {
			ep.stats.NoHandler++
			return
		}
		ep.oneway(from, rest)
		return
	}
	id, n := binary.Uvarint(rest)
	if n <= 0 {
		ep.stats.Malformed++
		return
	}
	payload := rest[n:]
	switch kind {
	case kindRequest:
		ep.handleRequest(from, id, payload)
	case kindResponse:
		ep.handleResponse(from, id, payload)
	default:
		ep.stats.Malformed++
	}
}

func (ep *Endpoint) handleRequest(from env.NodeID, id uint64, req []byte) {
	if ep.serve == nil {
		ep.stats.NoHandler++
		return
	}
	done := false
	ep.serve(from, req, func(resp []byte) {
		if done {
			return
		}
		done = true
		ep.e.Network.Send(from, frame(kindResponse, id, resp))
	})
}

func (ep *Endpoint) handleResponse(from env.NodeID, id uint64, resp []byte) {
	c, ok := ep.pending[id]
	if !ok || c.to != from {
		if to, wasLate := ep.late[id]; wasLate && to == from {
			delete(ep.late, id) // count each late call once; the FIFO entry expires on its own
			ep.stats.Late++
		} else {
			ep.stats.Unmatched++
		}
		return
	}
	delete(ep.pending, id)
	c.timer.Stop()
	ep.stats.OK++
	c.cb(resp, nil)
}
