package sim

import (
	"slices"

	"meshvpn.local/core/env"
)

// NetConfig describes the simulated network. It may be changed between
// events; changes apply to messages sent afterwards.
type NetConfig struct {
	// Loss is the probability that a message is dropped.
	Loss float64
	// Dup is the probability that a message is delivered twice (each copy
	// gets its own delay).
	Dup float64
	// MinDelay and MaxDelay bound the uniform base delay in ms. Messages
	// with independent random delays are reordered naturally.
	MinDelay, MaxDelay int64
	// TailProb is the probability that a message gets an extra delay
	// uniform in [0, TailDelay] ms: a long tail that causes heavy
	// reordering (retransmits, bufferbloat, a slow relay on the path).
	TailProb  float64
	TailDelay int64
	// Bandwidth in bytes per second; 0 means unlimited. A message of n
	// bytes gets an extra n*1000/Bandwidth ms of delay (serialization
	// time). There is no queueing model: concurrent messages on a link
	// do not slow each other down, and a small message may overtake a
	// large one sent earlier, as on separate streams.
	Bandwidth int64
}

// MinDelay is the base latency and MaxDelay-MinDelay the jitter of a
// link; together with Loss, Dup, the tail and Bandwidth this is the full
// per-link configuration (see SetLink).

// DefaultNet is a reliable network with 1–50 ms delay.
func DefaultNet() NetConfig { return NetConfig{MinDelay: 1, MaxDelay: 50} }

// link is a directed pair of nodes.
type link struct{ from, to env.NodeID }

// SetLink overrides Net for messages sent from -> to (one direction
// only; call it twice for a symmetric link). It applies to messages sent
// afterwards.
func (s *Sim) SetLink(from, to env.NodeID, c NetConfig) {
	s.node(from)
	s.node(to)
	if s.links == nil {
		s.links = map[link]NetConfig{}
	}
	s.links[link{from, to}] = c
}

// ClearLink removes the override for from -> to.
func (s *Sim) ClearLink(from, to env.NodeID) { delete(s.links, link{from, to}) }

// ClearLinks removes all per-link overrides.
func (s *Sim) ClearLinks() { s.links = nil }

// LinkConfig returns the configuration used for messages from -> to.
func (s *Sim) LinkConfig(from, to env.NodeID) NetConfig {
	if c, ok := s.links[link{from, to}]; ok {
		return c
	}
	return s.Net
}

// Block makes the one-way link from -> to drop every message (an
// asymmetric partition: to -> from still works unless blocked too).
// Like Partition, it is checked at send and at delivery time.
func (s *Sim) Block(from, to env.NodeID) {
	s.node(from)
	s.node(to)
	if s.blocked == nil {
		s.blocked = map[link]bool{}
	}
	s.blocked[link{from, to}] = true
	s.trace.record(s.now, evPartition, from, to, 1, nil)
}

// Unblock reverses Block for from -> to.
func (s *Sim) Unblock(from, to env.NodeID) {
	delete(s.blocked, link{from, to})
	s.trace.record(s.now, evPartition, from, to, 2, nil)
}

func (s *Sim) delay(c NetConfig, size int) int64 {
	d := c.MinDelay
	if c.MaxDelay > c.MinDelay {
		d += s.rng.Int64N(c.MaxDelay - c.MinDelay + 1)
	}
	if c.TailProb > 0 && c.TailDelay > 0 && s.rng.Float64() < c.TailProb {
		d += s.rng.Int64N(c.TailDelay + 1)
	}
	if c.Bandwidth > 0 {
		d += int64(size) * 1000 / c.Bandwidth
	}
	return max(d, 0)
}

// Partition splits the network: nodes in the same group can talk, nodes
// in different groups cannot. Nodes not listed in any group are isolated
// from everyone. A message is dropped if its endpoints are separated at
// send time or at delivery time.
func (s *Sim) Partition(groups ...[]env.NodeID) {
	s.groups = map[env.NodeID]int{}
	var digest uint64
	for gi, g := range groups {
		ids := slices.Clone(g)
		slices.Sort(ids)
		for _, id := range ids {
			s.node(id)
			s.groups[id] = gi + 1
			digest = digest*31 + uint64(gi+1)
			for i := 0; i < len(id); i++ {
				digest = digest*131 + uint64(id[i])
			}
		}
	}
	s.trace.record(s.now, evPartition, "", "", digest, nil)
}

// Heal removes all partitions, including one-way blocks. Per-link
// configs (SetLink) stay.
func (s *Sim) Heal() {
	s.groups = nil
	s.blocked = nil
	s.trace.record(s.now, evPartition, "", "", 0, nil)
}

// Connected reports whether messages from a to b can currently pass:
// a and b are in the same partition group and a -> b is not blocked.
func (s *Sim) Connected(a, b env.NodeID) bool {
	if s.blocked[link{a, b}] {
		return false
	}
	if s.groups == nil {
		return true
	}
	ga, gb := s.groups[a], s.groups[b]
	return ga != 0 && ga == gb
}

func (s *Sim) send(from, to env.NodeID, msg []byte) {
	c := s.LinkConfig(from, to)
	dst, ok := s.nodes[to]
	if !ok || !s.Connected(from, to) || s.rng.Float64() < c.Loss {
		s.trace.record(s.now, evDrop, from, to, 0, msg)
		return
	}
	s.trace.record(s.now, evSend, from, to, 0, msg)
	copies := 1
	if c.Dup > 0 && s.rng.Float64() < c.Dup {
		copies = 2
	}
	for range copies {
		payload := slices.Clone(msg)
		s.push(&event{at: s.now + s.delay(c, len(msg)), fn: func() { s.deliver(from, dst, payload) }})
	}
}

// deliver hands a message to its receiver if the receiver is up and still
// reachable. Delivery is not tied to the receiver's incarnation: a node
// that restarted while a message was in flight receives it, as on a real
// network.
func (s *Sim) deliver(from env.NodeID, dst *nodeState, msg []byte) {
	if !dst.up || dst.handler == nil || !s.Connected(from, dst.id) {
		s.trace.record(s.now, evDrop, from, dst.id, 1, msg)
		return
	}
	s.trace.record(s.now, evDeliver, from, dst.id, 0, msg)
	dst.handler(from, msg)
}
