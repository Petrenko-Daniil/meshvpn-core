package compile

import (
	"bytes"
	"encoding/binary"
	"net/netip"

	"meshvpn.local/core/creds"
)

// Placeholder pools for creds.Pool, which needs both families: a missing
// family uses a placeholder whose results are discarded.
var (
	placeholder4 = netip.MustParsePrefix("10.0.0.0/16")
	placeholder6 = netip.MustParsePrefix("fd00::/64")
)

// awgAddrs is the resolved AWG address book of one node.
type awgAddrs struct {
	has4, has6 bool
	pool       creds.Pool
	installed  map[creds.Peer]creds.Installed
	conflicts  map[creds.Peer]creds.Conflict
	leases     map[creds.Peer]*Lease // the leases that entered resolution
}

// resolveAWG resolves the pinned leases of node n (ADR-0018, ADR-0030):
// per peer the LWW winner, per address the earliest holder. Conflict losers
// get no IPv4 and no IPv6 (spec/bundle §4.1.1). Leases of other nodes and
// leases outside the pool are ignored. It returns nil when n has no AWG pool.
func resolveAWG(n *Node, leases []Lease) (*awgAddrs, error) {
	if n.AWG == nil || (!n.AWG.Pool4.IsValid() && !n.AWG.Pool6.IsValid()) {
		return nil, nil
	}
	a := &awgAddrs{has4: n.AWG.Pool4.IsValid(), has6: n.AWG.Pool6.IsValid()}
	p4, p6 := placeholder4, placeholder6
	if a.has4 {
		p4 = n.AWG.Pool4
	}
	if a.has6 {
		p6 = n.AWG.Pool6
	}
	pool, err := creds.NewPool(p4, p6)
	if err != nil {
		return nil, err
	}
	a.pool = pool
	if !a.has4 {
		return a, nil
	}
	zero := make([]byte, 32)
	or32 := func(b []byte) []byte {
		if len(b) == 32 {
			return b
		}
		return zero
	}
	ls := make([]creds.Lease, 0, len(leases))
	a.leases = make(map[creds.Peer]*Lease)
	for i := range leases {
		l := &leases[i]
		if !bytes.Equal(l.Node, n.ID) || len(l.UID) != creds.UIDSize ||
			l.Slot > creds.MaxInt || l.SlotGen > creds.MaxInt || l.HLC > creds.MaxInt ||
			!l.IPv4.Is4() || !n.AWG.Pool4.Contains(l.IPv4) || isReservedV4(l.IPv4) {
			continue // reserved address, outside pool, or out-of-range counter: pins nothing
		}
		cl := creds.Lease{
			OpHash: or32(l.OpHash), HLC: l.HLC, Author: or32(l.Author),
			UID: l.UID, D: l.Slot, CD: l.SlotGen, IPv4: l.IPv4, Anchored: l.Anchored,
		}
		ls = append(ls, cl)
		pk := peerOf(l.UID, l.Slot, l.SlotGen)
		if cur := a.leases[pk]; cur == nil || laterLease(l, cur) {
			a.leases[pk] = l // the per-peer LWW winner, as in creds.Pool.Resolve
		}
	}
	inst, confl, err := pool.Resolve(ls)
	if err != nil {
		return nil, err
	}
	a.installed = make(map[creds.Peer]creds.Installed, len(inst))
	for _, i := range inst {
		a.installed[i.Peer] = i
	}
	a.conflicts = make(map[creds.Peer]creds.Conflict, len(confl))
	for _, c := range confl {
		a.conflicts[c.Peer] = c
	}
	return a, nil
}

func isReservedV4(a netip.Addr) bool {
	b := a.As4()
	host := binary.BigEndian.Uint16(b[2:])
	return host == 0x0000 || host == 0x0001 || host == 0xffff
}

// laterLease orders leases of one peer by (HLC, author, op hash).
func laterLease(a, b *Lease) bool {
	if a.HLC != b.HLC {
		return a.HLC > b.HLC
	}
	if r := bytes.Compare(a.Author, b.Author); r != 0 {
		return r > 0
	}
	return bytes.Compare(a.OpHash, b.OpHash) > 0
}

func peerOf(uid []byte, d, cd uint64) creds.Peer {
	var p creds.Peer
	copy(p.UID[:], uid)
	p.D, p.CD = d, cd
	return p
}

// lookup returns the addresses of peer (uid, d, cd); ok is false when the
// peer has none.
func (a *awgAddrs) lookup(uid []byte, d, cd uint64) (v4, v6 netip.Addr, ok bool) {
	if a == nil {
		return v4, v6, false
	}
	if !a.has4 {
		v6, _ = a.pool.IPv6(uid, d, cd)
		return v4, v6, true
	}
	i, found := a.installed[peerOf(uid, d, cd)]
	if !found {
		return v4, v6, false
	}
	v4 = i.IPv4
	if a.has6 {
		v6 = i.IPv6
	}
	return v4, v6, true
}
