package compile

import (
	"bytes"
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
	var ls []creds.Lease
	for _, l := range leases {
		if !bytes.Equal(l.Node, n.ID) || len(l.UID) != creds.UIDSize || !n.AWG.Pool4.Contains(l.IPv4) {
			continue
		}
		cl := creds.Lease{
			OpHash: or32(l.OpHash), HLC: l.HLC, Author: or32(l.Author),
			UID: l.UID, D: l.Slot, CD: l.SlotGen, IPv4: l.IPv4,
		}
		if _, _, err := pool.Resolve([]creds.Lease{cl}); err != nil {
			continue // reserved address or out-of-range counter: pins nothing
		}
		ls = append(ls, cl)
	}
	inst, _, err := pool.Resolve(ls)
	if err != nil {
		return nil, err
	}
	a.installed = make(map[creds.Peer]creds.Installed, len(inst))
	for _, i := range inst {
		a.installed[i.Peer] = i
	}
	return a, nil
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
	var p creds.Peer
	copy(p.UID[:], uid)
	p.D, p.CD = d, cd
	i, found := a.installed[p]
	if !found {
		return v4, v6, false
	}
	v4 = i.IPv4
	if a.has6 {
		v6 = i.IPv6
	}
	return v4, v6, true
}
