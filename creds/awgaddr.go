package creds

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"slices"
)

// AWG tunnel addresses (§5.1a, ADR-0018). The author of a grant allocates
// the peer's IPv4 address and pins it in the log; nodes never reassign an
// address themselves. IPv6 stays computed from the peer (uid, d, c_d)
// (ADR-0030: one peer per device slot d and rotation counter c_d).

// Pool is the AWG address pool of a node: an IPv4 /16 and an IPv6 /64.
type Pool struct {
	v4, v6 netip.Prefix
}

// v4Capacity is the number of usable hosts in a /16.
const v4Capacity = 1<<16 - 3

// NewPool checks that v4 is a masked IPv4 /16 and v6 a masked IPv6 /64.
func NewPool(v4, v6 netip.Prefix) (Pool, error) {
	if !v4.IsValid() || !v4.Addr().Is4() || v4.Bits() != 16 || v4.Masked() != v4 {
		return Pool{}, ErrBadPrefix
	}
	if !v6.IsValid() || !v6.Addr().Is6() || v6.Addr().Is4In6() || v6.Bits() != 64 || v6.Masked() != v6 {
		return Pool{}, ErrBadPrefix
	}
	return Pool{v4: v4, v6: v6}, nil
}

// ParsePool is NewPool for prefixes in text form; unparsable text is
// ErrBadPrefix.
func ParsePool(v4, v6 string) (Pool, error) {
	p4, err4 := netip.ParsePrefix(v4)
	p6, err6 := netip.ParsePrefix(v6)
	if err4 != nil || err6 != nil {
		return Pool{}, ErrBadPrefix
	}
	return NewPool(p4, p6)
}

func v4Reserved(host uint16) bool { return host == 0x0000 || host == 0x0001 || host == 0xffff }

func v6Reserved(iid uint64) bool { return iid == 0 || iid == 1 }

func addrHash(family string, uid []byte, d, cd, k uint64) [32]byte {
	msg := lp(label(nil, "awg-addr/"+family), uid)
	for _, n := range []uint64{d, cd, k} {
		msg = appendU64(msg, n)
	}
	return sha256.Sum256(msg)
}

func (p Pool) v4Candidate(uid []byte, d, cd, k uint64) (uint16, netip.Addr) {
	h := addrHash("ipv4", uid, d, cd, k)
	a := p.v4.Addr().As4()
	a[2], a[3] = h[0], h[1]
	return binary.BigEndian.Uint16(h[:2]), netip.AddrFrom4(a)
}

func (p Pool) v6Candidate(uid []byte, d, cd, k uint64) (uint64, netip.Addr) {
	h := addrHash("ipv6", uid, d, cd, k)
	a := p.v6.Addr().As16()
	copy(a[8:], h[:8])
	return binary.BigEndian.Uint64(h[:8]), netip.AddrFrom16(a)
}

// checkV4 reports whether a is a usable IPv4 of the pool.
func (p Pool) checkV4(a netip.Addr) error {
	if !a.Is4() || !p.v4.Contains(a) {
		return ErrBadAddr
	}
	b := a.As4()
	if v4Reserved(binary.BigEndian.Uint16(b[2:])) {
		return ErrBadAddr
	}
	return nil
}

// IPv6 returns the computed IPv6 of peer (uid, d, c_d) and its counter k:
// the first k whose interface id is not reserved. There is no collision
// check.
func (p Pool) IPv6(uid []byte, d, cd uint64) (netip.Addr, uint64) {
	for k := uint64(0); ; k++ {
		iid, a := p.v6Candidate(uid, d, cd, k)
		if !v6Reserved(iid) {
			return a, k
		}
	}
}

// Address is an allocated AWG tunnel address with the counters k that
// produced it.
type Address struct {
	IPv4        netip.Addr
	IPv4Counter uint64
	IPv6        netip.Addr
	IPv6Counter uint64
}

// Allocate returns the address the author pins for peer (uid, d, c_d): the
// first k whose IPv4 candidate is neither reserved nor in taken (the
// author's own view of pinned addresses on the node). Every taken address
// must be a usable address of the pool.
func (p Pool) Allocate(taken []netip.Addr, uid []byte, d, cd uint64) (Address, error) {
	if err := need(UIDSize, uid); err != nil {
		return Address{}, err
	}
	if err := checkInt(d, cd); err != nil {
		return Address{}, err
	}
	used := make(map[netip.Addr]bool, len(taken))
	for _, t := range taken {
		if err := p.checkV4(t); err != nil {
			return Address{}, err
		}
		used[t] = true
	}
	if len(used) >= v4Capacity {
		return Address{}, ErrPoolExhausted
	}
	var out Address
	for k := uint64(0); ; k++ {
		host, a := p.v4Candidate(uid, d, cd, k)
		if !v4Reserved(host) && !used[a] {
			out.IPv4, out.IPv4Counter = a, k
			break
		}
	}
	out.IPv6, out.IPv6Counter = p.IPv6(uid, d, cd)
	return out, nil
}

// Peer identifies an AWG peer on a node: pseudonym uid_N, device slot d
// and per-slot rotation counter c_d (ADR-0030).
type Peer struct {
	UID [UIDSize]byte
	D   uint64
	CD  uint64
}

func comparePeers(a, b Peer) int {
	if r := bytes.Compare(a.UID[:], b.UID[:]); r != 0 {
		return r
	}
	if r := cmp.Compare(a.D, b.D); r != 0 {
		return r
	}
	return cmp.Compare(a.CD, b.CD)
}

// Lease is one log operation that pins (or, with Tombstone, removes) the
// IPv4 address of a peer on this node.
type Lease struct {
	OpHash    []byte     // 32-byte operation hash
	HLC       uint64     // 64-bit hybrid logical clock of the operation
	Author    []byte     // 32-byte author key
	UID       []byte     // 16-byte uid_N
	D         uint64     // device slot d
	CD        uint64     // per-slot rotation counter c_d
	IPv4      netip.Addr // ignored when Tombstone is set
	Tombstone bool
	Anchored  bool // true iff Put satisfies the HLC lower bound (spec/oplog §5.1)
}

// Installed is a peer the node installs with its addresses.
type Installed struct {
	Peer Peer
	IPv4 netip.Addr
	IPv6 netip.Addr
}

// Conflict is a peer whose pinned address is held by another peer; the
// node does not install it and raises an alarm until a new op re-pins it.
type Conflict struct {
	Peer   Peer
	IPv4   netip.Addr
	LostTo Peer
}

type leaseKey struct {
	hlc    uint64
	author []byte
	opHash []byte
}

func compareLWW(a, b leaseKey) int {
	if r := cmp.Compare(a.hlc, b.hlc); r != 0 {
		return r
	}
	if r := bytes.Compare(a.author, b.author); r != 0 {
		return r
	}
	return bytes.Compare(a.opHash, b.opHash)
}

func checkLease(p Pool, l Lease) error {
	if err := need(UIDSize, l.UID); err != nil {
		return err
	}
	if err := checkInt(l.D, l.CD, l.HLC); err != nil {
		return err
	}
	if err := need(32, l.OpHash, l.Author); err != nil {
		return err
	}
	if !l.Tombstone {
		return p.checkV4(l.IPv4)
	}
	return nil
}

// Resolve computes the node view of pinned leases (ADR-0018). Per peer the
// lease with the larger (HLC, author, op hash) wins (LWW, §4.5). Per address
// an anchored lease beats any unanchored lease regardless of HLC (HLC lower
// bound, spec/oplog §5.1); within one class the peer whose winning lease has
// the smaller (HLC, op hash, peer) is installed; the others are returned as
// conflicts. Both results are sorted by (uid, d, c_d). The result does not
// depend on the order of leases.
func (p Pool) Resolve(leases []Lease) ([]Installed, []Conflict, error) {
	best := make(map[Peer]Lease)
	for _, l := range leases {
		if err := checkLease(p, l); err != nil {
			return nil, nil, err
		}
		var peer Peer
		copy(peer.UID[:], l.UID)
		peer.D, peer.CD = l.D, l.CD
		cur, ok := best[peer]
		if !ok || compareLWW(leaseKey{l.HLC, l.Author, l.OpHash}, leaseKey{cur.HLC, cur.Author, cur.OpHash}) > 0 {
			best[peer] = l
		}
	}
	type holder struct {
		peer Peer
		l    Lease
	}
	byAddr := make(map[netip.Addr][]holder)
	for peer, l := range best {
		if !l.Tombstone {
			byAddr[l.IPv4] = append(byAddr[l.IPv4], holder{peer, l})
		}
	}
	var installed []Installed
	var conflicts []Conflict
	for addr, hs := range byAddr {
		slices.SortFunc(hs, func(a, b holder) int {
			if a.l.Anchored != b.l.Anchored {
				if a.l.Anchored {
					return -1
				}
				return 1
			}
			if r := cmp.Compare(a.l.HLC, b.l.HLC); r != 0 {
				return r
			}
			if r := bytes.Compare(a.l.OpHash, b.l.OpHash); r != 0 {
				return r
			}
			return comparePeers(a.peer, b.peer)
		})
		win := hs[0].peer
		v6, _ := p.IPv6(win.UID[:], win.D, win.CD)
		installed = append(installed, Installed{Peer: win, IPv4: addr, IPv6: v6})
		for _, h := range hs[1:] {
			conflicts = append(conflicts, Conflict{Peer: h.peer, IPv4: addr, LostTo: win})
		}
	}
	slices.SortFunc(installed, func(a, b Installed) int { return comparePeers(a.Peer, b.Peer) })
	slices.SortFunc(conflicts, func(a, b Conflict) int { return comparePeers(a.Peer, b.Peer) })
	return installed, conflicts, nil
}
