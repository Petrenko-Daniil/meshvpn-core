package node

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxSlot is the largest device slot index d (ADR-0030 §1).
const MaxSlot = 1<<63 - 1

// FormatUserKey returns the engine user key `<uid_N hex>:<d decimal>` for
// slot d (d ≤ MaxSlot) of the 16-byte node pseudonym uid.
func FormatUserKey(uid [16]byte, d uint64) string {
	return hex.EncodeToString(uid[:]) + ":" + strconv.FormatUint(d, 10)
}

// ParseUserKey parses a key produced by FormatUserKey. It accepts only the
// canonical form: 32 lowercase hex characters, ":", and d ≤ MaxSlot in
// decimal without sign or leading zeros.
func ParseUserKey(s string) (uid [16]byte, d uint64, err error) {
	h, ds, ok := strings.Cut(s, ":")
	if !ok || len(h) != 32 || !isLowerHex(h) {
		return uid, 0, fmt.Errorf("user key %q: want <32 lowercase hex>:<decimal>", s)
	}
	if ds == "" || (len(ds) > 1 && ds[0] == '0') || strings.TrimLeft(ds, "0123456789") != "" {
		return uid, 0, fmt.Errorf("user key %q: slot is not a canonical decimal", s)
	}
	d, err = strconv.ParseUint(ds, 10, 63)
	if err != nil {
		return uid, 0, fmt.Errorf("user key %q: slot out of range", s)
	}
	_, _ = hex.Decode(uid[:], []byte(h))
	return uid, d, nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Compare orders credentials by identity: (UUID, Password, AWGPublicKey).
// Within one inbound only the transport's identity field is set, so equal
// identity means the same credential slot in the engine.
func (c Credential) Compare(o Credential) int {
	return cmp.Or(
		strings.Compare(c.UUID, o.UUID),
		strings.Compare(c.Password, o.Password),
		strings.Compare(c.AWGPublicKey, o.AWGPublicKey),
	)
}

// Equal reports whether c and o are identical in every field. A live session
// survives Apply only if its credential is Equal to a member of the new set.
func (c Credential) Equal(o Credential) bool {
	return c.UUID == o.UUID &&
		c.Password == o.Password &&
		c.AWGPublicKey == o.AWGPublicKey &&
		c.AWGPresharedKey == o.AWGPresharedKey &&
		slices.Equal(c.AllowedAddrs, o.AllowedAddrs)
}

// Canonicalize sorts every inbound's Users by Key, each user's Creds by
// Credential.Compare, and the overlay peers and routes, in place. It does not
// remove duplicates; Validate reports them.
func (d *DesiredNode) Canonicalize() {
	for i := range d.Inbounds {
		users := d.Inbounds[i].Users
		slices.SortFunc(users, func(a, b User) int { return strings.Compare(a.Key, b.Key) })
		for j := range users {
			slices.SortFunc(users[j].Creds, Credential.Compare)
		}
	}
	if o := d.Overlay; o != nil {
		slices.SortFunc(o.Peers, func(a, b OverlayPeer) int { return strings.Compare(a.NodeID, b.NodeID) })
		slices.SortFunc(o.Routes, func(a, b OverlayRoute) int { return comparePrefix(a.Dst, b.Dst) })
	}
	slices.SortFunc(d.ExtOutbounds, func(a, b ExtOutbound) int { return strings.Compare(a.Tag, b.Tag) })
	for i := range d.ExtOutbounds {
		slices.Sort(d.ExtOutbounds[i].AllowedUsers)
	}
	slices.SortFunc(d.ProbeSink.Addrs, netipAddrCompare)
	slices.Sort(d.ProbeSink.Paths)
}

// Clone returns a deep copy of d so callers and engines do not share mutable
// slices or pointers.
func (d DesiredNode) Clone() DesiredNode {
	out := d
	out.Inbounds = cloneSlice(d.Inbounds, func(in Inbound) Inbound {
		in.Params = in.Params.clone()
		in.Users = cloneSlice(in.Users, func(u User) User {
			u.Creds = cloneSlice(u.Creds, func(c Credential) Credential {
				c.AllowedAddrs = slices.Clone(c.AllowedAddrs)
				return c
			})
			return u
		})
		return in
	})
	if d.Overlay != nil {
		o := *d.Overlay
		o.Peers = cloneSlice(o.Peers, func(p OverlayPeer) OverlayPeer {
			p.AllowedAddrs = slices.Clone(p.AllowedAddrs)
			return p
		})
		o.Routes = slices.Clone(o.Routes)
		out.Overlay = &o
	}
	out.Outbounds = slices.Clone(d.Outbounds)
	out.ExtOutbounds = cloneSlice(d.ExtOutbounds, ExtOutbound.clone)
	out.ProbeSink.Addrs = slices.Clone(d.ProbeSink.Addrs)
	out.ProbeSink.Paths = slices.Clone(d.ProbeSink.Paths)
	return out
}

func (p TransportParams) clone() TransportParams {
	if p.Reality != nil {
		r := *p.Reality
		r.ServerNames = slices.Clone(r.ServerNames)
		r.ShortIDs = slices.Clone(r.ShortIDs)
		p.Reality = &r
	}
	p.XHTTP = clonePtr(p.XHTTP)
	p.Hysteria2 = clonePtr(p.Hysteria2)
	p.AWG = clonePtr(p.AWG)
	return p
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneSlice[T any](s []T, f func(T) T) []T {
	if s == nil {
		return nil
	}
	out := make([]T, len(s))
	for i, v := range s {
		out[i] = f(v)
	}
	return out
}
