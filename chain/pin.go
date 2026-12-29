package chain

import (
	"bytes"
	"errors"
	"slices"
)

// TrustedCheckpoint is local policy for the opt-in v0-draft prototype.
// The caller authenticates the whole value independently of the AUM tree.
// Head is any validated AUM hash at or after the change to protect. CoveredOps
// lists exact approved op hashes in strictly increasing byte order. Neither
// a Checkpoint AUM nor a peer's advertised head establishes this trust.
// The CBOR tags are for local persistence only.
type TrustedCheckpoint struct {
	NetworkID  Hash   `cbor:"1,keyasint"`
	Head       Hash   `cbor:"2,keyasint"`
	CoveredOps []Hash `cbor:"3,keyasint,omitempty"`
}

// ErrInvalidPin indicates a missing or inconsistent trusted checkpoint.
var ErrInvalidPin = errors.New("chain: invalid trusted checkpoint")

// Pin fixes the selected prefix through p.Head, even if it currently loses
// a fork. Later pins must extend that prefix and retain prior approvals.
// Install before using the chain and after every restore. A failed update
// leaves the current policy intact.
func (c *Chain) Pin(p TrustedCheckpoint) error {
	if c.genesis == nil || c.genesis.hash != p.NetworkID || c.entries[p.Head] == nil {
		return ErrInvalidPin
	}
	for i := 1; i < len(p.CoveredOps); i++ {
		if bytes.Compare(p.CoveredOps[i-1][:], p.CoveredOps[i][:]) >= 0 {
			return ErrInvalidPin
		}
	}
	if old := c.pin; old != nil {
		if old.Head == p.Head {
			if !slices.Equal(old.CoveredOps, p.CoveredOps) {
				return ErrInvalidPin
			}
			return nil
		}
		e := c.entries[p.Head]
		for e != nil && e.hash != old.Head {
			e = c.parent(e)
		}
		if e == nil {
			return ErrInvalidPin
		}
		for _, h := range old.CoveredOps {
			if !p.covers(h) {
				return ErrInvalidPin
			}
		}
	}
	p.CoveredOps = slices.Clone(p.CoveredOps)
	c.pin = &p
	return nil
}

// PinnedHead returns the fixed prefix tip, which can differ from Head.
func (c *Chain) PinnedHead() (Hash, bool) {
	if c.pin == nil {
		return Hash{}, false
	}
	return c.pin.Head, true
}

// CoversOp reports exact inclusion in the trusted checkpoint. It grants no
// exemption from signature, scope, dependency or full revocation checks.
func (c *Chain) CoversOp(h Hash) bool {
	return c.pin != nil && c.pin.covers(h)
}

func (p *TrustedCheckpoint) covers(h Hash) bool {
	_, ok := slices.BinarySearchFunc(p.CoveredOps, h, func(a, b Hash) int {
		return bytes.Compare(a[:], b[:])
	})
	return ok
}
