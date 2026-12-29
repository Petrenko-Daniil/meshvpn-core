package chain

import "errors"

// TrustedCheckpoint fixes a validated AUM prefix for one network. The
// operator authenticates both hashes together outside the sync protocol.
type TrustedCheckpoint struct {
	NetworkID Hash `cbor:"1,keyasint"`
	Head      Hash `cbor:"2,keyasint"`
}

// ErrInvalidPin indicates a missing or inconsistent trusted checkpoint.
var ErrInvalidPin = errors.New("chain: invalid trusted checkpoint")

// Pin restores an independently trusted prefix, even if a competing branch
// has gained weight since installation. Replacing it can only extend it.
func (c *Chain) Pin(p TrustedCheckpoint) error {
	e := c.entries[p.Head]
	if c.genesis == nil || c.genesis.hash != p.NetworkID || e == nil {
		return ErrInvalidPin
	}
	if c.pin != nil && !c.onPath(e, c.pin.hash) {
		return ErrInvalidPin
	}
	c.pin = e
	return nil
}

// PinnedHead returns the fixed prefix tip, which can differ from Head.
func (c *Chain) PinnedHead() (Hash, bool) {
	if c.pin == nil {
		return Hash{}, false
	}
	return c.pin.hash, true
}

func (c *Chain) onPath(e *entry, h Hash) bool {
	for ; e != nil; e = c.parent(e) {
		if e.hash == h {
			return true
		}
	}
	return false
}
