package sync

import (
	"bytes"
	"fmt"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
)

// ChainPinKey is the optional operator-provisioned pin. Keep an independent
// copy outside the replica and provision it before opening a restored DB.
// Neither local key participates in replication.
const ChainPinKey = "local/chain-pin"

// Remember the last accepted prefix separately from the supplied file.
const localPinKey = "local/trusted-checkpoint"

func decodeLocalPin(raw []byte) (chain.TrustedCheckpoint, error) {
	var p chain.TrustedCheckpoint
	if err := cbor.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	// Reject missing fields and byte strings padded or truncated by decoding
	// into a fixed-size Go array.
	if canonical, err := cbor.Marshal(p); err != nil || !bytes.Equal(canonical, raw) {
		return p, chain.ErrInvalidPin
	}
	return p, nil
}

// loadPin runs only on a private store during startup. Even an ambiguous
// Sync failure cannot expose a live store under the previous policy.
func (s *MemStore) loadPin() error {
	raw, configured := s.storage.Get(ChainPinKey)
	last, installed := s.storage.Get(localPinKey)
	if !configured {
		if installed {
			return fmt.Errorf("%w: restore the missing %s", chain.ErrInvalidPin, ChainPinKey)
		}
		return nil
	}
	if installed {
		old, err := decodeLocalPin(last)
		if err != nil {
			return fmt.Errorf("sync: saved pin: %w", err)
		}
		// A later signature or fork must not dislodge an installed pin, and
		// a replacement may only extend it.
		if err := s.chain.Pin(old); err != nil {
			return fmt.Errorf("sync: cannot restore saved pin %s: %w", old.Head, err)
		}
		if bytes.Equal(raw, last) {
			return nil
		}
	}
	p, err := decodeLocalPin(raw)
	if err != nil {
		return fmt.Errorf("sync: configured pin: %w", err)
	}
	// The operator's pin outranks fork choice: a competing branch received
	// before the pin was provisioned must not prevent installing it.
	if err := s.chain.Pin(p); err != nil {
		return fmt.Errorf("sync: pin %s: unknown AUM, wrong network or not an extension of the installed pin: %w", p.Head, err)
	}
	s.storage.Put(localPinKey, raw)
	return s.storage.Sync()
}

// PinnedHead returns the local anchor for callers rebuilding the AUM tree.
func (s *MemStore) PinnedHead() (chain.Hash, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.chain.PinnedHead()
}
