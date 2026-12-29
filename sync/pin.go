package sync

import (
	"bytes"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
)

// Local administrative state, outside the replicated aum/ and op/ sets.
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

// Pin opts into the trusted checkpoint prototype. Only local provisioning
// may call it, after loading the AUM path and before serving requests. On
// restore, reapply the latest independent checkpoint to guard against a
// rollback of the entire store. On storage failure stop and reopen.
func (s *MemStore) Pin(p chain.TrustedCheckpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Pin replaces only the checkpoint. The AUM tree is shared under mu.
	next := *s.chain
	if err := next.Pin(p); err != nil {
		return err
	}
	if s.storage != nil {
		raw, err := cbor.Marshal(p)
		if err != nil {
			return err
		}
		// In particular, never persist a list exceeding the decoder limit.
		if _, err := decodeLocalPin(raw); err != nil {
			return err
		}
		s.storage.Put(localPinKey, raw)
		if err := s.storage.Sync(); err != nil {
			return err
		}
	}
	s.chain = &next
	s.chainVersion++
	s.invalidateStateCacheLocked()
	return nil
}
