// Package chain implements the AUM trust chain of a MeshVPN network
// (docs/CONTROL_PLANE.md §3.4-3.7, ADR-0016, ADR-0017, ADR-0021).
//
// An AUM (authority update message) is a canonical CBOR record that names
// its parent by hash and is signed by keys trusted in the parent's state.
// The first AUM (Genesis) declares the root key; its hash is the network_id.
// Chain keeps every valid AUM, merges signature sets of re-delivered AUMs,
// resolves forks (larger chain weight, then RemoveKey, then smaller hash)
// and answers signer_status queries for the operation log.
//
// Pin is an optional local rule outside the wire format. Fork choice then
// starts at an independently provisioned AUM hash. Unpinned chains retain
// the draft vector semantics, including reorganisation back to Genesis.
//
// Byte layout (ADR-0021):
//
//	key_id   = BLAKE2b-256(L("key-id") || u64(type) || lp(public))
//	unsigned = canonical CBOR of the AUM without field 23
//	aum_hash = BLAKE2b-256(unsigned)
//	sig_msg  = L("aum") || aum_hash
//
// Signatures are verified under ZIP 215 (core/crypto.Verify); keys declared
// in AUMs must pass key admission (core/crypto.ValidatePublicKey). Chain
// weight counts only keys with the "chain:*" scope.
//
// The package is deterministic: no clock, network, filesystem or
// randomness. Field Created is informative and never checked.
//
// Recovery: the vectors cover recovery-key quorums only as ordinary weight
// (several chain:* keys reaching ChainThreshold), which is implemented. The
// log-side recovery flow (Reassert, §3.7) belongs to the operation log.
// TODO: Checkpoint-based compaction (§3.8) is not implemented; a
// Checkpoint AUM is validated against the state but history is kept whole.
package chain
