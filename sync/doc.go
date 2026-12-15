// Package sync implements the v1 authority synchronization and control-plane
// protocol (ADR-0031, spec/proto/authority/README.md).
//
// It provides:
//   - canonical CBOR wire encoding/decoding and strict schema validation for
//     SubmitOp, SyncDigest, SyncOps, GetBundle, Health, and ErrorResponse;
//   - BLAKE2b-256 digests (chain_tree_digest, ops_digest, bucket_hash,
//     frontier_hash) and HMAC-SHA256 capability tokens (bundle_token, sub_token);
//   - a Store interface over the trust chain and operation set, with an
//     in-memory implementation and env.Storage persistence helpers;
//   - an Authority request handler with idempotent SubmitOp, paginated
//     SyncDigest/SyncOps, and deterministic size/rate limits;
//   - a transport-agnostic PeerSession reconciliation state machine and
//     cross-authority digest divergence auditing.
//
// All logic is deterministic and touches no wall clock, network, filesystem, or
// global randomness; time, transport, storage, and randomness are injected.
package sync
