// Package bundle implements the NetworkBundle and ClientView records of
// spec/bundle/README.md (v0-draft, contract C11; ADR-0027, ADR-0020,
// ADR-0030).
//
// A NetworkBundle is the signed state of the network for one recipient (a
// device or a node). It may arrive over any channel, so the recipient checks
// everything itself (Verify, README §6): canonical encoding and static rules,
// network and audience, the AUM chain (core/chain), the issuer's signature and
// the bundle:issue scope, freshness, content (ops, snapshots, the view and the
// sealed device credentials, or the sealed K_N[g] node keys) and finally
// anti-rollback against the local state.
//
// Byte layout:
//
//	unsigned    = canonical CBOR of the bundle without field 23
//	bundle_hash = BLAKE2b-256(unsigned)
//	sig_msg     = L("bundle") || bundle_hash
//
// The issuer side builds a device's ClientView from a network model with
// Project (README §9): entries are exactly the endpoints of the device's
// bucket, and no public address of any other endpoint reaches the view.
//
// The package is deterministic: it touches no clock, network, filesystem or
// global randomness. Time is an argument (now, an HLC value) and sealing takes
// an io.Reader.
package bundle
