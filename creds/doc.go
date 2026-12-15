// Package creds derives user credentials from the network secret hierarchy
// (docs/CONTROL_PLANE.md §4.8, §5.1, §5.1a; ADR-0004, ADR-0018, ADR-0019).
//
// The derivation is a pure function of its inputs. Nothing here reads the
// clock, the network, the filesystem or global randomness: times (for the
// acceptance window) are passed in explicitly, so the package can run inside
// the deterministic simulator.
//
// Hierarchy:
//
//	master_secret ─HKDF─┬─ cred_secret[g] ─HKDF─ K_N[g]   (per node, NodeKey)
//	                    ├─ pseudo_secret          ─HMAC─ uid_N  (UID)
//	                    └─ sub_secret[g]
//	K_N[g], uid_N, d, c, c_d, s ─HMAC─ cred_N ─HMAC─ proto_key(protocol) ─ encoding
//
// The byte layout of every HKDF info and HMAC message is fixed by §5.1a and
// pinned by spec/vectors/creds/*.json: labels are "meshvpn/v1/<name>", byte
// strings are length-prefixed (u16be length), integers are u64be and must fit
// in int64 (values ≥ 2^63 are rejected with ErrBadInteger).
//
// Errors carry stable codes (Code) that match expect.error in the vectors.
//
// Not covered here: PinnedCredential (§5.4) is a random value sealed for
// target nodes and lives outside the hierarchy; it has no derivation and no
// vectors, so it belongs to the operation log, not to this package.
package creds
