// Package extsub implements the cryptography and record encodings of
// external subscriptions (spec/extsub/README.md §3-4, ADR-0032 §2 and §15).
//
//   - extsub_secret[g] (Secret), the item AEAD for Resource.source_sealed,
//     SeatLease.profile_sealed and res/<id>/snap (Seal, Open, ItemContext);
//   - provider_domain_id (ProviderDomainID) and the default synthetic HWID
//     with source_gen (DefaultHWID);
//   - canonical CBOR of ExternalSourcePayload, DeviceProfile, the snapshot
//     and its envelope, NodeExtOutbound and the resource state records, with
//     the value rules of spec/extsub §6 (Decode, Encode);
//   - StateRecord keys of the resource layer (SnapKey, PaceKey, ...).
//
// The package is deterministic: it has no clock, network, filesystem or
// global randomness. Nonces come from an injected io.Reader.
//
// The subscription parser lives elsewhere (core/extsub/parse); this package
// only defines the ExternalEndpoint record it produces.
package extsub
