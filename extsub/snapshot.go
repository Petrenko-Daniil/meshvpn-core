package extsub

import (
	"io"

	"meshvpn.local/core/cbor"
)

// SealSnapshot encrypts snap under extsub_secret[gen] (kind "snapshot",
// resource_id = snap.ResourceID) and returns the canonical
// ExternalSubSnapshotEnvelope, the StateRecord value of SnapKey(snap.ResourceID).
func SealSnapshot(rand io.Reader, secret, networkID []byte, gen uint64, snap *ExternalSubSnapshot) ([]byte, error) {
	pt, err := Encode(snap)
	if err != nil {
		return nil, err
	}
	ct, err := Seal(rand, ItemContext{Secret: secret, NetworkID: networkID, ResourceID: snap.ResourceID,
		Gen: gen, Kind: KindSnapshot}, pt)
	if err != nil {
		return nil, err
	}
	return cbor.Marshal(&ExternalSubSnapshotEnvelope{Version: 1, SecretGen: gen, Ciphertext: ct})
}

// SecretFunc returns extsub_secret[g] (an authority's secrets store).
type SecretFunc func(g uint64) ([]byte, error)

// OpenSnapshot decodes an envelope, opens it with secret(envelope.SecretGen)
// for resourceID and decodes the snapshot. The snapshot must name resourceID.
func OpenSnapshot(secret SecretFunc, networkID, resourceID, envelope []byte) (*ExternalSubSnapshot, uint64, error) {
	var env ExternalSubSnapshotEnvelope
	if err := Decode(envelope, &env); err != nil {
		return nil, 0, err
	}
	s, err := secret(env.SecretGen)
	if err != nil {
		return nil, 0, err
	}
	pt, err := Open(ItemContext{Secret: s, NetworkID: networkID, ResourceID: resourceID, Gen: env.SecretGen,
		Kind: KindSnapshot}, env.Ciphertext)
	if err != nil {
		return nil, 0, err
	}
	var snap ExternalSubSnapshot
	if err := Decode(pt, &snap); err != nil {
		return nil, 0, err
	}
	if string(snap.ResourceID) != string(resourceID) {
		return nil, 0, badValue("snapshot names another resource")
	}
	return &snap, env.SecretGen, nil
}

// SealItem encodes rec and seals it as an item of the given kind.
func SealItem(rand io.Reader, c ItemContext, rec Record) ([]byte, error) {
	pt, err := Encode(rec)
	if err != nil {
		return nil, err
	}
	return Seal(rand, c, pt)
}

// OpenItem opens an item and decodes it into rec.
func OpenItem(c ItemContext, wire []byte, rec Record) error {
	pt, err := Open(c, wire)
	if err != nil {
		return err
	}
	return Decode(pt, rec)
}
