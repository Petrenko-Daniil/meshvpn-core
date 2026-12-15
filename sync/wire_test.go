package sync

import (
	"bytes"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
)

func TestNestedUnknownFieldsPreserved(t *testing.T) {
	netID := crypto.Sum([]byte("net"))
	keyA := crypto.Sum([]byte("keyA"))
	frontA := crypto.Sum([]byte("frontA"))
	head := crypto.Sum([]byte("head"))
	tree := crypto.Sum([]byte("tree"))
	ops := crypto.Sum([]byte("ops"))

	req := &SyncDigestResponse{
		Version:         1,
		NetworkID:       netID[:],
		ChainHead:       head[:],
		ChainTreeDigest: tree[:],
		OpsDigest:       ops[:],
		OpCount:         1,
		Authors: []AuthorFrontier{
			{
				Key:           keyA[:],
				Incarnation:   0,
				ContiguousSeq: 0,
				MaxSeq:        1,
				MaxHLC:        100,
				FrontierHash:  frontA[:],
				Unknown:       cbor.Unknown{99: []byte{0x62, 'h', 'i'}},
			},
		},
		Unknown: cbor.Unknown{77: []byte{0x01}},
	}
	raw, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	dec, err := DecodeSyncDigestResponse(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(dec.Authors) != 1 || len(dec.Authors[0].Unknown) != 1 || string(dec.Authors[0].Unknown[99]) != "\x62hi" {
		t.Fatalf("nested unknown field lost: %+v", dec.Authors)
	}
	if len(dec.Unknown) != 1 || !bytes.Equal(dec.Unknown[77], []byte{0x01}) {
		t.Fatalf("outer unknown field lost: %+v", dec.Unknown)
	}
	re, err := dec.Encode()
	if err != nil || !bytes.Equal(re, raw) {
		t.Fatalf("re-encode mismatch: err=%v", err)
	}
}

func TestSigsHashDeterminism(t *testing.T) {
	k1, _ := crypto.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	k2, _ := crypto.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	p1, p2 := k1.Public(), k2.Public()
	kid1 := chain.KeyIDOf(chain.KeyTypeEd25519, p1[:])
	kid2 := chain.KeyIDOf(chain.KeyTypeEd25519, p2[:])
	sig1 := k1.Sign([]byte("msg"))
	sig2 := k2.Sign([]byte("msg"))

	h1, err := SigsHash([]chain.Signature{{KeyID: kid1[:], Sig: sig1[:]}})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := SigsHash([]chain.Signature{
		{KeyID: kid1[:], Sig: sig1[:]},
		{KeyID: kid2[:], Sig: sig2[:]},
	})
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 || h1.IsZero() || h2.IsZero() {
		t.Fatalf("unexpected SigsHash: h1=%x h2=%x", h1, h2)
	}
}
