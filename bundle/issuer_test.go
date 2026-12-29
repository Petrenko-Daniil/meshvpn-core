package bundle

import (
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
)

func TestIssuerExpiry(t *testing.T) {
	f := loadFixture(t)
	root, err := crypto.NewKeyFromSeed(fixtureSeed("root"))
	if err != nil {
		t.Fatal(err)
	}
	b := f.bundle
	add, err := chain.Decode(b.Chain[1])
	if err != nil {
		t.Fatal(err)
	}
	// Keep Genesis and the issuer grant, and sign a grant with an expiry.
	deadline := b.Created
	add.Key.NotAfter = deadline
	add.Signatures = nil
	if err := add.Sign(root); err != nil {
		t.Fatal(err)
	}
	b.Chain = b.Chain[:2]
	b.Chain[1], err = add.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h, err := add.Hash()
	if err != nil {
		t.Fatal(err)
	}
	b.ChainHead = h[:]
	for _, tc := range []struct {
		name         string
		now, created uint64
		want         string
	}{
		{"last valid tick", deadline, deadline, ""},
		{"expired on receipt", deadline + 1, deadline, CodeUnauthorizedIssuer},
		{"created past expiry", deadline, deadline + 1, CodeUnauthorizedIssuer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.Created = tc.created
			b.Signatures = nil
			if err := b.Sign(f.issuer); err != nil {
				t.Fatal(err)
			}
			raw, err := b.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = Verify(raw, f.recip, nil, tc.now); Code(err) != tc.want {
				t.Fatalf("Verify: %v, want %q", err, tc.want)
			}
		})
	}
}
