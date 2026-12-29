package bundle

import (
	"testing"

	"meshvpn.local/core/chain"
)

func TestPinnedFirstImportRejectsSignedPrefix(t *testing.T) {
	f := loadFixture(t)
	b := f.bundle
	pin := chain.TrustedCheckpoint{NetworkID: chain.Hash(b.NetworkID), Head: chain.Hash(b.ChainHead)}
	v, c, err := VerifyPinned(f.raw, f.recip, nil, f.now, pin)
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := c.PinnedHead(); !ok || h != pin.Head || v.ChainHead != h {
		t.Fatal("recipient lost its checkpoint")
	}

	// The issuer was already active at the previous head. It can supply
	// a fresh signature over a shorter chain to a recipient with no Local.
	b.Chain = b.Chain[:len(b.Chain)-1]
	prev, err := chain.Decode(b.Chain[len(b.Chain)-1])
	if err != nil {
		t.Fatal(err)
	}
	h, err := prev.Hash()
	if err != nil {
		t.Fatal(err)
	}
	b.ChainHead = h[:]
	b.Signatures = nil
	if err := b.Sign(f.issuer); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(raw, f.recip, nil, f.now); err != nil {
		t.Fatalf("prefix must be valid in isolation: %v", err)
	}
	v, c, err = VerifyPinned(raw, f.recip, nil, f.now, pin)
	if Code(err) != CodeBadChain || ChainCode(err) != ChainInvalidPin || v != nil || c != nil {
		t.Fatalf("first import with missing pin: %v", err)
	}
}
