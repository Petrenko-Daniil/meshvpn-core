package crypto

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/crypto/curve25519"
	"meshvpn.local/spec/vectors"
)

func mapVectorError(code string) (bool, error) {
	switch code {
	case "bad_length":
		return true, ErrBoxBadLength
	case "low_order_epk":
		return true, ErrBoxLowOrder
	case "auth_failed", "wrong_aad":
		return true, ErrBoxAuth
	default:
		return false, nil
	}
}

func mustBoxKey(t *testing.T, name string, b vectors.Hex) [BoxKeySize]byte {
	t.Helper()
	if len(b) != BoxKeySize {
		t.Fatalf("%s length = %d, want %d", name, len(b), BoxKeySize)
	}
	var k [BoxKeySize]byte
	copy(k[:], b)
	return k
}

func TestVectorsSealedBox(t *testing.T) {
	vectors.MustLoad(t, "sealedbox/sealedbox").Run(t, func(t *testing.T, c vectors.Case) {
		var (
			recSKHex    vectors.Hex
			recPKHex    vectors.Hex
			purpose     string
			networkID   vectors.Hex
			recipientID vectors.Hex
			generation  uint64
		)
		c.MustInput(t, "recipient_sk", &recSKHex)
		c.MustInput(t, "recipient_pk", &recPKHex)
		c.MustInput(t, "purpose", &purpose)
		c.MustInput(t, "network_id", &networkID)
		c.MustInput(t, "recipient_id", &recipientID)
		c.MustInput(t, "generation", &generation)

		recSK := BoxPrivateKey(mustBoxKey(t, "recipient_sk", recSKHex))
		recPK := BoxPublicKey(mustBoxKey(t, "recipient_pk", recPKHex))
		ctx := SealContext{
			Purpose:     purpose,
			NetworkID:   []byte(networkID),
			RecipientID: []byte(recipientID),
			Generation:  generation,
		}

		if code, isNeg := c.ExpectError(); isNeg {
			ok, wantErr := mapVectorError(code)
			if !ok {
				t.Fatalf("unknown expected error code %q", code)
			}
			var sealed vectors.Hex
			c.MustInput(t, "sealed", &sealed)

			pt, err := Open(recSK, ctx, sealed)
			if err == nil {
				t.Fatalf("Open succeeded unexpectedly (got %x), want %v", pt, wantErr)
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("Open err = %v, want errors.Is(..., %v)", err, wantErr)
			}
			if !errors.Is(err, ErrBoxOpen) {
				t.Fatalf("Open err = %v, want errors.Is(..., ErrBoxOpen)", err)
			}
			if pt != nil {
				t.Fatalf("Open returned non-nil plaintext on error: %x", pt)
			}
			return
		}

		if recSK.Public() != recPK {
			t.Fatalf("recipient_sk.Public() = %x, want %x", recSK.Public(), recPK)
		}

		var esk, plaintext vectors.Hex
		c.MustInput(t, "esk", &esk)
		c.MustInput(t, "plaintext", &plaintext)

		var wantEPK, wantAAD, wantKey, wantSealed vectors.Hex
		c.MustExpect(t, "epk", &wantEPK)
		c.MustExpect(t, "aad", &wantAAD)
		c.MustExpect(t, "key", &wantKey)
		c.MustExpect(t, "sealed", &wantSealed)

		epkBytes, err := curve25519.X25519(esk, curve25519.Basepoint)
		if err != nil {
			t.Fatalf("X25519(esk, basepoint): %v", err)
		}
		if !bytes.Equal(epkBytes, wantEPK) {
			t.Fatalf("epk = %x, want %x", epkBytes, wantEPK)
		}
		epk := BoxPublicKey(mustBoxKey(t, "epk", epkBytes))

		gotAAD, err := ctx.AAD()
		if err != nil {
			t.Fatalf("ctx.AAD(): %v", err)
		}
		if !bytes.Equal(gotAAD, wantAAD) {
			t.Fatalf("aad = %x, want %x", gotAAD, wantAAD)
		}

		shared, err := curve25519.X25519(esk, recPK[:])
		if err != nil {
			t.Fatalf("X25519(esk, recipient_pk): %v", err)
		}
		gotKey, err := deriveKey(shared, epk, recPK)
		if err != nil {
			t.Fatalf("deriveKey: %v", err)
		}
		if !bytes.Equal(gotKey, wantKey) {
			t.Fatalf("key = %x, want %x", gotKey, wantKey)
		}

		gotSealed, err := sealWithEphemeral(esk, recPK, ctx, plaintext)
		if err != nil {
			t.Fatalf("sealWithEphemeral: %v", err)
		}
		if !bytes.Equal(gotSealed, wantSealed) {
			t.Fatalf("sealed = %x, want %x", gotSealed, wantSealed)
		}

		gotPlaintext, err := Open(recSK, ctx, gotSealed)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(gotPlaintext, plaintext) {
			t.Fatalf("Open plaintext = %x, want %x", gotPlaintext, plaintext)
		}
	})
}
