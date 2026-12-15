package crypto

import (
	"bytes"
	"errors"
	"testing"

	"pgregory.net/rapid"
)

type detReader byte

func (r *detReader) Read(p []byte) (int, error) {
	for i := range p {
		*r++
		p[i] = byte(*r)
	}
	return len(p), nil
}

func TestVectorsEd25519RFC8032(t *testing.T) {
	for _, c := range loadSuite(t, "ed25519_rfc8032.json").Cases {
		t.Run(c.Name, func(t *testing.T) {
			pk, err := PublicKeyFromBytes(hexField(t, c.Input, "public_key"))
			if err != nil {
				t.Fatal(err)
			}
			msg := hexField(t, c.Input, "message")
			if _, ok := c.Input["seed"]; ok {
				sk, err := NewKeyFromSeed(hexField(t, c.Input, "seed"))
				if err != nil {
					t.Fatal(err)
				}
				if sk.Public() != pk {
					t.Fatalf("public key = %s, want %s", sk.Public(), pk)
				}
				want := hexField(t, c.Expect, "signature")
				got := sk.Sign(msg)
				if !bytes.Equal(got[:], want) {
					t.Fatalf("signature = %s, want %x", got, want)
				}
			}
			var sigBytes []byte
			if _, ok := c.Input["signature"]; ok {
				sigBytes = hexField(t, c.Input, "signature")
			} else {
				sigBytes = hexField(t, c.Expect, "signature")
			}
			sig, err := SignatureFromBytes(sigBytes)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := Verify(pk, msg, sig), boolField(t, c.Expect, "valid"); got != want {
				t.Fatalf("Verify = %v, want %v", got, want)
			}
		})
	}
}

func TestVectorsEd25519ZIP215(t *testing.T) {
	for _, c := range loadSuite(t, "ed25519_zip215.json").Cases {
		pk, err := PublicKeyFromBytes(hexField(t, c.Input, "public_key"))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := SignatureFromBytes(hexField(t, c.Input, "signature"))
		if err != nil {
			t.Fatal(err)
		}
		msg := hexField(t, c.Input, "message")
		if got, want := Verify(pk, msg, sig), boolField(t, c.Expect, "valid"); got != want {
			t.Errorf("%s: Verify = %v, want %v", c.Name, got, want)
		}
	}
}

func TestVectorsBLAKE2b256(t *testing.T) {
	for _, c := range loadSuite(t, "blake2b_256.json").Cases {
		h := Sum(hexField(t, c.Input, "data"))
		want := hexField(t, c.Expect, "hash")
		if !bytes.Equal(h[:], want) {
			t.Errorf("%s: hash = %s, want %x", c.Name, h, want)
		}
		if h.String() != c.Expect["hash"] {
			t.Errorf("%s: String() = %s", c.Name, h)
		}
	}
}

func TestVectorsHKDF(t *testing.T) {
	for _, c := range loadSuite(t, "hkdf_sha256.json").Cases {
		got, err := DeriveKey(hexField(t, c.Input, "ikm"), hexField(t, c.Input, "salt"),
			hexField(t, c.Input, "info"), intField(t, c.Input, "length"))
		if err != nil {
			t.Fatal(err)
		}
		if want := hexField(t, c.Expect, "okm"); !bytes.Equal(got, want) {
			t.Errorf("%s: okm = %x, want %x", c.Name, got, want)
		}
	}
}

func TestLengthChecks(t *testing.T) {
	if _, err := PublicKeyFromBytes(make([]byte, 31)); !errors.Is(err, ErrPublicKeySize) {
		t.Errorf("31-byte public key: err = %v", err)
	}
	if _, err := SignatureFromBytes(make([]byte, 65)); !errors.Is(err, ErrSignatureSize) {
		t.Errorf("65-byte signature: err = %v", err)
	}
	if _, err := NewKeyFromSeed(make([]byte, 64)); !errors.Is(err, ErrSeedSize) {
		t.Errorf("64-byte seed: err = %v", err)
	}
	for _, n := range []int{0, -1, 255*32 + 1} {
		if _, err := DeriveKey([]byte("k"), nil, nil, n); !errors.Is(err, ErrKDFLength) {
			t.Errorf("DeriveKey n=%d: err = %v", n, err)
		}
	}
	if _, err := DeriveKey([]byte("k"), nil, nil, 255*32); err != nil {
		t.Errorf("DeriveKey max length: %v", err)
	}
}

func TestSignVerifyProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		seed := rapid.SliceOfN(rapid.Byte(), SeedSize, SeedSize).Draw(t, "seed")
		msg := rapid.SliceOf(rapid.Byte()).Draw(t, "msg")
		sk, err := NewKeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		sig := sk.Sign(msg)
		if !Verify(sk.Public(), msg, sig) {
			t.Fatal("own signature rejected")
		}
		bit := rapid.IntRange(0, SignatureSize*8-1).Draw(t, "bit")
		bad := sig
		bad[bit/8] ^= 1 << (bit % 8)
		if Verify(sk.Public(), msg, bad) {
			t.Fatalf("signature with flipped bit %d accepted", bit)
		}
	})
}

func TestSealedBoxRoundTrip(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		skBytes := rapid.SliceOfN(rapid.Byte(), BoxKeySize, BoxKeySize).Draw(t, "sk")
		eskBytes := rapid.SliceOfN(rapid.Byte(), BoxKeySize, BoxKeySize).Draw(t, "esk")
		sk, pk, err := GenerateBoxKey(bytes.NewReader(skBytes))
		if err != nil {
			t.Fatal(err)
		}
		ctx := SealContext{
			Purpose:     rapid.String().Draw(t, "purpose"),
			NetworkID:   rapid.SliceOf(rapid.Byte()).Draw(t, "networkID"),
			RecipientID: rapid.SliceOf(rapid.Byte()).Draw(t, "recipientID"),
			Generation:  rapid.Uint64().Draw(t, "generation"),
		}
		msg := rapid.SliceOf(rapid.Byte()).Draw(t, "msg")
		box, err := Seal(bytes.NewReader(eskBytes), pk, ctx, msg)
		if err != nil {
			t.Fatal(err)
		}
		if len(box) != len(msg)+BoxOverhead {
			t.Fatalf("box length %d, want %d", len(box), len(msg)+BoxOverhead)
		}
		got, err := Open(sk, ctx, box)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("open: %v, %x != %x", err, got, msg)
		}
		i := rapid.IntRange(0, len(box)-1).Draw(t, "tamper")
		box[i] ^= 0x80
		if _, err := Open(sk, ctx, box); !errors.Is(err, ErrBoxOpen) {
			t.Fatalf("tampered byte %d: err = %v, want ErrBoxOpen", i, err)
		}
	})
}

func TestSealedBoxWrongRecipientAndContext(t *testing.T) {
	var rng detReader
	sk, pk, err := GenerateBoxKey(&rng)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := GenerateBoxKey(&rng)
	if err != nil {
		t.Fatal(err)
	}
	ctx := SealContext{
		Purpose:     "k-node",
		NetworkID:   []byte("net-1"),
		RecipientID: []byte("node-1"),
		Generation:  1,
	}
	box, err := Seal(&rng, pk, ctx, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(other, ctx, box); !errors.Is(err, ErrBoxAuth) || !errors.Is(err, ErrBoxOpen) {
		t.Fatalf("wrong recipient: err = %v", err)
	}
	if _, err := Open(other, ctx, box[:BoxOverhead-1]); !errors.Is(err, ErrBoxBadLength) || !errors.Is(err, ErrBoxOpen) {
		t.Fatalf("short box: err = %v", err)
	}
	wrongCtx := ctx
	wrongCtx.Generation = 2
	if _, err := Open(sk, wrongCtx, box); !errors.Is(err, ErrBoxAuth) || !errors.Is(err, ErrBoxOpen) {
		t.Fatalf("wrong context: err = %v", err)
	}
}

func TestSealedBoxLowOrderRecipient(t *testing.T) {
	var rng detReader
	var zero BoxPublicKey // low-order point: shared secret would be zero
	ctx := SealContext{Purpose: "k-node"}
	if _, err := Seal(&rng, zero, ctx, []byte("x")); !errors.Is(err, ErrBoxLowOrder) {
		t.Fatalf("sealing to a low-order point: err = %v, want ErrBoxLowOrder", err)
	}
}

func TestSealContextAADTooLong(t *testing.T) {
	ctx := SealContext{
		Purpose:   "k-node",
		NetworkID: make([]byte, 65536),
	}
	if _, err := ctx.AAD(); err == nil {
		t.Fatal("oversized NetworkID accepted by AAD()")
	}
}
