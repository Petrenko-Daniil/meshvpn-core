package crypto_test

import (
	"bytes"
	"errors"
	"sort"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/crypto"
	"meshvpn.local/spec/vectors"
)

// TestKeyAdmissionVectors runs spec/vectors/crypto/key_admission.json
// (ADR-0017 §1).
func TestKeyAdmissionVectors(t *testing.T) {
	suite := vectors.MustLoad(t, "crypto/key_admission")
	counts := map[string]int{}
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		var key vectors.Hex
		c.MustInput(t, "public_key", &key)
		err := crypto.ValidatePublicKey(key)
		if code, ok := c.ExpectError(); ok {
			counts[code]++
			if got := crypto.KeyErrorCode(err); got != code {
				t.Fatalf("ValidatePublicKey(%x) = %v (code %q), want code %q", []byte(key), err, got, code)
			}
			if code != "bad_length" && !errors.Is(err, crypto.ErrKeyNotAdmissible) {
				t.Fatalf("error %v does not wrap ErrKeyNotAdmissible", err)
			}
			return
		}
		var admissible bool
		c.MustExpect(t, "admissible", &admissible)
		if !admissible {
			t.Fatal("vector expects admissible=false without an error code")
		}
		counts["ok"]++
		if err != nil {
			t.Fatalf("ValidatePublicKey(%x) = %v, want nil", []byte(key), err)
		}
	})
	// Guard against a silently shrunk vector file (sprint 2 plan, task A).
	if counts["small_order"] < 8 || counts["non_canonical"] < 3 || counts["not_on_curve"] < 2 || counts["ok"] < 4 {
		t.Fatalf("too few vectors per class: %v", counts)
	}
}

func TestKeyAdmissionErrorsAreDistinct(t *testing.T) {
	for _, err := range []error{crypto.ErrKeyNotOnCurve, crypto.ErrKeyNonCanonical, crypto.ErrKeySmallOrder} {
		if !errors.Is(err, crypto.ErrKeyNotAdmissible) {
			t.Errorf("%v does not wrap ErrKeyNotAdmissible", err)
		}
	}
	if errors.Is(crypto.ErrKeyNotOnCurve, crypto.ErrKeySmallOrder) {
		t.Error("distinct admission errors must not match each other")
	}
	if crypto.KeyErrorCode(nil) != "" || crypto.KeyErrorCode(errors.New("x")) != "" {
		t.Error("KeyErrorCode of a foreign error must be empty")
	}
}

// TestSignatureIdentityVectors runs spec/vectors/crypto/signature_identity.json
// (ADR-0017 §2): every signature variant verifies under ZIP 215, and the
// record identity — the hash of the record without field 23 — is the same
// whatever the signatures field holds.
func TestSignatureIdentityVectors(t *testing.T) {
	suite := vectors.MustLoad(t, "crypto/signature_identity")
	identities := map[string]bool{}
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		var rec, wantUnsigned, wantID vectors.Hex
		c.MustInput(t, "record", &rec)
		c.MustExpect(t, "unsigned_record", &wantUnsigned)
		c.MustExpect(t, "identity_hash", &wantID)
		var wantValid []bool
		c.MustExpect(t, "signatures_valid", &wantValid)
		var wantNorm []struct {
			KeyID     vectors.Hex `json:"key_id"`
			Signature vectors.Hex `json:"signature"`
		}
		c.MustExpect(t, "normalized_signatures", &wantNorm)

		var fields map[uint64]cbor.RawMessage
		if err := cbor.Unmarshal(rec, &fields); err != nil {
			t.Fatalf("decode record: %v", err)
		}
		var sigs [][][]byte
		if err := cbor.Unmarshal(fields[23], &sigs); err != nil {
			t.Fatalf("decode field 23: %v", err)
		}
		delete(fields, 23)
		unsigned, err := cbor.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(unsigned, wantUnsigned) {
			t.Fatalf("unsigned record %x, want %x", unsigned, []byte(wantUnsigned))
		}
		id := crypto.Sum(unsigned)
		if !bytes.Equal(id[:], wantID) {
			t.Fatalf("identity %x, want %x", id, []byte(wantID))
		}
		if full := crypto.Sum(rec); bytes.Equal(full[:], wantID) {
			t.Fatal("hash of the signed record must differ from the identity")
		}
		identities[id.String()] = true

		if len(sigs) != len(wantValid) {
			t.Fatalf("%d signatures, vector lists %d", len(sigs), len(wantValid))
		}
		type entry struct{ kid, sig []byte }
		best := map[string]entry{}
		for i, s := range sigs {
			if len(s) != 2 {
				t.Fatalf("signature %d: %d elements, want 2", i, len(s))
			}
			pk, err := crypto.PublicKeyFromBytes(s[0])
			if err != nil {
				t.Fatal(err)
			}
			if err := crypto.ValidatePublicKey(pk[:]); err != nil {
				t.Fatalf("signer key %d not admissible: %v", i, err)
			}
			sig, err := crypto.SignatureFromBytes(s[1])
			if err != nil {
				t.Fatal(err)
			}
			valid := crypto.Verify(pk, id[:], sig)
			if valid != wantValid[i] {
				t.Fatalf("signature %d (R=%x): Verify = %v, want %v", i, s[1][:32], valid, wantValid[i])
			}
			if !valid {
				continue
			}
			if cur, ok := best[string(s[0])]; !ok || bytes.Compare(s[1], cur.sig) < 0 {
				best[string(s[0])] = entry{s[0], s[1]}
			}
		}
		// Reference normalisation (ADR-0017 §2); the production version
		// belongs to core/chain.
		norm := make([]entry, 0, len(best))
		for _, e := range best {
			norm = append(norm, e)
		}
		sort.Slice(norm, func(i, j int) bool { return bytes.Compare(norm[i].kid, norm[j].kid) < 0 })
		if len(norm) != len(wantNorm) {
			t.Fatalf("normalised set has %d entries, want %d", len(norm), len(wantNorm))
		}
		for i := range norm {
			if !bytes.Equal(norm[i].kid, wantNorm[i].KeyID) || !bytes.Equal(norm[i].sig, wantNorm[i].Signature) {
				t.Fatalf("normalised entry %d differs", i)
			}
		}
	})
	if len(identities) != 1 {
		t.Fatalf("records with different signatures got %d identities, want 1", len(identities))
	}
}
