package pop

import (
	"bytes"
	"errors"
	"testing"

	"meshvpn.local/core/crypto"
	"meshvpn.local/spec/vectors"
)

func TestVectorsDevicePop(t *testing.T) {
	suite := vectors.MustLoad(t, "devicepop/pop")
	if len(suite.Cases) == 0 {
		t.Fatal("devicepop/pop has no cases")
	}
	handled := 0
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		handled++
		switch {
		case c.HasInput("esk"):
			testChallengeSealVector(t, c)
		case c.HasInput("box"):
			testChallengeOpenVector(t, c)
		case c.HasInput("store"):
			testVerifyStateMachineVector(t, c)
		case c.HasInput("authority_nonce"):
			testVerifyTamperedProofVector(t, c)
		case c.HasInput("nonce"):
			testProofDerivationVector(t, c)
		default:
			t.Fatalf("unhandled vector case shape: %s", c.Name)
		}
	})
	if handled != len(suite.Cases) {
		t.Fatalf("handled %d cases, want %d", handled, len(suite.Cases))
	}
}

func testChallengeSealVector(t *testing.T, c vectors.Case) {
	t.Helper()
	var esk, devPK, nid, devID, nonce vectors.Hex
	var expiresAt uint64
	c.MustInput(t, "esk", &esk)
	c.MustInput(t, "device_pk", &devPK)
	c.MustInput(t, "network_id", &nid)
	c.MustInput(t, "device_id", &devID)
	c.MustInput(t, "expires_at", &expiresAt)
	c.MustInput(t, "nonce", &nonce)

	var pk crypto.BoxPublicKey
	if len(devPK) != len(pk) {
		t.Fatalf("device_pk len = %d, want %d", len(devPK), len(pk))
	}
	copy(pk[:], devPK)

	var wantBox, wantAAD vectors.Hex
	var wantLen int
	c.MustExpect(t, "box", &wantBox)
	c.MustExpect(t, "box_length", &wantLen)
	c.MustExpect(t, "aad", &wantAAD)

	gotAAD, err := ChallengeContext(nid, devID, expiresAt).AAD()
	if err != nil {
		t.Fatalf("ChallengeContext.AAD: %v", err)
	}
	if !bytes.Equal(gotAAD, wantAAD) {
		t.Fatalf("aad = %x, want %x", gotAAD, wantAAD)
	}

	gotBox, err := SealChallenge(bytes.NewReader(esk), pk, nid, devID, expiresAt, nonce)
	if err != nil {
		t.Fatalf("SealChallenge: %v", err)
	}
	if len(gotBox) != wantLen {
		t.Fatalf("box len = %d, want %d", len(gotBox), wantLen)
	}
	if !bytes.Equal(gotBox, wantBox) {
		t.Fatalf("box = %x, want %x", gotBox, wantBox)
	}
}

func testChallengeOpenVector(t *testing.T, c vectors.Case) {
	t.Helper()
	var sk, nid, devID, box vectors.Hex
	var expiresAt uint64
	c.MustInput(t, "device_sk", &sk)
	c.MustInput(t, "network_id", &nid)
	c.MustInput(t, "device_id", &devID)
	c.MustInput(t, "expires_at", &expiresAt)
	c.MustInput(t, "box", &box)

	var purpose string
	if c.HasInput("purpose") {
		c.MustInput(t, "purpose", &purpose)
	}

	if wantErr, isNeg := c.ExpectError(); isNeg {
		var err error
		if purpose != "" && purpose != PurposeChallenge {
			// Spec tests opening a pop-challenge box with a mismatched purpose
			// (e.g., "device-view") directly against sealed box v2.
			var boxSK crypto.BoxPrivateKey
			copy(boxSK[:], sk)
			ctx := crypto.SealContext{
				Purpose:     purpose,
				NetworkID:   nid,
				RecipientID: devID,
				Generation:  expiresAt,
			}
			_, err = crypto.Open(boxSK, ctx, box)
		} else {
			_, err = OpenChallenge(sk, box, nid, devID, expiresAt)
		}
		if err == nil {
			t.Fatalf("expected error %q, got nil", wantErr)
		}
		switch wantErr {
		case "auth_failed", "wrong_aad":
			if !errors.Is(err, crypto.ErrBoxAuth) {
				t.Fatalf("err = %v, want errors.Is(..., crypto.ErrBoxAuth)", err)
			}
		case "bad_length":
			if !errors.Is(err, crypto.ErrBoxBadLength) && !errors.Is(err, ErrBadLength) {
				t.Fatalf("err = %v, want bad_length", err)
			}
		case "low_order_epk":
			if !errors.Is(err, crypto.ErrBoxLowOrder) {
				t.Fatalf("err = %v, want crypto.ErrBoxLowOrder", err)
			}
		default:
			t.Fatalf("unexpected expected error code %q", wantErr)
		}
		return
	}

	var wantNonce vectors.Hex
	c.MustExpect(t, "nonce", &wantNonce)
	gotNonce, err := OpenChallenge(sk, box, nid, devID, expiresAt)
	if err != nil {
		t.Fatalf("OpenChallenge: %v", err)
	}
	if !bytes.Equal(gotNonce, wantNonce) {
		t.Fatalf("nonce = %x, want %x", gotNonce, wantNonce)
	}
}

func requestBindingFromVector(t *testing.T, c vectors.Case) RequestBinding {
	t.Helper()
	var nid, audID, knownBH, knownCH, knownOD vectors.Hex
	var audKind uint8
	var knownSeq, knownOpCount uint64
	c.MustInput(t, "network_id", &nid)
	c.MustInput(t, "audience_kind", &audKind)
	c.MustInput(t, "audience_id", &audID)
	c.MustInput(t, "known_seq", &knownSeq)
	c.MustInput(t, "known_bundle_hash", &knownBH)
	c.MustInput(t, "known_chain_head", &knownCH)
	c.MustInput(t, "known_ops_digest", &knownOD)
	c.MustInput(t, "known_op_count", &knownOpCount)
	return RequestBinding{
		NetworkID:       nid,
		AudienceKind:    audKind,
		AudienceID:      audID,
		KnownSeq:        knownSeq,
		KnownBundleHash: knownBH,
		KnownChainHead:  knownCH,
		KnownOpsDigest:  knownOD,
		KnownOpCount:    knownOpCount,
	}
}

func testProofDerivationVector(t *testing.T, c vectors.Case) {
	t.Helper()
	var nonce, cid vectors.Hex
	var expiresAt uint64
	c.MustInput(t, "nonce", &nonce)
	c.MustInput(t, "challenge_id", &cid)
	c.MustInput(t, "expires_at", &expiresAt)
	req := requestBindingFromVector(t, c)

	if wantErr, isNeg := c.ExpectError(); isNeg {
		_, err := BuildProofFromNonce(nonce, cid, expiresAt, req)
		if err == nil {
			t.Fatalf("expected error %q, got nil", wantErr)
		}
		if got := Code(err); got != wantErr {
			t.Fatalf("error code = %q (%v), want %q", got, err, wantErr)
		}
		return
	}

	var wantRH, wantProof vectors.Hex
	c.MustExpect(t, "request_hash", &wantRH)
	c.MustExpect(t, "proof", &wantProof)

	gotRH, err := RequestHash(req)
	if err != nil {
		t.Fatalf("RequestHash: %v", err)
	}
	if !bytes.Equal(gotRH[:], wantRH) {
		t.Fatalf("request_hash = %x, want %x", gotRH, wantRH)
	}

	gotProof, err := ComputeProof(nonce, cid, expiresAt, gotRH)
	if err != nil {
		t.Fatalf("ComputeProof: %v", err)
	}
	if !bytes.Equal(gotProof[:], wantProof) {
		t.Fatalf("proof = %x, want %x", gotProof, wantProof)
	}

	gotProof2, err := BuildProofFromNonce(nonce, cid, expiresAt, req)
	if err != nil {
		t.Fatalf("BuildProofFromNonce: %v", err)
	}
	if gotProof2 != gotProof {
		t.Fatalf("BuildProofFromNonce mismatch: %x vs %x", gotProof2, gotProof)
	}

	if err := VerifyProof(nonce, cid, expiresAt, req, gotProof[:]); err != nil {
		t.Fatalf("VerifyProof on valid proof failed: %v", err)
	}
}

func testVerifyTamperedProofVector(t *testing.T, c vectors.Case) {
	t.Helper()
	var authNonce, cid, proof vectors.Hex
	var expiresAt uint64
	c.MustInput(t, "authority_nonce", &authNonce)
	c.MustInput(t, "challenge_id", &cid)
	c.MustInput(t, "expires_at", &expiresAt)
	c.MustInput(t, "proof", &proof)
	req := requestBindingFromVector(t, c)

	var wantVerify string
	c.MustExpect(t, "verify", &wantVerify)

	err := VerifyProof(authNonce, cid, expiresAt, req, proof)
	if wantVerify == "ok" {
		if err != nil {
			t.Fatalf("VerifyProof unexpected error: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("VerifyProof succeeded unexpectedly, want %q", wantVerify)
	}
	if got := Code(err); got != wantVerify {
		t.Fatalf("VerifyProof code = %q (%v), want %q", got, err, wantVerify)
	}
}

type storeVectorJSON struct {
	DeviceID  vectors.Hex `json:"device_id"`
	Nonce     vectors.Hex `json:"nonce"`
	ExpiresAt uint64      `json:"expires_at"`
}

func testVerifyStateMachineVector(t *testing.T, c vectors.Case) {
	t.Helper()
	var sv *storeVectorJSON
	c.MustInput(t, "store", &sv)
	var now uint64
	var cid, proof, wantRH vectors.Hex
	c.MustInput(t, "now", &now)
	c.MustInput(t, "challenge_id", &cid)
	c.MustInput(t, "proof", &proof)
	c.MustInput(t, "request_hash_check", &wantRH)
	req := requestBindingFromVector(t, c)

	gotRH, err := RequestHash(req)
	if err != nil {
		t.Fatalf("RequestHash: %v", err)
	}
	if !bytes.Equal(gotRH[:], wantRH) {
		t.Fatalf("request_hash_check = %x, want %x", gotRH, wantRH)
	}

	var entry *Entry
	if sv != nil {
		entry = &Entry{
			DeviceID:  sv.DeviceID,
			ExpiresAt: sv.ExpiresAt,
		}
		if len(sv.Nonce) != NonceSize {
			t.Fatalf("store nonce len = %d, want %d", len(sv.Nonce), NonceSize)
		}
		copy(entry.Nonce[:], sv.Nonce)
	}

	var wantVerify string
	c.MustExpect(t, "verify", &wantVerify)

	err = VerifyEntry(entry, now, cid, proof, req)
	if wantVerify == "ok" {
		if err != nil {
			t.Fatalf("VerifyEntry unexpected error: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("VerifyEntry succeeded unexpectedly, want %q", wantVerify)
	}
	if got := Code(err); got != wantVerify {
		t.Fatalf("VerifyEntry code = %q (%v), want %q", got, err, wantVerify)
	}
}
