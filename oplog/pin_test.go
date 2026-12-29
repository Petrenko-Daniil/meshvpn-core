package oplog

import (
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
)

func TestPinnedHistoryRequiresExactApproval(t *testing.T) {
	deadline := hlc.New(2000, 5)
	for _, tc := range []struct {
		name    string
		mode    chain.RevokeMode
		removed bool
		want    string
	}{
		{"expired", chain.RevokeForward, false, "key_expired"},
		{"forward", chain.RevokeForward, true, "author_revoked"},
		{"full", chain.RevokeFull, true, "author_revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newListFixtureWithRemoval(t, tc.mode, deadline.Uint64())
			c := f.before
			if tc.removed {
				c = f.after
			}
			head, _ := c.Head()
			set := NewSet()
			prior := f.listOp(t, f.second, 1500, "https://192.0.2.1")
			// Same signer, time, old TrustHead, incarnation and sequence.
			substitute := f.listOp(t, f.second, 1500, "https://192.0.2.2")
			attack := f.listOp(t, f.second, 2000, "https://192.0.2.3")
			replacement := f.listOp(t, f.owner, 1000, "https://192.0.2.4")
			op, err := Decode(attack)
			if err != nil {
				t.Fatal(err)
			}
			op.Author.Incarnation++
			op.Signatures = nil
			if err := op.Sign(f.second); err != nil {
				t.Fatal(err)
			}
			attack, err = op.Encode()
			if err != nil {
				t.Fatal(err)
			}
			for _, raw := range [][]byte{attack, substitute, replacement} {
				if _, err := set.Add(raw); err != nil {
					t.Fatal(err)
				}
			}
			approved, h, err := decodeListOp(prior)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Pin(chain.TrustedCheckpoint{NetworkID: f.net, Head: head, CoveredOps: []Hash{h}}); err != nil {
				t.Fatal(err)
			}
			now := deadline + 1
			for _, raw := range [][]byte{substitute, attack} {
				decoded, err := Decode(raw)
				if err != nil {
					t.Fatal(err)
				}
				if got := NewEvaluator(c, set, now).Status(decoded); got != tc.want {
					t.Errorf("log accepted substitute: %s, want %s", got, tc.want)
				}
				if _, _, err := AcceptAuthorityList(c, raw, nil, now); Code(err) != tc.want {
					t.Errorf("recipient got %v, want %s", err, tc.want)
				}
			}
			if _, result, err := AcceptAuthorityList(c, replacement, attack, now); err != nil || result != ListAccepted {
				t.Fatalf("ineligible list blocked recovery: %s, %v", result, err)
			}
			// The approved copy can arrive after both the pin and the cutoff.
			if _, err := set.Add(prior); err != nil {
				t.Fatal(err)
			}
			e := NewEvaluator(c, set, now)
			if e.Valid(h) != (tc.mode != chain.RevokeFull) {
				t.Fatal("wrong eligibility for approved history")
			}
			wantWinner := h
			if tc.mode == chain.RevokeFull {
				_, wantWinner, err = decodeListOp(replacement)
				if err != nil {
					t.Fatal(err)
				}
			}
			winner, ok := e.AuthorityList()
			if !ok || winner.Hash != wantWinner {
				t.Fatalf("wrong issuer list: %v", winner)
			}
			if _, _, err := AcceptAuthorityList(c, prior, nil, now); tc.mode == chain.RevokeFull {
				if Code(err) != "author_revoked" {
					t.Fatalf("approval overrode full revocation: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			} else if _, _, err := AcceptAuthorityList(c, replacement, prior, now); Code(err) != "stale_list" {
				t.Fatalf("approved floor lost: %v", err)
			}
			approved.Signatures[0].Sig[0] ^= 1
			if got := e.Status(approved); got != "bad_signature" {
				t.Fatalf("approval bypassed signature verification: %s", got)
			}
		})
	}
}

func TestPinnedReplayExpiryAndPinChange(t *testing.T) {
	deadline := hlc.New(2000, 5)
	f := newListFixtureWithRemoval(t, chain.RevokeForward, deadline.Uint64())
	c := f.before
	s := NewSet()
	h, err := s.Add(f.listOp(t, f.second, 1000, "https://192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := NewReplay(c, s, deadline+1)
	if err := c.Pin(chain.TrustedCheckpoint{NetworkID: f.net, Head: f.net}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Update(deadline + 1); ok {
		t.Fatal("pin activation reused a draft verdict")
	}
	r, st := NewReplay(c, s, deadline-1)
	if len(st.Entities) != 1 {
		t.Fatal("missing before expiry")
	}
	if _, ok := r.Update(deadline); !ok {
		t.Fatal("NotAfter is inclusive")
	}
	if _, ok := r.Update(deadline + 1); ok {
		t.Fatal("reused a verdict after the logical tick of expiry")
	}
	r, st = NewReplay(c, s, deadline+1)
	if len(st.Entities) != 0 {
		t.Fatal("backdated operation applied after expiry")
	}
	if _, ok := r.Update(deadline); ok {
		t.Fatal("reused an expired verdict before expiry")
	}
	if err := c.Pin(chain.TrustedCheckpoint{NetworkID: f.net, Head: f.head, CoveredOps: []Hash{h}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Update(deadline + 1); ok {
		t.Fatal("pin advance without a head change reused a verdict")
	}
	if !NewEvaluator(c, s, deadline+1).Valid(h) {
		t.Fatal("approved history not restored")
	}
}

func TestPinCannotApproveTimeBeyondNotAfter(t *testing.T) {
	deadline := hlc.New(2000, 0)
	f := newListFixtureWithRemoval(t, chain.RevokeForward, deadline.Uint64())
	raw := f.listOp(t, f.second, 2001, "https://192.0.2.1")
	op, h, err := decodeListOp(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.before.Pin(chain.TrustedCheckpoint{NetworkID: f.net, Head: f.head, CoveredOps: []Hash{h}}); err != nil {
		t.Fatal(err)
	}
	if got := NewEvaluator(f.before, NewSet(), deadline).Status(op); got != "key_expired" {
		t.Fatalf("approved op past NotAfter: %s", got)
	}
}
