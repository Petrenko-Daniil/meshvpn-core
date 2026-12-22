package chain

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/spec/vectors"
)

// JSON forms of spec/vectors/chain/encoding.json input.aum.

type keyDefJSON struct {
	Type     uint8             `json:"type"`
	Public   vectors.Hex       `json:"public"`
	Role     uint8             `json:"role"`
	Weight   uint16            `json:"weight"`
	Scopes   []string          `json:"scopes"`
	Label    string            `json:"label"`
	NotAfter uint64            `json:"not_after"`
	Unknown  map[string]string `json:"unknown"`
}

type paramsJSON struct {
	NetworkName    string `json:"network_name"`
	ChainThreshold uint16 `json:"chain_threshold"`
}

type anchorJSON struct {
	CheckpointOp vectors.Hex `json:"checkpoint_op"`
	StateDigest  vectors.Hex `json:"state_digest"`
}

type aumJSON struct {
	Version uint8       `json:"version"`
	Kind    uint8       `json:"kind"`
	Prev    vectors.Hex `json:"prev"`
	Key     *keyDefJSON `json:"key"`
	KeyID   vectors.Hex `json:"key_id"`
	Update  *struct {
		Weight uint16   `json:"weight"`
		Scopes []string `json:"scopes"`
	} `json:"update"`
	Revoke *struct {
		Mode uint8 `json:"mode"`
	} `json:"revoke"`
	Params     *paramsJSON `json:"params"`
	Checkpoint *struct {
		Params  paramsJSON   `json:"params"`
		Keys    []keyDefJSON `json:"keys"`
		Revoked []struct {
			KeyID vectors.Hex `json:"key_id"`
			Mode  uint64      `json:"mode"`
		} `json:"revoked"`
		LogAnchor *anchorJSON `json:"log_anchor"`
	} `json:"checkpoint"`
	Created    uint64      `json:"created"`
	LogAnchor  *anchorJSON `json:"log_anchor"`
	Signatures []struct {
		KeyID     vectors.Hex `json:"key_id"`
		Signature vectors.Hex `json:"signature"`
	} `json:"signatures"`
	Unknown map[string]string `json:"unknown"`
}

func unknownOf(t *testing.T, m map[string]string) cbor.Unknown {
	t.Helper()
	if m == nil {
		return nil
	}
	u := cbor.Unknown{}
	for k, v := range m {
		n, err := strconv.ParseUint(k, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := hex.DecodeString(v)
		if err != nil {
			t.Fatal(err)
		}
		u[n] = raw
	}
	return u
}

func (k keyDefJSON) build(t *testing.T) KeyDef {
	return KeyDef{Type: k.Type, Public: k.Public, Role: k.Role, Weight: k.Weight, Scopes: k.Scopes,
		Label: k.Label, NotAfter: k.NotAfter, Unknown: unknownOf(t, k.Unknown)}
}

func (a aumJSON) build(t *testing.T) *AUM {
	out := &AUM{Version: a.Version, Kind: a.Kind, Prev: a.Prev, KeyID: a.KeyID, Created: a.Created,
		Unknown: unknownOf(t, a.Unknown)}
	if a.Key != nil {
		k := a.Key.build(t)
		out.Key = &k
	}
	if a.Update != nil {
		out.Update = &KeyUpdate{Weight: a.Update.Weight, Scopes: a.Update.Scopes}
	}
	if a.Revoke != nil {
		out.Revoke = &RevokeSpec{Mode: a.Revoke.Mode}
	}
	if a.Params != nil {
		out.Params = &Params{NetworkName: a.Params.NetworkName, ChainThreshold: a.Params.ChainThreshold}
	}
	if a.LogAnchor != nil {
		out.LogAnchor = &LogAnchor{CheckpointOp: a.LogAnchor.CheckpointOp, StateDigest: a.LogAnchor.StateDigest}
	}
	if cp := a.Checkpoint; cp != nil {
		cs := &ChainState{Params: Params{NetworkName: cp.Params.NetworkName, ChainThreshold: cp.Params.ChainThreshold}, Keys: []KeyDef{}}
		for _, k := range cp.Keys {
			cs.Keys = append(cs.Keys, k.build(t))
		}
		for _, r := range cp.Revoked {
			cs.Revoked = append(cs.Revoked, Revoked{KeyID: r.KeyID, Mode: r.Mode})
		}
		if cp.LogAnchor != nil {
			cs.LogAnchor = &LogAnchor{CheckpointOp: cp.LogAnchor.CheckpointOp, StateDigest: cp.LogAnchor.StateDigest}
		}
		out.Checkpoint = cs
	}
	for _, s := range a.Signatures {
		out.Signatures = append(out.Signatures, Signature{KeyID: s.KeyID, Sig: s.Signature})
	}
	return out
}

func eqHex(t *testing.T, what string, got []byte, want vectors.Hex) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("%s:\n got  %x\n want %s", what, got, want)
	}
}

func TestVectorsEncoding(t *testing.T) {
	vectors.MustLoad(t, "chain/encoding").Run(t, func(t *testing.T, c vectors.Case) {
		if c.HasInput("public") {
			var typ uint8
			var pub, want, pre vectors.Hex
			c.MustInput(t, "type", &typ)
			c.MustInput(t, "public", &pub)
			c.MustExpect(t, "key_id", &want)
			c.MustExpect(t, "preimage", &pre)
			kid := KeyIDOf(typ, pub)
			eqHex(t, "key_id", kid[:], want)
			eqHex(t, "preimage", lp(append(label("key-id"), 0, 0, 0, 0, 0, 0, 0, typ), pub), pre)
			return
		}
		var aj aumJSON
		c.MustInput(t, "aum", &aj)
		var signed, unsigned, hash, msg vectors.Hex
		c.MustExpect(t, "signed", &signed)
		c.MustExpect(t, "unsigned", &unsigned)
		c.MustExpect(t, "aum_hash", &hash)
		c.MustExpect(t, "sig_msg", &msg)

		built := aj.build(t)
		enc, err := built.Encode()
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, "Encode(built)", enc, signed)

		a, err := Decode(signed)
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		if !reflect.DeepEqual(a, built) {
			t.Errorf("Decode(signed) = %+v\nwant %+v", a, built)
		}
		enc, err = a.Encode()
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, "Encode(Decode(signed))", enc, signed)
		u, err := a.Unsigned()
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, "unsigned", u, unsigned)
		h, err := a.Hash()
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, "aum_hash", h[:], hash)
		eqHex(t, "sig_msg", SigMsg(h), msg)
	})
}

type sigJSON struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

func runChainCase(t *testing.T, c vectors.Case) *Chain {
	var aums []vectors.Hex
	c.MustInput(t, "aums", &aums)
	ch := New()
	var results []string
	var heads []any
	for _, raw := range aums {
		o, err := ch.Add(raw)
		if err != nil {
			results = append(results, Code(err))
			if Code(err) == "" {
				t.Errorf("error without a code: %v", err)
			}
		} else {
			results = append(results, o.String())
		}
		if h, ok := ch.Head(); ok {
			heads = append(heads, h.String())
		} else {
			heads = append(heads, nil)
		}
	}
	got := map[string]any{"results": results, "heads": heads}
	if h, ok := ch.Head(); ok {
		got["head"] = h.String()
		nid, _ := ch.NetworkID()
		got["network_id"] = nid.String()
		st, _ := ch.State(h)
		b, err := st.Encode()
		if err != nil {
			t.Fatal(err)
		}
		got["state"] = hex.EncodeToString(b)
		sigs, _ := ch.Signatures(h)
		hs := []sigJSON{}
		for _, s := range sigs {
			hs = append(hs, sigJSON{hex.EncodeToString(s.KeyID), hex.EncodeToString(s.Sig)})
		}
		got["head_signatures"] = hs
	}
	if c.HasInput("queries") {
		var qs []struct {
			KeyID     vectors.Hex `json:"key_id"`
			TrustHead vectors.Hex `json:"trust_head"`
		}
		c.MustInput(t, "queries", &qs)
		var st []string
		for _, q := range qs {
			st = append(st, string(ch.SignerStatus(Hash(q.TrustHead), KeyID(q.KeyID))))
		}
		got["statuses"] = st
	}
	compareExpect(t, c, got)
	return ch
}

func compareExpect(t *testing.T, c vectors.Case, got map[string]any) {
	t.Helper()
	for key, raw := range c.Expect {
		g, ok := got[key]
		if !ok {
			t.Errorf("expect.%s: not computed", key)
			continue
		}
		var want, have any
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(g)
		if err := json.Unmarshal(b, &have); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(want, have) {
			t.Errorf("expect.%s:\n got  %s\n want %s", key, b, raw)
		}
	}
	for key := range got {
		if key != "statuses" && !c.HasExpect(key) {
			t.Errorf("computed %s, but the case does not expect it", key)
		}
	}
}

func TestVectorsValidate(t *testing.T) {
	vectors.MustLoad(t, "chain/validate").Run(t, func(t *testing.T, c vectors.Case) { runChainCase(t, c) })
}

func TestVectorsFork(t *testing.T) {
	vectors.MustLoad(t, "chain/fork").Run(t, func(t *testing.T, c vectors.Case) { runChainCase(t, c) })
}

func TestVectorsRevoke(t *testing.T) {
	vectors.MustLoad(t, "chain/revoke").Run(t, func(t *testing.T, c vectors.Case) { runChainCase(t, c) })
}

func TestVectorsEncodingErrors(t *testing.T) {
	vectors.MustLoad(t, "chain/encoding_errors").Run(t, func(t *testing.T, c vectors.Case) {
		var raw vectors.Hex
		c.MustInput(t, "cbor", &raw)
		want, ok := c.ExpectError()
		if !ok {
			t.Fatal("missing expect.error")
		}
		_, err := Decode(raw)
		if err == nil {
			t.Fatalf("Decode succeeded, want error %q", want)
		}
		if got := Code(err); got != want {
			t.Fatalf("Decode error code = %q (%v), want %q", got, err, want)
		}
	})
}
