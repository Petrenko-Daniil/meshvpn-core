package bundle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
	"meshvpn.local/spec/vectors"
)

// ---- named JSON form of records (expect.decoded) ----------------------------------

var (
	sigType    = reflect.TypeFor[chain.Signature]()
	scalarType = reflect.TypeFor[Scalar]()
	pairType   = reflect.TypeFor[Pair]()
	bytesType  = reflect.TypeFor[[]byte]()
)

// named converts a decoded record into the named JSON view of the vectors:
// json tags give the names, bytes are hex, unknown fields are raw CBOR hex.
func named(v reflect.Value) any {
	switch {
	case v.Kind() == reflect.Pointer:
		return named(v.Elem())
	case v.Type() == bytesType:
		return hex.EncodeToString(v.Bytes())
	case v.Type() == sigType:
		s := v.Interface().(chain.Signature)
		return map[string]any{"key_id": hex.EncodeToString(s.KeyID), "signature": hex.EncodeToString(s.Sig)}
	case v.Type() == scalarType:
		x := v.Interface().(Scalar).Value()
		if b, ok := x.([]byte); ok {
			return hex.EncodeToString(b)
		}
		return x
	case v.Type() == pairType:
		p := v.Interface().(Pair)
		return []any{p[0], p[1]}
	case v.Kind() == reflect.Slice:
		out := make([]any, v.Len())
		for i := range v.Len() {
			out[i] = named(v.Index(i))
		}
		return out
	case v.Kind() == reflect.Map:
		out := map[string]any{}
		for _, k := range v.MapKeys() {
			out[k.String()] = named(v.MapIndex(k))
		}
		return out
	case v.Kind() == reflect.Struct:
		out := map[string]any{}
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			if f.Name == "Unknown" || !f.IsExported() {
				continue
			}
			if strings.Contains(f.Tag.Get("cbor"), "omitempty") && v.Field(i).IsZero() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			out[name] = named(v.Field(i))
		}
		if uf := v.FieldByName("Unknown"); uf.IsValid() && uf.Len() > 0 {
			unk := map[string]any{}
			for _, k := range uf.MapKeys() {
				unk[strconv.FormatUint(k.Uint(), 10)] = hex.EncodeToString(uf.MapIndex(k).Bytes())
			}
			out["unknown"] = unk
		}
		return out
	default:
		return v.Interface()
	}
}

// normJSON round-trips v through JSON with numbers kept exact.
func normJSON(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return normRaw(t, b)
}

func normRaw(t *testing.T, b []byte) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out any
	if err := d.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func sameJSON(t *testing.T, what string, got any, want json.RawMessage) {
	t.Helper()
	g, w := normJSON(t, got), normRaw(t, want)
	if !reflect.DeepEqual(g, w) {
		gb, _ := json.Marshal(g)
		t.Errorf("%s:\n got  %s\n want %s", what, gb, want)
	}
}

// ---- bundle/encoding -------------------------------------------------------------

func decodeRecord(record string, raw []byte) (any, error) {
	switch record {
	case "NetworkBundle":
		return DecodeBundle(raw)
	case "ClientView":
		return DecodeClientView(raw)
	case "DeviceCreds":
		return DecodeDeviceCreds(raw)
	case "ViewFixture":
		return DecodeViewFixture(raw)
	case "EdgeSnapshot":
		return DecodeEdgeSnapshot(raw)
	}
	return nil, fmt.Errorf("unknown record %q", record)
}

func TestVectorsEncoding(t *testing.T) {
	vectors.MustLoad(t, "bundle/encoding").Run(t, func(t *testing.T, c vectors.Case) {
		var record string
		c.MustInput(t, "record", &record)
		switch record {
		case "node-ext-creds-box":
			testNodeExtCredsBox(t, c)
			return
		case "sealedbox", "k-node-box":
			testSealedVector(t, c, record)
			return
		}
		var raw vectors.Hex
		c.MustInput(t, "cbor", &raw)
		rec, err := decodeRecord(record, raw)
		if want, ok := c.ExpectError(); ok {
			if got := Code(err); got != want {
				t.Fatalf("error %q, want %q (err %v)", got, want, err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		sameJSON(t, "decoded", named(reflect.ValueOf(rec)), c.Expect["decoded"])
		enc, err := rec.(interface{ Encode() ([]byte, error) }).Encode()
		if err != nil || !bytes.Equal(enc, raw) {
			t.Fatalf("re-encoded %x (%v), want %x", enc, err, raw)
		}
		if !c.HasExpect("hash") {
			return
		}
		var unsigned, h, msg vectors.Hex
		c.MustExpect(t, "unsigned", &unsigned)
		c.MustExpect(t, "hash", &h)
		c.MustExpect(t, "sig_msg", &msg)
		var gotU []byte
		var gotH Hash
		var gotMsg []byte
		switch r := rec.(type) {
		case *NetworkBundle:
			gotU, _ = r.Unsigned()
			gotH, _ = r.Hash()
			gotMsg = SigMsg(gotH)
		case *EdgeSnapshot:
			gotU, _ = r.Unsigned()
			gotH, _ = r.Hash()
			gotMsg = SnapshotSigMsg(gotH)
		}
		if !bytes.Equal(gotU, unsigned) || !bytes.Equal(gotH[:], h) || !bytes.Equal(gotMsg, msg) {
			t.Fatalf("unsigned/hash/sig_msg = %x / %x / %x", gotU, gotH, gotMsg)
		}
	})
}

func testSealedVector(t *testing.T, c vectors.Case, record string) {
	var box, nid, rid, sk, aad, pk, pt vectors.Hex
	var gen uint64
	c.MustInput(t, "box", &box)
	c.MustInput(t, "network_id", &nid)
	c.MustExpect(t, "aad", &aad)
	c.MustExpect(t, "plaintext", &pt)
	var ctx crypto.SealContext
	if record == "sealedbox" {
		c.MustInput(t, "device_id", &rid)
		c.MustInput(t, "device_sk", &sk)
		c.MustInput(t, "seq", &gen)
		c.MustExpect(t, "device_pk", &pk)
		ctx = DeviceCredsContext(nid, rid, gen)
		creds, got, err := OpenDeviceCreds(sk, box, nid, rid, gen)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("open: %x %v", got, err)
		}
		if enc, _ := creds.Encode(); !bytes.Equal(enc, pt) {
			t.Fatalf("creds re-encode %x", enc)
		}
	} else {
		c.MustInput(t, "node_id", &rid)
		c.MustInput(t, "node_sk", &sk)
		c.MustInput(t, "generation", &gen)
		c.MustExpect(t, "node_pk", &pk)
		ctx = NodeKeyContext(nid, rid, gen)
		k, err := OpenNodeKey(sk, &NodeKeyBox{Generation: gen, Box: box}, nid, rid)
		if err != nil || !bytes.Equal(k[:], pt) {
			t.Fatalf("open: %x %v", k, err)
		}
	}
	gotAAD, err := ctx.AAD()
	if err != nil || !bytes.Equal(gotAAD, aad) {
		t.Fatalf("aad %x (%v), want %x", gotAAD, err, aad)
	}
	var k crypto.BoxPrivateKey
	copy(k[:], sk)
	if pub := k.Public(); !bytes.Equal(pub[:], pk) {
		t.Fatalf("pk %x, want %x", pub, pk)
	}
}

func testNodeExtCredsBox(t *testing.T, c vectors.Case) {
	var box, nid, rid, sk, aad, pk, pt vectors.Hex
	var seq uint64
	c.MustInput(t, "box", &box)
	c.MustInput(t, "network_id", &nid)
	c.MustInput(t, "node_id", &rid)
	c.MustInput(t, "node_sk", &sk)
	c.MustInput(t, "seq", &seq)
	c.MustExpect(t, "aad", &aad)
	c.MustExpect(t, "node_pk", &pk)
	c.MustExpect(t, "plaintext", &pt)
	var o extsub.NodeExtOutbound
	if err := extsub.Decode(pt, &o); err != nil {
		t.Fatal(err)
	}
	got, err := OpenNodeExtCreds(sk, &NodeExtCredBox{ResourceID: o.ResourceID, SeatIdx: o.SeatIdx, Box: box}, nid, rid, seq)
	if err != nil {
		t.Fatal(err)
	}
	if enc, _ := extsub.Encode(got); !bytes.Equal(enc, pt) {
		t.Fatalf("plaintext %x, want %x", enc, pt)
	}
	if gotAAD, err := NodeExtCredsContext(nid, rid, seq).AAD(); err != nil || !bytes.Equal(gotAAD, aad) {
		t.Fatalf("aad %x (%v), want %x", gotAAD, err, aad)
	}
	var k crypto.BoxPrivateKey
	copy(k[:], sk)
	if pub := k.Public(); !bytes.Equal(pub[:], pk) {
		t.Fatalf("pk %x, want %x", pub, pk)
	}
}

// extNamed is the named JSON view of a NodeExtOutbound (extsub vectors style).
func extNamed(t *testing.T, o *extsub.NodeExtOutbound) any {
	t.Helper()
	return extsubNamed(reflect.ValueOf(o))
}

func extsubNamed(v reflect.Value) any {
	switch {
	case v.Kind() == reflect.Pointer:
		return extsubNamed(v.Elem())
	case v.Type() == bytesType:
		return hex.EncodeToString(v.Bytes())
	case v.Type() == reflect.TypeFor[extsub.Scalar]():
		x := v.Interface().(extsub.Scalar).Value()
		if b, ok := x.([]byte); ok {
			return hex.EncodeToString(b)
		}
		return x
	case v.Kind() == reflect.Slice:
		out := make([]any, v.Len())
		for i := range v.Len() {
			out[i] = extsubNamed(v.Index(i))
		}
		return out
	case v.Kind() == reflect.Map:
		out := map[string]any{}
		for _, k := range v.MapKeys() {
			out[k.String()] = extsubNamed(v.MapIndex(k))
		}
		return out
	case v.Kind() == reflect.Struct:
		out := map[string]any{}
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			if f.Name == "Unknown" || !f.IsExported() {
				continue
			}
			if strings.Contains(f.Tag.Get("cbor"), "omitempty") && v.Field(i).IsZero() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			out[name] = extsubNamed(v.Field(i))
		}
		return out
	default:
		return v.Interface()
	}
}

// ---- bundle/verify ---------------------------------------------------------------

func hx(b []byte) string { return hex.EncodeToString(b) }

func effectiveJSON(v *ClientView, creds *DeviceCreds, now uint64) map[string]any {
	ev := Effective(v, now)
	entries, paths, edges := []any{}, []any{}, []any{}
	for _, e := range ev.Entries {
		entries = append(entries, hx(e.Ref))
	}
	for _, p := range ev.Paths {
		paths = append(paths, map[string]any{"id": hx(p.ID), "estimate": p.Estimate != nil})
	}
	for _, e := range ev.Edges {
		edges = append(edges, []any{hx(e.From), hx(e.To)})
	}
	out := map[string]any{"entries": entries, "paths": paths, "edges": edges}
	if creds != nil {
		cs := []any{}
		for _, x := range EffectiveCreds(creds, now).Creds {
			cs = append(cs, hx(x.Target))
		}
		out["creds"] = cs
	}
	return out
}

type localJSON struct {
	Seq        uint64        `json:"seq"`
	BundleHash vectors.Hex   `json:"bundle_hash"`
	Chain      []vectors.Hex `json:"chain"`
}

func TestVectorsVerify(t *testing.T) {
	vectors.MustLoad(t, "bundle/verify").Run(t, func(t *testing.T, c vectors.Case) {
		var raw, pinned, aud vectors.Hex
		var kind uint8
		var now uint64
		c.MustInput(t, "bundle", &raw)
		c.MustInput(t, "pinned_network_id", &pinned)
		c.MustInput(t, "audience_kind", &kind)
		c.MustInput(t, "audience_id", &aud)
		c.MustInput(t, "now", &now)
		r := Recipient{NetworkID: pinned, Kind: kind, ID: aud}
		for _, k := range []string{"device_sk", "node_sk"} {
			if c.HasInput(k) {
				var sk vectors.Hex
				c.MustInput(t, k, &sk)
				r.BoxKey = sk
			}
		}
		var local *Local
		if c.HasInput("local") {
			var lj localJSON
			c.MustInput(t, "local", &lj)
			local = &Local{Seq: lj.Seq, BundleHash: Hash(lj.BundleHash)}
			for _, h := range lj.Chain {
				local.Chain = append(local.Chain, Hash(h))
			}
		}
		got := map[string]any{}
		v, err := Verify(raw, r, local, now)
		if err != nil {
			got["error"] = Code(err)
			if cc := ChainCode(err); cc != "" {
				got["chain_error"] = cc
			}
			if Code(err) == "" {
				t.Fatalf("error without a code: %v", err)
			}
		} else {
			got["result"] = v.Result
			got["bundle_hash"] = hx(v.BundleHash[:])
			got["chain_head"] = hx(v.ChainHead[:])
			got["issuer"] = hx(v.Issuer[:])
			if v.Creds != nil {
				view, _ := v.View.Encode()
				got["view"] = hx(view)
				got["creds"] = hx(v.CredsRaw)
				got["effective"] = effectiveJSON(v.View, v.Creds, now)
			}
			if v.NodeKeys != nil {
				nks := []any{}
				for _, k := range v.NodeKeys {
					nks = append(nks, map[string]any{"generation": k.Generation, "key": hx(k.Key[:])})
				}
				got["node_keys"] = nks
			}
			if v.ExtOutbounds != nil {
				xs := []any{}
				for i, o := range v.ExtOutbounds {
					pt, err := extsub.Encode(o)
					if err != nil {
						t.Fatal(err)
					}
					xs = append(xs, map[string]any{
						"resource_id": hx(v.Bundle.NodeExtCreds[i].ResourceID), "seat_idx": v.Bundle.NodeExtCreds[i].SeatIdx,
						"plaintext": hx(pt), "outbound": extNamed(t, o),
					})
				}
				got["node_ext_creds"] = xs
			}
			// A verified bundle re-encodes to its input.
			if enc, _ := v.Bundle.Encode(); !bytes.Equal(enc, raw) {
				t.Errorf("re-encoded bundle differs from input")
			}
		}
		want, _ := json.Marshal(c.Expect)
		sameJSON(t, "result", got, want)
	})
}

// ---- bundle/clientview -----------------------------------------------------------

func TestVectorsClientView(t *testing.T) {
	vectors.MustLoad(t, "bundle/clientview").Run(t, func(t *testing.T, c vectors.Case) {
		var record string
		var raw, dev vectors.Hex
		var now uint64
		c.MustInput(t, "record", &record)
		c.MustInput(t, "cbor", &raw)
		c.MustInput(t, "device_id", &dev)
		c.MustInput(t, "now", &now)
		got := map[string]any{}
		var err error
		switch record {
		case "ViewFixture":
			var f *ViewFixture
			if f, err = CheckFixture(raw, dev); err == nil {
				got["effective"] = effectiveJSON(&f.View, &f.Creds, now)
			}
		case "ClientView":
			var v *ClientView
			if v, err = DecodeClientView(raw); err == nil {
				if !bytes.Equal(v.DeviceID, dev) {
					err = fail(CodeWrongAudience)
				} else if err = CheckView(v); err == nil {
					got["effective"] = effectiveJSON(v, nil, now)
				}
			}
		default:
			t.Fatalf("record %q", record)
		}
		if err != nil {
			got = map[string]any{"error": Code(err)}
		} else {
			got["result"] = "ok"
		}
		want, _ := json.Marshal(c.Expect)
		sameJSON(t, "result", got, want)
	})
}

// ---- bundle/project --------------------------------------------------------------

type modelJSON struct {
	Nodes []struct {
		Ref, Overlay vectors.Hex
		Public       []struct {
			Ref      vectors.Hex
			Bucket   *vectors.Hex
			Address  vectors.Hex
			Port     uint16
			Protocol string
			Params   map[string]any
		}
		Inbounds []struct {
			Ref      vectors.Hex
			Port     uint16
			Protocol string
			Params   map[string]any
		}
		Region   string
		Caps     uint64
		Tags     []string
		Provider vectors.Hex
		Via      vectors.Hex
	}
	Edges []struct {
		From, To vectors.Hex
		Estimate json.RawMessage
		Link     string
	}
	Paths []struct {
		ID, Entry, Exit vectors.Hex
		Hops            []vectors.Hex
		Token           *vectors.Hex
		Estimate        json.RawMessage
		NotAfter        *uint64 `json:"not_after"`
	}
	ExitClasses []struct {
		Name  string
		Exits []vectors.Hex
	} `json:"exit_classes"`
	Tactics   json.RawMessage
	ProbeSink json.RawMessage `json:"probe_sink"`
}

// byteParams are the Transport parameters the vector models carry as bytes;
// the JSON form does not keep the CBOR type of a parameter.
var byteParams = map[string]bool{"pbk": true, "sid": true, "pin": true}

func transportOf(t *testing.T, protocol string, params map[string]any) Transport {
	tr := Transport{Protocol: protocol}
	for k, v := range params {
		if tr.Params == nil {
			tr.Params = map[string]Scalar{}
		}
		switch x := v.(type) {
		case string:
			if byteParams[k] {
				b, err := hex.DecodeString(x)
				if err != nil {
					t.Fatal(err)
				}
				tr.Params[k] = Bytes(b)
			} else {
				tr.Params[k] = Text(x)
			}
		case bool:
			tr.Params[k] = Bool(x)
		case float64:
			tr.Params[k] = Uint(uint64(x))
		default:
			t.Fatalf("param %s: %T", k, v)
		}
	}
	return tr
}

// fromNamed fills a record from its named JSON form (names from json tags,
// bytes as hex). It supports the field types of Estimate, Tactics and
// ProbeSink.
func fromNamed(t *testing.T, raw json.RawMessage, dst any) {
	t.Helper()
	m, ok := normRaw(t, raw).(map[string]any)
	if !ok {
		t.Fatalf("not an object: %s", raw)
	}
	fill(t, m, reflect.ValueOf(dst).Elem())
}

func fill(t *testing.T, m map[string]any, v reflect.Value) {
	t.Helper()
	ty := v.Type()
	for i := range ty.NumField() {
		f := ty.Field(i)
		x, ok := m[f.Tag.Get("json")]
		if !ok || !f.IsExported() {
			continue
		}
		setValue(t, x, v.Field(i))
	}
}

func setValue(t *testing.T, x any, fv reflect.Value) {
	t.Helper()
	switch {
	case fv.Type() == bytesType:
		b, err := hex.DecodeString(x.(string))
		if err != nil {
			t.Fatal(err)
		}
		fv.SetBytes(b)
	case fv.Type() == pairType:
		l := x.([]any)
		fv.Set(reflect.ValueOf(Pair{l[0].(string), l[1].(string)}))
	case fv.Kind() == reflect.Struct:
		fill(t, x.(map[string]any), fv)
	case fv.Kind() == reflect.Slice:
		l := x.([]any)
		s := reflect.MakeSlice(fv.Type(), len(l), len(l))
		for i, e := range l {
			setValue(t, e, s.Index(i))
		}
		fv.Set(s)
	case fv.Kind() == reflect.String:
		fv.SetString(x.(string))
	case fv.Kind() == reflect.Bool:
		fv.SetBool(x.(bool))
	case fv.CanUint():
		n, err := strconv.ParseUint(string(x.(json.Number)), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		fv.SetUint(n)
	default:
		t.Fatalf("unsupported field type %s", fv.Type())
	}
}

func modelFrom(t *testing.T, mj *modelJSON) *Model {
	m := &Model{}
	for _, n := range mj.Nodes {
		mn := ModelNode{Ref: n.Ref, Overlay: n.Overlay, Region: n.Region, Caps: n.Caps, Tags: n.Tags,
			Provider: n.Provider, Via: n.Via}
		for _, p := range n.Public {
			ep := ModelEndpoint{Ref: p.Ref, Address: p.Address, Port: p.Port, Transport: transportOf(t, p.Protocol, p.Params)}
			if p.Bucket != nil {
				ep.Bucket = *p.Bucket
			}
			mn.Public = append(mn.Public, ep)
		}
		for _, i := range n.Inbounds {
			mn.Inbounds = append(mn.Inbounds, OverlayInbound{Ref: i.Ref, Port: i.Port, Transport: transportOf(t, i.Protocol, i.Params)})
		}
		m.Nodes = append(m.Nodes, mn)
	}
	for _, e := range mj.Edges {
		me := ModelEdge{From: e.From, To: e.To, Link: e.Link}
		fromNamed(t, e.Estimate, &me.Estimate)
		m.Edges = append(m.Edges, me)
	}
	for _, p := range mj.Paths {
		mp := ModelPath{ID: p.ID, Entry: p.Entry, Exit: p.Exit}
		for _, h := range p.Hops {
			mp.Hops = append(mp.Hops, h)
		}
		if p.Token != nil {
			mp.Token = *p.Token
		}
		if len(p.Estimate) > 0 && string(p.Estimate) != "null" {
			mp.Estimate = &Estimate{}
			fromNamed(t, p.Estimate, mp.Estimate)
		}
		if p.NotAfter != nil {
			mp.NotAfter = *p.NotAfter
		}
		m.Paths = append(m.Paths, mp)
	}
	for _, c := range mj.ExitClasses {
		ec := ExitClass{Name: c.Name}
		for _, x := range c.Exits {
			ec.Exits = append(ec.Exits, x)
		}
		m.ExitClasses = append(m.ExitClasses, ec)
	}
	fromNamed(t, mj.Tactics, &m.Tactics)
	if len(mj.ProbeSink) > 0 {
		m.ProbeSink = &ProbeSink{}
		fromNamed(t, mj.ProbeSink, m.ProbeSink)
	}
	return m
}

func loadProjectCase(t *testing.T, c vectors.Case) (*Model, Variant, []byte, []byte) {
	var variant string
	var dev, bucket vectors.Hex
	var mj modelJSON
	c.MustInput(t, "variant", &variant)
	c.MustInput(t, "device_id", &dev)
	c.MustInput(t, "bucket", &bucket)
	c.MustInput(t, "model", &mj)
	v := map[string]Variant{"logical": VariantLogical, "paths": VariantPaths}[variant]
	if v == 0 {
		t.Fatalf("variant %q", variant)
	}
	return modelFrom(t, &mj), v, dev, bucket
}

func TestVectorsProject(t *testing.T) {
	vectors.MustLoad(t, "bundle/project").Run(t, func(t *testing.T, c vectors.Case) {
		m, variant, dev, bucket := loadProjectCase(t, c)
		var want vectors.Hex
		var leaks, entries, nodes []vectors.Hex
		c.MustExpect(t, "view", &want)
		c.MustExpect(t, "must_not_contain", &leaks)
		c.MustExpect(t, "entries", &entries)
		c.MustExpect(t, "nodes", &nodes)
		v, err := Project(m, variant, dev, bucket)
		if err != nil {
			t.Fatal(err)
		}
		got, err := v.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("view\n got  %x\n want %x", got, want)
		}
		for _, l := range leaks {
			if bytes.Contains(got, l) {
				t.Errorf("view contains forbidden %x", l)
			}
		}
		for i, e := range v.Entries {
			if !bytes.Equal(e.Ref, entries[i]) {
				t.Errorf("entry %d = %x", i, e.Ref)
			}
		}
		for i, n := range v.Nodes {
			if !bytes.Equal(n.Ref, nodes[i]) {
				t.Errorf("node %d = %x", i, n.Ref)
			}
		}
	})
}

func TestVectorsProjectErrors(t *testing.T) {
	vectors.MustLoad(t, "bundle/project_errors").Run(t, func(t *testing.T, c vectors.Case) {
		var kind, variant string
		var dev, bucket vectors.Hex
		var mj modelJSON
		c.MustInput(t, "kind", &kind)
		c.MustInput(t, "variant", &variant)
		c.MustInput(t, "device_id", &dev)
		c.MustInput(t, "bucket", &bucket)
		c.MustInput(t, "model", &mj)
		v := map[string]Variant{"logical": VariantLogical, "paths": VariantPaths}[variant]
		m := modelFrom(t, &mj)

		switch kind {
		case "reject":
			want, ok := c.ExpectError()
			if !ok {
				t.Fatal("missing expect.error")
			}
			_, err := Project(m, v, dev, bucket)
			if err == nil {
				t.Fatalf("Project succeeded, want error %q", want)
			}
			wantSub := map[string]string{
				"probe_sink_leak": "probe sink address",
				"empty_bucket":    "empty bucket",
				"unknown_variant": "unknown projection variant",
			}[want]
			if wantSub == "" || !strings.Contains(err.Error(), wantSub) {
				t.Fatalf("Project error = %q, want substring %q (code %q)", err.Error(), wantSub, want)
			}
		case "gateway_isolation":
			var wantNode, wantPath bool
			var leaks []vectors.Hex
			c.MustExpect(t, "contains_node", &wantNode)
			c.MustExpect(t, "contains_path", &wantPath)
			c.MustExpect(t, "must_not_contain", &leaks)
			got, err := Project(m, v, dev, bucket)
			if err != nil {
				t.Fatalf("Project: %v", err)
			}
			raw, err := got.Encode()
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range leaks {
				if bytes.Contains(raw, l) {
					t.Errorf("view contains forbidden %x", l)
				}
			}
			var hasNode, hasPath bool
			if c.HasExpect("node_ref") {
				var nr, pid vectors.Hex
				c.MustExpect(t, "node_ref", &nr)
				c.MustExpect(t, "path_id", &pid)
				for _, n := range got.Nodes {
					if bytes.Equal(n.Ref, nr) {
						hasNode = true
					}
				}
				for _, p := range got.Paths {
					if bytes.Equal(p.ID, pid) {
						hasPath = true
					}
				}
			} else {
				for _, n := range got.Nodes {
					if bytes.Equal(n.Ref, leaks[0]) {
						hasNode = true
					}
				}
				for _, p := range got.Paths {
					if bytes.Equal(p.ID, leaks[1]) {
						hasPath = true
					}
				}
			}
			if hasNode != wantNode || hasPath != wantPath {
				t.Fatalf("contains (node=%v, path=%v), want (%v, %v)", hasNode, hasPath, wantNode, wantPath)
			}
		default:
			t.Fatalf("unknown kind %q", kind)
		}
	})
}

// ---- bundle/authority_list -------------------------------------------------------

func TestVectorsAuthorityList(t *testing.T) {
	vectors.MustLoad(t, "bundle/authority_list").Run(t, func(t *testing.T, c vectors.Case) {
		var raw, pinned, aud vectors.Hex
		var kind uint8
		var now uint64
		c.MustInput(t, "bundle", &raw)
		c.MustInput(t, "pinned_network_id", &pinned)
		c.MustInput(t, "audience_kind", &kind)
		c.MustInput(t, "audience_id", &aud)
		c.MustInput(t, "now", &now)
		r := Recipient{NetworkID: pinned, Kind: kind, ID: aud}
		if c.HasInput("device_sk") {
			var sk vectors.Hex
			c.MustInput(t, "device_sk", &sk)
			r.BoxKey = sk
		}
		got := map[string]any{}
		v, err := Verify(raw, r, nil, now)
		if err != nil {
			got["error"] = Code(err)
		} else {
			got["result"] = v.Result
			got["bundle_hash"] = hx(v.BundleHash[:])
			if l := v.AuthorityList(); l != nil {
				got["authority_list"] = hx(l)
			}
			if enc, _ := v.Bundle.Encode(); !bytes.Equal(enc, raw) {
				t.Errorf("re-encoded bundle differs from input")
			}
		}
		want, _ := json.Marshal(c.Expect)
		sameJSON(t, "result", got, want)
	})
}
