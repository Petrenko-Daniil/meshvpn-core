package extsub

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

type result map[string]any

func check(t *testing.T, c vectors.Case, got result, err error) {
	t.Helper()
	if code, ok := c.ExpectError(); ok {
		if err == nil {
			t.Fatalf("want error %q, got success", code)
		}
		if Code(err) != code {
			t.Fatalf("error = %v (code %q), want %q", err, Code(err), code)
		}
		return
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for key, raw := range c.Expect {
		g, ok := got[key]
		if !ok {
			t.Errorf("expect.%s: not computed by the test", key)
			continue
		}
		sameJSON(t, key, g, raw)
	}
}

func sameJSON(t *testing.T, key string, got any, want json.RawMessage) {
	t.Helper()
	var w, h any
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &h); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w, h) {
		t.Errorf("expect.%s:\n got  %s\n want %s", key, b, want)
	}
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func in[T any](t *testing.T, c vectors.Case, key string) T {
	t.Helper()
	var v T
	c.MustInput(t, key, &v)
	return v
}

// num reads an integer input that may be a decimal string (above int64).
func num(t *testing.T, c vectors.Case, key string) uint64 {
	t.Helper()
	var raw json.RawMessage
	c.MustInput(t, key, &raw)
	var s string
	if json.Unmarshal(raw, &s) == nil {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	var n uint64
	if err := json.Unmarshal(raw, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestVectorsSecrets(t *testing.T) {
	vectors.MustLoad(t, "extsub/secrets").Run(t, func(t *testing.T, c vectors.Case) {
		n, g := in[vectors.Hex](t, c, "network_id"), num(t, c, "g")
		s, err := Secret(in[vectors.Hex](t, c, "master_secret"), n, g)
		got := result{"extsub_secret": hx(s)}
		if err == nil {
			got["info"] = hx(secretInfo(n, g))
		}
		check(t, c, got, err)
	})
}

func itemCtx(t *testing.T, c vectors.Case) ItemContext {
	return ItemContext{
		Secret:     in[vectors.Hex](t, c, "extsub_secret"),
		NetworkID:  in[vectors.Hex](t, c, "network_id"),
		ResourceID: in[vectors.Hex](t, c, "resource_id"),
	}
}

func TestVectorsItem(t *testing.T) {
	vectors.MustLoad(t, "extsub/item").Run(t, func(t *testing.T, c vectors.Case) {
		ctx := itemCtx(t, c)
		switch {
		case c.HasInput("envelope"):
			env := in[vectors.Hex](t, c, "envelope")
			snap, g, err := OpenSnapshot(func(uint64) ([]byte, error) { return ctx.Secret, nil },
				ctx.NetworkID, ctx.ResourceID, env)
			if err != nil {
				t.Fatal(err)
			}
			pt, err := cbor.Marshal(snap)
			check(t, c, result{"key": SnapKey(ctx.ResourceID), "secret_gen": g, "plaintext": hx(pt)}, err)
		case c.HasInput("wire"):
			ctx.Gen, ctx.Kind = num(t, c, "g"), in[string](t, c, "kind")
			_, err := Open(ctx, in[vectors.Hex](t, c, "wire"))
			check(t, c, result{}, err)
		default:
			ctx.Gen, ctx.Kind = num(t, c, "g"), in[string](t, c, "kind")
			pt := in[vectors.Hex](t, c, "plaintext")
			key, err := ctx.Key()
			if err != nil {
				t.Fatal(err)
			}
			aad, _ := ctx.AAD()
			wire := sealWithNonce(ctx, in[vectors.Hex](t, c, "nonce"), pt)
			back, err := Open(ctx, wire)
			if err != nil || !bytes.Equal(back, pt) {
				t.Fatalf("open after seal: %v", err)
			}
			check(t, c, result{"item_key": hx(key), "info": hx(ctx.info()), "aad": hx(aad), "wire": hx(wire)}, nil)
		}
	})
}

func TestVectorsProvider(t *testing.T) {
	vectors.MustLoad(t, "extsub/provider").Run(t, func(t *testing.T, c vectors.Case) {
		rid := in[vectors.Hex](t, c, "resource_id")
		var prov string
		if c.HasInput("provider") {
			prov = in[string](t, c, "provider")
		}
		id, err := ProviderDomainID(prov, rid)
		check(t, c, result{"provider_key": hx(providerKey(prov, rid)), "msg": hx(providerMsg(prov, rid)),
			"provider_domain_id": hx(id)}, err)
	})
}

func TestVectorsHWID(t *testing.T) {
	vectors.MustLoad(t, "extsub/hwid").Run(t, func(t *testing.T, c vectors.Case) {
		rid := in[vectors.Hex](t, c, "resource_id")
		sg, seat, ep := num(t, c, "source_gen"), num(t, c, "seat_idx"), num(t, c, "lease_epoch")
		h, err := DefaultHWID(in[vectors.Hex](t, c, "extsub_secret"), rid, sg, seat, ep)
		check(t, c, result{"hwid": h, "msg": hx(hwidMsg(rid, sg, seat, ep))}, err)
	})
}

var (
	scalarType  = reflect.TypeFor[Scalar]()
	bytesType   = reflect.TypeFor[[]byte]()
	unknownType = reflect.TypeFor[cbor.Unknown]()
)

// named renders a decoded record as the named JSON view of the vectors.
func named(v reflect.Value) any {
	switch {
	case v.Kind() == reflect.Pointer:
		return named(v.Elem())
	case v.Type() == bytesType:
		return hex.EncodeToString(v.Bytes())
	case v.Type() == scalarType:
		x := v.Interface().(Scalar).Value()
		if b, ok := x.([]byte); ok {
			return hex.EncodeToString(b)
		}
		return x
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
		for i := range v.NumField() {
			f, fv := v.Type().Field(i), v.Field(i)
			if f.Type == unknownType {
				if fv.Len() > 0 {
					u := map[string]any{}
					for k, raw := range fv.Interface().(cbor.Unknown) {
						u[strconv.FormatUint(k, 10)] = hex.EncodeToString(raw)
					}
					out["unknown"] = u
				}
				continue
			}
			if fv.IsZero() && f.Tag.Get("cbor") != "" && hasOmitEmpty(f.Tag.Get("cbor")) {
				continue
			}
			out[f.Tag.Get("json")] = named(fv)
		}
		return out
	default:
		return v.Interface()
	}
}

func hasOmitEmpty(tag string) bool { return bytes.HasSuffix([]byte(tag), []byte(",omitempty")) }

func newRecord(t *testing.T, name string) Record {
	switch name {
	case "ExternalSourcePayload":
		return &ExternalSourcePayload{}
	case "DeviceProfile":
		return &DeviceProfile{}
	case "ExternalSubSnapshotEnvelope":
		return &ExternalSubSnapshotEnvelope{}
	case "ExternalSubSnapshot":
		return &ExternalSubSnapshot{}
	case "NodeExtOutbound":
		return &NodeExtOutbound{}
	case "PaceState":
		return &PaceState{}
	case "SeatUsage":
		return &SeatUsage{}
	case "MonState":
		return &MonState{}
	case "SeatDrain":
		return &SeatDrain{}
	}
	t.Fatalf("unknown record %q", name)
	return nil
}

func TestVectorsEncoding(t *testing.T) {
	vectors.MustLoad(t, "extsub/encoding").Run(t, func(t *testing.T, c vectors.Case) {
		raw := in[vectors.Hex](t, c, "cbor")
		rec := newRecord(t, in[string](t, c, "record"))
		err := Decode(raw, rec)
		if _, bad := c.ExpectError(); bad || err != nil {
			check(t, c, result{}, err)
			return
		}
		sameJSON(t, "decoded", named(reflect.ValueOf(rec)), c.Expect["decoded"])
		enc, err := Encode(rec)
		if err != nil || !bytes.Equal(enc, raw) {
			t.Fatalf("re-encoded %x (%v), want %x", enc, err, raw)
		}
	})
}
