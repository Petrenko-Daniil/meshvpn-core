package parse

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"meshvpn.local/core/extsub"
	"meshvpn.local/spec/vectors"
)

// asJSONValue round-trips v through JSON for order-insensitive comparison.
func asJSONValue(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func rawValue(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func prefixes(t *testing.T, ss []string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

var docRanges = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

// fixtureHost enforces the fixture rule: example.net names and
// documentation ranges only.
func fixtureHost(h string) bool {
	if h == "example.net" || strings.HasSuffix(h, ".example.net") {
		return true
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	for _, p := range docRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func expectDocErr(t *testing.T, err error, want string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error = %v, want code %s", err, want)
	}
	if e.Code != want {
		t.Fatalf("error code = %s (%v), want %s", e.Code, err, want)
	}
}

func TestVectorsPayloads(t *testing.T) {
	suite := vectors.MustLoad(t, "extsub/parse/payloads")
	dir := filepath.Dir(suite.Path)
	suite.Run(t, func(t *testing.T, c vectors.Case) {
		var file string
		c.MustInput(t, "file", &file)
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(file))) //nolint:gosec // fixture path
		if err != nil {
			t.Fatal(err)
		}
		var o struct {
			AllowInsecureTLS  bool       `json:"allow_insecure_tls"`
			ForbiddenPrefixes []string   `json:"forbidden_prefixes"`
			EngineProtocols   []Protocol `json:"engine_protocols"`
			Limits            Limits     `json:"limits"`
		}
		if c.HasInput("options") {
			c.MustInput(t, "options", &o)
		}
		opts := Options{
			AllowInsecureTLS:  o.AllowInsecureTLS,
			ForbiddenPrefixes: prefixes(t, o.ForbiddenPrefixes),
			EngineProtocols:   o.EngineProtocols,
			Limits:            o.Limits,
		}
		res, err := Parse(body, opts)
		if code, ok := c.ExpectError(); ok {
			expectDocErr(t, err, code)
			return
		}
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		for _, ep := range append(append([]Endpoint{}, res.Endpoints...), res.Unsupported...) {
			if !fixtureHost(ep.Server) {
				t.Errorf("fixture uses a non-documentation host %q", ep.Server)
			}
		}
		got := asJSONValue(t, res)
		want := map[string]any{}
		for k, v := range c.Expect {
			want[k] = rawValue(t, v)
		}
		if !reflect.DeepEqual(got, any(want)) {
			gb, _ := json.MarshalIndent(got, "", "  ")
			wb, _ := json.MarshalIndent(want, "", "  ")
			t.Fatalf("result mismatch\n got: %s\nwant: %s", gb, wb)
		}
	})
}

func TestVectorsHeaders(t *testing.T) {
	vectors.MustLoad(t, "extsub/parse/headers").Run(t, func(t *testing.T, c vectors.Case) {
		if c.HasInput("subscription_userinfo") {
			var h string
			c.MustInput(t, "subscription_userinfo", &h)
			got := asJSONValue(t, ReadUserInfo(h))
			want := rawValue(t, c.Expect["userinfo"])
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("userinfo = %v, want %v", got, want)
			}
			return
		}
		var h string
		c.MustInput(t, "profile_update_interval", &h)
		sec, err := RefreshInterval(h)
		if code, ok := c.ExpectError(); ok {
			expectDocErr(t, err, code)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		var want uint32
		c.MustExpect(t, "refresh_sec", &want)
		if sec != want {
			t.Fatalf("refresh_sec = %d, want %d", sec, want)
		}
	})
}

func TestVectorsSourceURL(t *testing.T) {
	vectors.MustLoad(t, "extsub/parse/source_url").Run(t, func(t *testing.T, c vectors.Case) {
		var u string
		c.MustInput(t, "url", &u)
		var fp []string
		if c.HasInput("forbidden_prefixes") {
			c.MustInput(t, "forbidden_prefixes", &fp)
		}
		warn, err := ValidateSourceURL(u, prefixes(t, fp))
		if code, ok := c.ExpectError(); ok {
			expectDocErr(t, err, code)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		var want uint32
		c.MustExpect(t, "warnings", &want)
		if warn != want {
			t.Fatalf("warnings = %d, want %d", warn, want)
		}
	})
}

func TestVectorsDedup(t *testing.T) {
	vectors.MustLoad(t, "extsub/parse/dedup").Run(t, func(t *testing.T, c vectors.Case) {
		var e Endpoint
		b, err := json.Marshal(c.Input)
		if err == nil {
			err = json.Unmarshal(b, &e)
		}
		if err != nil {
			t.Fatal(err)
		}
		x := External(e)
		vals := func(m map[string]extsub.Scalar) map[string]any {
			out := map[string]any{}
			for k, v := range m {
				out[k] = v.Value()
			}
			return out
		}
		got := map[string]any{"protocol": x.Protocol, "host": x.Host, "port": x.Port, "creds": vals(x.Creds)}
		if x.Label != "" {
			got["label"] = x.Label
		}
		if len(x.Transport) > 0 {
			got["transport"] = vals(x.Transport)
		}
		if want := rawValue(t, c.Expect["external"]); !reflect.DeepEqual(asJSONValue(t, got), want) {
			t.Fatalf("external = %v\nwant %v", asJSONValue(t, got), want)
		}
		var dk, ref vectors.Hex
		c.MustExpect(t, "dedup", &dk)
		c.MustExpect(t, "ref", &ref)
		if k := DedupKey(x); !bytes.Equal(k[:], dk) || !bytes.Equal(x.Ref, ref) {
			t.Fatalf("dedup_key = %x ref = %x, want %x %x", k, x.Ref, dk, ref)
		}
	})
}

func TestVectorsDedupRules(t *testing.T) {
	unmarshalEP := func(t *testing.T, raw json.RawMessage) Endpoint {
		t.Helper()
		var e Endpoint
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	vectors.MustLoad(t, "extsub/parse/dedup_rules").Run(t, func(t *testing.T, c vectors.Case) {
		var kind string
		c.MustInput(t, "kind", &kind)
		switch kind {
		case "compare":
			a := External(unmarshalEP(t, c.Input["a"]))
			b := External(unmarshalEP(t, c.Input["b"]))
			var wantSame bool
			var refA, refB vectors.Hex
			c.MustExpect(t, "same_ref", &wantSame)
			c.MustExpect(t, "ref_a", &refA)
			c.MustExpect(t, "ref_b", &refB)
			if !bytes.Equal(a.Ref, refA) || !bytes.Equal(b.Ref, refB) {
				t.Fatalf("refs = (%x, %x), want (%x, %x)", a.Ref, b.Ref, refA, refB)
			}
			if gotSame := bytes.Equal(a.Ref, b.Ref); gotSame != wantSame {
				t.Fatalf("same_ref = %v, want %v", gotSame, wantSame)
			}
		case "external":
			x := External(unmarshalEP(t, c.Input["endpoint"]))
			vals := func(m map[string]extsub.Scalar) map[string]any {
				out := map[string]any{}
				for k, v := range m {
					out[k] = v.Value()
				}
				return out
			}
			got := map[string]any{"protocol": x.Protocol, "host": x.Host, "port": x.Port, "creds": vals(x.Creds)}
			if x.Label != "" {
				got["label"] = x.Label
			}
			if len(x.Transport) > 0 {
				got["transport"] = vals(x.Transport)
			}
			if want := rawValue(t, c.Expect["external"]); !reflect.DeepEqual(asJSONValue(t, got), want) {
				t.Fatalf("external = %v\nwant %v", asJSONValue(t, got), want)
			}
			var dk, ref vectors.Hex
			c.MustExpect(t, "dedup", &dk)
			c.MustExpect(t, "ref", &ref)
			if k := DedupKey(x); !bytes.Equal(k[:], dk) || !bytes.Equal(x.Ref, ref) {
				t.Fatalf("dedup_key = %x ref = %x, want %x %x", k, x.Ref, dk, ref)
			}
		case "collapse":
			var eps []Endpoint
			c.MustInput(t, "endpoints", &eps)
			got := ExternalEndpoints(&Result{Endpoints: eps})
			var wantRefs []vectors.Hex
			var wantLabels []string
			c.MustExpect(t, "refs", &wantRefs)
			c.MustExpect(t, "labels", &wantLabels)
			if len(got) != len(wantRefs) {
				t.Fatalf("collapsed len = %d, want %d", len(got), len(wantRefs))
			}
			for i, x := range got {
				if !bytes.Equal(x.Ref, wantRefs[i]) || x.Label != wantLabels[i] {
					t.Fatalf("item %d = (%x, %q), want (%x, %q)", i, x.Ref, x.Label, wantRefs[i], wantLabels[i])
				}
			}
		default:
			t.Fatalf("unknown kind %q", kind)
		}
	})
}
