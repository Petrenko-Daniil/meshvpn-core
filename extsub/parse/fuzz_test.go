package parse

import (
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"meshvpn.local/spec/vectors"
)

func gzipWriter(w io.Writer) *gzip.Writer { return gzip.NewWriter(w) }

// FuzzParse checks that Parse never panics, is deterministic and keeps its
// output invariants on arbitrary input.
func FuzzParse(f *testing.F) {
	dir := filepath.Join(vectors.Dir(), "extsub", "parse", "inputs")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil { //nolint:gosec // fixture directory
			f.Add(b)
		}
	}
	f.Add([]byte(link("vless", tUUID+"@a.example.net:443?security=reality&pbk=IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI")))
	opts := Options{Limits: Limits{MaxEndpoints: 8, MaxEntries: 64}}
	f.Fuzz(func(t *testing.T, data []byte) {
		r1, err1 := Parse(data, opts)
		r2, err2 := Parse(data, opts)
		if !reflect.DeepEqual(r1, r2) || !reflect.DeepEqual(err1, err2) {
			t.Fatal("non-deterministic result")
		}
		if err1 != nil {
			var e *Error
			if !errors.As(err1, &e) {
				t.Fatalf("error of type %T", err1)
			}
			return
		}
		if len(r1.Endpoints) > 8 {
			t.Fatalf("%d endpoints over the limit", len(r1.Endpoints))
		}
		for _, ep := range append(r1.Endpoints, r1.Unsupported...) {
			if ep.Port == 0 || ep.Server == "" || ep.Protocol == "" {
				t.Fatalf("incomplete endpoint %+v", ep)
			}
			if _, err := checkHost(ep.Server, nil); err != nil {
				t.Fatalf("server %q fails host check: %v", ep.Server, err)
			}
			if ep.TLS != nil && ep.TLS.Insecure {
				t.Fatal("insecure TLS accepted without AllowInsecureTLS")
			}
			if len([]rune(ep.Name)) > DefaultMaxLabelRunes {
				t.Fatalf("label too long: %q", ep.Name)
			}
		}
		for _, e := range r1.Errors {
			if e.Code == "" {
				t.Fatal("item error without code")
			}
		}
	})
}

// FuzzHeaders checks the header and source-URL helpers for panics.
func FuzzHeaders(f *testing.F) {
	f.Add("upload=1; download=2; total=3; expire=4", "https://sub.example.net/x")
	f.Add("total=99999999999999999999", "http://[::1]/")
	f.Fuzz(func(t *testing.T, h, u string) {
		_ = ReadUserInfo(h)
		if sec, err := RefreshInterval(h); err == nil && (sec < MinRefreshSec || sec > MaxRefreshSec) {
			t.Fatalf("refresh %d out of bounds", sec)
		}
		_, _ = ValidateSourceURL(u, nil)
	})
}
