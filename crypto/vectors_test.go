package crypto

// Minimal local reader for spec/vectors JSON files (format in
// spec/vectors/README.md). Kept in a _test.go file so it can be replaced by
// package meshvpn.local/spec/vectors once that loader lands.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type vecSuite struct {
	Suite string    `json:"suite"`
	Cases []vecCase `json:"cases"`
}

type vecCase struct {
	Name   string         `json:"name"`
	Input  map[string]any `json:"input"`
	Expect map[string]any `json:"expect"`
}

func loadSuite(t *testing.T, file string) vecSuite {
	t.Helper()
	path := filepath.Join("..", "..", "spec", "vectors", "crypto", file)
	raw, err := os.ReadFile(path) //nolint:gosec // G304: fixed vectors directory in tests
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var s vecSuite
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(s.Cases) == 0 {
		t.Fatalf("%s: no cases", path)
	}
	return s
}

func hexField(t *testing.T, m map[string]any, key string) []byte {
	t.Helper()
	v, ok := m[key].(string)
	if !ok {
		t.Fatalf("field %q missing or not a string", key)
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		t.Fatalf("field %q: %v", key, err)
	}
	return b
}

func boolField(t *testing.T, m map[string]any, key string) bool {
	t.Helper()
	v, ok := m[key].(bool)
	if !ok {
		t.Fatalf("field %q missing or not a bool", key)
	}
	return v
}

func intField(t *testing.T, m map[string]any, key string) int {
	t.Helper()
	v, ok := m[key].(float64)
	if !ok {
		t.Fatalf("field %q missing or not a number", key)
	}
	return int(v)
}
