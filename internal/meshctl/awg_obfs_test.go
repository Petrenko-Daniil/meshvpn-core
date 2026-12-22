package meshctl

import (
	"bytes"
	"strings"
	"testing"
)

// specAWGObfsValid re-checks a generated obfuscation set against the v1.0
// constraints of spec/bundle/README.md §4.2.2 (the same rules that
// client/pathconf enforces). It is kept separate from the generator on purpose.
func specAWGObfsValid(t *testing.T, m map[string]any) {
	t.Helper()
	keys := []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"}
	if len(m) != len(keys) {
		t.Fatalf("want %d keys, got %d: %v", len(keys), len(m), m)
	}
	u := map[string]uint64{}
	for _, k := range keys {
		v, ok := m[k].(uint64)
		if !ok {
			t.Fatalf("key %q missing or not uint64: %#v", k, m[k])
		}
		u[k] = v
	}
	if u["jc"] > 128 {
		t.Fatalf("jc %d > 128", u["jc"])
	}
	if u["jc"] > 0 && (u["jmax"] == 0 || u["jmax"] > 1280 || u["jmin"] > u["jmax"]) {
		t.Fatalf("junk sizes invalid: jmin=%d jmax=%d", u["jmin"], u["jmax"])
	}
	if u["s1"] > 1132 || u["s2"] > 1188 || u["s1"]+56 == u["s2"] {
		t.Fatalf("padding invalid: s1=%d s2=%d", u["s1"], u["s2"])
	}
	hs := []uint64{u["h1"], u["h2"], u["h3"], u["h4"]}
	for i, h := range hs {
		if h > 1<<32-1 {
			t.Fatalf("h%d exceeds uint32: %d", i+1, h)
		}
		if h < 5 {
			t.Fatalf("h%d must be >= 5: %d", i+1, h)
		}
		for _, o := range hs[:i] {
			if o == h {
				t.Fatalf("h values not pairwise distinct: %v", hs)
			}
		}
	}
	if u["jc"] == 0 {
		t.Fatalf("generated set must not be plain WireGuard (jc=0)")
	}
}

func TestGenerateAWGObfsAlwaysValid(t *testing.T) {
	for i := 0; i < 2000; i++ {
		m, err := generateAWGObfs(nil)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		specAWGObfsValid(t, m)
	}
}

func TestGenerateAWGObfsRandomReaderError(t *testing.T) {
	if _, err := generateAWGObfs(bytes.NewReader(nil)); err == nil {
		t.Fatal("expected error on exhausted randomness source")
	}
}

func TestAWGObfsForNodeAddDefaultsToGenerated(t *testing.T) {
	m, err := awgObfsForNodeAdd(nil, false, nil)
	if err != nil {
		t.Fatalf("awgObfsForNodeAdd: %v", err)
	}
	specAWGObfsValid(t, m)
}

func TestAWGObfsForNodeAddOptOutIsPlainWireGuard(t *testing.T) {
	m, err := awgObfsForNodeAdd(nil, true, nil)
	if err != nil {
		t.Fatalf("awgObfsForNodeAdd: %v", err)
	}
	if m != nil {
		t.Fatalf("opt-out must yield nil obfs (plain WireGuard), got %v", m)
	}
}

func TestAWGObfsForNodeAddExplicitValuesWin(t *testing.T) {
	explicit := []string{"jc=4", "jmin=8", "jmax=50"}
	m, err := awgObfsForNodeAdd(explicit, false, bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("explicit values must not consult randomness: %v", err)
	}
	want := map[string]any{"jc": uint64(4), "jmin": uint64(8), "jmax": uint64(50)}
	if len(m) != len(want) {
		t.Fatalf("explicit map mismatch: %v", m)
	}
	for k, v := range want {
		if m[k] != v {
			t.Fatalf("explicit %q: want %v got %v", k, v, m[k])
		}
	}
}

func TestAWGObfsForNodeAddConflictingFlags(t *testing.T) {
	_, err := awgObfsForNodeAdd([]string{"jc=4"}, true, nil)
	if err == nil || !strings.Contains(err.Error(), "--awg-no-obfs") {
		t.Fatalf("want conflict error naming --awg-no-obfs, got %v", err)
	}
}

func TestAWGObfsForNodeAddBadExplicitValue(t *testing.T) {
	_, err := awgObfsForNodeAdd([]string{"jc"}, false, nil)
	if err == nil {
		t.Fatal("expected error for malformed key=value")
	}
}
