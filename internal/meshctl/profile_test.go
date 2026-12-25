package meshctl

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateProfileParams(t *testing.T) {
	cases := []struct {
		name    string
		proto   string
		params  map[string]any
		wantErr string // substring; "" means valid
	}{
		{"reality ok", "vless", map[string]any{"security": "reality", "sni": "www.example.com", "fp": "chrome", "dest": "www.example.com:443"}, ""},
		{"reality flow", "vless", map[string]any{"security": "reality", "sni": "a.example", "flow": "xtls-rprx-vision"}, ""},
		{"reality missing sni", "vless", map[string]any{"security": "reality"}, "missing required param(s) sni"},
		{"reality bad security", "vless", map[string]any{"security": "tls", "sni": "a.example"}, `expected one of "reality"`},
		{"reality short_id alias", "vless", map[string]any{"security": "reality", "sni": "a.example", "short_id": []byte{1, 2}}, "--reality-short-id"},
		{"reality pbk", "vless", map[string]any{"security": "reality", "sni": "a.example", "pbk": []byte{1}}, "--reality-key"},
		{"reality unknown", "vless", map[string]any{"security": "reality", "sni": "a.example", "mtu": uint64(1350)}, `unknown vless profile param "mtu"`},
		{"reality bad dest", "vless", map[string]any{"security": "reality", "sni": "a.example", "dest": "nohost"}, "host:port"},
		{"reality fp chrome alias", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": "chrome_155"}, ""},
		{"reality fp random", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": "random"}, ""},
		{"reality fp randomized", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": "randomized"}, ""},
		{"reality fp empty", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": ""}, ""},
		{"reality fp edge", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": "edge"}, `param "fp": "edge" is not verified with REALITY`},
		{"reality fp qq", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": "qq"}, "not verified with REALITY"},
		{"reality fp 360 text", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": "360"}, "not verified with REALITY"},
		{"reality fp 360 uint", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": uint64(360)}, "must be text"},
		{"reality fp android", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": "android"}, "not verified with REALITY"},
		{"reality fp chrome_999", "vless", map[string]any{"security": "reality", "sni": "a.example", "fp": "chrome_999"}, "not verified with REALITY"},
		{"reality fingerprint legacy alias", "vless", map[string]any{"security": "reality", "sni": "a.example", "fingerprint": "edge"}, `legacy alias; use "fp"`},
		{"reality client-fingerprint unknown", "vless", map[string]any{"security": "reality", "sni": "a.example", "client-fingerprint": "edge"}, `unknown vless profile param`},
		{"xhttp fp ios", "vless", map[string]any{"network": "xhttp", "security": "reality", "sni": "a.example", "mode": "stream-up", "fp": "ios"}, "not verified with REALITY"},
		{"xhttp fp random", "vless", map[string]any{"network": "xhttp", "security": "reality", "sni": "a.example", "mode": "stream-up", "fp": "random"}, ""},
		{"xhttp ok", "vless", map[string]any{"network": "xhttp", "security": "reality", "sni": "a.example", "path": "/x", "mode": "packet-up"}, ""},
		{"xhttp no mode", "vless", map[string]any{"network": "xhttp", "security": "reality", "sni": "a.example"}, "missing required param(s) mode"},
		{"xhttp tls", "vless", map[string]any{"network": "xhttp", "security": "tls", "sni": "a.example", "mode": "stream-up"}, "not served by core/compile"},
		{"xhttp flow", "vless", map[string]any{"network": "xhttp", "security": "reality", "sni": "a.example", "mode": "stream-up", "flow": "xtls-rprx-vision"}, `unknown vless profile param "flow"`},
		{"xhttp bad path", "vless", map[string]any{"network": "xhttp", "security": "reality", "sni": "a.example", "mode": "stream-up", "path": "x"}, "must start with /"},
		{"hy2 ok", "hysteria2", map[string]any{"sni": "a.example", "obfs": "salamander"}, ""},
		{"hy2 empty", "hysteria2", nil, ""},
		{"hy2 mtu", "hysteria2", map[string]any{"mtu": uint64(1400)}, `unknown hysteria2 profile param "mtu"`},
		{"hy2 pin", "hysteria2", map[string]any{"pin": make([]byte, 32)}, "--hy2-cert-sha256"},
		{"hy2 obfs password", "hysteria2", map[string]any{"obfs": "salamander", "obfs_password": "x"}, "node-local"},
		{"hy2 bad obfs", "hysteria2", map[string]any{"obfs": "xor"}, "expected one of"},
		{"awg ok", "awg", map[string]any{"mtu": uint64(1360), "dns": "192.0.2.53, 2001:db8::53"}, ""},
		{"awg mtu range", "awg", map[string]any{"mtu": uint64(9000)}, "out of range 1280..1500"},
		{"awg mtu text", "awg", map[string]any{"mtu": "1360"}, "must be an unsigned integer"},
		{"awg dns name", "awg", map[string]any{"dns": "dns.example.com"}, "IP literals"},
		{"awg obfs", "awg", map[string]any{"jc": uint64(4)}, "meshctl node add --awg-key ... --awg-obfs jc=VALUE"},
		{"awg obfs upper", "awg", map[string]any{"H1": uint64(4)}, "--awg-obfs h1=VALUE"},
		{"awg v2", "awg", map[string]any{"i1": "<b 0x00>"}, "v1.5/v2.0"},
		{"awg pbk", "awg", map[string]any{"pbk": make([]byte, 32)}, "--awg-key"},
		{"trojan ok", "trojan", map[string]any{"sni": "a.example", "pin": make([]byte, 32)}, ""},
		{"trojan pin len", "trojan", map[string]any{"pin": make([]byte, 3)}, "out of range 32..32"},
		{"sni numeric", "trojan", map[string]any{"sni": uint64(1)}, "str:"},
		{"vmess", "vmess", nil, "not served by core/compile"},
		{"unknown proto", "wireguard", nil, `unknown protocol "wireguard"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateProfileParams(tc.proto, tc.params)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestProfileAddRejectsAWGObfs(t *testing.T) {
	nowMs := int64(1_700_000_000_000)
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, errOut, err := runCLI(t, nowMs, nil, "--state-dir", stateDir, "init", "--no-passphrase"); err != nil {
		t.Fatalf("init: %v\n%s", err, errOut)
	}
	_, _, err := runCLI(t, nowMs+1000, nil, "--state-dir", stateDir, "--offline",
		"profile", "add", "--id", "awg-main", "--protocol", "awg", "--param", "mtu=1360", "--param", "jc=4")
	if err == nil || !strings.Contains(err.Error(), "--awg-obfs jc=VALUE") {
		t.Fatalf("want rejection pointing to node add --awg-obfs, got %v", err)
	}
	w, err := OpenWorkspace(stateDir, func() int64 { return nowMs }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := w.Store.OpCount(); n != 1 { // only the Network op from init
		t.Fatalf("rejected profile was stored: op count %d", n)
	}
}
