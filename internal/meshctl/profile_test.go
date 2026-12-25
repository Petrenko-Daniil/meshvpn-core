package meshctl

import (
	"bytes"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/creds"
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

func TestMeshctlProfilesSurviveDeviceBundleProjection(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, 32)
	netID := bytes.Repeat([]byte{0x11}, 32)
	nodeID := bytes.Repeat([]byte{0x22}, 32)
	userID := bytes.Repeat([]byte{0x33}, 16)
	devID := []byte("dev-profile-roundtrip")
	bucket := []byte("default")
	pool4 := netip.MustParsePrefix("10.77.0.0/16")
	pool6 := netip.MustParsePrefix("fd6d:6573:6876::/64")

	pseudoSec, err := creds.PseudoSecret(master, netID)
	if err != nil {
		t.Fatal(err)
	}
	credSec, err := creds.CredSecret(master, netID, 0)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := creds.UID(pseudoSec, nodeID, userID)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := creds.NewPool(pool4, pool6)
	if err != nil {
		t.Fatal(err)
	}
	alloc, err := pool.Allocate(nil, uid, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		proto     string
		params    map[string]any
		extraNode map[string]bool // node-supplied keys expected on client
	}{
		{
			name:  "vless_vision",
			proto: "vless",
			params: map[string]any{
				"security": "reality",
				"sni":      "vision.example.com",
				"flow":     "xtls-rprx-vision",
				"fp":       "chrome_155",
				"dest":     "vision.example.com:443",
			},
			extraNode: map[string]bool{"pbk": true, "sid": true},
		},
		{
			name:  "vless_xhttp_stream_up",
			proto: "vless",
			params: map[string]any{
				"network":  "xhttp",
				"security": "reality",
				"sni":      "xhttp.example.com",
				"path":     "/xs",
				"mode":     "stream-up",
				"fp":       "firefox",
				"dest":     "xhttp.example.com:443",
			},
			extraNode: map[string]bool{"pbk": true, "sid": true},
		},
		{
			name:  "vless_xhttp_packet_up",
			proto: "vless",
			params: map[string]any{
				"network":  "xhttp",
				"security": "reality",
				"sni":      "xhttp2.example.com",
				"path":     "/xp",
				"mode":     "packet-up",
				"fp":       "safari",
				"dest":     "xhttp2.example.com:443",
			},
			extraNode: map[string]bool{"pbk": true, "sid": true},
		},
		{
			name:  "hysteria2",
			proto: "hysteria2",
			params: map[string]any{
				"sni":  "hy2.example.org",
				"obfs": "salamander",
			},
			extraNode: map[string]bool{"pin": true, "spki": true},
		},
		{
			name:  "awg",
			proto: "awg",
			params: map[string]any{
				"mtu": uint64(1380),
				"dns": "192.0.2.53, 2001:db8::53",
			},
			extraNode: map[string]bool{"pbk": true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateProfileParams(tc.proto, tc.params); err != nil {
				t.Fatalf("ValidateProfileParams: %v", err)
			}
			table, err := profileParamTable(tc.proto, tc.params)
			if err != nil {
				t.Fatalf("profileParamTable: %v", err)
			}
			scalars := make(map[string]bundle.Scalar, len(tc.params))
			for k, v := range tc.params {
				switch x := v.(type) {
				case string:
					scalars[k] = bundle.Text(x)
				case uint64:
					scalars[k] = bundle.Uint(x)
				case []byte:
					scalars[k] = bundle.Bytes(x)
				default:
					t.Fatalf("unexpected param type %T for %s", v, k)
				}
			}

			st := &compile.State{
				NetworkID:     netID,
				OverlayPrefix: netip.MustParsePrefix("100.64.0.0/10"),
				Nodes: []compile.Node{{
					ID:      nodeID,
					Roles:   []string{compile.RoleEntry},
					Overlay: netip.MustParseAddr("100.64.0.1"),
					Endpoints: []compile.Endpoint{{
						Ref: []byte("ep-1"), Address: netip.MustParseAddr("192.0.2.10"),
						Port: 443, Profile: []byte("prof-1"), Bucket: bucket,
					}},
					Reality:   &compile.RealityPub{PublicKey: bytes.Repeat([]byte{0x44}, 32), ShortIDs: [][]byte{{0xab, 0xcd}}},
					Hysteria2: &compile.Hysteria2Pub{CertSHA256: bytes.Repeat([]byte{0x55}, 32), PublicKey: bytes.Repeat([]byte{0x30}, 44)},
					AWG:       &compile.AWGPub{PublicKey: bytes.Repeat([]byte{0x66}, 32), Pool4: pool4, Pool6: pool6},
				}},
				Profiles: []compile.Profile{{ID: []byte("prof-1"), Protocol: tc.proto, Params: scalars}},
				Users:    []compile.User{{ID: userID, Status: compile.UserActive}},
				Devices:  []compile.Device{{ID: devID, User: userID, Slot: 0}},
				Leases: []compile.Lease{{
					ID: bytes.Repeat([]byte{0x77}, 32), Node: nodeID, UID: uid, Slot: 0, IPv4: alloc.IPv4, HLC: 1000,
				}},
			}
			sec := compile.IssuerSecrets{PseudoSecret: pseudoSec, CredSecrets: map[uint64][]byte{0: credSec}}
			vin := compile.ViewInput{
				Variant: bundle.VariantLogical,
				Bucket:  bucket,
				Tactics: bundle.Tactics{Switching: bundle.Switching{MaxHops: 3}},
			}
			view, _, err := compile.DeviceBundle(st, sec, devID, vin, 100)
			if err != nil {
				t.Fatalf("DeviceBundle: %v", err)
			}
			if len(view.Entries) != 1 {
				t.Fatalf("entries = %d, want 1", len(view.Entries))
			}
			got := view.Entries[0].Transport.Params
			if _, hasDest := got[compile.ParamDest]; hasDest {
				t.Fatal("server-only dest leaked into ClientView")
			}
			for k := range table {
				if k == compile.ParamDest {
					continue
				}
				if _, ok := tc.params[k]; !ok {
					continue // e.g. optional "network" omitted on Reality-Vision
				}
				wantVal, ok := got[k]
				if !ok {
					t.Errorf("profile key %q from meshctl table was dropped from ClientView", k)
					continue
				}
				if wantVal.Value() != tc.params[k] {
					t.Errorf("param %q = %v, want %v", k, wantVal.Value(), tc.params[k])
				}
			}
			for k := range tc.extraNode {
				if _, ok := got[k]; !ok {
					t.Errorf("node-supplied key %q missing from ClientView", k)
				}
			}
		})
	}
}
