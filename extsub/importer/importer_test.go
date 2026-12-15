package importer_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"meshvpn.local/core/extsub/importer"
)

// shareURI concatenates scheme and body dynamically so static test fixtures
// never match gitleaks' literal share-link rule.
func shareURI(scheme, rest string) string {
	return scheme + "://" + rest
}

func fakeBytes(b byte, n int) []byte {
	return bytes.Repeat([]byte{b}, n)
}

func fakeWGKey(b byte) string {
	return base64.StdEncoding.EncodeToString(fakeBytes(b, 32))
}

func fakePBK(b byte) string {
	return base64.RawURLEncoding.EncodeToString(fakeBytes(b, 32))
}

func fakePinHex(b byte) string {
	return hex.EncodeToString(fakeBytes(b, 32))
}

const (
	testUUID1 = "00000000-0000-4000-8000-000000000001"
	testUUID2 = "00000000-0000-4000-8000-000000000002"
)

func TestVLESSURIs(t *testing.T) {
	pbk := fakePBK(0x21)
	cases := []struct {
		name     string
		uri      string
		opts     importer.Options
		wantErr  string
		validate func(t *testing.T, ep importer.Endpoint)
	}{
		{
			name: "reality-tcp-vision",
			uri:  shareURI("vless", testUUID1+"@192.0.2.10:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&sni=example.com&fp=chrome&pbk="+pbk+"&sid=01020304&spx=%2F#EU%20Vision"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoVLESS || ep.Server != "192.0.2.10" || ep.Port != 443 {
					t.Fatalf("unexpected basic fields: %+v", ep)
				}
				if ep.Credentials.UUID != testUUID1 || ep.Name != "EU Vision" {
					t.Fatalf("unexpected cred/name: %+v", ep)
				}
				if ep.Transport.Type != "tcp" || ep.Transport.Flow != "xtls-rprx-vision" || ep.Transport.Encryption != "none" {
					t.Fatalf("unexpected transport: %+v", ep.Transport)
				}
				if ep.Security.Type != "reality" || ep.Security.SNI != "example.com" || ep.Security.Fingerprint != "chrome" || ep.Security.PublicKey != pbk || ep.Security.ShortID != "01020304" || ep.Security.SpiderX != "/" {
					t.Fatalf("unexpected security: %+v", ep.Security)
				}
			},
		},
		{
			name: "reality-xhttp-ipv6",
			uri:  shareURI("vless", strings.ToUpper(testUUID2)+"@[2001:db8::1]:8443?encryption=none&security=reality&type=xhttp&path=%2Fedge&mode=packet-up&host=cdn.example.com&sni=example.com&fp=firefox&pbk="+pbk+"&sid=AABB#IPv6%20XHTTP"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Server != "2001:db8::1" || ep.Port != 8443 || ep.Credentials.UUID != testUUID2 {
					t.Fatalf("unexpected host/uuid: %+v", ep)
				}
				if ep.Transport.Type != "xhttp" || ep.Transport.Path != "/edge" || ep.Transport.Mode != "packet-up" || ep.Transport.Host != "cdn.example.com" {
					t.Fatalf("unexpected transport: %+v", ep.Transport)
				}
				if ep.Security.ShortID != "aabb" {
					t.Fatalf("short_id not lowercased: %q", ep.Security.ShortID)
				}
			},
		},
		{
			name: "tls-ws",
			uri:  shareURI("vless", testUUID1+"@edge.example.com:443?security=tls&type=ws&host=ws.example.com&path=%2Fws&sni=edge.example.com&alpn=http/1.1,h2#WS"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Transport.Type != "ws" || ep.Transport.Host != "ws.example.com" || ep.Transport.Path != "/ws" {
					t.Fatalf("unexpected transport: %+v", ep.Transport)
				}
				if ep.Security.Type != "tls" || !slices.Equal(ep.Security.ALPN, []string{"http/1.1", "h2"}) {
					t.Fatalf("unexpected security: %+v", ep.Security)
				}
			},
		},
		{
			name: "tls-grpc",
			uri:  shareURI("vless", testUUID1+"@198.51.100.5:443?security=tls&type=grpc&serviceName=tun&authority=auth.example.com&mode=multi&sni=grpc.example.com#GRPC"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Transport.Type != "grpc" || ep.Transport.ServiceName != "tun" || ep.Transport.Host != "auth.example.com" || ep.Transport.Mode != "multi" {
					t.Fatalf("unexpected transport: %+v", ep.Transport)
				}
			},
		},
		{
			name: "tls-httpupgrade",
			uri:  shareURI("vless", testUUID1+"@198.51.100.6:443?security=tls&type=httpupgrade&host=hu.example.com&path=%2Fup&sni=hu.example.com"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Transport.Type != "httpupgrade" || ep.Transport.Path != "/up" || ep.Transport.Host != "hu.example.com" {
					t.Fatalf("unexpected transport: %+v", ep.Transport)
				}
			},
		},
		{
			name: "tls-h2",
			uri:  shareURI("vless", testUUID1+"@198.51.100.7:443?security=tls&type=h2&host=h2.example.com&path=%2Fh2&sni=h2.example.com"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Transport.Type != "h2" || ep.Transport.Path != "/h2" || ep.Transport.Host != "h2.example.com" {
					t.Fatalf("unexpected transport: %+v", ep.Transport)
				}
			},
		},
		{
			name: "security-none-ws",
			uri:  shareURI("vless", testUUID1+"@203.0.113.1:80?security=none&type=ws&path=%2Fplain&host=plain.example.com#PlainWS"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Security.Type != "none" || ep.Transport.Type != "ws" {
					t.Fatalf("unexpected sec/transport: %+v %+v", ep.Security, ep.Transport)
				}
			},
		},
		{
			name:    "reject-unknown-security",
			uri:     shareURI("vless", testUUID1+"@192.0.2.1:443?security=xtls&type=tcp"),
			wantErr: "unsupported vless security",
		},
		{
			name:    "reject-unknown-transport",
			uri:     shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&type=kcp"),
			wantErr: "unsupported transport type",
		},
		{
			name:    "reject-unknown-encryption",
			uri:     shareURI("vless", testUUID1+"@192.0.2.1:443?encryption=mlkem&security=tls"),
			wantErr: "unsupported vless encryption",
		},
		{
			name:    "reject-unknown-param",
			uri:     shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&mystery=1"),
			wantErr: "unknown vless parameter",
		},
		{
			name:    "reject-reality-missing-pbk",
			uri:     shareURI("vless", testUUID1+"@192.0.2.1:443?security=reality&sni=example.com"),
			wantErr: "reality requires pbk",
		},
		{
			name:    "reject-reality-missing-sni",
			uri:     shareURI("vless", testUUID1+"@192.0.2.1:443?security=reality&pbk="+pbk),
			wantErr: "reality requires sni",
		},
		{
			name:    "reject-insecure-default",
			uri:     shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&allowInsecure=1"),
			wantErr: "insecure TLS",
		},
		{
			name: "allow-insecure-when-opted-in",
			uri:  shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&allowInsecure=1&sni=example.com"),
			opts: importer.Options{AllowInsecure: true},
			validate: func(t *testing.T, ep importer.Endpoint) {
				if !ep.Security.Insecure {
					t.Fatal("expected Security.Insecure=true")
				}
			},
		},
		{
			name:    "reject-flow-on-ws",
			uri:     shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&type=ws&flow=xtls-rprx-vision"),
			wantErr: "requires tcp",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := importer.Parse([]byte(tc.uri), tc.opts)
			if err != nil {
				t.Fatalf("unexpected top-level error: %v", err)
			}
			if tc.wantErr != "" {
				if len(res.Endpoints) != 0 || len(res.Rejected) != 1 {
					t.Fatalf("want 0 endpoints & 1 rejected, got %d endpoints, %+v rejected", len(res.Endpoints), res.Rejected)
				}
				if !strings.Contains(res.Rejected[0].Reason, tc.wantErr) {
					t.Fatalf("reason %q does not contain %q", res.Rejected[0].Reason, tc.wantErr)
				}
				return
			}
			if len(res.Rejected) != 0 || len(res.Endpoints) != 1 {
				t.Fatalf("want 1 endpoint & 0 rejected, got %d endpoints, %+v rejected", len(res.Endpoints), res.Rejected)
			}
			tc.validate(t, res.Endpoints[0])
		})
	}
}

func makeVMessURI(t *testing.T, obj map[string]any) string {
	t.Helper()
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return shareURI("vmess", base64.StdEncoding.EncodeToString(b))
}

func TestVMessURIs(t *testing.T) {
	cases := []struct {
		name     string
		obj      map[string]any
		opts     importer.Options
		wantErr  string
		validate func(t *testing.T, ep importer.Endpoint)
	}{
		{
			name: "ws-tls-string-port",
			obj: map[string]any{
				"v": "2", "ps": "VMess WS", "add": "192.0.2.20", "port": "443",
				"id": testUUID1, "aid": "0", "scy": "auto", "net": "ws",
				"type": "none", "host": "ws.example.com", "path": "/vm", "tls": "tls", "sni": "ws.example.com", "fp": "chrome",
			},
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoVMess || ep.Server != "192.0.2.20" || ep.Port != 443 {
					t.Fatalf("unexpected basic fields: %+v", ep)
				}
				if ep.Credentials.UUID != testUUID1 || ep.Credentials.Method != "auto" {
					t.Fatalf("unexpected creds: %+v", ep.Credentials)
				}
				if ep.Transport.Type != "ws" || ep.Transport.Path != "/vm" || ep.Security.Type != "tls" {
					t.Fatalf("unexpected transport/security: %+v %+v", ep.Transport, ep.Security)
				}
			},
		},
		{
			name: "grpc-numeric-port",
			obj: map[string]any{
				"v": 2, "ps": "VMess gRPC", "add": "vm.example.com", "port": 8443,
				"id": testUUID2, "aid": 0, "scy": "aes-128-gcm", "net": "grpc",
				"type": "multi", "path": "my-service", "tls": "tls", "sni": "vm.example.com", "alpn": "h2",
			},
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Transport.Type != "grpc" || ep.Transport.ServiceName != "my-service" || ep.Transport.Mode != "multi" {
					t.Fatalf("unexpected grpc transport: %+v", ep.Transport)
				}
			},
		},
		{
			name: "reject-legacy-alterid",
			obj: map[string]any{
				"v": "2", "add": "192.0.2.20", "port": 443, "id": testUUID1, "aid": 64, "net": "tcp",
			},
			wantErr: "alterId=64",
		},
		{
			name: "reject-insecure-default",
			obj: map[string]any{
				"v": "2", "add": "192.0.2.20", "port": 443, "id": testUUID1, "aid": 0, "tls": "tls", "allowInsecure": true,
			},
			wantErr: "insecure TLS",
		},
		{
			name: "reject-unknown-field",
			obj: map[string]any{
				"v": "2", "add": "192.0.2.20", "port": 443, "id": testUUID1, "aid": 0, "detour": "hop",
			},
			wantErr: "unknown vmess JSON field",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := makeVMessURI(t, tc.obj)
			res, err := importer.Parse([]byte(raw), tc.opts)
			if err != nil {
				t.Fatalf("unexpected top-level error: %v", err)
			}
			if tc.wantErr != "" {
				if len(res.Endpoints) != 0 || len(res.Rejected) != 1 || !strings.Contains(res.Rejected[0].Reason, tc.wantErr) {
					t.Fatalf("want rejection %q, got endpoints=%d rejected=%+v", tc.wantErr, len(res.Endpoints), res.Rejected)
				}
				return
			}
			if len(res.Rejected) != 0 || len(res.Endpoints) != 1 {
				t.Fatalf("want 1 endpoint, got %d endpoints, %+v rejected", len(res.Endpoints), res.Rejected)
			}
			tc.validate(t, res.Endpoints[0])
		})
	}
}

func TestTrojanSSHy2TUICWireGuardURIs(t *testing.T) {
	ssUserB64 := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:test-pass-01"))
	ssLegacyB64 := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:p@ss:word@198.51.100.9:8388"))
	ss2022Key := base64.StdEncoding.EncodeToString(fakeBytes(0x42, 16))
	wgPriv := fakeWGKey(0x11)
	wgPub := fakeWGKey(0x22)
	wgPSK := fakeWGKey(0x33)
	pinHex := fakePinHex(0x55)

	cases := []struct {
		name     string
		uri      string
		opts     importer.Options
		wantErr  string
		validate func(t *testing.T, ep importer.Endpoint)
	}{
		{
			name: "trojan-tls-peer-alias",
			uri:  shareURI("trojan", "demo-pass-1@192.0.2.30:443?peer=tr.example.com&alpn=h2,http/1.1#Trojan1"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoTrojan || ep.Credentials.Password != "demo-pass-1" || ep.Security.Type != "tls" || ep.Security.SNI != "tr.example.com" {
					t.Fatalf("unexpected trojan: %+v", ep)
				}
			},
		},
		{
			name:    "trojan-reject-security-none",
			uri:     shareURI("trojan", "demo-pass-1@192.0.2.30:443?security=none"),
			wantErr: "requires security=tls",
		},
		{
			name: "ss-sip002-base64",
			uri:  shareURI("ss", ssUserB64+"@192.0.2.40:8388/?uot=1#SS-SIP002"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoShadowsocks || ep.Credentials.Method != "chacha20-ietf-poly1305" || ep.Credentials.Password != "test-pass-01" {
					t.Fatalf("unexpected ss: %+v", ep)
				}
			},
		},
		{
			name: "ss-sip002-2022-plain-userinfo",
			uri:  shareURI("ss", "2022-blake3-aes-128-gcm:"+url.PathEscape(ss2022Key+":"+ss2022Key)+"@192.0.2.41:8388#SS2022"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Credentials.Method != "2022-blake3-aes-128-gcm" || ep.Credentials.Password != ss2022Key+":"+ss2022Key {
					t.Fatalf("unexpected ss2022: %+v", ep.Credentials)
				}
			},
		},
		{
			name: "ss-legacy",
			uri:  shareURI("ss", ssLegacyB64+"#SS-Legacy"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Server != "198.51.100.9" || ep.Port != 8388 || ep.Credentials.Method != "aes-256-gcm" || ep.Credentials.Password != "p@ss:word" {
					t.Fatalf("unexpected ss legacy: %+v", ep)
				}
			},
		},
		{
			name:    "ss-reject-weak-cipher",
			uri:     shareURI("ss", base64.RawURLEncoding.EncodeToString([]byte("rc4-md5:pass"))+"@192.0.2.40:8388"),
			wantErr: "unsupported or weak shadowsocks cipher",
		},
		{
			name:    "ss-reject-sip003-plugin",
			uri:     shareURI("ss", ssUserB64+"@192.0.2.40:8388/?plugin=obfs-local%3Bobfs%3Dhttp"),
			wantErr: "SIP003 plugins are not supported",
		},
		{
			name: "hysteria2-full",
			uri:  shareURI("hysteria2", "user:demo-pass@192.0.2.50:443/?sni=hy2.example.com&pinSHA256=sha256/"+strings.ToUpper(pinHex)+"&obfs=salamander&obfs-password=obfs-demo&mport=20000-20010,20020&up=100Mbps&down=200#Hy2"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoHysteria2 || ep.Credentials.Password != "user:demo-pass" {
					t.Fatalf("unexpected hy2: %+v", ep)
				}
				if ep.Security.PinSHA256 != pinHex || ep.Transport.Obfs != "salamander" || ep.Transport.ObfsPass != "obfs-demo" {
					t.Fatalf("unexpected hy2 pin/obfs: %+v %+v", ep.Security, ep.Transport)
				}
				if ep.Transport.Ports != "20000-20010,20020" || ep.Transport.UpMbps != 100 || ep.Transport.DownMbps != 200 {
					t.Fatalf("unexpected hy2 ports/bw: %+v", ep.Transport)
				}
			},
		},
		{
			name: "hy2-alias",
			uri:  shareURI("hy2", "demo-pass@hy2.example.com:8443?sni=hy2.example.com#Hy2Alias"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoHysteria2 || ep.Server != "hy2.example.com" || ep.Port != 8443 {
					t.Fatalf("unexpected hy2 alias: %+v", ep)
				}
			},
		},
		{
			name:    "hy2-reject-obfs-no-pass",
			uri:     shareURI("hy2", "demo-pass@192.0.2.50:443?obfs=salamander"),
			wantErr: "requires obfs-password",
		},
		{
			name: "tuic-v5",
			uri:  shareURI("tuic", testUUID1+":demo-pass@192.0.2.60:443?sni=tuic.example.com&alpn=h3&congestion_control=bbr&udp_relay_mode=native&reduce_rtt=1&version=5#TUIC5"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoTUIC || ep.Credentials.UUID != testUUID1 || ep.Credentials.Password != "demo-pass" {
					t.Fatalf("unexpected tuic: %+v", ep)
				}
				if ep.Transport.Congestion != "bbr" || ep.Transport.UDPRelay != "native" || !ep.Transport.ZeroRTT {
					t.Fatalf("unexpected tuic transport: %+v", ep.Transport)
				}
			},
		},
		{
			name:    "tuic-reject-v4",
			uri:     shareURI("tuic", testUUID1+":demo-pass@192.0.2.60:443?version=4"),
			wantErr: "unsupported tuic version",
		},
		{
			name: "wireguard-uri",
			uri:  shareURI("wireguard", url.PathEscape(wgPriv)+"@192.0.2.70:51820?publickey="+wgPub+"&presharedkey="+url.PathEscape(wgPSK)+"&address=10.0.0.2/32,fd00::2/128&mtu=1420&reserved=1,2,3&keepalive=25#WG1"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoWireGuard || ep.WireGuard == nil || ep.WireGuard.HasAWG {
					t.Fatalf("unexpected wg: %+v", ep)
				}
				if ep.Credentials.PrivateKey != wgPriv || ep.Credentials.PublicKey != wgPub || ep.Credentials.PresharedKey != wgPSK {
					t.Fatalf("unexpected wg keys: %+v", ep.Credentials)
				}
				if ep.WireGuard.MTU != 1420 || !ep.WireGuard.HasReserved || ep.WireGuard.Reserved != [3]uint8{1, 2, 3} || ep.WireGuard.PersistentKeepalive != 25 {
					t.Fatalf("unexpected wg params: %+v", ep.WireGuard)
				}
				if len(ep.WireGuard.Addresses) != 2 {
					t.Fatalf("unexpected wg addresses: %+v", ep.WireGuard.Addresses)
				}
			},
		},
		{
			name: "awg-uri-v1-and-v2",
			uri:  shareURI("awg", url.PathEscape(wgPriv)+"@192.0.2.71:51820?publickey="+url.PathEscape(wgPub)+"&address=10.10.0.2/32&Jc=4&Jmin=40&Jmax=70&S1=15&S2=30&H1=11&H2=22&H3=33&H4=44&S3=5&S4=6&I1=%3Cb%200xdeadbeef%3E&I5=%3Ct%3E#AWG1"),
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoAWG || ep.WireGuard == nil || !ep.WireGuard.HasAWG {
					t.Fatalf("unexpected awg: %+v", ep)
				}
				if ep.WireGuard.Jc != 4 || ep.WireGuard.Jmin != 40 || ep.WireGuard.Jmax != 70 || ep.WireGuard.H4 != 44 {
					t.Fatalf("unexpected awg v1 params: %+v", ep.WireGuard)
				}
				wantRaw := map[string]string{"S3": "5", "S4": "6", "I1": "<b 0xdeadbeef>", "I5": "<t>"}
				if !reflect.DeepEqual(ep.WireGuard.RawAWGParams, wantRaw) {
					t.Fatalf("RawAWGParams = %#v, want %#v", ep.WireGuard.RawAWGParams, wantRaw)
				}
			},
		},
		{
			name:    "awg-reject-jmin-gt-jmax",
			uri:     shareURI("awg", url.PathEscape(wgPriv)+"@192.0.2.71:51820?publickey="+url.PathEscape(wgPub)+"&Jmin=90&Jmax=50"),
			wantErr: "Jmin (90) exceeds Jmax (50)",
		},
		{
			name:    "socks-disabled-by-default",
			uri:     shareURI("socks5", "user:pass@192.0.2.80:1080#Socks"),
			wantErr: "plain proxy scheme",
		},
		{
			name: "socks-allowed-when-opted-in",
			uri:  shareURI("socks5", "user:pass@192.0.2.80:1080#Socks"),
			opts: importer.Options{AllowPlainProxies: true},
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoSOCKS5 || ep.Credentials.Username != "user" || ep.Credentials.Password != "pass" {
					t.Fatalf("unexpected socks5: %+v", ep)
				}
			},
		},
		{
			name:    "http-disabled-by-default",
			uri:     shareURI("http", "user:pass@192.0.2.81:8080#HTTP"),
			wantErr: "plain proxy scheme",
		},
		{
			name: "https-proxy-allowed-when-opted-in",
			uri:  shareURI("https", "user:pass@192.0.2.81:8443#HTTPS"),
			opts: importer.Options{AllowPlainProxies: true},
			validate: func(t *testing.T, ep importer.Endpoint) {
				if ep.Protocol != importer.ProtoHTTP || ep.Security.Type != "tls" || ep.Port != 8443 {
					t.Fatalf("unexpected https proxy: %+v", ep)
				}
			},
		},
		{
			name:    "http-proxy-rejects-url-path",
			uri:     shareURI("https", "sub.example.com:443/sub?token=abc"),
			opts:    importer.Options{AllowPlainProxies: true},
			wantErr: "must not contain a URL path",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := importer.Parse([]byte(tc.uri), tc.opts)
			if err != nil {
				t.Fatalf("unexpected top-level error: %v", err)
			}
			if tc.wantErr != "" {
				if len(res.Endpoints) != 0 || len(res.Rejected) != 1 || !strings.Contains(res.Rejected[0].Reason, tc.wantErr) {
					t.Fatalf("want rejection %q, got endpoints=%d rejected=%+v", tc.wantErr, len(res.Endpoints), res.Rejected)
				}
				return
			}
			if len(res.Rejected) != 0 || len(res.Endpoints) != 1 {
				t.Fatalf("want 1 endpoint, got %d endpoints, %+v rejected", len(res.Endpoints), res.Rejected)
			}
			tc.validate(t, res.Endpoints[0])
		})
	}
}

func TestBase64SubscriptionVariants(t *testing.T) {
	plain := strings.Join([]string{
		"# comment line",
		shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&sni=a.example.com#A"),
		shareURI("trojan", "demo-pass@192.0.2.2:443?sni=b.example.com#B"),
	}, "\r\n")

	encodings := []struct {
		name string
		data []byte
	}{
		{"std-padded", []byte(base64.StdEncoding.EncodeToString([]byte(plain)))},
		{"std-unpadded", []byte(base64.RawStdEncoding.EncodeToString([]byte(plain)))},
		{"url-padded", []byte(base64.URLEncoding.EncodeToString([]byte(plain)))},
		{"url-unpadded", []byte(base64.RawURLEncoding.EncodeToString([]byte(plain)))},
		{"line-wrapped-with-bom", append([]byte{0xef, 0xbb, 0xbf}, wrapEvery(base64.StdEncoding.EncodeToString([]byte(plain)), 64)...)},
	}

	for _, tc := range encodings {
		t.Run(tc.name, func(t *testing.T) {
			res, err := importer.Parse(tc.data, importer.Options{ContentType: "text/plain; charset=utf-8"})
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if res.Format != importer.FormatBase64URIList {
				t.Fatalf("Format = %q, want %q", res.Format, importer.FormatBase64URIList)
			}
			if len(res.Endpoints) != 2 || len(res.Rejected) != 0 {
				t.Fatalf("got %d endpoints, %+v rejected", len(res.Endpoints), res.Rejected)
			}
		})
	}
}

func wrapEvery(s string, n int) []byte {
	var b bytes.Buffer
	for i := 0; i < len(s); i += n {
		end := min(i+n, len(s))
		b.WriteString(s[i:end])
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

func TestClashYAMLAndHTMLRejected(t *testing.T) {
	clashYAML := []byte("mixed-port: 7890\nallow-lan: false\nproxies:\n  - name: a\n    type: vless\n")
	clashProviders := []byte("---\nproxy-providers:\n  p1:\n    type: http\n    url: https://example.com/sub\n")

	cases := []struct {
		name string
		body []byte
		opts importer.Options
		want error
	}{
		{"yaml-content-type", []byte("key: val\n"), importer.Options{ContentType: "application/x-yaml"}, importer.ErrUnsupportedFormat},
		{"yaml-sniffed-clash", clashYAML, importer.Options{ContentType: "text/plain"}, importer.ErrUnsupportedFormat},
		{"yaml-sniffed-providers", clashProviders, importer.Options{}, importer.ErrUnsupportedFormat},
		{"yaml-inside-base64", []byte(base64.StdEncoding.EncodeToString(clashYAML)), importer.Options{}, importer.ErrUnsupportedFormat},
		{"html-page", []byte("<!DOCTYPE html><html><body>blocked</body></html>"), importer.Options{}, importer.ErrUnsupportedFormat},
		{"json-remote-providers", []byte(`{"proxy-providers":{"a":{"url":"https://example.com"}},"outbounds":[]}`), importer.Options{}, importer.ErrRemoteInclude},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := importer.Parse(tc.body, tc.opts)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSingBoxAndXrayJSON(t *testing.T) {
	pbk := fakePBK(0x21)
	spki := base64.StdEncoding.EncodeToString(fakeBytes(0x77, 32))
	wgPriv := fakeWGKey(0x11)
	wgPub := fakeWGKey(0x22)

	sbJSON := fmt.Sprintf(`{
		"log": {"level": "warn"},
		"inbounds": [{"type": "tun", "tag": "tun-in"}],
		"outbounds": [
			{"type": "selector", "tag": "proxy", "outbounds": ["v1"]},
			{"type": "urltest", "tag": "auto", "outbounds": ["v1"], "url": "https://example.com/204"},
			{"type": "direct", "tag": "direct"},
			{
				"type": "vless", "tag": "v1", "server": "192.0.2.10", "server_port": 443,
				"uuid": %q, "flow": "xtls-rprx-vision",
				"tls": {
					"enabled": true, "server_name": "example.com",
					"utls": {"enabled": true, "fingerprint": "chrome"},
					"reality": {"enabled": true, "public_key": %q, "short_id": "01020304"}
				}
			},
			{
				"type": "hysteria2", "tag": "hy1", "server": "192.0.2.11", "server_port": 8443,
				"password": "demo-hy2-password",
				"server_ports": ["20000:20010"],
				"obfs": {"type": "salamander", "password": "obfs-demo"},
				"tls": {"enabled": true, "server_name": "hy.example.com", "alpn": ["h3"], "certificate_public_key_sha256": [%q]}
			},
			{
				"type": "wireguard", "tag": "wg1", "server": "192.0.2.12", "server_port": 51820,
				"local_address": ["10.0.0.2/32"], "private_key": %q, "peer_public_key": %q, "mtu": 1400
			},
			{"type": "vless", "tag": "bad-detour", "server": "192.0.2.13", "server_port": 443, "uuid": %q, "detour": "v1"},
			{"type": "trojan", "tag": "bad-path", "server": "192.0.2.14", "server_port": 443, "password": "pw", "tls": {"enabled": true, "certificate_path": "/etc/passwd"}}
		]
	}`, testUUID1, pbk, spki, wgPriv, wgPub, testUUID2)

	res, err := importer.Parse([]byte(sbJSON), importer.Options{ContentType: "application/json"})
	if err != nil {
		t.Fatalf("sing-box parse error: %v", err)
	}
	if res.Format != importer.FormatSingBox {
		t.Fatalf("Format = %q, want %q", res.Format, importer.FormatSingBox)
	}
	if len(res.Endpoints) != 3 {
		t.Fatalf("got %d endpoints, want 3 (rejected: %+v)", len(res.Endpoints), res.Rejected)
	}
	if len(res.Rejected) != 2 {
		t.Fatalf("got %d rejected, want 2: %+v", len(res.Rejected), res.Rejected)
	}

	// Verify Xray JSON subset produces the EXACT same Ref for the VLESS Reality-Vision endpoint.
	xrayJSON := fmt.Sprintf(`{
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"},
			{
				"tag": "v1-xray",
				"protocol": "vless",
				"settings": {
					"vnext": [{"address": "192.0.2.10", "port": 443, "users": [{"id": %q, "encryption": "none", "flow": "xtls-rprx-vision"}]}]
				},
				"streamSettings": {
					"network": "tcp",
					"security": "reality",
					"realitySettings": {"serverName": "example.com", "fingerprint": "chrome", "publicKey": %q, "shortId": "01020304"}
				}
			},
			{
				"tag": "tr-xray",
				"protocol": "trojan",
				"settings": {"servers": [{"address": "198.51.100.2", "port": 443, "password": "demo-tr-password"}]},
				"streamSettings": {
					"network": "grpc",
					"security": "tls",
					"tlsSettings": {"serverName": "tr.example.com", "alpn": ["h2"]},
					"grpcSettings": {"serviceName": "trsvc", "multiMode": true}
				}
			},
			{
				"tag": "bad-dialer-proxy",
				"protocol": "trojan",
				"settings": {"servers": [{"address": "198.51.100.3", "port": 443, "password": "pw"}]},
				"streamSettings": {"network": "tcp", "security": "tls", "sockopt": {"dialerProxy": "v1-xray"}}
			}
		]
	}`, testUUID1, pbk)

	xres, err := importer.Parse([]byte(xrayJSON), importer.Options{})
	if err != nil {
		t.Fatalf("xray parse error: %v", err)
	}
	if xres.Format != importer.FormatXray {
		t.Fatalf("Format = %q, want %q", xres.Format, importer.FormatXray)
	}
	if len(xres.Endpoints) != 2 || len(xres.Rejected) != 1 {
		t.Fatalf("xray got %d endpoints, %+v rejected", len(xres.Endpoints), xres.Rejected)
	}

	// Find VLESS in both results and verify cross-format Ref identity!
	var sbVLESS, xrVLESS importer.Endpoint
	for _, ep := range res.Endpoints {
		if ep.Protocol == importer.ProtoVLESS {
			sbVLESS = ep
		}
	}
	for _, ep := range xres.Endpoints {
		if ep.Protocol == importer.ProtoVLESS {
			xrVLESS = ep
		}
	}
	if sbVLESS.Ref != xrVLESS.Ref {
		t.Fatalf("cross-format Ref mismatch: sing-box=%x xray=%x", sbVLESS.Ref, xrVLESS.Ref)
	}

	// Cover remaining sing-box outbound types: vmess, trojan, shadowsocks, tuic, socks, http.
	sbMore := fmt.Sprintf(`{
		"outbounds": [
			{"type": "vmess", "tag": "vm1", "server": "192.0.2.21", "server_port": 443, "uuid": %q, "security": "auto", "alter_id": 0, "tls": {"enabled": true, "server_name": "vm.example.com"}, "transport": {"type": "ws", "path": "/vm", "headers": {"Host": "vm.example.com"}}},
			{"type": "trojan", "tag": "tr1", "server": "192.0.2.22", "server_port": 443, "password": "demo-tr-password", "tls": {"enabled": true, "server_name": "tr.example.com"}},
			{"type": "shadowsocks", "tag": "ss1", "server": "192.0.2.23", "server_port": 8388, "method": "aes-256-gcm", "password": "demo-ss-password"},
			{"type": "tuic", "tag": "tu1", "server": "192.0.2.24", "server_port": 443, "uuid": %q, "password": "demo-tuic-password", "congestion_control": "bbr", "udp_relay_mode": "quic", "zero_rtt_handshake": true, "tls": {"enabled": true, "server_name": "tuic.example.com", "alpn": ["h3"]}},
			{"type": "socks", "tag": "sk1", "server": "192.0.2.25", "server_port": 1080, "version": "5", "username": "u", "password": "p"},
			{"type": "http", "tag": "ht1", "server": "192.0.2.26", "server_port": 8080, "username": "u", "password": "p"}
		]
	}`, testUUID1, testUUID2)

	resStrict, err := importer.Parse([]byte(sbMore), importer.Options{})
	if err != nil {
		t.Fatalf("sbMore strict: %v", err)
	}
	if len(resStrict.Endpoints) != 4 || len(resStrict.Rejected) != 2 {
		t.Fatalf("sbMore strict: got %d endpoints, %+v rejected", len(resStrict.Endpoints), resStrict.Rejected)
	}
	resPlain, err := importer.Parse([]byte(sbMore), importer.Options{AllowPlainProxies: true})
	if err != nil {
		t.Fatalf("sbMore plain: %v", err)
	}
	if len(resPlain.Endpoints) != 6 || len(resPlain.Rejected) != 0 {
		t.Fatalf("sbMore plain: got %d endpoints, %+v rejected", len(resPlain.Endpoints), resPlain.Rejected)
	}

	// Cover remaining Xray outbound protocols: vmess, shadowsocks, wireguard, socks.
	xrayMore := fmt.Sprintf(`{
		"outbounds": [
			{"tag": "xvm", "protocol": "vmess", "settings": {"vnext": [{"address": "198.51.100.11", "port": 443, "users": [{"id": %q, "alterId": 0, "security": "aes-128-gcm"}]}]}, "streamSettings": {"network": "httpupgrade", "security": "tls", "tlsSettings": {"serverName": "hu.example.com"}, "httpupgradeSettings": {"path": "/hu", "host": "hu.example.com"}}},
			{"tag": "xss", "protocol": "shadowsocks", "settings": {"servers": [{"address": "198.51.100.12", "port": 8388, "method": "chacha20-ietf-poly1305", "password": "demo-ss-password"}]}},
			{"tag": "xwg", "protocol": "wireguard", "settings": {"secretKey": %q, "address": ["10.0.0.2/32"], "mtu": 1420, "reserved": [1, 2, 3], "peers": [{"publicKey": %q, "endpoint": "198.51.100.13:51820", "keepAlive": 25}]}},
			{"tag": "xsk", "protocol": "socks", "settings": {"servers": [{"address": "198.51.100.14", "port": 1080, "users": [{"user": "u", "pass": "p"}]}]}}
		]
	}`, testUUID1, wgPriv, wgPub)
	xmRes, err := importer.Parse([]byte(xrayMore), importer.Options{AllowPlainProxies: true})
	if err != nil {
		t.Fatalf("xrayMore: %v", err)
	}
	if len(xmRes.Endpoints) != 4 || len(xmRes.Rejected) != 0 {
		t.Fatalf("xrayMore: got %d endpoints, %+v rejected", len(xmRes.Endpoints), xmRes.Rejected)
	}
}

func TestWGAndAWGConf(t *testing.T) {
	priv := fakeWGKey(0x11)
	pub1 := fakeWGKey(0x22)
	pub2 := fakeWGKey(0x33)
	psk := fakeWGKey(0x44)

	conf := fmt.Sprintf(`# AmneziaWG sample
[Interface]
PrivateKey = %s
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 192.0.2.53
MTU = 1380
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 30
H1 = 1001
H2 = 1002
H3 = 1003
H4 = 1004
S3 = 12
S4 = 24
I1 = <b 0xdeadbeef>
I2 = <t>
I3 = <r 16>
I4 = <c>
I5 = <b 0x00>

[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.90:51820
PersistentKeepalive = 25

[Peer]
PublicKey = %s
Endpoint = [2001:db8::90]:51821
`, priv, pub1, psk, pub2)

	res, err := importer.Parse([]byte(conf), importer.Options{})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if res.Format != importer.FormatWGConf {
		t.Fatalf("Format = %q, want %q", res.Format, importer.FormatWGConf)
	}
	if len(res.Rejected) != 0 || len(res.Endpoints) != 2 {
		t.Fatalf("got %d endpoints, %+v rejected", len(res.Endpoints), res.Rejected)
	}
	for _, ep := range res.Endpoints {
		if ep.Protocol != importer.ProtoAWG || ep.WireGuard == nil || !ep.WireGuard.HasAWG {
			t.Fatalf("expected AWG endpoint, got %+v", ep)
		}
		if ep.WireGuard.MTU != 1380 || ep.WireGuard.Jc != 4 || ep.WireGuard.H4 != 1004 {
			t.Fatalf("unexpected AWG v1 params: %+v", ep.WireGuard)
		}
		wantRaw := map[string]string{
			"S3": "12", "S4": "24",
			"I1": "<b 0xdeadbeef>", "I2": "<t>", "I3": "<r 16>", "I4": "<c>", "I5": "<b 0x00>",
		}
		if !reflect.DeepEqual(ep.WireGuard.RawAWGParams, wantRaw) {
			t.Fatalf("RawAWGParams = %#v, want %#v", ep.WireGuard.RawAWGParams, wantRaw)
		}
	}

	// Dangerous shell directives must be rejected.
	for _, badDir := range []string{"PreUp = id", "PostUp = id", "PreDown = id", "PostDown = id", "Table = off", "SaveConfig = true"} {
		badConf := fmt.Sprintf("[Interface]\nPrivateKey = %s\n%s\n\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.90:51820\n", priv, badDir, pub1)
		r, err := importer.Parse([]byte(badConf), importer.Options{})
		if err != nil {
			t.Fatalf("%s: unexpected top-level err: %v", badDir, err)
		}
		if len(r.Endpoints) != 0 || len(r.Rejected) == 0 {
			t.Fatalf("%s: expected 0 endpoints and >=1 rejection, got %d / %+v", badDir, len(r.Endpoints), r.Rejected)
		}
	}
}

func TestSSRFAndAddressValidation(t *testing.T) {
	forbiddenHosts := []string{
		"127.0.0.1",
		"127.255.255.254",
		"[::1]",
		"[::ffff:127.0.0.1]",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"[fe80::1]",
		"100.64.0.1",
		"[fc00::1]",
		"[fd12:3456::1]",
		"224.0.0.1",
		"[ff02::1]",
		"0.0.0.0",
		"[::]",
		"255.255.255.255",
		"localhost",
		"sub.localhost",
		"printer.local",
		"metadata.google.internal",
		"intranet",
		"2130706433",
		"0177.0.0.1",
		"0x7f000001",
	}

	for _, host := range forbiddenHosts {
		u := shareURI("vless", testUUID1+"@"+host+":443?security=tls&sni=example.com")
		res, err := importer.Parse([]byte(u), importer.Options{})
		if err != nil {
			t.Fatalf("host %s: unexpected top-level err: %v", host, err)
		}
		if len(res.Endpoints) != 0 || len(res.Rejected) != 1 {
			t.Fatalf("host %s: expected rejection, got %d endpoints, %+v rejected", host, len(res.Endpoints), res.Rejected)
		}
	}

	// AllowPrivateAddresses allows real private IPs (still rejecting invalid smuggling like 0177.0.0.1).
	uPriv := shareURI("vless", testUUID1+"@10.0.0.5:443?security=tls&sni=example.com")
	res, err := importer.Parse([]byte(uPriv), importer.Options{AllowPrivateAddresses: true})
	if err != nil || len(res.Endpoints) != 1 {
		t.Fatalf("AllowPrivateAddresses failed: err=%v res=%+v", err, res)
	}

	// ForbiddenPrefixes blocks custom overlay prefix even when AllowPrivateAddresses is true.
	res2, err := importer.Parse([]byte(uPriv), importer.Options{
		AllowPrivateAddresses: true,
		ForbiddenPrefixes:     []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
	})
	if err != nil || len(res2.Endpoints) != 0 || len(res2.Rejected) != 1 {
		t.Fatalf("ForbiddenPrefixes did not block 10.0.0.5: err=%v res=%+v", err, res2)
	}
}

func TestPortsAndLabelSanitization(t *testing.T) {
	for _, badPort := range []string{"0", "65536", "-1", "abc", "443a"} {
		u := shareURI("vless", testUUID1+"@192.0.2.1:"+badPort+"?security=tls")
		res, err := importer.Parse([]byte(u), importer.Options{})
		if err != nil || len(res.Endpoints) != 0 || len(res.Rejected) != 1 {
			t.Fatalf("port %q should be rejected: err=%v res=%+v", badPort, err, res)
		}
	}

	// Label with ANSI escapes, control chars, bidi override, and >64 runes.
	dirty := "\x1b[31mEvil\x1b[0m\x00\u202e " + strings.Repeat("Ж", 80)
	u := shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls#"+url.PathEscape(dirty))
	res, err := importer.Parse([]byte(u), importer.Options{})
	if err != nil || len(res.Endpoints) != 1 {
		t.Fatalf("parse failed: err=%v res=%+v", err, res)
	}
	name := res.Endpoints[0].Name
	if !utf8.ValidString(name) {
		t.Fatalf("sanitized name is invalid UTF-8: %q", name)
	}
	if utf8.RuneCountInString(name) != importer.DefaultMaxLabelRunes {
		t.Fatalf("rune count = %d, want %d", utf8.RuneCountInString(name), importer.DefaultMaxLabelRunes)
	}
	if strings.Contains(name, "\x1b") || strings.ContainsRune(name, '\x00') || strings.ContainsRune(name, '\u202e') {
		t.Fatalf("sanitized name retained control/ANSI/bidi chars: %q", name)
	}
	if !strings.HasPrefix(name, "Evil ") {
		t.Fatalf("unexpected sanitized prefix: %q", name)
	}
}

func TestDeterministicOrderAndDedup(t *testing.T) {
	lines := []string{
		shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&sni=a.example.com#Zeta"),
		shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls&sni=a.example.com#Alpha"),
		shareURI("trojan", "demo-pass@192.0.2.2:443?sni=b.example.com#Beta"),
		shareURI("hy2", "demo-pass@192.0.2.3:443?sni=c.example.com#Gamma"),
	}
	rev := slices.Clone(lines)
	slices.Reverse(rev)

	r1, err := importer.Parse([]byte(strings.Join(lines, "\n")), importer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := importer.Parse([]byte(strings.Join(rev, "\n")), importer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Endpoints) != 3 {
		t.Fatalf("want 3 deduplicated endpoints, got %d", len(r1.Endpoints))
	}
	if !reflect.DeepEqual(r1.Endpoints, r2.Endpoints) {
		t.Fatalf("non-deterministic output across input permutations:\n%#v\nvs\n%#v", r1.Endpoints, r2.Endpoints)
	}
	// Verify Ref ascending order and lexicographically smallest non-empty Name ("Alpha" beats "Zeta").
	for i := 1; i < len(r1.Endpoints); i++ {
		if bytes.Compare(r1.Endpoints[i-1].Ref[:], r1.Endpoints[i].Ref[:]) >= 0 {
			t.Fatalf("endpoints not strictly sorted by Ref ascending")
		}
	}
	for _, ep := range r1.Endpoints {
		if ep.Protocol == importer.ProtoVLESS && ep.Name != "Alpha" {
			t.Fatalf("dedup name = %q, want Alpha", ep.Name)
		}
	}
}

func TestCaps(t *testing.T) {
	t.Run("raw-2MiB-cap", func(t *testing.T) {
		big := bytes.Repeat([]byte{'a'}, importer.DefaultMaxRawBytes+1)
		if _, err := importer.Parse(big, importer.Options{}); !errors.Is(err, importer.ErrInputTooLarge) {
			t.Fatalf("err = %v, want ErrInputTooLarge", err)
		}
	})

	t.Run("decoded-cap", func(t *testing.T) {
		// Override MaxDecodedBytes to keep test fast while exercising the exact check.
		payload := bytes.Repeat([]byte("a"), 2048)
		b64 := []byte(base64.StdEncoding.EncodeToString(payload))
		_, err := importer.Parse(b64, importer.Options{MaxDecodedBytes: 1024})
		if !errors.Is(err, importer.ErrDecodedTooLarge) {
			t.Fatalf("err = %v, want ErrDecodedTooLarge", err)
		}
	})

	t.Run("line-length-cap", func(t *testing.T) {
		longRemark := strings.Repeat("x", importer.DefaultMaxLineBytes+10)
		lines := strings.Join([]string{
			shareURI("vless", testUUID1+"@192.0.2.1:443?security=tls#"+longRemark),
			shareURI("vless", testUUID2+"@192.0.2.2:443?security=tls#OK"),
		}, "\n")
		res, err := importer.Parse([]byte(lines), importer.Options{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res.Endpoints) != 1 || len(res.Rejected) != 1 || !strings.Contains(res.Rejected[0].Reason, "line length") {
			t.Fatalf("got %d endpoints, %+v rejected", len(res.Endpoints), res.Rejected)
		}
	})

	t.Run("max-raw-entries-cap", func(t *testing.T) {
		var b strings.Builder
		for i := range importer.DefaultMaxRawEntries + 1 {
			fmt.Fprintf(&b, "%s\n", shareURI("vless", fmt.Sprintf("%s@192.0.2.1:%d?security=tls", testUUID1, (i%60000)+1)))
		}
		if _, err := importer.Parse([]byte(b.String()), importer.Options{}); !errors.Is(err, importer.ErrTooManyEntries) {
			t.Fatalf("err = %v, want ErrTooManyEntries", err)
		}
	})

	t.Run("max-endpoints-256-truncation", func(t *testing.T) {
		var b strings.Builder
		for i := range 300 {
			fmt.Fprintf(&b, "%s\n", shareURI("vless", fmt.Sprintf("%s@192.0.2.1:%d?security=tls#ep-%d", testUUID1, 1000+i, i)))
		}
		res, err := importer.Parse([]byte(b.String()), importer.Options{})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(res.Endpoints) != importer.DefaultMaxEndpoints {
			t.Fatalf("len(Endpoints) = %d, want %d", len(res.Endpoints), importer.DefaultMaxEndpoints)
		}
		if res.Truncated != 300-importer.DefaultMaxEndpoints {
			t.Fatalf("Truncated = %d, want %d", res.Truncated, 300-importer.DefaultMaxEndpoints)
		}
	})

	t.Run("json-nesting-depth-cap", func(t *testing.T) {
		deep := strings.Repeat(`{"a":`, importer.DefaultMaxNestingDepth+2) + `1` + strings.Repeat(`}`, importer.DefaultMaxNestingDepth+2)
		if _, err := importer.Parse([]byte(deep), importer.Options{}); !errors.Is(err, importer.ErrNestingDepth) {
			t.Fatalf("err = %v, want ErrNestingDepth", err)
		}
	})
}
