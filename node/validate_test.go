package node_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/core/node"
)

// Fixtures use obviously fake keys and private/documentation address ranges.

func wgKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func nodeID(b byte) string { return strings.Repeat(string("0123456789abcdef"[b%16]), 64) }

func slot(u byte, d uint64) string {
	var uid [16]byte
	uid[15] = u
	return node.FormatUserKey(uid, d)
}

func uuid(n byte) string {
	return "00000000-0000-4000-8000-0000000000" + string("0123456789abcdef"[n/16]) + string("0123456789abcdef"[n%16])
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func reality() *node.RealityParams {
	return &node.RealityParams{
		Dest:        "www.example.com:443",
		ServerNames: []string{"cdn.example.com", "www.example.com"},
		PrivateKey:  "reality/0",
		ShortIDs:    []string{"0a1b", "ffee0011"},
	}
}

func obfs() node.AWGObfs {
	return node.AWGObfs{Jc: 4, Jmin: 40, Jmax: 70, S1: 15, S2: 68, H1: 1111, H2: 2222, H3: 3333, H4: 4444}
}

// validDesiredNode is an entry-node layout: Reality on TCP/443 and Hysteria2
// on UDP/443, XHTTP, AWG, an overlay to an exit and grace (two creds) in a slot.
func validDesiredNode() node.DesiredNode {
	return node.DesiredNode{
		NodeID:     nodeID(1),
		Generation: 7,
		Inbounds: []node.Inbound{
			{
				Tag:        "in-reality",
				Transport:  node.RealityVision,
				ListenPort: 443,
				Params:     node.TransportParams{Reality: reality()},
				Outbound:   "via-exit",
				Users: []node.User{
					{Key: slot(1, 0), Creds: []node.Credential{{UUID: uuid(1)}, {UUID: uuid(2)}}}, // grace: old + new
					{Key: slot(1, 1), Creds: []node.Credential{{UUID: uuid(3)}}},
				},
			},
			{
				Tag:        "in-xhttp",
				Transport:  node.XHTTP,
				ListenPort: 8443,
				Params: node.TransportParams{
					Reality: reality(),
					XHTTP:   &node.XHTTPParams{Path: "/x7", Mode: node.XHTTPStreamUp},
				},
				Users: []node.User{{Key: slot(1, 0), Creds: []node.Credential{{UUID: uuid(1)}}}},
			},
			{
				Tag:        "in-hy2",
				Transport:  node.Hysteria2,
				ListenPort: 443,
				Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{ //nolint:gosec // test KeyRef, not a secret
					Cert: "hy2/tls", Obfs: node.Hysteria2ObfsSalamander, ObfsPassword: "hy2/obfs",
				}},
				Users: []node.User{{Key: slot(1, 0), Creds: []node.Credential{{Password: "hy2-a"}, {Password: "hy2-b"}}}}, //nolint:gosec // fake
			},
			{
				Tag:        "in-awg",
				Transport:  node.AmneziaWG,
				ListenPort: 51820,
				Params: node.TransportParams{AWG: &node.AWGParams{
					PrivateKey: "awg/0",
					Pool4:      pfx("10.66.0.0/16"),
					Pool6:      pfx("fd00:66::/64"),
					Addr4:      addr("10.66.0.1"),
					Addr6:      addr("fd00:66::1"),
					MTU:        1380,
					Obfs:       obfs(),
				}},
				Users: []node.User{
					{Key: slot(1, 0), Creds: []node.Credential{{
						AWGPublicKey: wgKey(1),
						AllowedAddrs: []netip.Prefix{pfx("10.66.0.2/32"), pfx("fd00:66::2/128")},
					}}},
					{Key: slot(2, 0), Creds: []node.Credential{{
						AWGPublicKey:    wgKey(2),
						AWGPresharedKey: wgKey(9),
						AllowedAddrs:    []netip.Prefix{pfx("10.66.0.3/32")},
					}}},
				},
			},
		},
		Overlay: &node.Overlay{
			Interface:  "mesh0",
			ListenPort: 51821,
			PrivateKey: "overlay/0",
			Addr4:      pfx("10.250.0.1/24"),
			Addr6:      pfx("fd00:250::1/64"),
			MTU:        1420,
			Obfs:       obfs(),
			Peers: []node.OverlayPeer{{
				NodeID:       nodeID(2),
				PublicKey:    wgKey(3),
				Endpoint:     netip.MustParseAddrPort("198.51.100.7:51821"),
				AllowedAddrs: []netip.Prefix{pfx("10.250.0.2/32"), pfx("fd00:250::2/128")},
				KeepaliveSec: 25,
			}},
			Routes: []node.OverlayRoute{{Dst: pfx("10.251.0.0/24"), Via: nodeID(2)}},
		},
		Outbounds: []node.Outbound{
			{Tag: "direct", Kind: node.OutboundDirect},
			{Tag: "via-exit", Kind: node.OutboundOverlay, Peer: nodeID(2)},
		},
		ProbeSink: node.ProbeSink{
			Enabled: true,
			Port:    18480,
			Addrs:   []netip.Addr{addr("10.250.0.1"), addr("127.0.0.1")},
		},
	}
}

func TestDesiredNodeValidateOK(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*node.DesiredNode){
		"entry layout, tcp+udp 443, grace": func(*node.DesiredNode) {},
		"disabled probe sink":              func(d *node.DesiredNode) { d.ProbeSink = node.ProbeSink{} },
		"no overlay": func(d *node.DesiredNode) {
			d.Overlay, d.Outbounds = nil, nil
			d.Inbounds[0].Outbound = ""
			d.ProbeSink.Addrs = d.ProbeSink.Addrs[1:]
		},
		"explicit probe paths": func(d *node.DesiredNode) {
			d.ProbeSink.Paths = []string{node.ProbePathGenerate204, node.ProbePathPing}
		},
		"same port on different addrs": func(d *node.DesiredNode) {
			d.Inbounds[1].ListenPort = 443
			d.Inbounds[0].ListenAddr = addr("192.0.2.1")
			d.Inbounds[1].ListenAddr = addr("192.0.2.2")
		},
		"exit inbound on own overlay addr": func(d *node.DesiredNode) {
			d.Inbounds[1].ListenAddr = addr("10.250.0.1")
		},
		"plain wireguard obfs, ipv6-only pool": func(d *node.DesiredNode) {
			a := d.Inbounds[3].Params.AWG
			a.Obfs = node.AWGObfs{}
			a.Pool4, a.Addr4 = netip.Prefix{}, netip.Addr{}
			d.Inbounds[3].Users[0].Creds[0].AllowedAddrs = []netip.Prefix{pfx("fd00:66::2/128")}
			d.Inbounds[3].Users[1].Creds[0].AllowedAddrs = []netip.Prefix{pfx("fd00:66::3/128")}
		},
		"no hysteria2 obfs": func(d *node.DesiredNode) {
			d.Inbounds[2].Params.Hysteria2.Obfs = node.Hysteria2ObfsNone
			d.Inbounds[2].Params.Hysteria2.ObfsPassword = ""
		},
		"max slot": func(d *node.DesiredNode) {
			d.Inbounds[0].Users[1].Key = slot(1, node.MaxSlot)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := validDesiredNode()
			mutate(&d)
			if err := d.Validate(); err != nil {
				t.Fatalf("Validate() unexpected error: %v", err)
			}
		})
	}
}

func TestDesiredNodeValidateErrors(t *testing.T) {
	t.Parallel()

	awg := func(d *node.DesiredNode) *node.AWGParams { return d.Inbounds[3].Params.AWG }
	awgCred := func(d *node.DesiredNode, u int) *node.Credential { return &d.Inbounds[3].Users[u].Creds[0] }

	cases := []struct {
		name   string
		mutate func(*node.DesiredNode)
	}{
		// node, tags, listeners
		{"empty node id", func(d *node.DesiredNode) { d.NodeID = "" }},
		{"uppercase node id", func(d *node.DesiredNode) { d.NodeID = strings.ToUpper(nodeID(10)) }},
		{"empty inbound tag", func(d *node.DesiredNode) { d.Inbounds[0].Tag = "" }},
		{"tag with space", func(d *node.DesiredNode) { d.Inbounds[0].Tag = "in reality" }},
		{"duplicate inbound tag", func(d *node.DesiredNode) { d.Inbounds[1].Tag = d.Inbounds[0].Tag }},
		{"inbound tag equals outbound tag", func(d *node.DesiredNode) { d.Inbounds[1].Tag = "direct" }},
		{"unknown transport", func(d *node.DesiredNode) { d.Inbounds[0].Transport = "vmess" }},
		{"zero listen port", func(d *node.DesiredNode) { d.Inbounds[0].ListenPort = 0 }},
		{"tcp 443 twice", func(d *node.DesiredNode) { d.Inbounds[1].ListenPort = 443 }},
		{"udp port shared with overlay", func(d *node.DesiredNode) { d.Inbounds[3].ListenPort = 51821 }},
		{"wildcard conflicts with specific addr", func(d *node.DesiredNode) {
			d.Inbounds[1].ListenPort = 443
			d.Inbounds[1].ListenAddr = addr("192.0.2.2")
		}},
		{"ipv4-mapped listen addr", func(d *node.DesiredNode) { d.Inbounds[0].ListenAddr = addr("::ffff:192.0.2.1") }},
		{"listen on foreign overlay addr", func(d *node.DesiredNode) { d.Inbounds[1].ListenAddr = addr("10.250.0.2") }},
		{"unknown inbound outbound", func(d *node.DesiredNode) { d.Inbounds[0].Outbound = "nope" }},

		// params presence
		{"reality without params", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality = nil }},
		{"xhttp without xhttp params", func(d *node.DesiredNode) { d.Inbounds[1].Params.XHTTP = nil }},
		{"xhttp without reality params", func(d *node.DesiredNode) { d.Inbounds[1].Params.Reality = nil }},
		{"reality with extra awg params", func(d *node.DesiredNode) { d.Inbounds[0].Params.AWG = awg(d) }},
		{"hysteria2 without params", func(d *node.DesiredNode) { d.Inbounds[2].Params.Hysteria2 = nil }},

		// reality
		{"reality dest without port", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality.Dest = "www.example.com" }},
		{"reality dest port zero", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality.Dest = "www.example.com:0" }},
		{"reality no server names", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality.ServerNames = nil }},
		{"reality unsorted server names", func(d *node.DesiredNode) {
			d.Inbounds[0].Params.Reality.ServerNames = []string{"www.example.com", "cdn.example.com"}
		}},
		{"reality uppercase server name", func(d *node.DesiredNode) {
			d.Inbounds[0].Params.Reality.ServerNames = []string{"WWW.example.com"}
		}},
		{"reality empty key ref", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality.PrivateKey = "" }},
		{"reality bad key ref", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality.PrivateKey = "a b" }},
		{"reality no short ids", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality.ShortIDs = nil }},
		{"reality odd short id", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality.ShortIDs = []string{"abc"} }},
		{"reality long short id", func(d *node.DesiredNode) {
			d.Inbounds[0].Params.Reality.ShortIDs = []string{"00112233445566778899"}
		}},
		{"reality uppercase short id", func(d *node.DesiredNode) { d.Inbounds[0].Params.Reality.ShortIDs = []string{"AB"} }},

		// xhttp, hysteria2
		{"xhttp relative path", func(d *node.DesiredNode) { d.Inbounds[1].Params.XHTTP.Path = "x" }},
		{"xhttp path with query", func(d *node.DesiredNode) { d.Inbounds[1].Params.XHTTP.Path = "/x?a=1" }},
		{"xhttp unknown mode", func(d *node.DesiredNode) { d.Inbounds[1].Params.XHTTP.Mode = "stream-one" }},
		{"hysteria2 no cert", func(d *node.DesiredNode) { d.Inbounds[2].Params.Hysteria2.Cert = "" }},
		{"hysteria2 obfs without password", func(d *node.DesiredNode) { d.Inbounds[2].Params.Hysteria2.ObfsPassword = "" }},
		{"hysteria2 password without obfs", func(d *node.DesiredNode) {
			d.Inbounds[2].Params.Hysteria2.Obfs = node.Hysteria2ObfsNone
		}},
		{"hysteria2 unknown obfs", func(d *node.DesiredNode) { d.Inbounds[2].Params.Hysteria2.Obfs = "xor" }},

		// awg params
		{"awg no key ref", func(d *node.DesiredNode) { awg(d).PrivateKey = "" }},
		{"awg no pools", func(d *node.DesiredNode) {
			a := awg(d)
			a.Pool4, a.Pool6, a.Addr4, a.Addr6 = netip.Prefix{}, netip.Prefix{}, netip.Addr{}, netip.Addr{}
		}},
		{"awg unmasked pool", func(d *node.DesiredNode) { awg(d).Pool4 = pfx("10.66.0.1/16") }},
		{"awg v6 pool in pool4", func(d *node.DesiredNode) { awg(d).Pool4 = pfx("fd00:66::/64") }},
		{"awg server addr outside pool", func(d *node.DesiredNode) { awg(d).Addr4 = addr("10.67.0.1") }},
		{"awg server addr is network addr", func(d *node.DesiredNode) { awg(d).Addr6 = addr("fd00:66::") }},
		{"awg server addr without pool", func(d *node.DesiredNode) {
			awg(d).Pool4 = netip.Prefix{}
			for u := range d.Inbounds[3].Users {
				awgCred(d, u).AllowedAddrs = awgCred(d, u).AllowedAddrs[1:]
			}
			awgCred(d, 1).AllowedAddrs = []netip.Prefix{pfx("fd00:66::3/128")}
		}},
		{"awg mtu too small", func(d *node.DesiredNode) { awg(d).MTU = 1200 }},
		{"awg mtu zero", func(d *node.DesiredNode) { awg(d).MTU = 0 }},
		{"awg jc too big", func(d *node.DesiredNode) { awg(d).Obfs.Jc = 129 }},
		{"awg jmin above jmax", func(d *node.DesiredNode) { awg(d).Obfs.Jmin = 80 }},
		{"awg jmax too big", func(d *node.DesiredNode) { awg(d).Obfs.Jmax = 1281 }},
		{"awg s1 too big", func(d *node.DesiredNode) { awg(d).Obfs.S1 = 1133 }},
		{"awg s1+56 equals s2", func(d *node.DesiredNode) { awg(d).Obfs.S1, awg(d).Obfs.S2 = 10, 66 }},
		{"awg duplicate h", func(d *node.DesiredNode) { awg(d).Obfs.H2 = awg(d).Obfs.H1 }},
		{"awg h below 5", func(d *node.DesiredNode) { awg(d).Obfs.H1 = 4 }},
		{"awg pools of two inbounds overlap", func(d *node.DesiredNode) {
			in := d.Inbounds[3]
			in.Tag, in.ListenPort = "in-awg2", 51822
			in.Params = node.TransportParams{AWG: &node.AWGParams{
				PrivateKey: "awg/1", Pool4: pfx("10.66.128.0/17"), Addr4: addr("10.66.128.1"), MTU: 1380,
			}}
			in.Users = []node.User{{Key: slot(3, 0), Creds: []node.Credential{{
				AWGPublicKey: wgKey(4), AllowedAddrs: []netip.Prefix{pfx("10.66.128.2/32")},
			}}}}
			d.Inbounds = append(d.Inbounds, in)
		}},
		{"awg pool overlaps overlay network", func(d *node.DesiredNode) { d.Overlay.Addr4 = pfx("10.66.200.1/24") }},

		// users and credentials
		{"empty user key", func(d *node.DesiredNode) { d.Inbounds[0].Users[0].Key = "" }},
		{"user key short uid", func(d *node.DesiredNode) { d.Inbounds[0].Users[0].Key = "abc:0" }},
		{"user key uppercase", func(d *node.DesiredNode) { d.Inbounds[0].Users[0].Key = strings.ToUpper(slot(0xab, 0)) }},
		{"user key leading zero", func(d *node.DesiredNode) { d.Inbounds[0].Users[0].Key = slot(1, 0) + "0" }},
		{"user key signed slot", func(d *node.DesiredNode) {
			d.Inbounds[0].Users[0].Key = strings.Replace(slot(1, 0), ":0", ":+0", 1)
		}},
		{"user key slot overflow", func(d *node.DesiredNode) {
			d.Inbounds[0].Users[1].Key = strings.Replace(slot(1, 1), ":1", ":9223372036854775808", 1)
		}},
		{"duplicate user key", func(d *node.DesiredNode) { d.Inbounds[0].Users[1].Key = d.Inbounds[0].Users[0].Key }},
		{"users unsorted", func(d *node.DesiredNode) {
			u := d.Inbounds[0].Users
			u[0], u[1] = u[1], u[0]
		}},
		{"user without creds", func(d *node.DesiredNode) { d.Inbounds[0].Users[1].Creds = nil }},
		{"grace creds unsorted", func(d *node.DesiredNode) {
			c := d.Inbounds[0].Users[0].Creds
			c[0], c[1] = c[1], c[0]
		}},
		{"duplicate cred in slot", func(d *node.DesiredNode) {
			d.Inbounds[0].Users[0].Creds[1] = d.Inbounds[0].Users[0].Creds[0]
		}},
		{"uuid reused across slots", func(d *node.DesiredNode) { d.Inbounds[0].Users[1].Creds[0].UUID = uuid(2) }},
		{"password reused across slots", func(d *node.DesiredNode) {
			d.Inbounds[2].Users = append(d.Inbounds[2].Users, node.User{
				Key: slot(2, 0), Creds: []node.Credential{{Password: "hy2-b"}},
			})
		}},
		{"awg key reused across slots", func(d *node.DesiredNode) { awgCred(d, 1).AWGPublicKey = wgKey(1) }},
		{"missing uuid", func(d *node.DesiredNode) { d.Inbounds[0].Users[1].Creds[0].UUID = "" }},
		{"uppercase uuid", func(d *node.DesiredNode) {
			d.Inbounds[1].Users[0].Creds[0].UUID = "00000000-0000-4000-8000-0000000000AB"
		}},
		{"uuid without dashes", func(d *node.DesiredNode) {
			d.Inbounds[1].Users[0].Creds[0].UUID = "000000000000400080000000000000010000"
		}},
		{"vless cred with password", func(d *node.DesiredNode) { d.Inbounds[1].Users[0].Creds[0].Password = "x" }},
		{"missing password", func(d *node.DesiredNode) { d.Inbounds[2].Users[0].Creds[0].Password = "" }},
		{"password with newline", func(d *node.DesiredNode) { d.Inbounds[2].Users[0].Creds[0].Password = "a\nb" }},
		{"password too long", func(d *node.DesiredNode) {
			d.Inbounds[2].Users[0].Creds[1].Password = strings.Repeat("z", 256)
		}},
		{"hysteria2 cred with uuid", func(d *node.DesiredNode) { d.Inbounds[2].Users[0].Creds[0].UUID = uuid(1) }},
		{"missing awg public key", func(d *node.DesiredNode) { awgCred(d, 0).AWGPublicKey = "" }},
		{"awg public key 31 bytes", func(d *node.DesiredNode) {
			awgCred(d, 0).AWGPublicKey = base64.StdEncoding.EncodeToString(make([]byte, 31))
		}},
		{"awg public key not base64", func(d *node.DesiredNode) { awgCred(d, 0).AWGPublicKey = "pk-0" }},
		{"awg psk 16 bytes", func(d *node.DesiredNode) {
			awgCred(d, 1).AWGPresharedKey = base64.StdEncoding.EncodeToString(make([]byte, 16))
		}},
		{"awg cred with uuid", func(d *node.DesiredNode) { awgCred(d, 0).UUID = uuid(5) }},
		{"missing awg allowed addrs", func(d *node.DesiredNode) { awgCred(d, 0).AllowedAddrs = nil }},
		{"invalid awg prefix", func(d *node.DesiredNode) { awgCred(d, 0).AllowedAddrs = []netip.Prefix{{}} }},
		{"awg /24 prefix", func(d *node.DesiredNode) { awgCred(d, 0).AllowedAddrs = []netip.Prefix{pfx("10.66.0.0/24")} }},
		{"awg /64 prefix", func(d *node.DesiredNode) { awgCred(d, 0).AllowedAddrs = []netip.Prefix{pfx("fd00:66::/64")} }},
		{"awg two ipv4 addrs", func(d *node.DesiredNode) {
			awgCred(d, 0).AllowedAddrs = []netip.Prefix{pfx("10.66.0.2/32"), pfx("10.66.0.4/32")}
		}},
		{"ipv4-mapped awg prefix", func(d *node.DesiredNode) {
			awgCred(d, 0).AllowedAddrs = []netip.Prefix{pfx("::ffff:10.66.0.2/128")}
		}},
		{"awg addr outside pool", func(d *node.DesiredNode) { awgCred(d, 1).AllowedAddrs[0] = pfx("10.67.0.3/32") }},
		{"awg addr is server addr", func(d *node.DesiredNode) { awgCred(d, 1).AllowedAddrs[0] = pfx("10.66.0.1/32") }},
		{"awg addr is pool network addr", func(d *node.DesiredNode) { awgCred(d, 1).AllowedAddrs[0] = pfx("10.66.0.0/32") }},
		{"awg ipv6 addr without pool6", func(d *node.DesiredNode) { awg(d).Pool6, awg(d).Addr6 = netip.Prefix{}, netip.Addr{} }},
		{"duplicate awg ipv4 address across users", func(d *node.DesiredNode) {
			awgCred(d, 1).AllowedAddrs[0] = pfx("10.66.0.2/32")
		}},
		{"duplicate awg ipv6 address across users", func(d *node.DesiredNode) {
			awgCred(d, 1).AllowedAddrs = append(awgCred(d, 1).AllowedAddrs, pfx("fd00:66::2/128"))
		}},
		{"duplicate awg address in grace creds", func(d *node.DesiredNode) {
			u := &d.Inbounds[3].Users[0]
			u.Creds = append(u.Creds, node.Credential{AWGPublicKey: wgKey(8), AllowedAddrs: []netip.Prefix{pfx("10.66.0.2/32")}})
		}},

		// overlay
		{"overlay bad interface", func(d *node.DesiredNode) { d.Overlay.Interface = "mesh/0" }},
		{"overlay long interface", func(d *node.DesiredNode) { d.Overlay.Interface = "mesh0123456789ab" }},
		{"overlay zero port", func(d *node.DesiredNode) { d.Overlay.ListenPort = 0 }},
		{"overlay no key ref", func(d *node.DesiredNode) { d.Overlay.PrivateKey = "" }},
		{"overlay no addrs", func(d *node.DesiredNode) { d.Overlay.Addr4, d.Overlay.Addr6 = netip.Prefix{}, netip.Prefix{} }},
		{"overlay addr is network addr", func(d *node.DesiredNode) { d.Overlay.Addr4 = pfx("10.250.0.0/24") }},
		{"overlay v6 in addr4", func(d *node.DesiredNode) { d.Overlay.Addr4 = pfx("fd00:251::1/64") }},
		{"overlay host prefix", func(d *node.DesiredNode) { d.Overlay.Addr4 = pfx("10.250.0.1/32") }},
		{"overlay bad mtu", func(d *node.DesiredNode) { d.Overlay.MTU = 9000 }},
		{"overlay bad obfs", func(d *node.DesiredNode) { d.Overlay.Obfs.Jc = 200 }},
		{"overlay peer is self", func(d *node.DesiredNode) { d.Overlay.Peers[0].NodeID = d.NodeID }},
		{"overlay peer bad node id", func(d *node.DesiredNode) { d.Overlay.Peers[0].NodeID = "exit" }},
		{"overlay peers unsorted", func(d *node.DesiredNode) {
			p := d.Overlay.Peers[0]
			p.NodeID, p.PublicKey = nodeID(0), wgKey(5)
			p.AllowedAddrs = []netip.Prefix{pfx("10.250.0.3/32")}
			d.Overlay.Peers = append(d.Overlay.Peers, p)
		}},
		{"overlay duplicate peer key", func(d *node.DesiredNode) {
			p := d.Overlay.Peers[0]
			p.NodeID = nodeID(3)
			p.AllowedAddrs = []netip.Prefix{pfx("10.250.0.3/32")}
			d.Overlay.Peers = append(d.Overlay.Peers, p)
		}},
		{"overlay duplicate peer addr", func(d *node.DesiredNode) {
			p := d.Overlay.Peers[0]
			p.NodeID, p.PublicKey = nodeID(3), wgKey(5)
			p.AllowedAddrs = []netip.Prefix{pfx("10.250.0.2/32")}
			d.Overlay.Peers = append(d.Overlay.Peers, p)
		}},
		{"overlay peer bad key", func(d *node.DesiredNode) { d.Overlay.Peers[0].PublicKey = "x" }},
		{"overlay peer unspecified endpoint", func(d *node.DesiredNode) {
			d.Overlay.Peers[0].Endpoint = netip.MustParseAddrPort("0.0.0.0:51821")
		}},
		{"overlay peer addr outside network", func(d *node.DesiredNode) {
			d.Overlay.Peers[0].AllowedAddrs[0] = pfx("10.250.1.2/32")
		}},
		{"overlay peer addr is own addr", func(d *node.DesiredNode) {
			d.Overlay.Peers[0].AllowedAddrs[0] = pfx("10.250.0.1/32")
		}},
		{"overlay route default", func(d *node.DesiredNode) { d.Overlay.Routes[0].Dst = pfx("0.0.0.0/0") }},
		{"overlay route unmasked", func(d *node.DesiredNode) { d.Overlay.Routes[0].Dst = pfx("10.251.0.1/24") }},
		{"overlay route unknown via", func(d *node.DesiredNode) { d.Overlay.Routes[0].Via = nodeID(9) }},
		{"overlay route overlaps awg pool", func(d *node.DesiredNode) { d.Overlay.Routes[0].Dst = pfx("10.66.5.0/24") }},
		{"overlay routes overlap", func(d *node.DesiredNode) {
			d.Overlay.Routes = append(d.Overlay.Routes, node.OverlayRoute{Dst: pfx("10.251.0.128/25"), Via: nodeID(2)})
		}},
		{"overlay routes unsorted", func(d *node.DesiredNode) {
			d.Overlay.Routes = append([]node.OverlayRoute{{Dst: pfx("10.252.0.0/24"), Via: nodeID(2)}}, d.Overlay.Routes...)
		}},

		// outbounds
		{"outbound duplicate tag", func(d *node.DesiredNode) { d.Outbounds[1].Tag = "direct" }},
		{"outbound unknown kind", func(d *node.DesiredNode) { d.Outbounds[0].Kind = "socks" }},
		{"direct outbound with peer", func(d *node.DesiredNode) { d.Outbounds[0].Peer = nodeID(2) }},
		{"overlay outbound unknown peer", func(d *node.DesiredNode) { d.Outbounds[1].Peer = nodeID(9) }},
		{"overlay outbound without overlay", func(d *node.DesiredNode) {
			d.Overlay = nil
			d.ProbeSink.Addrs = d.ProbeSink.Addrs[1:]
		}},

		// probe sink
		{"probe sink zero port", func(d *node.DesiredNode) { d.ProbeSink.Port = 0 }},
		{"probe sink no addrs", func(d *node.DesiredNode) { d.ProbeSink.Addrs = nil }},
		{"probe sink public addr", func(d *node.DesiredNode) { d.ProbeSink.Addrs = []netip.Addr{addr("192.0.2.1")} }},
		{"probe sink foreign overlay addr", func(d *node.DesiredNode) { d.ProbeSink.Addrs = []netip.Addr{addr("10.250.0.2")} }},
		{"probe sink addrs unsorted", func(d *node.DesiredNode) {
			d.ProbeSink.Addrs = []netip.Addr{addr("127.0.0.1"), addr("10.250.0.1")}
		}},
		{"probe sink unknown path", func(d *node.DesiredNode) { d.ProbeSink.Paths = []string{"/admin"} }},
		{"probe sink paths unsorted", func(d *node.DesiredNode) {
			d.ProbeSink.Paths = []string{node.ProbePathPing, node.ProbePathHold}
		}},
		{"disabled probe sink with settings", func(d *node.DesiredNode) { d.ProbeSink.Enabled = false }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := validDesiredNode()
			tc.mutate(&d)
			err := d.Validate()
			if err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			if !errors.Is(err, node.ErrInvalidNode) {
				t.Fatalf("Validate() error = %v, want ErrInvalidNode", err)
			}
			for _, secret := range []string{"hy2-a", "hy2-b", uuid(1), uuid(2), uuid(3), wgKey(9)} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("Validate() error leaks a secret: %v", err)
				}
			}
		})
	}
}

func TestUserKeyRoundTrip(t *testing.T) {
	t.Parallel()
	uid := [16]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	key := node.FormatUserKey(uid, 12)
	if key != "0123456789abcdef0123456789abcdef:12" {
		t.Fatalf("FormatUserKey = %q", key)
	}
	gotUID, gotD, err := node.ParseUserKey(key)
	if err != nil || gotUID != uid || gotD != 12 {
		t.Fatalf("ParseUserKey = (%x, %d, %v)", gotUID, gotD, err)
	}
}

func TestCanonicalizeThenValidate(t *testing.T) {
	t.Parallel()
	d := validDesiredNode()
	u := d.Inbounds[0].Users
	u[0], u[1] = u[1], u[0]
	c := d.Inbounds[0].Users[1].Creds
	c[0], c[1] = c[1], c[0]
	d.ProbeSink.Addrs[0], d.ProbeSink.Addrs[1] = d.ProbeSink.Addrs[1], d.ProbeSink.Addrs[0]
	if err := d.Validate(); err == nil {
		t.Fatal("Validate() of unsorted node = nil, want error")
	}
	d.Canonicalize()
	if err := d.Validate(); err != nil {
		t.Fatalf("Validate() after Canonicalize: %v", err)
	}
}

func TestDesiredNodeCloneIsolatesMutations(t *testing.T) {
	t.Parallel()
	orig := validDesiredNode()
	cp := orig.Clone()
	cp.Inbounds[0].Params.Reality.ServerNames[0] = "mutated.example"
	cp.Inbounds[0].Params.Reality.ShortIDs[0] = "00"
	cp.Inbounds[0].Users[0].Creds[0].UUID = uuid(99)
	cp.Inbounds[1].Params.XHTTP.Path = "/mutated"
	cp.Inbounds[2].Params.Hysteria2.Cert = "mutated"
	cp.Inbounds[3].Params.AWG.MTU = 1300
	cp.Inbounds[3].Users[0].Creds[0].AllowedAddrs[0] = pfx("10.66.0.99/32")
	cp.Overlay.Interface = "mutated"
	cp.Overlay.Peers[0].AllowedAddrs[0] = pfx("10.250.0.99/32")
	cp.Overlay.Routes[0].Via = "x"
	cp.Outbounds[0].Tag = "x"
	cp.ProbeSink.Addrs[0] = addr("127.0.0.2")

	if err := orig.Validate(); err != nil {
		t.Fatalf("Clone shares state with the original: %v", err)
	}
	if orig.Inbounds[0].Params.Reality.ServerNames[0] != "cdn.example.com" || orig.Inbounds[1].Params.XHTTP.Path != "/x7" ||
		orig.Inbounds[0].Users[0].Creds[0].UUID != uuid(1) || orig.Overlay.Interface != "mesh0" {
		t.Fatal("Clone shares state with the original")
	}
}
