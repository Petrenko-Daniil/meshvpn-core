package creds

import (
	"bytes"
	"encoding/base64"
	"testing"

	"meshvpn.local/spec/vectors"
)

// FuzzParsePool checks ParsePool, NewPool and Allocate for panics and
// determinism on arbitrary prefix strings.
func FuzzParsePool(f *testing.F) {
	for _, c := range vectors.MustLoad(f, "creds/awg_address").Cases {
		var v4, v6 string
		c.MustInput(f, "ipv4_prefix", &v4)
		c.MustInput(f, "ipv6_prefix", &v6)
		f.Add(v4, v6, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, uint64(0), uint64(0))
	}
	f.Add("10.77.0.0/16", "fd6d:6573:6876::/64", make([]byte, UIDSize), uint64(0), uint64(0))
	f.Add("10.77.0.1/16", "fd6d:6573:6876::/64", make([]byte, UIDSize), uint64(0), uint64(0))
	f.Add("::ffff:10.77.0.0/112", "::ffff:0:0/96", make([]byte, UIDSize), uint64(0), uint64(0))

	f.Fuzz(func(t *testing.T, v4, v6 string, uid []byte, d, cd uint64) {
		p1, err1 := ParsePool(v4, v6)
		p2, err2 := ParsePool(v4, v6)
		if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
			t.Fatalf("non-deterministic ParsePool: %v vs %v", err1, err2)
		}
		if err1 != nil {
			if Code(err1) == "" {
				t.Fatalf("ParsePool error without code: %v", err1)
			}
			return
		}
		a1, errA := p1.Allocate(nil, uid, d, cd)
		a2, errB := p2.Allocate(nil, uid, d, cd)
		if (errA == nil) != (errB == nil) || Code(errA) != Code(errB) {
			t.Fatalf("non-deterministic Allocate: %v vs %v", errA, errB)
		}
		if errA != nil {
			if Code(errA) == "" {
				t.Fatalf("Allocate error without code: %v", errA)
			}
			return
		}
		if a1 != a2 {
			t.Fatalf("non-deterministic Address: %+v vs %+v", a1, a2)
		}
		if err := p1.checkV4(a1.IPv4); err != nil {
			t.Fatalf("Allocate returned unusable IPv4 %v: %v", a1.IPv4, err)
		}
		if v6, k := p1.IPv6(uid, d, cd); v6 != a1.IPv6 || k != a1.IPv6Counter {
			t.Fatalf("IPv6 mismatch: (%v,%d) vs (%v,%d)", v6, k, a1.IPv6, a1.IPv6Counter)
		}
	})
}

// FuzzDerive checks protocol, node and secret derivation functions for panics,
// determinism, coded errors and output format invariants on arbitrary inputs.
func FuzzDerive(f *testing.F) {
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "vless", "", "inbound-1")
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "vmess", "", "inbound_2")
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "trojan", "", "a")
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "hysteria2", "", "b")
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "naive", "", "c")
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "ss2022", "2022-blake3-aes-128-gcm", "ss-1")
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "ss2022", "2022-blake3-aes-256-gcm", "ss-2")
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "ss2022", "2022-blake3-chacha20-poly1305", "ss-3")
	f.Add(bytes.Repeat([]byte{0x42}, CredSize), "awg", "", "awg-0")
	f.Add([]byte("short"), "awg", "", "bad tag!")

	f.Fuzz(func(t *testing.T, cred []byte, proto, method, tag string) {
		p := Protocol(proto)
		c1, err1 := Derive(cred, p, method)
		c2, err2 := Derive(cred, p, method)
		if (err1 == nil) != (err2 == nil) || Code(err1) != Code(err2) {
			t.Fatalf("non-deterministic Derive: %v vs %v", err1, err2)
		}
		if err1 == nil {
			if !bytes.Equal(c1.ProtoKey, c2.ProtoKey) || c1.UUID != c2.UUID || c1.Password != c2.Password ||
				c1.PSK != c2.PSK || c1.PrivateKey != c2.PrivateKey || c1.PublicKey != c2.PublicKey {
				t.Fatal("non-deterministic Derive output")
			}
			if p == AWG {
				priv, err := base64.StdEncoding.DecodeString(c1.PrivateKey)
				if err != nil || len(priv) != 32 || priv[0]&7 != 0 || priv[31]&192 != 64 {
					t.Fatalf("invalid clamped AWG private key: len=%d err=%v", len(priv), err)
				}
			}
		} else if Code(err1) == "" {
			t.Fatalf("Derive error without code: %v", err1)
		}

		if psk1, e1 := SS2022ServerPSK(cred, method, tag); e1 == nil {
			psk2, e2 := SS2022ServerPSK(cred, method, tag)
			if e2 != nil || psk1 != psk2 {
				t.Fatalf("non-deterministic SS2022ServerPSK: %q vs %q (%v)", psk1, psk2, e2)
			}
			n, _ := SS2022KeySize(method)
			raw, err := base64.StdEncoding.DecodeString(psk1)
			if err != nil || len(raw) != n {
				t.Fatalf("bad SS2022ServerPSK length: got %d, want %d (%v)", len(raw), n, err)
			}
		} else if Code(e1) == "" {
			t.Fatalf("SS2022ServerPSK error without code: %v", e1)
		}

		if nid, e1 := NodeID(cred); e1 == nil {
			nid2, e2 := NodeID(cred)
			if e2 != nil || !bytes.Equal(nid, nid2) || len(nid) != NodeIDSize {
				t.Fatalf("bad NodeID: len=%d err=%v", len(nid), e2)
			}
		} else if Code(e1) == "" {
			t.Fatalf("NodeID error without code: %v", e1)
		}

		if apsk, e1 := AWGPresharedKey(cred); e1 == nil {
			raw, err := base64.StdEncoding.DecodeString(apsk)
			if err != nil || len(raw) != 32 {
				t.Fatalf("bad AWGPresharedKey: len=%d err=%v", len(raw), err)
			}
		} else if Code(e1) == "" {
			t.Fatalf("AWGPresharedKey error without code: %v", e1)
		}
	})
}
