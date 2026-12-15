package creds

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"meshvpn.local/spec/vectors"
)

// result holds what the implementation computed for one case, keyed like
// expect. check compares every expect field and fails on fields the test
// did not compute, so a case passes only if it reproduces all of expect.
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
		var want, have any
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &have); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(want, have) {
			t.Errorf("expect.%s:\n got  %s\n want %s", key, b, raw)
		}
	}
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func in[T any](t *testing.T, c vectors.Case, key string) T {
	t.Helper()
	var v T
	c.MustInput(t, key, &v)
	return v
}

func TestVectorsSecrets(t *testing.T) {
	vectors.MustLoad(t, "creds/secrets").Run(t, func(t *testing.T, c vectors.Case) {
		got := result{}
		err := func() error {
			if !c.HasInput("master_secret") {
				_, err := NodeKey(in[vectors.Hex](t, c, "cred_secret"), in[vectors.Hex](t, c, "node_id"))
				return err
			}
			m := in[vectors.Hex](t, c, "master_secret")
			n := in[vectors.Hex](t, c, "network_id")
			g := in[uint64](t, c, "g")
			cs, err := CredSecret(m, n, g)
			if err != nil {
				return err
			}
			got["cred_secret"], got["cred_secret_info"] = hx(cs), hx(infoCredSecret(n, g))
			ps, err := PseudoSecret(m, n)
			if err != nil {
				return err
			}
			got["pseudo_secret"], got["pseudo_secret_info"] = hx(ps), hx(infoPseudoSecret(n))
			ss, err := SubSecret(m, n, g)
			if err != nil {
				return err
			}
			got["sub_secret"], got["sub_secret_info"] = hx(ss), hx(infoSubSecret(n, g))
			if c.HasInput("node_id") {
				node := in[vectors.Hex](t, c, "node_id")
				kn, err := NodeKey(cs, node)
				if err != nil {
					return err
				}
				got["node_key"], got["node_key_info"] = hx(kn), hx(infoNodeKey(node))
			}
			return nil
		}()
		check(t, c, got, err)
	})
}

func TestVectorsUID(t *testing.T) {
	vectors.MustLoad(t, "creds/uid").Run(t, func(t *testing.T, c vectors.Case) {
		node, user := in[vectors.Hex](t, c, "node_id"), in[vectors.Hex](t, c, "user_id")
		u, err := UID(in[vectors.Hex](t, c, "pseudo_secret"), node, user)
		check(t, c, result{"uid": hx(u), "msg": hx(msgUID(node, user))}, err)
	})
}

func TestVectorsCred(t *testing.T) {
	vectors.MustLoad(t, "creds/cred").Run(t, func(t *testing.T, c vectors.Case) {
		u, cc, s := in[vectors.Hex](t, c, "uid"), in[uint64](t, c, "c"), in[uint64](t, c, "s")
		d, cd := in[uint64](t, c, "d"), in[uint64](t, c, "c_d")
		cr, err := Cred(in[vectors.Hex](t, c, "node_key"), u, d, cc, cd, s)
		got := result{"cred": hx(cr), "msg": hx(msgCred(u, d, cc, cd, s))}
		if err == nil {
			email, eerr := EngineUserKey(u, d)
			if eerr != nil {
				t.Fatal(eerr)
			}
			got["email"] = email
		}
		check(t, c, got, err)
	})
}

func credentialResult(cr Credential) result {
	out := result{"proto_key": hx(cr.ProtoKey)}
	for k, v := range map[string]string{
		"uuid": cr.UUID, "password": cr.Password, "psk": cr.PSK,
		"private_key": cr.PrivateKey, "public_key": cr.PublicKey,
	} {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func optString(t *testing.T, c vectors.Case, key string) string {
	if !c.HasInput(key) {
		return ""
	}
	return in[string](t, c, key)
}

func TestVectorsProtocols(t *testing.T) {
	vectors.MustLoad(t, "creds/protocols").Run(t, func(t *testing.T, c vectors.Case) {
		if c.HasInput("raw_private") {
			priv, pub := AWGKeyPair(in[vectors.Hex](t, c, "raw_private"))
			check(t, c, result{"private_key": b64(priv), "public_key": b64(pub)}, nil)
			return
		}
		p, m := Protocol(in[string](t, c, "protocol")), optString(t, c, "method")
		cr, err := Derive(in[vectors.Hex](t, c, "cred"), p, m)
		got := credentialResult(cr)
		if err == nil {
			// Exactly the fields of the protocol's encoding must be set.
			for k := range got {
				if !c.HasExpect(k) {
					t.Errorf("unexpected output %s", k)
				}
			}
			name, lerr := ProtoLabel(p, m)
			if lerr != nil {
				t.Fatal(lerr)
			}
			got["label"] = labelPrefix + name
		}
		check(t, c, got, err)
	})
}

func TestVectorsChain(t *testing.T) {
	vectors.MustLoad(t, "creds/chain").Run(t, func(t *testing.T, c vectors.Case) {
		cs, err := CredSecret(in[vectors.Hex](t, c, "master_secret"), in[vectors.Hex](t, c, "network_id"), in[uint64](t, c, "g"))
		if err != nil {
			t.Fatal(err)
		}
		ps, err := PseudoSecret(in[vectors.Hex](t, c, "master_secret"), in[vectors.Hex](t, c, "network_id"))
		if err != nil {
			t.Fatal(err)
		}
		node := in[vectors.Hex](t, c, "node_id")
		kn, err := NodeKey(cs, node)
		if err != nil {
			t.Fatal(err)
		}
		u, err := UID(ps, node, in[vectors.Hex](t, c, "user_id"))
		if err != nil {
			t.Fatal(err)
		}
		d := in[uint64](t, c, "d")
		cr, err := Cred(kn, u, d, in[uint64](t, c, "c"), in[uint64](t, c, "c_d"), in[uint64](t, c, "s"))
		if err != nil {
			t.Fatal(err)
		}
		email, err := EngineUserKey(u, d)
		if err != nil {
			t.Fatal(err)
		}
		protos := result{}
		for _, spec := range in[[]string](t, c, "protocols") {
			p, m, _ := strings.Cut(spec, "/")
			d, err := Derive(cr, Protocol(p), m)
			if err != nil {
				t.Fatal(err)
			}
			r := credentialResult(d)
			delete(r, "proto_key")
			protos[spec] = r
		}
		check(t, c, result{"node_key": hx(kn), "uid": hx(u), "email": email, "cred": hx(cr), "protocols": protos}, nil)
	})
}

func TestVectorsNode(t *testing.T) {
	vectors.MustLoad(t, "creds/node").Run(t, func(t *testing.T, c vectors.Case) {
		got := result{}
		err := func() error {
			switch {
			case c.HasInput("master_secret"):
				nid, err := NodeID(in[vectors.Hex](t, c, "ed25519_public_key"))
				if err != nil {
					return err
				}
				m, n := in[vectors.Hex](t, c, "master_secret"), in[vectors.Hex](t, c, "network_id")
				cs, err := CredSecret(m, n, in[uint64](t, c, "g"))
				if err != nil {
					return err
				}
				kn, err := NodeKey(cs, nid)
				if err != nil {
					return err
				}
				ps, err := PseudoSecret(m, n)
				if err != nil {
					return err
				}
				u, err := UID(ps, nid, in[vectors.Hex](t, c, "user_id"))
				if err != nil {
					return err
				}
				psk, err := SS2022ServerPSK(kn, in[string](t, c, "method"), in[string](t, c, "inbound_tag"))
				if err != nil {
					return err
				}
				got["node_id"], got["node_key"], got["uid"], got["server_psk"] = hx(nid), hx(kn), hx(u), psk
			case c.HasInput("ed25519_public_key"):
				pub := in[vectors.Hex](t, c, "ed25519_public_key")
				nid, err := NodeID(pub)
				if err != nil {
					return err
				}
				got["node_id"], got["msg"] = hx(nid), hx(lp(label(nil, "node-id"), pub))
			case c.HasInput("node_key"):
				method, tag := in[string](t, c, "method"), in[string](t, c, "inbound_tag")
				psk, err := SS2022ServerPSK(in[vectors.Hex](t, c, "node_key"), method, tag)
				if err != nil {
					return err
				}
				msg, err := msgSS2022Server(method, tag)
				if err != nil {
					return err
				}
				got["server_psk"], got["msg"] = psk, hx(msg)
			default:
				cr := in[vectors.Hex](t, c, "cred")
				k, err := ProtoKey(cr, AWG, "")
				if err != nil {
					return err
				}
				psk, err := AWGPresharedKey(cr)
				if err != nil {
					return err
				}
				got["awg_proto_key"], got["preshared_key"], got["msg"] = hx(k), psk, hx(label(nil, "awg-psk"))
			}
			return nil
		}()
		check(t, c, got, err)
	})
}

type peerJSON struct {
	UID vectors.Hex `json:"uid"`
	D   uint64      `json:"d"`
	CD  uint64      `json:"c_d"`
}

func parsePool(t *testing.T, c vectors.Case) (Pool, error) {
	return ParsePool(in[string](t, c, "ipv4_prefix"), in[string](t, c, "ipv6_prefix"))
}

func parseAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestVectorsAWGAddress(t *testing.T) {
	vectors.MustLoad(t, "creds/awg_address").Run(t, func(t *testing.T, c vectors.Case) {
		var taken []netip.Addr
		for _, s := range in[[]string](t, c, "taken_ipv4") {
			taken = append(taken, parseAddr(t, s))
		}
		peer := in[peerJSON](t, c, "peer")
		var a Address
		pool, err := parsePool(t, c)
		if err == nil {
			a, err = pool.Allocate(taken, peer.UID, peer.D, peer.CD)
		}
		check(t, c, result{
			"ipv4": a.IPv4.String(), "ipv4_counter": a.IPv4Counter,
			"ipv6": a.IPv6.String(), "ipv6_counter": a.IPv6Counter,
		}, err)
	})
}

type leaseJSON struct {
	OpHash    vectors.Hex `json:"op_hash"`
	HLC       uint64      `json:"hlc"`
	Author    vectors.Hex `json:"author"`
	UID       vectors.Hex `json:"uid"`
	D         uint64      `json:"d"`
	CD        uint64      `json:"c_d"`
	IPv4      string      `json:"ipv4"`
	Tombstone bool        `json:"tombstone"`
	Anchored  bool        `json:"anchored"`
}

func TestVectorsAWGPinned(t *testing.T) {
	vectors.MustLoad(t, "creds/awg_pinned").Run(t, func(t *testing.T, c vectors.Case) {
		var leases []Lease
		for _, o := range in[[]leaseJSON](t, c, "ops") {
			l := Lease{OpHash: o.OpHash, HLC: o.HLC, Author: o.Author, UID: o.UID, D: o.D, CD: o.CD, Tombstone: o.Tombstone, Anchored: o.Anchored}
			if !o.Tombstone {
				l.IPv4 = parseAddr(t, o.IPv4)
			}
			leases = append(leases, l)
		}
		pool, err := parsePool(t, c)
		if err != nil {
			t.Fatal(err)
		}
		inst, conf, err := pool.Resolve(leases)
		gi := []any{}
		for _, e := range inst {
			gi = append(gi, map[string]any{"uid": hx(e.Peer.UID[:]), "d": e.Peer.D, "c_d": e.Peer.CD,
				"ipv4": e.IPv4.String(), "ipv6": e.IPv6.String()})
		}
		gc := []any{}
		for _, e := range conf {
			gc = append(gc, map[string]any{"uid": hx(e.Peer.UID[:]), "d": e.Peer.D, "c_d": e.Peer.CD,
				"ipv4":    e.IPv4.String(),
				"lost_to": map[string]any{"uid": hx(e.LostTo.UID[:]), "d": e.LostTo.D, "c_d": e.LostTo.CD}})
		}
		check(t, c, result{"installed": gi, "conflicts": gc}, err)
	})
}

type stateJSON struct {
	Now        int64  `json:"now"`
	Interval   int64  `json:"interval"`
	SoftExpiry int64  `json:"soft_expiry"`
	G          uint64 `json:"g"`
	GRotatedAt int64  `json:"g_rotated_at"`
	GGrace     int64  `json:"g_grace"`
	C          uint64 `json:"c"`
	CChangedAt int64  `json:"c_changed_at"`
	CGrace     int64  `json:"c_grace"`

	CD          uint64 `json:"c_d"`
	CDChangedAt int64  `json:"c_d_changed_at"`
	CDGrace     int64  `json:"c_d_grace"`
}

func (s stateJSON) state() WindowState { return WindowState(s) }

func TestVectorsWindow(t *testing.T) {
	vectors.MustLoad(t, "creds/window").Run(t, func(t *testing.T, c vectors.Case) {
		var tu struct {
			G  uint64 `json:"g"`
			C  uint64 `json:"c"`
			CD uint64 `json:"c_d"`
			S  uint64 `json:"s"`
		}
		c.MustInput(t, "tuple", &tu)
		r, err := Accept(in[stateJSON](t, c, "state").state(), Tuple(tu))
		check(t, c, result{"accept": r == ReasonOK, "reason": string(r)}, err)
	})
}

func TestVectorsWindowSet(t *testing.T) {
	vectors.MustLoad(t, "creds/window_set").Run(t, func(t *testing.T, c vectors.Case) {
		ws, err := InstalledSet(in[stateJSON](t, c, "state").state(), Protocol(in[string](t, c, "protocol")))
		tuples := [][]uint64{}
		for _, tu := range ws.Tuples {
			tuples = append(tuples, []uint64{tu.G, tu.C, tu.CD, tu.S})
		}
		var next any
		if ws.HasNext {
			next = ws.NextChangeAt
		}
		check(t, c, result{"tuples": tuples, "count": len(ws.Tuples), "next_change_at": next}, err)
	})
}
