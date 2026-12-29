package compile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/extsub"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
	"pgregory.net/rapid"
)

var update = flag.Bool("update", false, "rewrite testdata golden files")

func tagOf(ref string) string { return InboundTag([]byte(ref)) }

func keyOf(f *fixture, t testing.TB, nodeID, user []byte, d uint64) string {
	var u [16]byte
	copy(u[:], f.uid(t, nodeID, user))
	return node.FormatUserKey(u, d)
}

func credCount(d node.DesiredNode, tag, key string) int {
	in := inbound(d, tag)
	if in == nil {
		return -1
	}
	for _, u := range in.Users {
		if u.Key == key {
			return len(u.Creds)
		}
	}
	return 0
}

func TestFixtureWindows(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	out := compileAll(t, f, st, tNow)
	e, x := out.desired[string(nodeE)], out.desired[string(nodeX)]
	for _, d := range []node.DesiredNode{e, x} {
		if err := d.Validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
	}
	var tags []string
	for _, in := range e.Inbounds {
		tags = append(tags, in.Tag)
	}
	want := []string{tagOf("e-awg"), tagOf("e-hy2"), tagOf("e-vision"), tagOf("e-xhttp")}
	if !slices.Equal(tags, want) {
		t.Fatalf("entry inbounds %v, want %v (trojan skipped)", tags, want)
	}
	u1d0, u1d1, u1d2 := keyOf(f, t, nodeE, userU1, 0), keyOf(f, t, nodeE, userU1, 1), keyOf(f, t, nodeE, userU1, 2)
	u2d0, u3d0, u4d0 := keyOf(f, t, nodeE, userU2, 0), keyOf(f, t, nodeE, userU3, 0), keyOf(f, t, nodeE, userU4, 0)
	cases := []struct {
		tag, key   string
		now, later int
	}{
		{"e-vision", u1d0, 1, 1},
		{"e-vision", u1d1, 2, 1}, // c_d grace
		{"e-vision", u2d0, 2, 1}, // c grace
		{"e-hy2", u2d0, 2, 1},
		{"e-xhttp", u1d1, 2, 1},
		{"e-awg", u1d0, 1, 1},
		{"e-awg", u1d1, 2, 1}, // a second AWG peer only from c_d grace
		{"e-awg", u2d0, 1, 1}, // c grace never applies to AWG
		{"e-awg", u4d0, 0, 0}, // lease lost an address conflict
		{"e-vision", u4d0, 1, 1},
		{"e-vision", u1d2, 0, 0},
		{"e-vision", u3d0, 0, 0},
	}
	later := compileAll(t, f, st, tLater).desired[string(nodeE)]
	for _, c := range cases {
		if got := credCount(e, tagOf(c.tag), c.key); got != c.now {
			t.Errorf("%s %s at now: %d creds, want %d", c.tag, c.key, got, c.now)
		}
		if got := credCount(later, tagOf(c.tag), c.key); got != c.later {
			t.Errorf("%s %s after grace: %d creds, want %d", c.tag, c.key, got, c.later)
		}
	}
	if e.Overlay == nil || x.Overlay == nil || !x.Overlay.Gateway || len(e.Outbounds) != 1 ||
		e.Inbounds[0].Outbound != e.Outbounds[0].Tag {
		t.Fatalf("entry→exit overlay not compiled")
	}
	if !x.ProbeSink.Enabled || e.ProbeSink.Enabled {
		t.Fatalf("probe sink must be enabled only on the exit")
	}
}

// TestClientCredsAcceptedByNode: every credential issued to a device is in
// the installed set of its slot on the entry node.
func TestClientCredsAcceptedByNode(t *testing.T) {
	testClientCredsAcceptedByNode(t, Plan{})
}

func TestTimerPlanClientCredsAcceptedByNode(t *testing.T) {
	testClientCredsAcceptedByNode(t, Plan{Interval: 86400})
}

func testClientCredsAcceptedByNode(t *testing.T, plan Plan) {
	f := newFixture(t)
	f.meta.Plans = map[string]Plan{string(userU1): plan}
	st := f.state(t, f.ops)
	for _, now := range []int64{tNow, tLater} {
		out := compileAll(t, f, st, now)
		e := out.desired[string(nodeE)]
		n := 0
		for dev, dc := range out.creds {
			for _, c := range dc.Creds {
				in := inbound(e, InboundTag(c.Target))
				if in == nil {
					t.Fatalf("%s: target %x has no inbound", dev, c.Target)
				}
				ui := slices.IndexFunc(in.Users, func(u node.User) bool { return u.Key == c.User })
				if ui < 0 {
					t.Fatalf("%s: user %s not on %s", dev, c.User, in.Tag)
				}
				if !slices.ContainsFunc(in.Users[ui].Creds, func(nc node.Credential) bool { return credMatches(in.Transport, nc, c) }) {
					t.Fatalf("%s: credential for %s not accepted on %s", dev, c.User, in.Tag)
				}
				n++
			}
		}
		if n < 8 {
			t.Fatalf("only %d credentials checked", n)
		}
	}
}

func credMatches(kind node.TransportKind, nc node.Credential, c bundle.NodeCred) bool {
	switch kind {
	case node.RealityVision, node.XHTTP:
		return strings.ReplaceAll(nc.UUID, "-", "") == hex.EncodeToString(c.Secret)
	case node.Hysteria2:
		return nc.Password == string(c.Secret)
	default:
		priv := make([]byte, 32)
		copy(priv, c.Secret)
		pub := mustPub(priv)
		return nc.AWGPublicKey == pub && nc.AllowedAddrs[0].Addr().AsSlice() != nil &&
			bytes.Equal(nc.AllowedAddrs[0].Addr().AsSlice(), c.Addr4)
	}
}

func mustPub(priv []byte) string {
	_, pub := creds.AWGKeyPair(priv)
	return base64.StdEncoding.EncodeToString(pub)
}

func TestRevokedSlotDisappears(t *testing.T) {
	f := newFixture(t)
	before := compileAll(t, f, f.state(t, f.ops), tNow)
	f.op(t, oplog.EntityDevice, devA, oplog.ActionRevoke, tChange+1, nil)
	st := f.state(t, f.ops)
	for _, n := range [][]byte{nodeE, nodeX} {
		key := keyOf(f, t, n, userU1, 0)
		ns := must(NodeSlots(st, f.sec, n, tNow))
		d := must(DesiredNode(NodeInput{State: st, NodeID: n, Slots: ns, NodeKeys: f.keys[string(n)], Now: tNow,
			Overlay: fixtureOverlay(), ProbeSink: fixtureSink}))
		for _, in := range d.Inbounds {
			if slices.ContainsFunc(in.Users, func(u node.User) bool { return u.Key == key }) {
				t.Fatalf("revoked slot %s still on %s", key, in.Tag)
			}
			if !slices.ContainsFunc(inbound(before.desired[string(n)], in.Tag).Users, func(u node.User) bool { return u.Key == key }) {
				t.Fatalf("slot %s was not on %s before the revoke", key, in.Tag)
			}
		}
		for _, s := range ns.Slots {
			if fmt.Sprintf("%x:%d", s.UID, s.Slot) == key {
				t.Fatalf("revoked slot %s still in NodeSlots", key)
			}
		}
	}
	if _, _, err := DeviceBundle(st, f.sec, devA, fixtureView(), tNow); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("revoked device bundle: %v", err)
	}
}

func TestSuspendedAndUnknownDevices(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	bc := must(NewBundleCompiler(st, f.sec, fixtureView(), tNow))
	for _, d := range [][]byte{devC, devE, []byte("nope")} {
		if _, _, err := DeviceBundle(st, f.sec, d, fixtureView(), tNow); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("device %s: %v", d, err)
		}
		if _, _, err := bc.Compile(d); !errors.Is(err, ErrNoDevice) {
			t.Fatalf("compiler device %s: %v", d, err)
		}
	}
}

func TestBundleCompilerMatchesDeviceBundle(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	vin := fixtureView()
	bc := must(NewBundleCompiler(st, f.sec, vin, tNow))
	for _, d := range [][]byte{devA, devB, devD, devF} {
		v1, c1, err1 := DeviceBundle(st, f.sec, d, vin, tNow)
		v2, c2, err2 := bc.Compile(d)
		if !errors.Is(err1, err2) {
			t.Fatalf("device %s: err %v != %v", d, err1, err2)
		}
		if !bytes.Equal(jsonOf(v1), jsonOf(v2)) || !bytes.Equal(jsonOf(c1), jsonOf(c2)) {
			t.Fatalf("device %s: BundleCompiler output differs from DeviceBundle", d)
		}
	}
}

// --- golden files ---

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil { //nolint:gosec // test data
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // fixed test path
	if err != nil {
		t.Fatalf("%v (run go test -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from golden file (run go test -update and review the diff)\n--- got ---\n%s", name, got)
	}
}

// redactor replaces every derived credential with a numbered placeholder
// so golden files hold no credential material; placeholders keep equality
// visible (the same secret gets the same number everywhere).
type redactor struct {
	forms map[string]string // encoded secret -> placeholder
	order []string
}

func newRedactor(out compiled) *redactor {
	r := &redactor{forms: map[string]string{}}
	var secrets []string
	for _, d := range out.desired {
		for _, in := range d.Inbounds {
			for _, u := range in.Users {
				for _, c := range u.Creds {
					secrets = append(secrets, c.UUID, c.Password, c.AWGPublicKey, c.AWGPresharedKey)
				}
			}
		}
	}
	for _, dc := range out.creds {
		for _, c := range dc.Creds {
			secrets = append(secrets, string(c.Secret), hex.EncodeToString(c.Secret),
				base64.StdEncoding.EncodeToString(c.Secret), url.PathEscape(string(c.Secret)))
			if len(c.Secret) == 16 {
				secrets = append(secrets, must(uuidOf(c.Secret)))
			}
			if len(c.Secret) == 32 {
				secrets = append(secrets, mustPub(c.Secret))
			}
		}
	}
	slices.Sort(secrets)
	for _, s := range slices.Compact(secrets) {
		if len(s) >= 16 {
			r.forms[s] = fmt.Sprintf("<secret-%03d>", len(r.order))
			r.order = append(r.order, s)
		}
	}
	// Longest first so a form is never replaced inside a longer one.
	slices.SortFunc(r.order, func(a, b string) int { return len(b) - len(a) })
	return r
}

func (r *redactor) apply(b []byte) []byte {
	s := string(b)
	for _, sec := range r.order {
		s = strings.ReplaceAll(s, sec, r.forms[sec])
	}
	return []byte(s)
}

// linkLines renders links one per line as "<scheme> <rest>": the "://" is
// split so the repository's share-link secret rule does not fire on golden
// files whose credentials are already placeholders.
func linkLines(links []string) []byte {
	var b strings.Builder
	for _, l := range links {
		scheme, rest, _ := strings.Cut(l, "://")
		b.WriteString(scheme + " " + rest + "\n")
	}
	return []byte(b.String())
}

func jsonOf(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

func TestGolden(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	r := newRedactor(out)
	golden(t, "desired_entry.json", r.apply(jsonOf(out.desired[string(nodeE)])))
	golden(t, "desired_exit.json", r.apply(jsonOf(out.desired[string(nodeX)])))
	golden(t, "nodeslots_entry.json", r.apply(jsonOf(out.slots[string(nodeE)])))
	golden(t, "clientview_devA.json", r.apply(jsonOf(out.views[string(devA)])))
	golden(t, "devicecreds_devB.json", r.apply(jsonOf(out.creds[string(devB)])))
	subA, subD := out.subs[string(devA)], out.subs[string(devD)]
	golden(t, "links_devA.txt", r.apply(linkLines(subA.Links)))
	golden(t, "links_devD.txt", r.apply(linkLines(subD.Links)))
	if len(subA.AWG) != 1 || len(subD.AWG) != 1 {
		t.Fatalf("awg configs: devA %d, devD %d", len(subA.AWG), len(subD.AWG))
	}
	golden(t, "awg_devA.conf", r.apply([]byte(subA.AWG[0].Conf)))
	golden(t, "singbox_devA.json", r.apply(subA.SingBox))
	if strings.Contains(string(r.apply(subA.SingBox)), `"password"`) && !strings.Contains(string(r.apply(subA.SingBox)), "<secret-") {
		t.Fatalf("sing-box password not redacted")
	}
}

// --- order independence ---

func encodeAll(out compiled) []byte {
	return jsonOf(map[string]any{"slots": out.slots, "desired": out.desired, "views": out.views, "creds": out.creds, "subs": out.subs})
}

// TestPropertyOpOrder: the same op set in any order (with duplicates) gives
// byte-identical outputs.
func TestPropertyOpOrder(t *testing.T) {
	f := newFixture(t)
	want := encodeAll(compileAll(t, f, f.state(t, f.ops), tNow))
	rapid.Check(t, func(rt *rapid.T) {
		perm := rapid.Permutation(f.ops).Draw(rt, "perm")
		for _, j := range rapid.SliceOfN(rapid.IntRange(0, len(f.ops)-1), 0, 5).Draw(rt, "dups") {
			perm = append(perm, f.ops[j])
		}
		if got := encodeAll(compileAll(t, f, f.state(t, perm), tNow)); !bytes.Equal(got, want) {
			rt.Fatalf("op order changed the output")
		}
	})
}

// TestPropertyStateOrder: compile does not depend on the order of the lists
// of a hand-built State (entities, endpoints, leases, overlay input).
func TestPropertyStateOrder(t *testing.T) {
	f := newFixture(t)
	base := f.state(t, f.ops)
	want := encodeAll(compileAll(t, f, base, tNow))
	rapid.Check(t, func(rt *rapid.T) {
		st := *base
		st.Nodes = rapid.Permutation(base.Nodes).Draw(rt, "nodes")
		for i := range st.Nodes {
			st.Nodes[i].Endpoints = rapid.Permutation(st.Nodes[i].Endpoints).Draw(rt, "eps")
		}
		st.Profiles = rapid.Permutation(base.Profiles).Draw(rt, "profiles")
		st.Users = rapid.Permutation(base.Users).Draw(rt, "users")
		st.Devices = rapid.Permutation(base.Devices).Draw(rt, "devices")
		st.Leases = rapid.Permutation(base.Leases).Draw(rt, "leases")
		if got := encodeAll(compileAll(t, f, &st, tNow)); !bytes.Equal(got, want) {
			rt.Fatalf("state order changed the output")
		}
	})
}

func TestSubscribeSkips(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	v, c := *out.views[string(devA)], out.creds[string(devA)]
	// Baseline fixture skips XHTTP from sing-box while keeping its share link.
	base := must(Subscribe(&v, c))
	if len(base.Skipped) != 1 || !strings.Contains(base.Skipped[0], "xhttp") || len(base.Links) != 3 {
		t.Fatalf("baseline: skipped %q, %d links", base.Skipped, len(base.Links))
	}
	v.Entries = slices.Clone(v.Entries)
	hy := slices.IndexFunc(v.Entries, func(e bundle.EntryPoint) bool { return e.Transport.Protocol == ProtoHysteria2 })
	e := v.Entries[hy]
	e.Transport.Params = maps.Clone(e.Transport.Params)
	delete(e.Transport.Params, ParamSPKI)
	v.Entries[hy] = e
	sub := must(Subscribe(&v, c))
	if len(sub.Skipped) != 2 || !strings.Contains(sub.Skipped[0], "SPKI") || !strings.Contains(sub.Skipped[1], "xhttp") || len(sub.Links) != 3 {
		t.Fatalf("no SPKI: skipped %q, %d links", sub.Skipped, len(sub.Links))
	}
	e.Transport.Params[ParamObfs] = bundle.Text("salamander")
	sub = must(Subscribe(&v, c))
	if len(sub.Skipped) != 2 || !strings.Contains(sub.Skipped[0], "obfs") || !strings.Contains(sub.Skipped[1], "xhttp") || len(sub.Links) != 2 {
		t.Fatalf("salamander: skipped %q, %d links", sub.Skipped, len(sub.Links))
	}
}

func TestSingBoxProfile(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	v, c := out.views[string(devA)], out.creds[string(devA)]
	sub := must(Subscribe(v, c))

	// Determinism: repeated calls produce identical bytes.
	if again := must(Subscribe(v, c)); !bytes.Equal(sub.SingBox, again.SingBox) {
		t.Fatalf("SingBox output is not deterministic")
	}

	var cfg struct {
		Log       map[string]any   `json:"log"`
		DNS       map[string]any   `json:"dns"`
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Route     map[string]any   `json:"route"`
	}
	if err := json.Unmarshal(sub.SingBox, &cfg); err != nil {
		t.Fatalf("unmarshal SingBox: %v", err)
	}

	// TUN inbound with auto_route and strict_route.
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0]["type"] != "tun" ||
		cfg.Inbounds[0]["auto_route"] != true || cfg.Inbounds[0]["strict_route"] != true {
		t.Fatalf("unexpected tun inbound: %#v", cfg.Inbounds)
	}

	// Outbounds: selector("proxy"), urltest("auto"), hysteria2, vless reality-vision, direct; no xhttp.
	var tags []string
	for _, ob := range cfg.Outbounds {
		tag, _ := ob["tag"].(string)
		tags = append(tags, tag)
		if tr, ok := ob["transport"].(map[string]any); ok && tr["type"] == "xhttp" {
			t.Fatalf("xhttp outbound must be excluded from SingBox: %#v", ob)
		}
	}
	wantTags := []string{"proxy", "auto", "EU-hysteria2-652d687932", "EU-reality-vision-652d766973696f6e", "direct"}
	if !slices.Equal(tags, wantTags) {
		t.Fatalf("outbound tags = %v, want %v", tags, wantTags)
	}
	// XHTTP link is still present in Links.
	if !slices.ContainsFunc(sub.Links, func(l string) bool { return strings.Contains(l, "type=xhttp") }) {
		t.Fatalf("xhttp link missing from sub.Links: %v", sub.Links)
	}

	// DNS section routes the tunnel resolver through the selector.
	servers, _ := cfg.DNS["servers"].([]any)
	if len(servers) != 1 {
		t.Fatalf("dns servers = %#v", cfg.DNS)
	}
	srv, _ := servers[0].(map[string]any)
	if srv["detour"] != "proxy" || srv["server"] != DefaultTunnelDNS || cfg.DNS["final"] != srv["tag"] {
		t.Fatalf("unexpected dns config: %#v", cfg.DNS)
	}

	// Route has auto_detect_interface and final = selector.
	if cfg.Route["auto_detect_interface"] != true || cfg.Route["final"] != "proxy" {
		t.Fatalf("unexpected route: %#v", cfg.Route)
	}

	// Zero-proxy edge case: only AWG + XHTTP entries produce valid JSON with no empty urltest or direct detour.
	vOnly := *v
	vOnly.Entries = nil
	for _, e := range v.Entries {
		if e.Transport.Protocol == ProtoAWG || text(e.Transport.Params, ParamNetwork) == "xhttp" {
			vOnly.Entries = append(vOnly.Entries, e)
		}
	}
	subOnly := must(Subscribe(&vOnly, c))
	var emptyCfg map[string]any
	if err := json.Unmarshal(subOnly.SingBox, &emptyCfg); err != nil {
		t.Fatalf("zero-proxy SingBox invalid JSON: %v", err)
	}
	for _, rawOb := range emptyCfg["outbounds"].([]any) {
		ob := rawOb.(map[string]any)
		if ob["type"] == "urltest" {
			t.Fatalf("zero-proxy SingBox must not emit empty urltest: %#v", ob)
		}
	}
	emptyDNS := emptyCfg["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if _, hasDetour := emptyDNS["detour"]; hasDetour {
		t.Fatalf("zero-proxy SingBox must not detour DNS to direct: %#v", emptyDNS)
	}
}

func TestAWGDNSAndV1Params(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, c := out.views[string(devA)], out.creds[string(devA)]
	awgIdx := slices.IndexFunc(baseView.Entries, func(e bundle.EntryPoint) bool { return e.Transport.Protocol == ProtoAWG })
	if awgIdx < 0 {
		t.Fatal("fixture has no AWG entry")
	}

	withParams := func(extra map[string]bundle.Scalar) (*Subscription, error) {
		v := *baseView
		v.Entries = slices.Clone(baseView.Entries)
		e := v.Entries[awgIdx]
		e.Transport.Params = maps.Clone(e.Transport.Params)
		maps.Copy(e.Transport.Params, extra)
		v.Entries[awgIdx] = e
		return Subscribe(&v, c)
	}

	// Without ParamDNS in the view, DNS line is omitted (node does not serve DNS on host 1).
	baseSub := must(Subscribe(baseView, c))
	if strings.Contains(baseSub.AWG[0].Conf, "DNS =") {
		t.Fatalf("unexpected DNS line when view has no dns param:\n%s", baseSub.AWG[0].Conf)
	}

	// With ParamDNS set on the entry, DNS = line is emitted with canonical IP literals.
	subSingle := must(withParams(map[string]bundle.Scalar{ParamDNS: bundle.Text("192.0.2.53")}))
	if !strings.Contains(subSingle.AWG[0].Conf, "\nDNS = 192.0.2.53\n") {
		t.Fatalf("missing DNS line:\n%s", subSingle.AWG[0].Conf)
	}
	subMulti := must(withParams(map[string]bundle.Scalar{ParamDNS: bundle.Text(" 192.0.2.53 , 2001:db8::53 ")}))
	if !strings.Contains(subMulti.AWG[0].Conf, "\nDNS = 192.0.2.53, 2001:db8::53\n") {
		t.Fatalf("missing multi-DNS line:\n%s", subMulti.AWG[0].Conf)
	}
	subBlank := must(withParams(map[string]bundle.Scalar{ParamDNS: bundle.Text("   ")}))
	if strings.Contains(subBlank.AWG[0].Conf, "DNS =") {
		t.Fatalf("blank DNS param should omit DNS line:\n%s", subBlank.AWG[0].Conf)
	}

	// Invalid ParamDNS values are rejected (no INI injection or non-IP text).
	for _, bad := range []bundle.Scalar{
		bundle.Text("dns.example.com"),
		bundle.Text("192.0.2.53\nPostUp = evil"),
		bundle.Text("fe80::1%eth0"),
		bundle.Uint(53),
	} {
		if _, err := withParams(map[string]bundle.Scalar{ParamDNS: bad}); err == nil {
			t.Fatalf("expected error for invalid ParamDNS %#v", bad)
		}
	}

	// Only AWG v1.0 parameters (Jc, Jmin, Jmax, S1, S2, H1-H4) are emitted;
	// v1.5/v2.0 keys (S3, S4, I1-I5) are ignored.
	subExtra := must(withParams(map[string]bundle.Scalar{
		"S3": bundle.Uint(10),
		"S4": bundle.Uint(20),
		"s3": bundle.Uint(11),
		"I1": bundle.Text("<b 0xdeadbeef>"),
		"I2": bundle.Text("<t>"),
		"I3": bundle.Text("<r 16>"),
		"I4": bundle.Text("<c>"),
		"I5": bundle.Text("<b 0x00>"),
	}))
	conf := subExtra.AWG[0].Conf
	for _, want := range []string{"Jc = 4", "Jmin = 40", "Jmax = 70", "S1 = 15", "S2 = 30", "H1 = 11", "H2 = 22", "H3 = 33", "H4 = 44"} {
		if !strings.Contains(conf, "\n"+want+"\n") {
			t.Fatalf("missing v1.0 param %q in:\n%s", want, conf)
		}
	}
	for _, forbid := range []string{"S3", "S4", "I1", "I2", "I3", "I4", "I5"} {
		if strings.Contains(conf, forbid+" =") || strings.Contains(conf, strings.ToLower(forbid)+" =") {
			t.Fatalf("unexpected non-v1.0 AWG param %q in:\n%s", forbid, conf)
		}
	}
}

func assertNoInsecure(t *testing.T, sub *Subscription) {
	t.Helper()
	for _, l := range sub.Links {
		u, err := url.Parse(l)
		if err != nil {
			t.Fatalf("parse link %q: %v", l, err)
		}
		for k := range u.Query() {
			if strings.EqualFold(k, "insecure") || strings.EqualFold(k, "allowInsecure") {
				t.Fatalf("link %q emitted insecure query parameter %q", l, k)
			}
		}
	}
	var doc any
	if err := json.Unmarshal(sub.SingBox, &doc); err != nil {
		t.Fatalf("unmarshal SingBox: %v", err)
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if strings.EqualFold(k, "insecure") {
					t.Fatalf("SingBox emitted forbidden key %q = %v", k, val)
				}
				walk(val)
			}
		case []any:
			for _, item := range x {
				walk(item)
			}
		}
	}
	walk(doc)
}

func TestHysteria2PinningNeverInsecure(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, c := out.views[string(devA)], out.creds[string(devA)]
	hyIdx := slices.IndexFunc(baseView.Entries, func(e bundle.EntryPoint) bool { return e.Transport.Protocol == ProtoHysteria2 })
	if hyIdx < 0 {
		t.Fatal("fixture has no Hysteria2 entry")
	}

	// 1. Baseline: leaf-cert pinSHA256 in link, SPKI pin in sing-box, no insecure anywhere.
	baseSub := must(Subscribe(baseView, c))
	assertNoInsecure(t, baseSub)
	hyEntry := baseView.Entries[hyIdx]
	wantLeafPin := hex.EncodeToString(bytesParam(hyEntry.Transport.Params, ParamPin))
	spkiSum := sha256.Sum256(bytesParam(hyEntry.Transport.Params, ParamSPKI))
	wantSPKIPin := base64.StdEncoding.EncodeToString(spkiSum[:])

	foundLink := false
	for _, l := range baseSub.Links {
		if strings.HasPrefix(l, "hysteria2://") {
			u, err := url.Parse(l)
			if err != nil {
				t.Fatalf("parse hysteria2 link: %v", err)
			}
			if got := u.Query().Get("pinSHA256"); got != wantLeafPin {
				t.Fatalf("hysteria2 link pinSHA256 = %q, want %q", got, wantLeafPin)
			}
			foundLink = true
		}
	}
	if !foundLink {
		t.Fatal("missing hysteria2 link")
	}

	var sbCfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(baseSub.SingBox, &sbCfg); err != nil {
		t.Fatalf("unmarshal SingBox: %v", err)
	}
	foundOB := false
	for _, ob := range sbCfg.Outbounds {
		if ob["type"] == "hysteria2" {
			tlsMap, _ := ob["tls"].(map[string]any)
			pins, _ := tlsMap["certificate_public_key_sha256"].([]any)
			if len(pins) != 1 || pins[0] != wantSPKIPin {
				t.Fatalf("hysteria2 outbound SPKI pin = %#v, want [%q]", pins, wantSPKIPin)
			}
			foundOB = true
		}
	}
	if !foundOB {
		t.Fatal("missing hysteria2 sing-box outbound")
	}

	// 2. Variants: missing SPKI, missing SNI, and smuggled "insecure" params must never emit insecure.
	variants := []func(map[string]bundle.Scalar){
		func(p map[string]bundle.Scalar) { delete(p, ParamSPKI) },
		func(p map[string]bundle.Scalar) { delete(p, ParamSNI) },
		func(p map[string]bundle.Scalar) { p["insecure"] = bundle.Bool(true) },
		func(p map[string]bundle.Scalar) { delete(p, ParamSPKI); p["insecure"] = bundle.Text("1") },
	}
	for i, mutate := range variants {
		v := *baseView
		v.Entries = slices.Clone(baseView.Entries)
		e := v.Entries[hyIdx]
		e.Transport.Params = maps.Clone(e.Transport.Params)
		mutate(e.Transport.Params)
		v.Entries[hyIdx] = e
		sub := must(Subscribe(&v, c))
		assertNoInsecure(t, sub)
		if _, hasSPKI := e.Transport.Params[ParamSPKI]; !hasSPKI {
			if strings.Contains(string(sub.SingBox), `"hysteria2"`) {
				t.Fatalf("variant %d: hysteria2 without SPKI must be omitted from SingBox", i)
			}
		}
	}
}

func TestMetaFromOplogMatchesManualMeta(t *testing.T) {
	f := newFixture(t)
	s := oplog.NewSet()
	for _, r := range f.ops {
		if _, err := s.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	ost := oplog.NewEvaluator(f.chain, s, hlc.New((tLater+86_400)*1000, 0)).State()
	// The golden fixture leaves these two creation times unset.
	for _, u := range [][]byte{userU3, userU4} {
		f.meta.CredGen[string(u)] = Change{At: tChange - 86_400}
	}
	stManual := must(FromOplog(ost, f.meta))
	stAuto := must(FromOplog(ost, MetaFromOplog(ost)))
	if !bytes.Equal(jsonOf(stAuto), jsonOf(stManual)) {
		t.Fatalf("MetaFromOplog mismatch:\ngot:\n%s\nwant:\n%s", jsonOf(stAuto), jsonOf(stManual))
	}
}

func TestDesiredNodeWithNext(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	ns := must(NodeSlots(st, f.sec, nodeE, tNow))
	out := must(DesiredNodeWithNext(NodeInput{
		State: st, NodeID: nodeE, Generation: 7, BundleDigest: [32]byte{7}, Slots: ns,
		NodeKeys: f.keys[string(nodeE)], Now: tNow, Overlay: fixtureOverlay(), ProbeSink: fixtureSink,
	}))
	// Earliest expiring grace in fixture is u2 cred_grace = tChange + 3600.
	if want := int64(tChange + 3600); out.NextChangeAt != want {
		t.Fatalf("NextChangeAt = %d, want %d", out.NextChangeAt, want)
	}
	nsLater := must(NodeSlots(st, f.sec, nodeE, tLater))
	outLater := must(DesiredNodeWithNext(NodeInput{
		State: st, NodeID: nodeE, Generation: 7, BundleDigest: [32]byte{7}, Slots: nsLater,
		NodeKeys: f.keys[string(nodeE)], Now: tLater, Overlay: fixtureOverlay(), ProbeSink: fixtureSink,
	}))
	if outLater.NextChangeAt != 0 {
		t.Fatalf("NextChangeAt after all graces = %d, want 0", outLater.NextChangeAt)
	}
}

// TestProbeSinkLoopbackAlsoOnOverlay: with a loopback ProbeSink.Address an
// overlay exit answers the sink on loopback and on its overlay address, the
// target of clients on awg paths (spec/bundle §4.2.1, issue #22).
func TestProbeSinkLoopbackAlsoOnOverlay(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	ns := must(NodeSlots(st, f.sec, nodeX, tNow))
	sink := &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: 8080}
	x := must(DesiredNode(NodeInput{
		State: st, NodeID: nodeX, Generation: 7, BundleDigest: [32]byte{7}, Slots: ns,
		NodeKeys: f.keys[string(nodeX)], Now: tNow, Overlay: fixtureOverlay(), ProbeSink: sink,
	}))
	if x.Overlay == nil {
		t.Fatal("exit has no overlay")
	}
	lo := netip.MustParseAddr("127.0.0.1")
	want := []netip.Addr{x.Overlay.Addr4.Addr(), lo}
	if !x.ProbeSink.Enabled || !slices.Equal(x.ProbeSink.Addrs, want) {
		t.Fatalf("probe sink = %+v, want addrs %v", x.ProbeSink, want)
	}
	// Without the overlay only the loopback address is served.
	y := must(DesiredNode(NodeInput{
		State: st, NodeID: nodeX, Generation: 7, BundleDigest: [32]byte{7}, Slots: ns,
		NodeKeys: f.keys[string(nodeX)], Now: tNow, ProbeSink: sink,
	}))
	if !slices.Equal(y.ProbeSink.Addrs, []netip.Addr{lo}) {
		t.Fatalf("probe sink without overlay = %+v, want addrs [%v]", y.ProbeSink, lo)
	}
}

func TestRealityFingerprintAllowlist(t *testing.T) {
	for _, fp := range []string{"", "chrome", "chrome_155", "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk", "firefox", "safari", "random", "randomized"} {
		if !ValidRealityFingerprint(fp) {
			t.Errorf("%q must be accepted with REALITY", fp)
		}
	}
	for _, fp := range []string{"edge", "qq", "ios", "360", "android", "chrome_999", "mozilla", "Chrome", "nonexistent-fp"} {
		if ValidRealityFingerprint(fp) {
			t.Errorf("%q must be refused with REALITY", fp)
		}
	}
}

func TestDeviceBundleStoredRealityFingerprints(t *testing.T) {
	for _, tc := range []struct {
		name              string
		visionFP, xhttpFP bundle.Scalar
		skip              bool
	}{
		{name: "unsupported", visionFP: bundle.Text("edge"), xhttpFP: bundle.Text("ios"), skip: true},
		{name: "non-text", visionFP: bundle.Uint(1), xhttpFP: bundle.Bool(true), skip: true},
		{name: "allowed", visionFP: bundle.Text("random"), xhttpFP: bundle.Text("randomized")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			base := f.state(t, f.ops)
			vin := fixtureView() // The two-hop path still has Hysteria2 and AWG entries.
			wantView, wantCreds, err := DeviceBundle(base, f.sec, devA, vin, tNow)
			if err != nil {
				t.Fatal(err)
			}
			fps := map[string]bundle.Scalar{
				"p-vision": tc.visionFP, "p-xhttp": tc.xhttpFP,
				"p-hy2": bundle.Text("edge"), "p-awg": bundle.Text("edge"),
			}
			for _, p := range base.Profiles {
				fp, ok := fps[string(p.ID)]
				if !ok {
					continue
				}
				params := maps.Clone(p.Params)
				params[ParamFP] = fp
				f.put(t, oplog.EntityTransportProfile, p.ID, tChange, map[uint64]any{oplog.ProfileParams: params})
			}
			if tc.skip {
				wantView.Entries = slices.DeleteFunc(wantView.Entries, func(e bundle.EntryPoint) bool {
					return e.Transport.Protocol == ProtoVLESS
				})
				wantCreds.Creds = slices.DeleteFunc(wantCreds.Creds, func(c bundle.NodeCred) bool {
					return string(c.Target) == "e-vision" || string(c.Target) == "e-xhttp"
				})
			} else {
				for _, e := range wantView.Entries {
					switch string(e.Ref) {
					case "e-vision":
						e.Transport.Params[ParamFP] = tc.visionFP
					case "e-xhttp":
						e.Transport.Params[ParamFP] = tc.xhttpFP
					}
				}
			}
			st := f.state(t, f.ops)
			gotView, gotCreds, err := DeviceBundle(st, f.sec, devA, vin, tNow)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotView, wantView) {
				t.Error("device view differs from expected projection")
			}
			if !reflect.DeepEqual(gotCreds, wantCreds) {
				t.Error("device credentials differ from expected projection")
			}
		})
	}
}

func TestSubscribeSkipsUnverifiedRealityFingerprint(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	v, c := *out.views[string(devA)], out.creds[string(devA)]
	v.Entries = slices.Clone(v.Entries)
	rv := slices.IndexFunc(v.Entries, func(e bundle.EntryPoint) bool {
		return e.Transport.Protocol == ProtoVLESS && text(e.Transport.Params, ParamNetwork) != "xhttp"
	})
	if rv < 0 {
		t.Fatal("fixture has no reality-vision entry")
	}
	base := must(Subscribe(&v, c))
	e := v.Entries[rv]
	e.Transport.Params = maps.Clone(e.Transport.Params)
	e.Transport.Params[ParamFP] = bundle.Text("edge")
	v.Entries[rv] = e
	sub := must(Subscribe(&v, c))
	if len(sub.Skipped) != len(base.Skipped)+1 || len(sub.Links) != len(base.Links)-1 {
		t.Fatalf("edge: skipped %q, %d links (baseline %d skipped, %d links)", sub.Skipped, len(sub.Links), len(base.Skipped), len(base.Links))
	}
	if !slices.ContainsFunc(sub.Skipped, func(m string) bool { return strings.Contains(m, `"edge" is not verified with REALITY`) }) {
		t.Fatalf("skip messages %q do not name the fingerprint problem", sub.Skipped)
	}
	if strings.Contains(strings.Join(sub.Links, "\n"), "fp=edge") {
		t.Fatal("unverified fingerprint reached a share link")
	}
	for format, config := range map[string][]byte{"sing-box": sub.SingBox, "Xray": sub.Xray, "Clash": sub.Clash} {
		if bytes.Contains(config, []byte(`"edge"`)) {
			t.Errorf("unverified fingerprint reached %s", format)
		}
	}
	e.Transport.Params[ParamFP] = bundle.Text("chrome_155")
	v.Entries[rv] = e
	ok := must(Subscribe(&v, c))
	if len(ok.Links) != len(base.Links) || len(ok.Skipped) != len(base.Skipped) {
		t.Fatalf("chrome_155: skipped %q, %d links", ok.Skipped, len(ok.Links))
	}
}

func TestDeviceBundleRealityFingerprintWhitelist(t *testing.T) {
	for _, tc := range []struct {
		name               string
		visionParams       map[string]bundle.Scalar
		xhttpParams        map[string]bundle.Scalar
		hy2Extra, awgExtra map[string]bundle.Scalar
		wantVisionFP       string
		wantXHTTPFP        string
		skipVLESS          bool
	}{
		{
			name:         "unknown_fingerprint_synonyms_stripped",
			visionParams: map[string]bundle.Scalar{"fingerprint": bundle.Text("edge"), "utls_fp": bundle.Text("ios"), "tls_fp": bundle.Text("qq"), "client.fingerprint": bundle.Text("360"), "reality.fingerprint": bundle.Text("android")},
			xhttpParams:  map[string]bundle.Scalar{"fingerprint": bundle.Text("ios"), "client-fingerprint": bundle.Text("qq"), "utls_fp": bundle.Text("edge"), "reality.fingerprint": bundle.Text("android"), ParamFlow: bundle.Text("xtls-rprx-vision")},
			hy2Extra:     map[string]bundle.Scalar{"fingerprint": bundle.Text("edge"), "utls_fp": bundle.Text("ios"), "obfs_password": bundle.Text("leak"), "insecure": bundle.Bool(true)},
			awgExtra:     map[string]bundle.Scalar{"fingerprint": bundle.Text("edge"), "tls_fp": bundle.Text("qq"), "jc": bundle.Uint(99)},
		},
		{
			name:         "fp_valid_with_unlisted_synonym_keeps_canonical_fp_only",
			visionParams: map[string]bundle.Scalar{ParamFP: bundle.Text("firefox"), ParamNetwork: bundle.Text("tcp"), "fingerprint": bundle.Text("edge"), "utls_fp": bundle.Text("ios"), "tls_fp": bundle.Text("qq"), "client.fingerprint": bundle.Text("360"), "reality.fingerprint": bundle.Text("android")},
			xhttpParams:  map[string]bundle.Scalar{ParamFP: bundle.Text("safari"), "client-fingerprint": bundle.Text("qq"), "utls_fp": bundle.Text("edge"), "tls_fp": bundle.Text("ios")},
			hy2Extra:     map[string]bundle.Scalar{"FP": bundle.Text("ios"), "client.fingerprint": bundle.Text("edge")},
			awgExtra:     map[string]bundle.Scalar{"client-fingerprint": bundle.Text("360"), "reality.fingerprint": bundle.Text("android")},
			wantVisionFP: "firefox",
			wantXHTTPFP:  "safari",
		},
		{
			name:         "bad_canonical_fp_skips",
			visionParams: map[string]bundle.Scalar{ParamFP: bundle.Text("edge")},
			xhttpParams:  map[string]bundle.Scalar{ParamFP: bundle.Text("android")},
			skipVLESS:    true,
		},
		{
			name:         "non_text_canonical_fp_skips",
			visionParams: map[string]bundle.Scalar{ParamFP: bundle.Uint(1)},
			xhttpParams:  map[string]bundle.Scalar{ParamFP: bundle.Bool(true)},
			skipVLESS:    true,
		},
		{
			name:         "empty_canonical_fp_omitted_defaults_to_chrome",
			visionParams: map[string]bundle.Scalar{ParamFP: bundle.Text("")},
			xhttpParams:  map[string]bundle.Scalar{ParamFP: bundle.Text("")},
		},
		{
			name:         "allowed_fp_presets_kept",
			visionParams: map[string]bundle.Scalar{ParamFP: bundle.Text("random")},
			xhttpParams:  map[string]bundle.Scalar{ParamFP: bundle.Text("randomized")},
			wantVisionFP: "random",
			wantXHTTPFP:  "randomized",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			base := f.state(t, f.ops)
			vin := fixtureView()
			wantView, wantCreds, err := DeviceBundle(base, f.sec, devA, vin, tNow)
			if err != nil {
				t.Fatal(err)
			}
			extras := map[string]map[string]bundle.Scalar{
				"p-vision": tc.visionParams,
				"p-xhttp":  tc.xhttpParams,
				"p-hy2":    tc.hy2Extra,
				"p-awg":    tc.awgExtra,
			}
			for _, p := range base.Profiles {
				ex := extras[string(p.ID)]
				if len(ex) == 0 {
					continue
				}
				params := maps.Clone(p.Params)
				maps.Copy(params, ex)
				f.put(t, oplog.EntityTransportProfile, p.ID, tChange, map[uint64]any{oplog.ProfileParams: params})
			}
			st := f.state(t, f.ops)
			gotView, gotCreds, err := DeviceBundle(st, f.sec, devA, vin, tNow)
			if err != nil {
				t.Fatal(err)
			}
			bc := must(NewBundleCompiler(st, f.sec, vin, tNow))
			bcView, bcCreds, err := bc.Compile(devA)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotView, bcView) || !reflect.DeepEqual(gotCreds, bcCreds) {
				t.Fatal("BundleCompiler output differs from DeviceBundle")
			}
			if tc.skipVLESS {
				wantView.Entries = slices.DeleteFunc(wantView.Entries, func(e bundle.EntryPoint) bool {
					return e.Transport.Protocol == ProtoVLESS
				})
				wantCreds.Creds = slices.DeleteFunc(wantCreds.Creds, func(c bundle.NodeCred) bool {
					return string(c.Target) == "e-vision" || string(c.Target) == "e-xhttp"
				})
			} else {
				for _, e := range wantView.Entries {
					switch string(e.Ref) {
					case "e-vision":
						if tc.wantVisionFP != "" {
							e.Transport.Params[ParamFP] = bundle.Text(tc.wantVisionFP)
						}
					case "e-xhttp":
						if tc.wantXHTTPFP != "" {
							e.Transport.Params[ParamFP] = bundle.Text(tc.wantXHTTPFP)
						}
					}
				}
			}
			if !reflect.DeepEqual(gotView, wantView) {
				t.Errorf("device view differs from expected projection:\ngot:  %+v\nwant: %+v", gotView.Entries, wantView.Entries)
			}
			if !reflect.DeepEqual(gotCreds, wantCreds) {
				t.Error("device credentials differ from expected projection")
			}
			for _, e := range gotView.Entries {
				if fp, ok := e.Transport.Params[ParamFP]; ok {
					s, isText := fp.Value().(string)
					if !isText || s == "" || !ValidRealityFingerprint(s) {
						t.Errorf("entry %s has invalid ParamFP=%v", e.Ref, fp)
					}
				}
				for k, v := range e.Transport.Params {
					if s, ok := v.Value().(string); ok && (s == "edge" || s == "ios" || s == "qq" || s == "360" || s == "android" || s == "leak") {
						t.Errorf("entry %s leaked unlisted value %s=%q", e.Ref, k, s)
					}
				}
			}
		})
	}
}

func TestClientParamsPreservesAllProfileKeysAndFiltersExtras(t *testing.T) {
	n := &Node{
		Reality:   &RealityPub{PublicKey: rep(0x11), ShortIDs: [][]byte{{0xab, 0xcd}}},
		Hysteria2: &Hysteria2Pub{CertSHA256: rep(0x22), PublicKey: bytes.Repeat([]byte{0x30}, 44)},
		AWG: &AWGPub{
			PublicKey: rep(0x33),
			Pool4:     pool4,
			Pool6:     pool6,
			Obfs: map[string]bundle.Scalar{
				"jc": bundle.Uint(4), "jmin": bundle.Uint(40), "jmax": bundle.Uint(70),
				"s1": bundle.Uint(15), "s2": bundle.Uint(30),
				"h1": bundle.Uint(11), "h2": bundle.Uint(22), "h3": bundle.Uint(33), "h4": bundle.Uint(44),
			},
		},
	}

	// VLESS Reality-Vision: security, sni, flow, fp (+ pbk, sid from node); dest and synonyms dropped.
	vis, err := clientParams(n, node.RealityVision, ProtoVLESS, map[string]bundle.Scalar{
		ParamSecurity:         bundle.Text("reality"),
		ParamSNI:              bundle.Text("vision.example.com"),
		ParamFlow:             bundle.Text(DefaultFlow),
		ParamFP:               bundle.Text("chrome_155"),
		ParamDest:             bundle.Text("vision.example.com:443"),
		ParamNetwork:          bundle.Text("tcp"),
		"utls_fp":             bundle.Text("edge"),
		"tls_fp":              bundle.Text("ios"),
		"client.fingerprint":  bundle.Text("qq"),
		"reality.fingerprint": bundle.Text("android"),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantVis := map[string]bundle.Scalar{
		ParamSecurity: bundle.Text("reality"),
		ParamSNI:      bundle.Text("vision.example.com"),
		ParamFlow:     bundle.Text(DefaultFlow),
		ParamFP:       bundle.Text("chrome_155"),
		ParamPBK:      bundle.Bytes(n.Reality.PublicKey),
		ParamSID:      bundle.Bytes(n.Reality.ShortIDs[0]),
	}
	if !reflect.DeepEqual(vis.Params, wantVis) {
		t.Fatalf("vision params = %+v, want %+v", vis.Params, wantVis)
	}

	// VLESS XHTTP (stream-up and packet-up): network, security, sni, path, mode, fp (+ pbk, sid); dest, flow, synonyms dropped.
	for _, mode := range []string{"stream-up", "packet-up"} {
		xh, err := clientParams(n, node.XHTTP, ProtoVLESS, map[string]bundle.Scalar{
			ParamNetwork:          bundle.Text("xhttp"),
			ParamSecurity:         bundle.Text("reality"),
			ParamSNI:              bundle.Text("xhttp.example.com"),
			ParamPath:             bundle.Text("/x7"),
			ParamMode:             bundle.Text(mode),
			ParamFP:               bundle.Text("firefox"),
			ParamDest:             bundle.Text("xhttp.example.com:443"),
			ParamFlow:             bundle.Text(DefaultFlow),
			"utls_fp":             bundle.Text("edge"),
			"reality.fingerprint": bundle.Text("360"),
		})
		if err != nil {
			t.Fatalf("xhttp %s: %v", mode, err)
		}
		wantXH := map[string]bundle.Scalar{
			ParamNetwork:  bundle.Text("xhttp"),
			ParamSecurity: bundle.Text("reality"),
			ParamSNI:      bundle.Text("xhttp.example.com"),
			ParamPath:     bundle.Text("/x7"),
			ParamMode:     bundle.Text(mode),
			ParamFP:       bundle.Text("firefox"),
			ParamPBK:      bundle.Bytes(n.Reality.PublicKey),
			ParamSID:      bundle.Bytes(n.Reality.ShortIDs[0]),
		}
		if !reflect.DeepEqual(xh.Params, wantXH) {
			t.Fatalf("xhttp %s params = %+v, want %+v", mode, xh.Params, wantXH)
		}
	}

	// Hysteria2: sni, obfs (+ pin, spki); obfs_password, fp, synonyms, insecure dropped.
	hy2, err := clientParams(n, node.Hysteria2, ProtoHysteria2, map[string]bundle.Scalar{
		ParamSNI:        bundle.Text("hy2.example.org"),
		ParamObfs:       bundle.Text("salamander"),
		"obfs_password": bundle.Text("secret"),
		ParamFP:         bundle.Text("edge"),
		"utls_fp":       bundle.Text("edge"),
		"insecure":      bundle.Bool(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantHy2 := map[string]bundle.Scalar{
		ParamSNI:  bundle.Text("hy2.example.org"),
		ParamObfs: bundle.Text("salamander"),
		ParamPin:  bundle.Bytes(n.Hysteria2.CertSHA256),
		ParamSPKI: bundle.Bytes(n.Hysteria2.PublicKey),
	}
	if !reflect.DeepEqual(hy2.Params, wantHy2) {
		t.Fatalf("hy2 params = %+v, want %+v", hy2.Params, wantHy2)
	}

	// AWG: mtu, dns (+ pbk and node obfs); profile obfs, fp, synonyms dropped.
	awg, err := clientParams(n, node.AmneziaWG, ProtoAWG, map[string]bundle.Scalar{
		ParamMTU: bundle.Uint(1360),
		ParamDNS: bundle.Text("192.0.2.53"),
		ParamFP:  bundle.Text("edge"),
		"tls_fp": bundle.Text("ios"),
		"jc":     bundle.Uint(99),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantAWG := map[string]bundle.Scalar{
		ParamMTU: bundle.Uint(1360),
		ParamDNS: bundle.Text("192.0.2.53"),
		ParamPBK: bundle.Bytes(n.AWG.PublicKey),
		"jc":     bundle.Uint(4), "jmin": bundle.Uint(40), "jmax": bundle.Uint(70),
		"s1": bundle.Uint(15), "s2": bundle.Uint(30),
		"h1": bundle.Uint(11), "h2": bundle.Uint(22), "h3": bundle.Uint(33), "h4": bundle.Uint(44),
	}
	if !reflect.DeepEqual(awg.Params, wantAWG) {
		t.Fatalf("awg params = %+v, want %+v", awg.Params, wantAWG)
	}
}

func TestSubscribeIgnoresFingerprintSynonymsAndValidatesFP(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, creds := out.views[string(devA)], out.creds[string(devA)]
	rv := slices.IndexFunc(baseView.Entries, func(e bundle.EntryPoint) bool {
		return e.Transport.Protocol == ProtoVLESS && text(e.Transport.Params, ParamNetwork) != "xhttp"
	})
	if rv < 0 {
		t.Fatal("fixture has no reality-vision entry")
	}
	base := must(Subscribe(baseView, creds))

	// Unknown / synonym keys on a previously issued view are ignored by Subscribe
	// and never leak into any output format; only canonical ParamFP is used.
	for _, tc := range []struct {
		name   string
		params map[string]bundle.Scalar
		forbid string
	}{
		{name: "fingerprint_only", params: map[string]bundle.Scalar{"fingerprint": bundle.Text("edge")}, forbid: "edge"},
		{name: "utls_fp_with_valid_fp", params: map[string]bundle.Scalar{ParamFP: bundle.Text("chrome"), "utls_fp": bundle.Text("android")}, forbid: "android"},
		{name: "tls_fp", params: map[string]bundle.Scalar{"tls_fp": bundle.Text("360")}, forbid: "360"},
		{name: "client_fingerprint_dot", params: map[string]bundle.Scalar{"client.fingerprint": bundle.Text("qq")}, forbid: "qq"},
		{name: "reality_fingerprint_dot", params: map[string]bundle.Scalar{"reality.fingerprint": bundle.Text("ios")}, forbid: "ios"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := *baseView
			v.Entries = slices.Clone(baseView.Entries)
			e := v.Entries[rv]
			e.Transport.Params = maps.Clone(e.Transport.Params)
			maps.Copy(e.Transport.Params, tc.params)
			v.Entries[rv] = e
			sub := must(Subscribe(&v, creds))
			if len(sub.Links) != len(base.Links) || len(sub.Skipped) != len(base.Skipped) {
				t.Fatalf("skipped %q, %d links", sub.Skipped, len(sub.Links))
			}
			for format, raw := range map[string][]byte{"links": []byte(strings.Join(sub.Links, "\n")), "sing-box": sub.SingBox, "Xray": sub.Xray, "Clash": sub.Clash} {
				if bytes.Contains(raw, []byte(tc.forbid)) {
					t.Errorf("unverified fingerprint %q reached %s", tc.forbid, format)
				}
			}
		})
	}

	for _, allowed := range []string{"random", "randomized"} {
		t.Run("allowed_"+allowed, func(t *testing.T) {
			v := *baseView
			v.Entries = slices.Clone(baseView.Entries)
			e := v.Entries[rv]
			e.Transport.Params = maps.Clone(e.Transport.Params)
			e.Transport.Params[ParamFP] = bundle.Text(allowed)
			v.Entries[rv] = e
			sub := must(Subscribe(&v, creds))
			if len(sub.Links) != len(base.Links) || len(sub.Skipped) != len(base.Skipped) {
				t.Fatalf("%s: skipped %q, %d links", allowed, sub.Skipped, len(sub.Links))
			}
			for format, raw := range map[string][]byte{"links": []byte(strings.Join(sub.Links, "\n")), "sing-box": sub.SingBox, "Xray": sub.Xray, "Clash": sub.Clash} {
				if !bytes.Contains(raw, []byte(allowed)) {
					t.Errorf("allowed fingerprint %q missing from %s", allowed, format)
				}
			}
		})
	}
}

func TestDeviceBundleProbeSinkForeignWithFilteredEndpoint(t *testing.T) {
	foreignIP := netip.MustParseAddr("198.51.100.30")
	nodeB := idOf("node B")

	buildState := func(t *testing.T, withOverlay bool, epBucket []byte, profileID string, profileParams map[string]bundle.Scalar) *State {
		t.Helper()
		f := newFixture(t)
		f.put(t, oplog.EntityTransportProfile, []byte(profileID), tChange, map[uint64]any{
			oplog.ProfileProtocol: ProtoVLESS,
			oplog.ProfileParams:   profileParams,
		})
		fields := map[uint64]any{
			1: rep(0x05), 2: rep(0x06), 3: []any{"entry"},
			5: []any{endpoint("b-ep", foreignIP.String(), 443, profileID, epBucket)},
			6: "US",
			8: map[uint64]any{1: rep(0x55), 2: []any{[]byte{0x02}}},
		}
		if withOverlay {
			fields[4] = netip.MustParseAddr("100.64.0.3").AsSlice()
		}
		f.put(t, oplog.EntityNode, nodeB, tChange, fields)
		return f.state(t, f.ops)
	}

	cases := []struct {
		name     string
		setup    func(t *testing.T) (*State, IssuerSecrets, []byte)
		sinkAddr []byte
	}{
		{
			name: "other_bucket_bad_fp",
			setup: func(t *testing.T) (*State, IssuerSecrets, []byte) {
				f := newFixture(t)
				st := buildState(t, true, []byte("other"), "p-bad-fp", map[string]bundle.Scalar{
					ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("b.example.com"), ParamFP: bundle.Text("edge"),
				})
				return st, f.sec, foreignIP.AsSlice()
			},
		},
		{
			name: "other_bucket_bad_xhttp_mode",
			setup: func(t *testing.T) (*State, IssuerSecrets, []byte) {
				f := newFixture(t)
				st := buildState(t, true, []byte("other"), "p-bad-xhttp", map[string]bundle.Scalar{
					ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("b.example.com"),
					ParamNetwork: bundle.Text("xhttp"), ParamMode: bundle.Text("stream-one"),
				})
				return st, f.sec, foreignIP.AsSlice()
			},
		},
		{
			name: "unbucketed_bad_fp",
			setup: func(t *testing.T) (*State, IssuerSecrets, []byte) {
				f := newFixture(t)
				st := buildState(t, true, nil, "p-unb-bad", map[string]bundle.Scalar{
					ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("b.example.com"), ParamFP: bundle.Text("edge"),
				})
				return st, f.sec, foreignIP.AsSlice()
			},
		},
		{
			name: "other_bucket_unserved_trojan",
			setup: func(t *testing.T) (*State, IssuerSecrets, []byte) {
				f := newFixture(t)
				st := buildState(t, true, []byte("other"), "p-trojan", nil)
				return st, f.sec, foreignIP.AsSlice()
			},
		},
		{
			name: "other_bucket_no_overlay",
			setup: func(t *testing.T) (*State, IssuerSecrets, []byte) {
				f := newFixture(t)
				st := buildState(t, false, []byte("other"), "p-bad-fp", map[string]bundle.Scalar{
					ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("b.example.com"), ParamFP: bundle.Text("edge"),
				})
				return st, f.sec, foreignIP.AsSlice()
			},
		},
		{
			name: "ipv4_mapped_v6_probe_sink",
			setup: func(t *testing.T) (*State, IssuerSecrets, []byte) {
				f := newFixture(t)
				st := buildState(t, true, []byte("other"), "p-bad-fp", map[string]bundle.Scalar{
					ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("b.example.com"), ParamFP: bundle.Text("edge"),
				})
				mapped := netip.MustParseAddr("::ffff:" + foreignIP.String()).AsSlice()
				return st, f.sec, mapped
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, sec, sinkAddr := tc.setup(t)
			vin := fixtureView()
			vin.ProbeSink = &bundle.ProbeSink{Address: sinkAddr, Port: 8080}
			if _, err := bundle.Project(Model(st, vin), vin.Variant, devA, vin.Bucket); err == nil {
				t.Fatalf("bundle.Project(Model(...)) leaked foreign endpoint address %x via ProbeSink", sinkAddr)
			}
			if _, _, err := DeviceBundle(st, sec, devA, vin, tNow); err == nil {
				t.Fatalf("DeviceBundle leaked foreign endpoint address %x via ProbeSink", sinkAddr)
			}
			bc := must(NewBundleCompiler(st, sec, vin, tNow))
			if _, _, err := bc.Compile([]byte("nope")); !errors.Is(err, ErrNoDevice) {
				t.Fatalf("Compile(unknown): got %v, want ErrNoDevice", err)
			}
			if _, _, err := bc.Compile(devA); err == nil {
				t.Fatalf("BundleCompiler.Compile leaked foreign endpoint address %x via ProbeSink", sinkAddr)
			}
		})
	}

	// Loopback ProbeSink still works when foreign endpoints have bad fp.
	f := newFixture(t)
	st := buildState(t, true, []byte("other"), "p-bad-fp", map[string]bundle.Scalar{
		ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("b.example.com"), ParamFP: bundle.Text("edge"),
	})
	vin := fixtureView()
	vin.ProbeSink = &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: 8080}
	if _, _, err := DeviceBundle(st, f.sec, devA, vin, tNow); err != nil {
		t.Fatalf("loopback ProbeSink failed: %v", err)
	}
}

func TestDeviceBundleEdgesAndPathsWithFilteredEndpoints(t *testing.T) {
	// 1. Edges from another bucket's node must stay hidden even when its endpoints are filtered out.
	f := newFixture(t)
	nodeB := idOf("node B")
	f.put(t, oplog.EntityTransportProfile, []byte("p-bad"), tChange, map[uint64]any{
		oplog.ProfileProtocol: ProtoVLESS,
		oplog.ProfileParams:   map[string]bundle.Scalar{ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("b.example.com"), ParamFP: bundle.Text("edge")},
	})
	f.put(t, oplog.EntityNode, nodeB, tChange, map[uint64]any{
		1: rep(0x05), 2: rep(0x06), 3: []any{"entry"}, 4: netip.MustParseAddr("100.64.0.3").AsSlice(),
		5: []any{endpoint("b-bad", "198.51.100.30", 443, "p-bad", []byte("other"))},
		8: map[uint64]any{1: rep(0x55), 2: []any{[]byte{0x02}}},
	})
	st := f.state(t, f.ops)
	vin := fixtureView()
	vin.Edges = []bundle.ModelEdge{
		{From: nodeE, To: nodeX, Estimate: bundle.Estimate{RTTp50: 10, NotAfter: uint64(tLater) * 1000}},
		{From: nodeB, To: nodeX, Estimate: bundle.Estimate{RTTp50: 10, NotAfter: uint64(tLater) * 1000}},
	}
	v, _, err := DeviceBundle(st, f.sec, devA, vin, tNow)
	if err != nil {
		t.Fatal(err)
	}
	pm := must(bundle.Project(Model(st, vin), vin.Variant, devA, vin.Bucket))
	if !reflect.DeepEqual(v, pm) {
		t.Fatal("bundle.Project(Model(...)) view differs from DeviceBundle")
	}
	bc := must(NewBundleCompiler(st, f.sec, vin, tNow))
	bv, _, err := bc.Compile(devA)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v, bv) {
		t.Fatal("BundleCompiler view differs from DeviceBundle")
	}
	if len(v.Edges) != 1 || !bytes.Equal(v.Edges[0].From, nodeE) {
		t.Fatalf("view.Edges = %+v, want only edge from nodeE (nodeB must be hidden)", v.Edges)
	}

	// 2. When all bucket-local endpoints on nodeE are filtered out (bad fp), paths, gateway exits, and cross-bucket edges stay consistent and pass CheckView.
	f2 := newFixture(t)
	badFP := map[string]bundle.Scalar{ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("www.example.com"), ParamFP: bundle.Text("edge")}
	f2.put(t, oplog.EntityTransportProfile, []byte("p-vision"), tChange, map[uint64]any{oplog.ProfileProtocol: ProtoVLESS, oplog.ProfileParams: badFP})
	f2.put(t, oplog.EntityTransportProfile, []byte("p-xhttp"), tChange, map[uint64]any{
		oplog.ProfileProtocol: ProtoVLESS,
		oplog.ProfileParams:   map[string]bundle.Scalar{ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("www.example.com"), ParamNetwork: bundle.Text("xhttp"), ParamMode: bundle.Text("packet-up"), ParamFP: bundle.Text("edge")},
	})
	f2.put(t, oplog.EntityNode, nodeE, tChange, map[uint64]any{
		1: rep(0x01), 2: rep(0x02), 3: []any{"entry"}, 4: netip.MustParseAddr("100.64.0.1").AsSlice(),
		5: []any{
			endpoint("e-other", "198.51.100.99", 443, "p-bad-other", []byte("other")),
			endpoint("e-vision", "192.0.2.10", 443, "p-vision", bucket),
			endpoint("e-xhttp", "192.0.2.10", 2053, "p-xhttp", bucket),
		},
		8: map[uint64]any{1: rep(0x11), 2: []any{[]byte{0xab, 0xcd}}},
	})
	f2.put(t, oplog.EntityTransportProfile, []byte("p-bad-other"), tChange, map[uint64]any{
		oplog.ProfileProtocol: ProtoVLESS,
		oplog.ProfileParams:   map[string]bundle.Scalar{ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("other.example.com"), ParamFP: bundle.Text("edge")},
	})
	st2 := f2.state(t, f2.ops)
	pid := must(extsub.ProviderDomainID("prov", resA))
	vin2 := fixtureView()
	vin2.Edges = []bundle.ModelEdge{{From: nodeE, To: nodeX, Estimate: bundle.Estimate{RTTp50: 10, NotAfter: uint64(tLater) * 1000}}}
	vin2.Gateway = []GatewaySeat{{
		Resource: resA, Seat: 0, Epoch: 1, Gateway: nodeE, Beneficiary: userU1, Provider: pid,
		Endpoints: []extsub.ExternalEndpoint{ssEndpoint(1)},
	}}
	for _, variant := range []bundle.Variant{bundle.VariantLogical, bundle.VariantPaths} {
		vin2.Variant = variant
		if variant == bundle.VariantPaths {
			vin2.Paths = []bundle.ModelPath{{ID: []byte("path-ex"), Entry: nodeE, Exit: nodeX, Token: []byte("tok")}}
		}
		v2, c2, err := DeviceBundle(st2, f2.sec, devA, vin2, tNow)
		if err != nil {
			t.Fatalf("variant %d: %v", variant, err)
		}
		pm2, err := bundle.Project(Model(st2, vin2), vin2.Variant, devA, vin2.Bucket)
		if err != nil {
			t.Fatalf("variant %d Project(Model): %v", variant, err)
		}
		if !reflect.DeepEqual(v2, pm2) {
			t.Fatalf("variant %d: bundle.Project(Model(...)) differs from DeviceBundle", variant)
		}
		if len(v2.Entries) != 0 || len(v2.Paths) != 0 || len(v2.Edges) != 0 || len(c2.Creds) != 0 {
			t.Fatalf("variant %d: got entries=%d paths=%d edges=%d creds=%d, want all 0",
				variant, len(v2.Entries), len(v2.Paths), len(v2.Edges), len(c2.Creds))
		}
		if slices.ContainsFunc(v2.Nodes, func(n bundle.LogicalNode) bool { return bytes.Equal(n.Ref, ExtExitRef(resA, 0)) }) {
			t.Fatalf("variant %d: gateway exit leaked when entry had only filtered endpoints", variant)
		}
	}

	// 3. A filtered IPv6 endpoint must not contribute CapIPv6 to its LogicalNode.
	f3 := newFixture(t)
	f3.put(t, oplog.EntityTransportProfile, []byte("p-v6-bad"), tChange, map[uint64]any{
		oplog.ProfileProtocol: ProtoVLESS,
		oplog.ProfileParams:   map[string]bundle.Scalar{ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("v6.example.com"), ParamFP: bundle.Text("edge")},
	})
	f3.put(t, oplog.EntityNode, nodeE, tChange, map[uint64]any{
		1: rep(0x01), 2: rep(0x02), 3: []any{"entry"}, 4: netip.MustParseAddr("100.64.0.1").AsSlice(),
		5: []any{
			endpoint("e-awg", "192.0.2.10", 51820, "p-awg", bucket),
			endpoint("e-v6-bad", "2001:db8::1", 443, "p-v6-bad", bucket),
		},
		8:  map[uint64]any{1: rep(0x11), 2: []any{[]byte{0xab, 0xcd}}},
		10: map[uint64]any{1: rep(0x33), 2: pool4.String(), 3: pool6.String()},
	})
	v3, _, err := DeviceBundle(f3.state(t, f3.ops), f3.sec, devA, fixtureView(), tNow)
	if err != nil {
		t.Fatal(err)
	}
	pm3 := must(bundle.Project(Model(f3.state(t, f3.ops), fixtureView()), bundle.VariantLogical, devA, bucket))
	if !reflect.DeepEqual(v3, pm3) {
		t.Fatal("bundle.Project(Model(...)) view differs from DeviceBundle on CapIPv6 filtering")
	}
	for _, n := range v3.Nodes {
		if bytes.Equal(n.Ref, nodeE) && n.Caps&CapIPv6 != 0 {
			t.Fatalf("nodeE Caps = %#x unexpectedly includes CapIPv6 from filtered endpoint", n.Caps)
		}
	}
}

// TestModelFullBucketBoundariesAcrossBuckets verifies that a single Model(st, vin)
// preserves full-model bucket boundaries when projected directly by callers outside
// view.go across multiple buckets, even when endpoints fail client/server filtering.
func TestModelFullBucketBoundariesAcrossBuckets(t *testing.T) {
	f := newFixture(t)
	nodeB := idOf("node B multi")
	f.put(t, oplog.EntityTransportProfile, []byte("p-bad-b"), tChange, map[uint64]any{
		oplog.ProfileProtocol: ProtoVLESS,
		oplog.ProfileParams: map[string]bundle.Scalar{
			ParamSecurity: bundle.Text("reality"), ParamSNI: bundle.Text("b.example.com"), ParamFP: bundle.Text("edge"),
		},
	})
	f.put(t, oplog.EntityNode, nodeB, tChange, map[uint64]any{
		1: rep(0x05), 2: rep(0x06), 3: []any{"entry"}, 4: netip.MustParseAddr("100.64.0.3").AsSlice(),
		5: []any{endpoint("b-bad", "198.51.100.31", 443, "p-bad-b", []byte("bucket-b"))},
		8: map[uint64]any{1: rep(0x55), 2: []any{[]byte{0x02}}},
	})
	st := f.state(t, f.ops)

	// Build Model once with a neutral ViewInput (ProbeSink/Edges set on the model
	// directly, simulating an external caller of compile.Model + bundle.Project).
	vin := fixtureView()
	vin.Bucket = nil
	vin.ProbeSink = &bundle.ProbeSink{Address: []byte{198, 51, 100, 31}, Port: 8080}
	vin.Edges = []bundle.ModelEdge{
		{From: nodeE, To: nodeX, Estimate: bundle.Estimate{RTTp50: 10, NotAfter: uint64(tLater) * 1000}},
		{From: nodeB, To: nodeX, Estimate: bundle.Estimate{RTTp50: 10, NotAfter: uint64(tLater) * 1000}},
	}
	m := Model(st, vin)

	// Projecting for "default" must reject ProbeSink leaking bucket-b's filtered endpoint IP.
	if _, err := bundle.Project(m, bundle.VariantLogical, devA, []byte("default")); err == nil {
		t.Fatal("bundle.Project(Model(...)) leaked filtered bucket-b IP via ProbeSink to default bucket")
	}

	// Without the conflicting ProbeSink, projecting for "default" must still drop edges from nodeB,
	// and projecting for "bucket-b" must omit b-bad from Entries and drop edges from nodeE.
	m.ProbeSink = &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: 8080}
	vDef, err := bundle.Project(m, bundle.VariantLogical, devA, []byte("default"))
	if err != nil {
		t.Fatalf("project default: %v", err)
	}
	if len(vDef.Edges) != 1 || !bytes.Equal(vDef.Edges[0].From, nodeE) {
		t.Fatalf("default edges = %+v, want only edge from nodeE", vDef.Edges)
	}
	vB, err := bundle.Project(m, bundle.VariantLogical, devA, []byte("bucket-b"))
	if err != nil {
		t.Fatalf("project bucket-b: %v", err)
	}
	if len(vB.Entries) != 0 {
		t.Fatalf("bucket-b entries = %+v, want filtered endpoint b-bad omitted", vB.Entries)
	}
	// nodeE belongs to "default" so its edge is hidden from "bucket-b"; nodeB has
	// no endpoint outside "bucket-b", so as a logical node its edge may remain.
	if len(vB.Edges) != 1 || !bytes.Equal(vB.Edges[0].From, nodeB) {
		t.Fatalf("bucket-b edges = %+v, want only edge from nodeB (nodeE must be hidden)", vB.Edges)
	}

	// If nodeB also owns a filtered endpoint in "bucket-c", projecting for
	// "bucket-b" must now drop nodeB's edge as well.
	f.put(t, oplog.EntityNode, nodeB, tChange+1, map[uint64]any{
		1: rep(0x05), 2: rep(0x06), 3: []any{"entry"}, 4: netip.MustParseAddr("100.64.0.3").AsSlice(),
		5: []any{
			endpoint("b-bad", "198.51.100.31", 443, "p-bad-b", []byte("bucket-b")),
			endpoint("b-bad-c", "198.51.100.32", 443, "p-bad-b", []byte("bucket-c")),
		},
		8: map[uint64]any{1: rep(0x55), 2: []any{[]byte{0x02}}},
	})
	m2 := Model(f.state(t, f.ops), vin)
	m2.ProbeSink = &bundle.ProbeSink{Address: []byte{127, 0, 0, 1}, Port: 8080}
	vB2, err := bundle.Project(m2, bundle.VariantLogical, devA, []byte("bucket-b"))
	if err != nil {
		t.Fatalf("project bucket-b with bucket-c endpoint: %v", err)
	}
	if len(vB2.Edges) != 0 {
		t.Fatalf("bucket-b edges with bucket-c endpoint = %+v, want empty", vB2.Edges)
	}
}

func TestSubscribeFingerprintDeterminism(t *testing.T) {
	f := newFixture(t)
	out := compileAll(t, f, f.state(t, f.ops), tNow)
	baseView, creds := out.views[string(devA)], out.creds[string(devA)]
	rv := slices.IndexFunc(baseView.Entries, func(e bundle.EntryPoint) bool {
		return e.Transport.Protocol == ProtoVLESS && text(e.Transport.Params, ParamNetwork) != "xhttp"
	})
	v := *baseView
	v.Entries = slices.Clone(baseView.Entries)
	e := v.Entries[rv]
	e.Transport.Params = maps.Clone(e.Transport.Params)
	e.Transport.Params[ParamFP] = bundle.Text("edge")
	e.Transport.Params["fingerprint"] = bundle.Text("ios")
	e.Transport.Params["client-fingerprint"] = bundle.Text("qq")
	v.Entries[rv] = e

	want := must(Subscribe(&v, creds))
	for range 20 {
		got := must(Subscribe(&v, creds))
		if !slices.Equal(got.Skipped, want.Skipped) {
			t.Fatalf("non-deterministic Skipped: got %q, want %q", got.Skipped, want.Skipped)
		}
	}
}
