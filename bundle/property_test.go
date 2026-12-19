package bundle

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"meshvpn.local/core/cbor"
	"meshvpn.local/core/crypto"
	"meshvpn.local/spec/vectors"
	"pgregory.net/rapid"
)

// ---- fixtures from the vectors ---------------------------------------------------

// fixtureSeed is seed(name) of spec/vectors/bundle/gen_reference.py.
func fixtureSeed(name string) []byte {
	h := crypto.Sum([]byte("meshvpn bundle test vectors, public seed: " + name))
	return h[:]
}

type fixture struct {
	bundle   *NetworkBundle // valid-device bundle of bundle/verify
	raw      []byte
	recip    Recipient
	now      uint64
	issuer   crypto.PrivateKey
	devicePK crypto.BoxPublicKey
	model    *Model // model of bundle/project logical-bucket-a
}

func loadFixture(t testing.TB) *fixture {
	t.Helper()
	tt, ok := t.(*testing.T)
	if !ok {
		t.Fatal("loadFixture needs *testing.T")
	}
	s := vectors.MustLoad(t, "bundle/verify")
	c, ok := s.Case("valid-device")
	if !ok {
		t.Fatal("no valid-device case")
	}
	f := &fixture{}
	var raw, pinned, aud, sk vectors.Hex
	var kind uint8
	c.MustInput(t, "bundle", &raw)
	c.MustInput(t, "pinned_network_id", &pinned)
	c.MustInput(t, "audience_kind", &kind)
	c.MustInput(t, "audience_id", &aud)
	c.MustInput(t, "device_sk", &sk)
	c.MustInput(t, "now", &f.now)
	f.raw = raw
	f.recip = Recipient{NetworkID: pinned, Kind: kind, ID: aud, BoxKey: sk}
	var err error
	if f.bundle, err = DecodeBundle(raw); err != nil {
		t.Fatal(err)
	}
	if f.issuer, err = crypto.NewKeyFromSeed(fixtureSeed("issuer")); err != nil {
		t.Fatal(err)
	}
	var dsk crypto.BoxPrivateKey
	copy(dsk[:], sk)
	f.devicePK = dsk.Public()
	pc, ok := vectors.MustLoad(t, "bundle/project").Case("logical-bucket-a")
	if !ok {
		t.Fatal("no logical-bucket-a case")
	}
	f.model, _, _, _ = loadProjectCase(tt, pc)
	return f
}

// byteReader is an io.Reader over drawn bytes (deterministic randomness).
type byteReader struct{ b []byte }

func (r *byteReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(r.b) == 0 {
			h := crypto.Sum(append([]byte("refill"), p[:n]...))
			r.b = h[:]
		}
		k := copy(p[n:], r.b)
		r.b = r.b[k:]
		n += k
	}
	return n, nil
}

// ---- encode ∘ decode = identity ---------------------------------------------------

func genRef(t *rapid.T, label string) []byte {
	return []byte(rapid.StringMatching(`[a-z0-9/]{1,12}`).Draw(t, label))
}

func genUnknown(t *rapid.T, label string, firstFree uint64) cbor.Unknown {
	n := rapid.IntRange(0, 2).Draw(t, label+"#n")
	if n == 0 {
		return nil
	}
	u := cbor.Unknown{}
	for i := range n {
		k := firstFree + rapid.Uint64Range(0, 40).Draw(t, fmt.Sprintf("%s#k%d", label, i))
		var v any
		switch rapid.IntRange(0, 3).Draw(t, fmt.Sprintf("%s#t%d", label, i)) {
		case 0:
			v = rapid.Uint64().Draw(t, label+"#u")
		case 1:
			v = rapid.SliceOf(rapid.Byte()).Draw(t, label+"#b")
		case 2:
			v = rapid.String().Draw(t, label+"#s")
		default:
			v = []any{uint64(1), "x", true, nil}
		}
		raw, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		u[k] = raw
	}
	return u
}

func genTransport(t *rapid.T, label string) Transport {
	tr := Transport{Protocol: rapid.SampledFrom([]string{"vless", "trojan", "hysteria2", "awg"}).Draw(t, label+"#p")}
	for i := range rapid.IntRange(0, 3).Draw(t, label+"#np") {
		if tr.Params == nil {
			tr.Params = map[string]Scalar{}
		}
		k := rapid.StringMatching(`[a-z]{1,6}`).Draw(t, fmt.Sprintf("%s#k%d", label, i))
		switch rapid.IntRange(0, 3).Draw(t, label+"#vt") {
		case 0:
			tr.Params[k] = Text(rapid.String().Draw(t, label+"#vs"))
		case 1:
			tr.Params[k] = Bytes(rapid.SliceOf(rapid.Byte()).Draw(t, label+"#vb"))
		case 2:
			tr.Params[k] = Uint(rapid.Uint64().Draw(t, label+"#vu"))
		default:
			tr.Params[k] = Bool(rapid.Bool().Draw(t, label+"#vbo"))
		}
	}
	tr.Unknown = genUnknown(t, label+"#unk", 3)
	return tr
}

func genEstimate(t *rapid.T, label string) Estimate {
	return Estimate{
		RTTp50: rapid.Uint32().Draw(t, label+"#p50"), RTTp95: rapid.Uint32().Draw(t, label+"#p95"),
		LossPPM: rapid.Uint32Range(0, maxPPM).Draw(t, label+"#loss"), NotAfter: rapid.Uint64().Draw(t, label+"#na"),
		Unknown: genUnknown(t, label+"#unk", 7),
	}
}

func optBytes(t *rapid.T, label string) []byte {
	b := rapid.SliceOfN(rapid.Byte(), 0, 8).Draw(t, label)
	if len(b) == 0 {
		return nil
	}
	return b
}

// genView draws an arbitrary (not necessarily §6-valid) ClientView in the
// encoder's form.
func genView(t *rapid.T) *ClientView {
	v := &ClientView{
		Version: rapid.Uint8().Draw(t, "version"), DeviceID: genRef(t, "device"), Bucket: genRef(t, "bucket"),
		Entries: []EntryPoint{}, Nodes: []LogicalNode{},
	}
	for i := range rapid.IntRange(0, 3).Draw(t, "entries") {
		l := fmt.Sprintf("entry%d", i)
		v.Entries = append(v.Entries, EntryPoint{
			Ref: genRef(t, l+"ref"), Node: genRef(t, l+"node"), Bucket: genRef(t, l+"bucket"),
			Address: rapid.SliceOfN(rapid.Byte(), 0, 16).Draw(t, l+"addr"), Port: rapid.Uint16().Draw(t, l+"port"),
			Transport: genTransport(t, l+"tr"), NotAfter: rapid.Uint64().Draw(t, l+"na"),
			Unknown: genUnknown(t, l+"unk", 8),
		})
	}
	for i := range rapid.IntRange(0, 3).Draw(t, "nodes") {
		l := fmt.Sprintf("node%d", i)
		n := LogicalNode{Ref: genRef(t, l+"ref"), Overlay: genRef(t, l+"ov"),
			Region: rapid.StringMatching(`[A-Z]{0,2}`).Draw(t, l+"region"), Caps: rapid.Uint64().Draw(t, l+"caps")}
		for j := range rapid.IntRange(0, 2).Draw(t, l+"inb") {
			n.Inbounds = append(n.Inbounds, OverlayInbound{Ref: genRef(t, fmt.Sprintf("%sin%d", l, j)),
				Port: rapid.Uint16().Draw(t, l+"inport"), Transport: genTransport(t, l+"intr")})
		}
		for j := range rapid.IntRange(0, 2).Draw(t, l+"tags") {
			n.Tags = append(n.Tags, rapid.String().Draw(t, fmt.Sprintf("%stag%d", l, j)))
		}
		v.Nodes = append(v.Nodes, n)
	}
	for i := range rapid.IntRange(0, 2).Draw(t, "paths") {
		l := fmt.Sprintf("path%d", i)
		p := CandidatePath{ID: genRef(t, l+"id"), Entry: genRef(t, l+"entry"), Exit: genRef(t, l+"exit"),
			Token: optBytes(t, l+"token"), NotAfter: rapid.Uint64().Draw(t, l+"na")}
		for j := range rapid.IntRange(0, 2).Draw(t, l+"hops") {
			p.Hops = append(p.Hops, genRef(t, fmt.Sprintf("%shop%d", l, j)))
		}
		if rapid.Bool().Draw(t, l+"hasest") {
			e := genEstimate(t, l+"est")
			p.Estimate = &e
		}
		v.Paths = append(v.Paths, p)
	}
	for i := range rapid.IntRange(0, 2).Draw(t, "edges") {
		l := fmt.Sprintf("edge%d", i)
		v.Edges = append(v.Edges, EdgeEstimate{From: genRef(t, l+"f"), To: genRef(t, l+"t"), Estimate: genEstimate(t, l+"e")})
	}
	for i := range rapid.IntRange(0, 2).Draw(t, "classes") {
		l := fmt.Sprintf("class%d", i)
		v.ExitClasses = append(v.ExitClasses, ExitClass{Name: rapid.String().Draw(t, l), Exits: [][]byte{genRef(t, l+"x")}})
	}
	v.Tactics = Tactics{
		SoftExpiryMs: rapid.Uint64().Draw(t, "soft"),
		Probe:        ProbeBudget{HandshakesPerHour: rapid.Uint32().Draw(t, "hs"), BytesPerHour: rapid.Uint64().Draw(t, "bph")},
		Switching:    Switching{MaxHops: rapid.Uint8().Draw(t, "maxhops")},
		WarmStandby:  rapid.Bool().Draw(t, "warm"),
		Unknown:      genUnknown(t, "tactics", 8),
	}
	if rapid.Bool().Draw(t, "nesting") {
		v.Tactics.Nesting = []Pair{{"vless", "hysteria2"}}
	}
	if rapid.Bool().Draw(t, "sink") {
		v.ProbeSink = &ProbeSink{Address: optBytes(t, "sinkaddr"), Port: rapid.Uint16().Draw(t, "sinkport")}
		if rapid.Bool().Draw(t, "sinkpaths") {
			v.ProbeSink.Paths = []string{"/ping"}
		}
	}
	v.Unknown = genUnknown(t, "view", 11)
	return v
}

func TestPropertyEncodeDecodeIdentity(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		v := genView(t)
		raw, err := v.Encode()
		if err != nil {
			t.Fatal(err)
		}
		var back ClientView
		if err := cbor.Unmarshal(raw, &back); err != nil {
			t.Fatalf("decode own encoding: %v", err)
		}
		again, err := back.Encode()
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("decode∘encode differs: %v\n%x\n%x", err, raw, again)
		}
		// A full bundle carrying the view round-trips too.
		b := &NetworkBundle{Version: 1, NetworkID: make([]byte, 32), Audience: Audience{Kind: 1, ID: v.DeviceID},
			Seq: 1, NotAfter: 1, Chain: [][]byte{{0xa0}}, ChainHead: make([]byte, 32), SealedView: bytes.Repeat([]byte{0x5a}, 64),
			DeviceCreds: []byte{1}, Unknown: genUnknown(t, "bundle", 24)}
		braw, err := b.Encode()
		if err != nil {
			t.Fatal(err)
		}
		var bb NetworkBundle
		if err := cbor.Unmarshal(braw, &bb); err != nil {
			t.Fatal(err)
		}
		if again, _ := bb.Encode(); !bytes.Equal(again, braw) {
			t.Fatal("bundle decode∘encode differs")
		}
		// NodeSlots and DeviceCreds (with BundleToken) round-trip too.
		ns := &NodeSlots{
			SecretGen:  rapid.Uint64Range(0, MaxGeneration).Draw(t, "sgen"),
			GRotatedAt: rapid.Uint64Range(0, MaxGeneration).Draw(t, "grot"),
			GGrace:     rapid.Uint64Range(0, MaxGeneration).Draw(t, "ggrace"),
			Slots: []NodeSlot{{
				UID:         rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "uid"),
				Slot:        rapid.Uint64Range(0, MaxGeneration).Draw(t, "slot"),
				CredGen:     rapid.Uint64Range(0, MaxGeneration).Draw(t, "cgen"),
				CChangedAt:  rapid.Uint64Range(0, MaxGeneration).Draw(t, "cchg"),
				CGrace:      rapid.Uint64Range(0, MaxGeneration).Draw(t, "cgrc"),
				SlotGen:     rapid.Uint64Range(0, MaxGeneration).Draw(t, "dgen"),
				CdChangedAt: rapid.Uint64Range(0, MaxGeneration).Draw(t, "dchg"),
				CdGrace:     rapid.Uint64Range(0, MaxGeneration).Draw(t, "dgrc"),
				Interval:    rapid.Uint64Range(0, MaxGeneration).Draw(t, "iv"),
				SoftExpiry:  rapid.Uint64Range(0, MaxGeneration).Draw(t, "se"),
				AWG: []NodeAwgPeer{{
					SlotGen: rapid.Uint64Range(0, MaxGeneration).Draw(t, "pgen"),
					IPv4:    rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(t, "pv4"),
					IPv6:    rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(t, "pv6"),
				}},
				Unknown: genUnknown(t, "slot", 12),
			}},
			Unknown: genUnknown(t, "nodeslots", 5),
		}
		nb := &NetworkBundle{
			Version: 1, NetworkID: make([]byte, 32), Audience: Audience{Kind: AudienceNode, ID: v.DeviceID},
			Seq: 1, NotAfter: 1, Chain: [][]byte{{0xa0}}, ChainHead: make([]byte, 32), NodeSlots: ns,
		}
		nbraw, err := nb.Encode()
		if err != nil {
			t.Fatal(err)
		}
		var nbb NetworkBundle
		if err := cbor.Unmarshal(nbraw, &nbb); err != nil {
			t.Fatal(err)
		}
		if again, _ := nbb.Encode(); !bytes.Equal(again, nbraw) {
			t.Fatal("node bundle with NodeSlots decode∘encode differs")
		}
		dc := &DeviceCreds{
			Version:     1,
			DeviceID:    v.DeviceID,
			Creds:       []NodeCred{},
			BundleToken: optBytes(t, "btok"),
			Unknown:     genUnknown(t, "dc", 5),
		}
		dcraw, err := dc.Encode()
		if err != nil {
			t.Fatal(err)
		}
		var dcb DeviceCreds
		if err := cbor.Unmarshal(dcraw, &dcb); err != nil {
			t.Fatal(err)
		}
		if again, _ := dcb.Encode(); !bytes.Equal(again, dcraw) {
			t.Fatal("DeviceCreds decode∘encode differs")
		}
	})
}

// ---- signed bundles: issue, verify, mutate ----------------------------------------

// issue builds a device bundle from the fixture's chain and model.
func (f *fixture) issue(t *rapid.T, rnd []byte) ([]byte, *NetworkBundle) {
	view, err := Project(f.model, VariantLogical, f.recip.ID, []byte("bucket-a"))
	if err != nil {
		t.Fatal(err)
	}
	var targets [][]byte
	for _, e := range view.Entries {
		targets = append(targets, e.Ref)
	}
	for _, n := range view.Nodes {
		for _, i := range n.Inbounds {
			targets = append(targets, i.Ref)
		}
	}
	slices.SortFunc(targets, bytes.Compare)
	creds := &DeviceCreds{Version: 1, DeviceID: f.recip.ID}
	for i, tg := range targets {
		if rapid.Bool().Draw(t, fmt.Sprintf("cred%d", i)) {
			creds.Creds = append(creds.Creds, NodeCred{Target: tg, Secret: rapid.SliceOfN(rapid.Byte(), 1, 32).Draw(t, "secret")})
		}
	}
	seq := rapid.Uint64Range(1, 1<<40).Draw(t, "seq")
	box, err := SealDeviceCreds(&byteReader{rnd}, f.devicePK, f.bundle.NetworkID, seq, creds)
	if err != nil {
		t.Fatal(err)
	}
	sealedView, err := SealDeviceView(&byteReader{rnd}, f.devicePK, f.bundle.NetworkID, seq, view)
	if err != nil {
		t.Fatal(err)
	}
	b := &NetworkBundle{
		Version: 1, NetworkID: f.bundle.NetworkID, Audience: f.bundle.Audience, Seq: seq,
		Created: f.now - 1000, NotAfter: f.now + rapid.Uint64Range(0, 1<<30).Draw(t, "ttl"),
		Chain: f.bundle.Chain, ChainHead: f.bundle.ChainHead, SealedView: sealedView, DeviceCreds: box,
	}
	if rapid.Bool().Draw(t, "mirrors") {
		b.Mirrors = []string{"https://mirror.example.net/b"}
	}
	if err := b.Sign(f.issuer); err != nil {
		t.Fatal(err)
	}
	raw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw, b
}

func TestPropertySignedBundleMutationFails(t *testing.T) {
	f := loadFixture(t)
	rapid.Check(t, func(t *rapid.T) {
		raw, b := f.issue(t, rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(t, "esk"))
		v, err := Verify(raw, f.recip, nil, f.now)
		if err != nil {
			t.Fatalf("issued bundle does not verify: %v", err)
		}
		if h, _ := b.Hash(); v.Result != ResultOK || v.BundleHash != h {
			t.Fatalf("result %s hash %x", v.Result, v.BundleHash)
		}
		// Re-delivery of the same bundle is a duplicate, an older seq is a rollback.
		local := &Local{Seq: b.Seq, BundleHash: v.BundleHash, Chain: v.ChainPath}
		if v2, err := Verify(raw, f.recip, local, f.now); err != nil || v2.Result != ResultDuplicate {
			t.Fatalf("duplicate: %v", err)
		}
		local.Seq++
		if _, err := Verify(raw, f.recip, local, f.now); Code(err) != CodeRollback {
			t.Fatalf("rollback: %v", err)
		}
		pos := rapid.IntRange(0, len(raw)-1).Draw(t, "pos")
		x := rapid.ByteRange(1, 255).Draw(t, "xor")
		mut := slices.Clone(raw)
		mut[pos] ^= x
		if _, err := Verify(mut, f.recip, nil, f.now); err == nil {
			t.Fatalf("bundle with byte %d ^= %#x verifies", pos, x)
		}
	})
}

// Bit flips spread over the whole valid-device vector bundle (header, chain,
// view, sealed creds, signatures) all fail verification. The stride keeps
// the test fast under -race; the rapid test above covers random positions.
func TestPropertyVectorBundleByteMutationFails(t *testing.T) {
	f := loadFixture(t)
	if _, err := Verify(f.raw, f.recip, nil, f.now); err != nil {
		t.Fatal(err)
	}
	step := 3
	if testing.Short() {
		step = 13
	}
	for pos := 0; pos < len(f.raw); pos += step {
		x := byte(1) << (pos % 8)
		mut := slices.Clone(f.raw)
		mut[pos] ^= x
		if _, err := Verify(mut, f.recip, nil, f.now); err == nil {
			t.Fatalf("byte %d ^= %#x still verifies", pos, x)
		}
	}
}

// ---- projection never leaks another bucket's endpoints ----------------------------

func TestPropertyProjectionNoForeignEndpoints(t *testing.T) {
	buckets := [][]byte{nil, []byte("bucket-a"), []byte("bucket-b"), []byte("bucket-c")}
	rapid.Check(t, func(t *rapid.T) {
		m := &Model{Tactics: Tactics{Switching: Switching{MaxHops: 4}}}
		addr := byte(0)
		nNodes := rapid.IntRange(1, 6).Draw(t, "nodes")
		for i := range nNodes {
			n := ModelNode{Ref: fmt.Appendf(nil, "n%d", i), Overlay: []byte{0xfd, 0, 0, byte(i)},
				Tags: []string{"t"}, Region: "EU"}
			for j := range rapid.IntRange(0, 3).Draw(t, fmt.Sprintf("eps%d", i)) {
				addr++
				// TEST-NET-3 addresses never occur in other encoded fields.
				n.Public = append(n.Public, ModelEndpoint{
					Ref:       fmt.Appendf(nil, "n%d/e%d", i, j),
					Bucket:    rapid.SampledFrom(buckets).Draw(t, "bucket"),
					Address:   []byte{203, 0, 113, addr},
					Port:      443,
					Transport: Transport{Protocol: "vless", Params: map[string]Scalar{"sni": Text("www.example.com")}},
				})
			}
			if rapid.Bool().Draw(t, fmt.Sprintf("inb%d", i)) {
				n.Inbounds = []OverlayInbound{{Ref: fmt.Appendf(nil, "n%d/ov", i), Port: 8443, Transport: Transport{Protocol: "vless"}}}
			}
			m.Nodes = append(m.Nodes, n)
		}
		ref := func(l string) []byte { return fmt.Appendf(nil, "n%d", rapid.IntRange(0, nNodes-1).Draw(t, l)) }
		for i := range rapid.IntRange(0, 8).Draw(t, "edges") {
			f, to := ref(fmt.Sprintf("ef%d", i)), ref(fmt.Sprintf("et%d", i))
			if bytes.Equal(f, to) || slices.ContainsFunc(m.Edges, func(e ModelEdge) bool {
				return bytes.Equal(e.From, f) && bytes.Equal(e.To, to)
			}) {
				continue
			}
			m.Edges = append(m.Edges, ModelEdge{From: f, To: to, Estimate: Estimate{RTTp50: 10, NotAfter: 1}, Link: "link:secret"})
		}
		for i := range rapid.IntRange(0, 4).Draw(t, "paths") {
			entry := ref(fmt.Sprintf("pe%d", i))
			p := ModelPath{ID: fmt.Appendf(nil, "p%d", i), Entry: entry, Exit: entry}
			if exit := ref(fmt.Sprintf("px%d", i)); !bytes.Equal(exit, entry) {
				p.Exit, p.Hops, p.Token = exit, [][]byte{exit}, fmt.Appendf(nil, "tok%d", i)
			}
			m.Paths = append(m.Paths, p)
		}
		m.ExitClasses = []ExitClass{{Name: "generic", Exits: [][]byte{ref("cls")}}}
		if rapid.Bool().Draw(t, "sink") {
			m.ProbeSink = &ProbeSink{Address: []byte{127, 0, 0, 1}, Port: 18080}
		}
		bucket := rapid.SampledFrom(buckets[1:]).Draw(t, "device bucket")
		variant := rapid.SampledFrom([]Variant{VariantLogical, VariantPaths}).Draw(t, "variant")
		v, err := Project(m, variant, []byte("dev"), bucket)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := v.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("link:secret")) {
			t.Fatal("link transport leaked")
		}
		mine, otherEntry := 0, map[string]bool{}
		for _, n := range m.Nodes {
			in := false
			for _, p := range n.Public {
				if bytes.Equal(p.Bucket, bucket) {
					mine++
					in = true
				}
			}
			for _, p := range n.Public {
				if !bytes.Equal(p.Bucket, bucket) {
					if bytes.Contains(raw, p.Address) {
						t.Fatalf("address %v of endpoint %s (bucket %q) leaked into a %q view", p.Address, p.Ref, p.Bucket, bucket)
					}
					if p.Bucket != nil && !in {
						otherEntry[string(n.Ref)] = true
					}
				}
			}
		}
		if len(v.Entries) != mine {
			t.Fatalf("%d entries, want %d", len(v.Entries), mine)
		}
		for _, e := range v.Entries {
			if !bytes.Equal(e.Bucket, bucket) {
				t.Fatalf("entry %s in bucket %q", e.Ref, e.Bucket)
			}
		}
		for _, e := range v.Edges {
			if otherEntry[string(e.From)] {
				t.Fatalf("edge from other-bucket entry %s", e.From)
			}
		}
	})
}
