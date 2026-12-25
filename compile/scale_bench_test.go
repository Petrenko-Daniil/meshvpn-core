package compile

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/node"
	"meshvpn.local/core/oplog"
)

const benchScaleDevices = 10_000

func benchScaleState(tb testing.TB, n int) (*State, IssuerSecrets, ViewInput, [][]byte) {
	tb.Helper()
	netID := rep(0x10)
	sec := IssuerSecrets{
		PseudoSecret: must(creds.PseudoSecret(master, netID)),
		CredSecrets:  map[uint64][]byte{0: must(creds.CredSecret(master, netID, 0))},
	}
	st := &State{
		NetworkID:     netID,
		OverlayPrefix: netip.MustParsePrefix(overlay),
		Profiles: []Profile{
			{ID: []byte("p-vision"), Protocol: "vless", Params: map[string]bundle.Scalar{
				"security": bundle.Text("reality"), "sni": bundle.Text("www.example.com"), "flow": bundle.Text("xtls-rprx-vision"),
			}},
			{ID: []byte("p-xhttp"), Protocol: "vless", Params: map[string]bundle.Scalar{
				"security": bundle.Text("reality"), "sni": bundle.Text("www.example.com"), "network": bundle.Text("xhttp"),
				"path": bundle.Text("/x7"), "mode": bundle.Text("packet-up"), "dest": bundle.Text("www.example.com:443"),
			}},
			{ID: []byte("p-hy2"), Protocol: "hysteria2", Params: map[string]bundle.Scalar{
				"sni": bundle.Text("www.example.org"),
			}},
			{ID: []byte("p-awg"), Protocol: "awg", Params: map[string]bundle.Scalar{
				"mtu": bundle.Uint(1380),
			}},
		},
		Nodes: []Node{
			{
				ID:      nodeE,
				Roles:   []string{RoleEntry},
				Overlay: netip.MustParseAddr("100.64.0.1"),
				Endpoints: []Endpoint{
					{Ref: []byte("e-awg"), Address: netip.MustParseAddr("192.0.2.10"), Port: 51820, Profile: []byte("p-awg"), Bucket: bucket},
					{Ref: []byte("e-hy2"), Address: netip.MustParseAddr("192.0.2.10"), Port: 443, Profile: []byte("p-hy2"), Bucket: bucket},
					{Ref: []byte("e-vision"), Address: netip.MustParseAddr("192.0.2.10"), Port: 443, Profile: []byte("p-vision"), Bucket: bucket},
					{Ref: []byte("e-xhttp"), Address: netip.MustParseAddr("192.0.2.10"), Port: 2053, Profile: []byte("p-xhttp"), Bucket: bucket},
				},
				Region:    "EU",
				Tags:      []string{"fast"},
				Reality:   &RealityPub{PublicKey: rep(0x11), ShortIDs: [][]byte{{0xab, 0xcd}}},
				Hysteria2: &Hysteria2Pub{CertSHA256: rep(0x22), PublicKey: bytes.Repeat([]byte{0x30}, 44)},
				AWG: &AWGPub{
					PublicKey: rep(0x33), Pool4: pool4, Pool6: pool6,
					Obfs: map[string]bundle.Scalar{
						"Jc": bundle.Uint(4), "Jmin": bundle.Uint(40), "Jmax": bundle.Uint(70),
						"S1": bundle.Uint(15), "S2": bundle.Uint(30),
						"H1": bundle.Uint(11), "H2": bundle.Uint(22), "H3": bundle.Uint(33), "H4": bundle.Uint(44),
					},
				},
			},
			{
				ID:        nodeX,
				Roles:     []string{RoleExit},
				Overlay:   netip.MustParseAddr("100.64.0.2"),
				Endpoints: []Endpoint{{Ref: []byte("x-vision"), Address: netip.MustParseAddr("198.51.100.20"), Port: 443, Profile: []byte("p-vision")}},
				Region:    "NL",
				Reality:   &RealityPub{PublicKey: rep(0x44), ShortIDs: [][]byte{{0x01}}},
			},
		},
		Users:   make([]User, n),
		Devices: make([]Device, n),
		Leases:  make([]Lease, n),
	}
	devIDs := make([][]byte, n)
	baseIP := pool4.Addr().As4()
	for i := range n {
		userID := make([]byte, creds.UserIDSize)
		binary.BigEndian.PutUint64(userID[8:], uint64(i+1)) //nolint:gosec // i >= 0
		devID := fmt.Appendf(nil, "dev-%08d", i)
		devIDs[i] = devID
		st.Users[i] = User{ID: userID, Status: UserActive, CChangedAt: tChange - 86_400}
		st.Devices[i] = Device{ID: devID, User: userID, Slot: 0, SlotGen: 0, CdChangedAt: tChange - 86_400}

		uid := must(creds.UID(sec.PseudoSecret, nodeE, userID))
		host := uint16(i + 2) //nolint:gosec // n <= 10_000, skips .0.0 and .0.1
		ip4 := baseIP
		ip4[2], ip4[3] = byte(host>>8), byte(host)
		id := oplog.AwgLeaseID(nodeE, uid, 0, 0)
		opHash := id
		st.Leases[i] = Lease{
			ID: id[:], Node: nodeE, UID: uid, Slot: 0, SlotGen: 0,
			IPv4: netip.AddrFrom4(ip4), HLC: uint64(tChange - 86_400), //nolint:gosec // constant
			Author: rep(0x02), OpHash: opHash[:], Anchored: true,
		}
	}
	return st, sec, fixtureView(), devIDs
}

func benchBuildViewsAndCreds(tb testing.TB, st *State, sec IssuerSecrets, vin ViewInput, devIDs [][]byte) ([]*bundle.ClientView, []*bundle.DeviceCreds) {
	tb.Helper()
	m := Model(st, vin)
	kn := must(creds.NodeKey(sec.CredSecrets[0], nodeE))
	views := make([]*bundle.ClientView, len(devIDs))
	dcs := make([]*bundle.DeviceCreds, len(devIDs))
	for i, devID := range devIDs {
		v := must(bundle.Project(m, vin.Variant, devID, vin.Bucket))
		u := &st.Users[i]
		l := &st.Leases[i]
		uid := l.UID
		var u16 [16]byte
		copy(u16[:], uid)
		userKey := node.FormatUserKey(u16, 0)
		dc := &bundle.DeviceCreds{Version: 1, DeviceID: bytes.Clone(devID), Creds: make([]bundle.NodeCred, len(v.Entries))}
		for j, e := range v.Entries {
			_, proto := must2(kindOf(e.Transport))
			raw := must(creds.Cred(kn, uid, 0, u.CredGen, 0, 0))
			c := must(creds.Derive(raw, proto, ""))
			nc := bundle.NodeCred{Target: bytes.Clone(e.Ref), User: userKey}
			switch proto {
			case creds.VLESS:
				nc.Secret, _ = hex.DecodeString(strings.ReplaceAll(c.UUID, "-", ""))
			case creds.Hysteria2:
				nc.Secret = []byte(c.Password)
			case creds.AWG:
				nc.Addr4 = l.IPv4.AsSlice()
				nc.Secret, _ = base64.StdEncoding.DecodeString(c.PrivateKey)
			}
			dc.Creds[j] = nc
		}
		views[i] = v
		dcs[i] = dc
	}
	return views, dcs
}

// BenchmarkDeviceBundleOne10k compiles one DeviceBundle in a 10k-device state.
func BenchmarkDeviceBundleOne10k(b *testing.B) {
	st, sec, vin, devIDs := benchScaleState(b, benchScaleDevices)
	b.ResetTimer()
	for b.Loop() {
		if _, _, err := DeviceBundle(st, sec, devIDs[0], vin, tNow); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkBundleCompilerAWG1k measures warm BundleCompiler.Compile latency on
// a 1,000-device state with an AmneziaWG endpoint and lease.
func BenchmarkBundleCompilerAWG1k(b *testing.B) {
	st, sec, vin, devIDs := benchScaleState(b, 1_000)
	bc, err := NewBundleCompiler(st, sec, vin, tNow)
	if err != nil {
		b.Fatal(err)
	}
	// Warm nodeKeys and awgBooks caches before timing.
	if _, _, err := bc.Compile(devIDs[0]); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, _, err := bc.Compile(devIDs[0]); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDeviceBundlesAll10k compiles bundles for all 10k devices via
// BundleCompiler.
func BenchmarkDeviceBundlesAll10k(b *testing.B) {
	st, sec, vin, devIDs := benchScaleState(b, benchScaleDevices)
	b.ResetTimer()
	for b.Loop() {
		bc, err := NewBundleCompiler(st, sec, vin, tNow)
		if err != nil {
			b.Fatal(err)
		}
		for _, devID := range devIDs {
			if _, _, err := bc.Compile(devID); err != nil {
				b.Fatal(err)
			}
		}
	}
}

// BenchmarkSubscribeAll10k renders subscriptions for all 10k devices.
func BenchmarkSubscribeAll10k(b *testing.B) {
	st, sec, vin, devIDs := benchScaleState(b, benchScaleDevices)
	views, dcs := benchBuildViewsAndCreds(b, st, sec, vin, devIDs)
	b.ResetTimer()
	for b.Loop() {
		for i := range views {
			if _, err := Subscribe(views[i], dcs[i]); err != nil {
				b.Fatal(err)
			}
		}
	}
}
