package extsub

import (
	"bytes"
	"errors"
	"testing"
)

type fixedReader byte

func (r fixedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

func testCtx(kind string) ItemContext {
	return ItemContext{Secret: bytes.Repeat([]byte{1}, 32), NetworkID: bytes.Repeat([]byte{2}, 32),
		ResourceID: bytes.Repeat([]byte{3}, 16), Gen: 4, Kind: kind}
}

func TestSealOpenRoundTrip(t *testing.T) {
	c := testCtx(KindProfile)
	p := &DeviceProfile{Version: 1, HWID: "0123456789abcdef0123456789abcdef", UserAgent: "v2rayN/7.12.7"}
	w1, err := SealItem(fixedReader(7), c, p)
	if err != nil {
		t.Fatal(err)
	}
	w2, _ := SealItem(fixedReader(8), c, p)
	if bytes.Equal(w1, w2) {
		t.Fatal("different nonces must give different wires")
	}
	var back DeviceProfile
	if err := OpenItem(c, w1, &back); err != nil || back.HWID != p.HWID || back.UserAgent != p.UserAgent {
		t.Fatalf("open: %v %+v", err, back)
	}
	c2 := c
	c2.Kind = KindSource
	if err := OpenItem(c2, w1, &back); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("cross-kind open: %v", err)
	}
	if _, err := Seal(fixedReader(1), ItemContext{Kind: KindSource}, nil); Code(err) != CodeBadLength {
		t.Fatalf("empty context: %v", err)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	c := testCtx(KindSnapshot)
	snap := &ExternalSubSnapshot{Version: 1, ResourceID: c.ResourceID, FetchedAt: 1797724800,
		Health: HealthActive, ETag: `"x"`, UpdateIntervalS: 3600, SourceGen: 2,
		Endpoints: []ExternalEndpoint{{Ref: bytes.Repeat([]byte{9}, 16), Protocol: "trojan",
			Host: "edge.example.net", Port: 443, Creds: map[string]Scalar{"password": Text("example")}}}}
	env, err := SealSnapshot(fixedReader(5), c.Secret, c.NetworkID, c.Gen, snap)
	if err != nil {
		t.Fatal(err)
	}
	secret := func(g uint64) ([]byte, error) {
		if g != c.Gen {
			t.Fatalf("asked for gen %d", g)
		}
		return c.Secret, nil
	}
	back, g, err := OpenSnapshot(secret, c.NetworkID, c.ResourceID, env)
	if err != nil || g != c.Gen || back.ETag != snap.ETag || len(back.Endpoints) != 1 ||
		back.Endpoints[0].Creds["password"].Value() != "example" {
		t.Fatalf("open: %v %+v", err, back)
	}
	other := bytes.Repeat([]byte{4}, 16)
	if _, _, err := OpenSnapshot(secret, c.NetworkID, other, env); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("other resource: %v", err)
	}
	bad := *snap
	bad.Health = 9
	if _, err := SealSnapshot(fixedReader(5), c.Secret, c.NetworkID, c.Gen, &bad); Code(err) != CodeBadValue {
		t.Fatalf("invalid snapshot sealed: %v", err)
	}
}

func TestKeys(t *testing.T) {
	id := []byte{0xab, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff}
	for got, want := range map[string]string{
		SnapKey(id):                 "res/ab0100000000000000000000000000ff/snap",
		PaceKey(id):                 "pace/ab0100000000000000000000000000ff",
		UsageKey(id, 1797724800, 3): "usage/res/ab0100000000000000000000000000ff/1797724800/3",
		MonKey(id, 2):               "mon/ab0100000000000000000000000000ff/2",
		SeatKey(id, 0):              "seat/ab0100000000000000000000000000ff/0",
	} {
		if got != want {
			t.Errorf("%s != %s", got, want)
		}
	}
}
