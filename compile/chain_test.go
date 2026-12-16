package compile

import (
	"bytes"
	"errors"
	"testing"
)

func TestChainPathsInView(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	paths, err := ChainPaths(st, fixtureOverlay())
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 {
		t.Fatalf("got %d chain paths, want 1", len(paths))
	}
	p := paths[0]
	if !bytes.Equal(p.ID, ChainPathID(nodeE, nodeX)) || !bytes.Equal(p.Entry, nodeE) || !bytes.Equal(p.Exit, nodeX) ||
		len(p.Hops) != 1 || !bytes.Equal(p.Hops[0], nodeX) {
		t.Fatalf("chain path = %+v", p)
	}
	// The issued path reaches the device's view and passes CheckView.
	in := fixtureView()
	in.Paths = paths
	view, _, err := DeviceBundle(st, f.sec, devB, in, tNow)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, cp := range view.Paths {
		found = found || bytes.Equal(cp.ID, p.ID) && len(cp.Hops) == 1
	}
	if !found {
		t.Fatalf("chain path missing from view: %+v", view.Paths)
	}
	// Deterministic.
	again, _ := ChainPaths(st, fixtureOverlay())
	if len(again) != 1 || !bytes.Equal(again[0].ID, p.ID) {
		t.Fatal("ChainPaths is not deterministic")
	}
}

func TestChainPathsRejectsBadChains(t *testing.T) {
	f := newFixture(t)
	st := f.state(t, f.ops)
	for name, chains := range map[string][]Chain{
		"self":      {{Entry: nodeE, Exit: nodeE}},
		"two exits": {{Entry: nodeE, Exit: nodeX}, {Entry: nodeE, Exit: nodeX}},
	} {
		ov := fixtureOverlay()
		ov.Chains = chains
		if _, err := ChainPaths(st, ov); !errors.Is(err, ErrBadOverlay) {
			t.Errorf("%s: err = %v, want ErrBadOverlay", name, err)
		}
	}
	// An exit without the exit role yields no path.
	ov := fixtureOverlay()
	ov.Chains = []Chain{{Entry: nodeX, Exit: nodeE}}
	paths, err := ChainPaths(st, ov)
	if err != nil || len(paths) != 0 {
		t.Fatalf("chain to a non-exit: %v %v", paths, err)
	}
	if p, _ := ChainPaths(st, nil); p != nil {
		t.Fatal("nil overlay must give no paths")
	}
}
