package bundle

import (
	"bytes"
	"testing"
)

func TestProjectFullModelWithFilteredEndpointsAndNoIdentity(t *testing.T) {
	t.Parallel()

	tactics := Tactics{Switching: Switching{MaxHops: 3}}
	nodeA := []byte("node-a")
	nodeB := []byte("node-b")
	nodeNoID := []byte("node-no-id")
	nodeExit := []byte("node-exit")

	m := &Model{
		Nodes: []ModelNode{
			{
				Ref: nodeA, Overlay: []byte{100, 64, 0, 1},
				Public: []ModelEndpoint{
					{
						Ref: []byte("a-good"), Bucket: []byte("bucket-a"),
						Address: []byte{192, 0, 2, 1}, Port: 443,
						Transport: Transport{Protocol: "vless", Params: map[string]Scalar{"security": Text("reality"), "sni": Text("a.example")}},
					},
					{
						Ref: []byte("a-bad"), Bucket: []byte("bucket-a"),
						Address: []byte{192, 0, 2, 2}, Port: 8443,
						Filtered: true,
					},
				},
			},
			{
				Ref: nodeB, Overlay: []byte{100, 64, 0, 2},
				Public: []ModelEndpoint{
					{
						Ref: []byte("b-bad"), Bucket: []byte("bucket-b"),
						Address: []byte{198, 51, 100, 2}, Port: 443,
						Filtered: true,
					},
				},
			},
			{
				Ref: nodeNoID, NoIdentity: true,
				Public: []ModelEndpoint{
					{
						Ref: []byte("c-bad"), Bucket: []byte("bucket-c"),
						Address: []byte{203, 0, 113, 3}, Port: 443,
						Filtered: true,
					},
				},
			},
			{
				Ref: nodeExit, Overlay: []byte{100, 64, 0, 9}, Caps: 4,
			},
		},
		Edges: []ModelEdge{
			{From: nodeA, To: nodeExit, Estimate: Estimate{RTTp50: 10, NotAfter: 100}},
			{From: nodeB, To: nodeExit, Estimate: Estimate{RTTp50: 10, NotAfter: 100}},
			{From: nodeNoID, To: nodeExit, Estimate: Estimate{RTTp50: 10, NotAfter: 100}},
		},
		Tactics: tactics,
	}

	// Filtered endpoints do not enter Entries, NoIdentity nodes do not enter Nodes,
	// and edges from nodeB (whose only endpoint is filtered in bucket-b) stay hidden.
	v, err := Project(m, VariantLogical, []byte("dev"), []byte("bucket-a"))
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if len(v.Entries) != 1 || !bytes.Equal(v.Entries[0].Ref, []byte("a-good")) {
		t.Fatalf("entries = %+v, want only a-good", v.Entries)
	}
	for _, n := range v.Nodes {
		if bytes.Equal(n.Ref, nodeNoID) {
			t.Fatal("NoIdentity node reached ClientView.Nodes")
		}
	}
	if len(v.Edges) != 1 || !bytes.Equal(v.Edges[0].From, nodeA) {
		t.Fatalf("edges = %+v, want only edge from nodeA", v.Edges)
	}

	// ProbeSink catches both literal and IPv4-mapped IPv6 matches against filtered
	// endpoints in other buckets (including NoIdentity nodes).
	for _, sinkAddr := range [][]byte{
		{198, 51, 100, 2},
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 2},
		{203, 0, 113, 3},
	} {
		mWithSink := *m
		mWithSink.ProbeSink = &ProbeSink{Address: sinkAddr, Port: 8080}
		if _, err := Project(&mWithSink, VariantLogical, []byte("dev"), []byte("bucket-a")); err == nil {
			t.Fatalf("ProbeSink leaked filtered foreign address %x", sinkAddr)
		}
	}
}
