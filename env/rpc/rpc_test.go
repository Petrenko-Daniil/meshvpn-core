package rpc_test

import (
	"errors"
	"testing"

	"meshvpn.local/core/env"
	"meshvpn.local/core/env/rpc"
	"meshvpn.local/core/sim"
)

// node exposes its Env and Endpoint to the test.
type node struct {
	e  env.Env
	ep *rpc.Endpoint
}

func (n *node) Start(e env.Env) { n.e, n.ep = e, rpc.New(e) }

func setup(seed uint64, ids ...env.NodeID) (*sim.Sim, map[env.NodeID]*node) {
	s := sim.New(seed)
	s.Net = sim.NetConfig{MinDelay: 10, MaxDelay: 10}
	ns := map[env.NodeID]*node{}
	for _, id := range ids {
		s.AddNode(id, func(id env.NodeID) sim.Node { n := &node{}; ns[id] = n; return n })
	}
	return s, ns
}

type outcome struct {
	resp string
	err  error
	at   int64
}

func TestCallResponse(t *testing.T) {
	s, ns := setup(1, "c", "srv")
	ns["srv"].ep.Serve(func(_ env.NodeID, req []byte, reply func([]byte)) {
		reply(append([]byte("re:"), req...))
		reply([]byte("ignored second reply"))
	})
	var got []outcome
	ns["c"].ep.Call("srv", []byte("hi"), 100, func(resp []byte, err error) {
		got = append(got, outcome{string(resp), err, s.Now() - sim.Epoch})
	})
	s.RunFor(1000)
	if len(got) != 1 || got[0].err != nil || got[0].resp != "re:hi" || got[0].at != 20 {
		t.Fatalf("got %+v", got)
	}
	if st := ns["c"].ep.Stats(); st.OK != 1 || st.Unmatched != 0 || st.Timeouts != 0 || ns["c"].ep.Pending() != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// TestTimeoutThenLateResponse: the server answers after 500 ms, the
// caller waits 200 ms. The callback must run exactly once with
// ErrTimeout at t=200, and the late response must be dropped and counted.
func TestTimeoutThenLateResponse(t *testing.T) {
	s, ns := setup(1, "c", "srv")
	srv := ns["srv"]
	srv.ep.Serve(func(_ env.NodeID, _ []byte, reply func([]byte)) {
		srv.e.Clock.AfterFunc(500, func() { reply([]byte("late")) })
	})
	var got []outcome
	ns["c"].ep.Call("srv", []byte("q"), 200, func(resp []byte, err error) {
		got = append(got, outcome{string(resp), err, s.Now() - sim.Epoch})
	})
	s.RunFor(5000)
	if len(got) != 1 || !errors.Is(got[0].err, rpc.ErrTimeout) || got[0].at != 200 {
		t.Fatalf("got %+v", got)
	}
	st := ns["c"].ep.Stats()
	if st.Timeouts != 1 || st.Late != 1 || st.OK != 0 || st.Unmatched != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestDuplicateResponsesIgnored(t *testing.T) {
	s, ns := setup(1, "c", "srv")
	s.Net.Dup = 1 // every datagram arrives twice
	ns["srv"].ep.Serve(func(_ env.NodeID, _ []byte, reply func([]byte)) { reply([]byte("ok")) })
	var got []outcome
	ns["c"].ep.Call("srv", nil, 1000, func(resp []byte, err error) {
		got = append(got, outcome{string(resp), err, 0})
	})
	s.RunFor(5000)
	if len(got) != 1 || got[0].resp != "ok" {
		t.Fatalf("got %+v", got)
	}
	// 2 request copies -> 2 replies, each duplicated: 1 OK, 3 unmatched.
	if st := ns["c"].ep.Stats(); st.OK != 1 || st.Unmatched != 3 {
		t.Fatalf("stats %+v", st)
	}
}

func TestOnewayAndPartitionedCall(t *testing.T) {
	s, ns := setup(1, "c", "srv")
	var oneway []string
	ns["srv"].ep.HandleOneway(func(from env.NodeID, msg []byte) { oneway = append(oneway, string(from)+":"+string(msg)) })
	ns["srv"].ep.Serve(func(_ env.NodeID, _ []byte, reply func([]byte)) { reply(nil) })
	ns["c"].ep.Send("srv", []byte("ping"))
	s.Block("srv", "c") // requests arrive, responses do not
	var errs []error
	ns["c"].ep.Call("srv", nil, 300, func(_ []byte, err error) { errs = append(errs, err) })
	s.RunFor(1000)
	if len(oneway) != 1 || oneway[0] != "c:ping" {
		t.Fatalf("oneway %v", oneway)
	}
	if len(errs) != 1 || !errors.Is(errs[0], rpc.ErrTimeout) {
		t.Fatalf("errs %v", errs)
	}
}
