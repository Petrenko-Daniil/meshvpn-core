package rpc_test

import (
	"errors"
	"testing"

	"meshvpn.local/core/env"
	"meshvpn.local/core/env/rpc"
)

// Raw datagrams sent by "c" straight through the network, bypassing the
// Endpoint, to exercise the receive path with malformed input.
func TestMalformedFramesCounted(t *testing.T) {
	s, ns := setup(1, "c", "srv")
	ns["srv"].ep.Serve(func(_ env.NodeID, _ []byte, reply func([]byte)) { reply(nil) })
	raw := ns["c"].e.Network
	raw.Send("srv", []byte{})           // empty datagram
	raw.Send("srv", []byte{2})          // request kind, no correlation ID
	raw.Send("srv", []byte{2, 0x80})    // truncated uvarint
	raw.Send("srv", []byte{9, 1, 2, 3}) // unknown kind with a valid ID
	raw.Send("srv", []byte{0})          // kind 0 is not defined
	s.RunFor(1000)
	if st := ns["srv"].ep.Stats(); st.Malformed != 5 || st.OK != 0 || st.Unmatched != 0 {
		t.Fatalf("stats %+v, want 5 malformed frames only", st)
	}
}

// A request arriving at an Endpoint with no Serve handler is counted and
// never answered, so the caller times out.
func TestRequestWithoutServeHandler(t *testing.T) {
	s, ns := setup(1, "c", "srv")
	var errs []error
	ns["c"].ep.Call("srv", []byte("q"), 200, func(_ []byte, err error) { errs = append(errs, err) })
	s.RunFor(1000)
	if len(errs) != 1 || !errors.Is(errs[0], rpc.ErrTimeout) {
		t.Fatalf("errs %v, want one timeout", errs)
	}
	if st := ns["srv"].ep.Stats(); st.NoHandler != 1 {
		t.Fatalf("srv stats %+v, want NoHandler=1", st)
	}
}

// A one-way message with no handler is counted, not delivered anywhere.
func TestOnewayWithoutHandler(t *testing.T) {
	s, ns := setup(1, "c", "srv")
	ns["c"].ep.Send("srv", []byte("hello"))
	s.RunFor(1000)
	if st := ns["srv"].ep.Stats(); st.NoHandler != 1 || st.Malformed != 0 {
		t.Fatalf("srv stats %+v, want NoHandler=1", st)
	}
}

func TestCallRejectsNonPositiveTimeout(t *testing.T) {
	_, ns := setup(1, "c", "srv")
	for _, timeout := range []int64{0, -5} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Call with timeout %d did not panic", timeout)
				}
			}()
			ns["c"].ep.Call("srv", nil, timeout, func([]byte, error) {})
		}()
	}
	if st := ns["c"].ep.Stats(); st.Calls != 0 || ns["c"].ep.Pending() != 0 {
		t.Fatalf("rejected calls must not be counted or pending: %+v", st)
	}
}

// The late-response memory holds 1024 timed-out call IDs. With 1025
// calls timing out, the oldest ID is forgotten, so its late response is
// counted as unmatched while the other 1024 are counted as late.
func TestLateWindowEvictsOldest(t *testing.T) {
	const calls = 1025
	s, ns := setup(1, "c", "srv")
	srv := ns["srv"]
	srv.ep.Serve(func(_ env.NodeID, _ []byte, reply func([]byte)) {
		srv.e.Clock.AfterFunc(500, func() { reply([]byte("late")) })
	})
	timeouts := 0
	for i := 0; i < calls; i++ {
		ns["c"].ep.Call("srv", nil, 100, func(_ []byte, err error) {
			if errors.Is(err, rpc.ErrTimeout) {
				timeouts++
			}
		})
	}
	s.RunFor(5000)
	if timeouts != calls {
		t.Fatalf("timeouts = %d, want %d", timeouts, calls)
	}
	st := ns["c"].ep.Stats()
	if st.Late != calls-1 || st.Unmatched != 1 || st.OK != 0 {
		t.Fatalf("stats %+v, want Late=%d Unmatched=1", st, calls-1)
	}
	if ns["c"].ep.Pending() != 0 {
		t.Fatalf("pending = %d after all calls completed", ns["c"].ep.Pending())
	}
}
