package sim

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"testing"

	"meshvpn.local/core/env"
	"meshvpn.local/core/env/rpc"
)

// The Counter demo: request/response with retries. A server keeps a
// counter that it increments with atomic storage batches; clients fetch
// it over rpc with timeouts and exponential backoff while links are
// lossy, slow (responses carry padding, so bandwidth matters), one-way
// blocked or partitioned, and nodes crash and restart. Checked:
//   - after every event: no client has seen a value the server has not
//     acknowledged (synced), and no batch was torn by a crash;
//   - at the end, after healing: every client holds the server's value.
//
// It is the smallest model of a sync pull (CONTROL_PLANE §8): Offer ->
// response, with retries driven by timeouts rather than by failures.

const srvID env.NodeID = "srv"

type counterWorld struct {
	writing   bool
	clients   []env.NodeID
	endpoints []*rpc.Endpoint // every endpoint ever created, for stats
	violation error           // first violation seen by a node itself
	maxPad    int
	buggy     bool // server serves its unsynced counter (injected bug)
}

func (w *counterWorld) fail(err error) {
	if w.violation == nil {
		w.violation = err
	}
}

type counterServer struct {
	w        *counterWorld
	e        env.Env
	counter  uint64 // latest applied (maybe unsynced)
	reported uint64 // latest synced: the only value ever served
}

func (s *counterServer) Start(e env.Env) {
	s.e = e
	if v, ok := e.Storage.Get("counter"); ok {
		s.counter, _ = strconv.ParseUint(string(v), 10, 64)
		if _, ok := e.Storage.Get(fmt.Sprintf("h/%d", s.counter)); !ok {
			s.w.fail(fmt.Errorf("torn batch: counter=%d without its history entry", s.counter))
		}
	}
	s.reported = s.counter // everything that survived a restart is durable
	ep := rpc.New(e)
	s.w.endpoints = append(s.w.endpoints, ep)
	ep.Serve(func(_ env.NodeID, _ []byte, reply func([]byte)) {
		v := s.reported
		if s.w.buggy {
			v = s.counter
		}
		resp := binary.BigEndian.AppendUint64(nil, v)
		reply(append(resp, make([]byte, e.Rand.IntN(s.w.maxPad+1))...))
	})
	s.tick()
}

func (s *counterServer) tick() {
	s.e.Clock.AfterFunc(200+int64(s.e.Rand.IntN(400)), func() {
		if s.w.writing {
			k := s.counter + 1
			var b env.Batch
			b.Put("counter", []byte(strconv.FormatUint(k, 10)))
			b.Put(fmt.Sprintf("h/%d", k), []byte("x"))
			if s.counter > 0 {
				b.Delete(fmt.Sprintf("h/%d", s.counter))
			}
			if s.e.Storage.Apply(&b) == nil {
				s.counter = k
			}
			if s.e.Rand.IntN(2) == 0 && s.e.Storage.Sync() == nil {
				s.reported = s.counter
			}
		}
		s.tick()
	})
}

type counterClient struct {
	w        *counterWorld
	e        env.Env
	ep       *rpc.Endpoint
	last     uint64
	busy     bool
	attempts uint64 // calls made by this incarnation
	gotAt    int64  // local time of the last successful fetch
}

func (c *counterClient) Start(e env.Env) {
	c.e = e
	c.ep = rpc.New(e)
	c.w.endpoints = append(c.w.endpoints, c.ep)
	c.poll()
}

func (c *counterClient) poll() {
	c.e.Clock.AfterFunc(500+int64(c.e.Rand.IntN(500)), func() {
		if !c.busy {
			c.busy = true
			c.fetch(0)
		}
		c.poll()
	})
}

func (c *counterClient) fetch(attempt int) {
	c.attempts++
	c.ep.Call(srvID, []byte("get"), 300, func(resp []byte, err error) {
		if errors.Is(err, rpc.ErrTimeout) {
			backoff := min(int64(100)<<min(attempt, 4), 1000)
			c.e.Clock.AfterFunc(backoff+int64(c.e.Rand.IntN(int(backoff))), func() { c.fetch(attempt + 1) })
			return
		}
		c.busy = false
		if len(resp) < 8 {
			c.w.fail(fmt.Errorf("short response %d bytes", len(resp)))
			return
		}
		v := binary.BigEndian.Uint64(resp)
		if v < c.last {
			c.w.fail(fmt.Errorf("client saw %d after %d", v, c.last))
		}
		c.last = v
		c.gotAt = c.e.Clock.Now()
	})
}

// counterInvariant runs after every event.
func counterInvariant(w *counterWorld) func(*Sim) error {
	return func(s *Sim) error {
		if w.violation != nil {
			return w.violation
		}
		srv := s.Instance(srvID).(*counterServer)
		for _, id := range w.clients {
			if c := s.Instance(id).(*counterClient); c.last > srv.reported {
				return fmt.Errorf("%s holds %d, server acknowledged only %d", id, c.last, srv.reported)
			}
		}
		return nil
	}
}

type counterResult struct {
	hash                     string
	timeouts, late, attempts uint64
	final                    uint64 // server's acknowledged value at the end
}

func runCounter(seed uint64, replay, buggy bool) (counterResult, error) {
	s := New(seed)
	if replay {
		s.KeepTrace(100_000)
	}
	r := s.Rand()
	w := &counterWorld{writing: true, maxPad: 16 << 10, buggy: buggy}
	s.Net = NetConfig{Loss: r.Float64() * 0.2, MinDelay: 1 + r.Int64N(20), MaxDelay: 30 + r.Int64N(100), TailProb: 0.02, TailDelay: 1000}
	s.AddNode(srvID, func(env.NodeID) Node { return &counterServer{w: w} })
	for i := range 2 + r.IntN(3) {
		id := env.NodeID(fmt.Sprintf("c%d", i))
		w.clients = append(w.clients, id)
		s.AddNode(id, func(env.NodeID) Node { return &counterClient{w: w} })
		s.SetClock(id, r.Int64N(10_001)-5000, r.Int64N(4001)-2000)
	}
	s.SetInvariant(counterInvariant(w))

	const chaosEnd, settle = 30_000, 40_000
	for t := 200 + r.Int64N(2000); t < chaosEnd; t += 200 + r.Int64N(2000) {
		s.Schedule(Epoch+t, func() { counterChaos(s, w) })
	}
	s.RunUntil(Epoch + chaosEnd)

	w.writing = false
	s.Heal()
	s.ClearLinks()
	for _, id := range s.Nodes() {
		s.Restart(id)
	}
	s.RunFor(settle)

	res := counterResult{hash: s.TraceHash(), final: s.Instance(srvID).(*counterServer).reported}
	for _, ep := range w.endpoints {
		st := ep.Stats()
		res.timeouts += st.Timeouts
		res.late += st.Late
		res.attempts += st.Calls
	}
	err := s.Err()
	if err == nil {
		err = checkCounter(s, w)
	}
	if err != nil && replay {
		err = fmt.Errorf("%w\ntrace tail:\n%s", err, s.TraceTail())
	}
	return res, err
}

func counterChaos(s *Sim, w *counterWorld) {
	r := s.Rand()
	c := w.clients[r.IntN(len(w.clients))]
	pick := []env.NodeID{srvID, c}[r.IntN(2)]
	switch r.IntN(7) {
	case 0, 1: // reconfigure one direction of a server link
		from, to := srvID, c
		if r.IntN(2) == 0 {
			from, to = c, srvID
		}
		lc := NetConfig{
			Loss:      r.Float64() * 0.5,
			Dup:       r.Float64() * 0.1,
			MinDelay:  1 + r.Int64N(100),
			MaxDelay:  100 + r.Int64N(300),
			Bandwidth: 10_000 + r.Int64N(2_000_000), // 10 KB/s .. 2 MB/s
		}
		s.Logf("link %s->%s %+v", from, to, lc)
		s.SetLink(from, to, lc)
	case 2: // one-way partition
		if r.IntN(2) == 0 {
			s.Logf("block %s->%s", srvID, c)
			s.Block(srvID, c)
		} else {
			s.Logf("block %s->%s", c, srvID)
			s.Block(c, srvID)
		}
	case 3:
		if r.IntN(2) == 0 {
			s.Logf("isolate %s", c)
			s.Partition([]env.NodeID{c})
		} else {
			s.Logf("heal")
			s.Heal()
		}
	case 4:
		s.Logf("crash %s", pick)
		s.Crash(pick, r.Float64())
	case 5:
		s.Logf("restart %s", pick)
		s.Restart(pick)
	case 6:
		s.Logf("clock step %s", pick)
		s.SetClock(pick, r.Int64N(10_001)-5000, r.Int64N(4001)-2000)
	}
}

func checkCounter(s *Sim, w *counterWorld) error {
	srv := s.Instance(srvID).(*counterServer)
	for _, id := range w.clients {
		c := s.Instance(id).(*counterClient)
		if c.last != srv.reported {
			return fmt.Errorf("not converged: %s holds %d, server %d (busy=%v attempts=%d stats=%+v up=%v)", id, c.last, srv.reported, c.busy, c.attempts, c.ep.Stats(), s.Up(id))
		}
	}
	return nil
}

// TestCounterRetries is the acceptance sweep: 1000 seeds by default.
func TestCounterRetries(t *testing.T) {
	var timeouts, late, attempts, runs, vacuous atomic.Uint64
	RunSeeds(t, 1000, func(seed uint64, replay bool) error {
		res, err := runCounter(seed, replay, false)
		if replay {
			t.Logf("seed %d: %d calls, %d timeouts, %d late, trace %s", seed, res.attempts, res.timeouts, res.late, res.hash)
		}
		timeouts.Add(res.timeouts)
		late.Add(res.late)
		attempts.Add(res.attempts)
		runs.Add(1)
		if res.final == 0 {
			vacuous.Add(1) // e.g. the server crashed early and stayed down
		}
		return err
	})
	t.Logf("%d runs (%d vacuous): calls %d, timeouts %d, late responses %d",
		runs.Load(), vacuous.Load(), attempts.Load(), timeouts.Load(), late.Load())
	if vacuous.Load()*20 > runs.Load() {
		t.Fatalf("%d of %d runs ended with counter 0", vacuous.Load(), runs.Load())
	}
	// The scenario must actually exercise timeouts and late responses.
	if timeouts.Load()*20 < attempts.Load() || late.Load() == 0 {
		t.Fatalf("degenerate scenario: calls %d, timeouts %d, late %d", attempts.Load(), timeouts.Load(), late.Load())
	}
}

func TestCounterDeterministic(t *testing.T) {
	for seed := uint64(1); seed <= 10; seed++ {
		a, errA := runCounter(seed, false, false)
		b, errB := runCounter(seed, true, false)
		if a != b || (errA == nil) != (errB == nil) {
			t.Fatalf("seed %d: nondeterministic: %+v vs %+v", seed, a, b)
		}
	}
}

// TestCounterBugDetected: serving unsynced state lets a client see a
// value that a crash then takes back. The per-event invariant must catch
// it, stop the run and name the seed and event.
func TestCounterBugDetected(t *testing.T) {
	f := Sweep(1, 200, 0, func(seed uint64, replay bool) error {
		_, err := runCounter(seed, replay, true)
		return err
	})
	if f == nil {
		t.Fatal("injected bug not detected in 200 seeds")
	}
	var ie *InvariantError
	if !errors.As(f.Err, &ie) || ie.Seed != f.Seed || ie.Event == 0 {
		t.Fatalf("not reported as an invariant failure with seed and event: %v", f.Err)
	}
	t.Logf("detected as expected: %v", f.Err)
}
