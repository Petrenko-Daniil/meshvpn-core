// Package pathsim drives the core/path kernel through the deterministic
// simulator (core/sim) against a censor model: paths are candidates, the
// censor is a function (path, time) → ok / reset / blackhole / freeze /
// extra latency (CLIENT.md §3.5). It models the dataplane: hedged dials,
// live connections with samples, probes and close actions, and checks the
// invariants that can be checked at decision time (no dead ends, exit
// pinning). Run-level invariants (switch rate, reaction time) are checked
// by the tests from the returned Result.
package pathsim

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"time"

	"meshvpn.local/core/path"
	"meshvpn.local/core/sim"
)

// Mode is what the censor does to a path at a moment.
type Mode int

// Censor modes.
const (
	OK        Mode = iota
	Reset          // new handshakes get RST; live conns are reset (ip/sni block)
	Blackhole      // nothing passes; dials time out
	Freeze         // handshakes pass, data stops after a few KiB (volume freeze)
	// Pause is a short outage of the network itself (a mobile cell change):
	// nothing passes until Cond.Until, then handshakes and probes started
	// meanwhile complete, as retransmissions would make them, unless their
	// timeout ran out first.
	Pause
	// DialBlock: new handshakes are silently dropped (dials and probes time
	// out), established flows keep working. This is the lab sni-block: the
	// censor drops a flow whose ClientHello carries the SNI, no RST.
	DialBlock
)

func (m Mode) String() string {
	return [...]string{"ok", "reset", "blackhole", "freeze", "dial-block", "pause"}[m]
}

// Cond is the censor's verdict for a path at a moment.
type Cond struct {
	Mode     Mode
	ExtraRTT time.Duration
	Until    time.Duration // end of a Pause, since start
}

// Censor returns the condition of path id at t (time since start).
type Censor func(id path.PathID, t time.Duration) Cond

// PathModel is a candidate with its true base RTT (end to end) and the
// RTT of its outer socket (client→entry; zero means RTT: one hop).
type PathModel struct {
	Cand     path.Candidate
	RTT      time.Duration
	EntryRTT time.Duration
}

// Dest is a destination with a fixed traffic class.
type Dest struct {
	Name  string
	Class path.TrafficClass
	// Dead: the destination never answers (a torrent peer that is gone, a
	// resolver that drops the query). The tunnel accepts the connection,
	// the request stays pending and nothing is received until the
	// application gives up (ConnLife), on a perfectly working path.
	Dead bool
	// LongPoll: the destination answers once (a few KiB), then holds the
	// next request without a reply until the connection ends.
	LongPoll bool
}

// Scenario describes one run.
type Scenario struct {
	Config   path.Config
	Paths    []PathModel
	Censor   Censor
	Duration time.Duration
	ConnGap  time.Duration // mean gap between new conns (exponential)
	ConnLife time.Duration // mean conn lifetime (exponential)
	Dests    []Dest
	Tick     time.Duration // kernel Tick period; zero means Config.TickInterval
	Sample   time.Duration // conn/socket sample period; zero means Config.SampleInterval
	DialWait time.Duration // dataplane connect timeout; zero means Config.DialTimeout

	// FreezeLeak is how much a connection opened on a frozen path receives
	// before it stops: behind Reality a frozen flow delivers a few KiB to
	// the application (lab e2e), then nothing; no request stays pending.
	FreezeLeak uint64
	// IdleAfter, if positive, makes interactive and sticky connections on a
	// working path go idle (keep-alive: nothing sent, nothing received)
	// this long after they open. Idle connections must not fail a path.
	IdleAfter time.Duration

	// DialTail, if set, returns an extra delay added to every new
	// handshake (a dial, a probe that opens a connection): sporadic slow
	// handshakes on a working path (a busy Wi-Fi, a start-up burst). It
	// must stay below DialWait: a slow handshake is not a failure.
	DialTail func(rng *rand.Rand) time.Duration

	// DropClosed is the probability that a ConnClosed event is lost.
	DropClosed float64
	// OnProbe, if set, sees every probe the kernel starts (t since start).
	OnProbe func(id path.PathID, t time.Duration, spec path.ProbeSpec, why path.ReasonCode)
}

// Conn is the outcome of one simulated connection.
type Conn struct {
	Arrived   time.Duration
	Establish time.Duration // time from arrival to established; -1 if it failed
	Path      path.PathID   // path that carried it
	Routed    path.PathID   // first choice of the kernel
	Decision  path.Decision
	Class     path.TrafficClass
	// StuckAt is when the connection stopped making progress (a request
	// without reply, or a download without data); -1 if never. ClosedAt is
	// when the kernel closed it (-1 if not by the kernel): ClosedAt-StuckAt
	// is how long the application hung before it could retry.
	StuckAt, ClosedAt time.Duration
	// Ended is when the connection ended for any reason; -1 if it was
	// still open at the end of the run (or never established).
	Ended time.Duration
}

// TLSUse is the new-handshake probe traffic seen by the dataplane.
type TLSUse struct {
	MaxInflight int                        // per entry, at any moment
	PerEntry    map[string][]time.Duration // start times of NewHandshake probes
}

// Result of a run.
type Result struct {
	Conns    []Conn
	Switches []path.Switch
	History  []path.Transition
	Stats    path.Stats
	Start    time.Time
	TLS      TLSUse
	NoConn   int    // probes answered with CauseNoConn
	Err      error  // first decision-time invariant violation
	Hash     string // digest of decisions and transitions (determinism)
}

type clock struct{ s *sim.Sim }

func (c clock) Now() int64 { return c.s.Now() }

type liveConn struct {
	id         path.ConnID
	idx        int // index into Result.Conns
	class      path.TrafficClass
	path       path.PathID
	rx, tx     uint64
	dest       Dest
	opened     time.Time
	lastRx     time.Time
	stuckSince time.Time
	closed     bool
}

type dial struct {
	conn     path.ConnID
	dest     Dest
	arrived  int64
	dec      path.Decision
	idx      int // index into Result.Conns
	done     bool
	started  map[path.PathID]bool
	failures int
	attempts int
}

type runner struct {
	sc       Scenario
	s        *sim.Sim
	rng      *rand.Rand
	eng      *path.Engine
	start    int64
	rtt      map[path.PathID]time.Duration
	entryRTT map[path.PathID]time.Duration
	model    map[path.PathID]path.Candidate
	conns    map[path.ConnID]*liveConn
	order    []path.ConnID // live conn ids in creation order
	next     path.ConnID
	res      Result
	h        []byte

	pinExit  map[string]string
	pinStart map[string]int64
	tlsIn    map[string]int
}

// Run executes the scenario for one seed.
func Run(seed uint64, sc Scenario) Result {
	if sc.Tick <= 0 {
		sc.Tick = sc.Config.TickInterval
	}
	if sc.Sample <= 0 {
		sc.Sample = sc.Config.SampleInterval
	}
	if sc.DialWait <= 0 {
		sc.DialWait = sc.Config.DialTimeout
	}
	s := sim.New(seed)
	r := &runner{
		sc:       sc,
		s:        s,
		rng:      s.Rand(),
		start:    s.Now(),
		rtt:      map[path.PathID]time.Duration{},
		entryRTT: map[path.PathID]time.Duration{},
		model:    map[path.PathID]path.Candidate{},
		conns:    map[path.ConnID]*liveConn{},
		pinExit:  map[string]string{},
		pinStart: map[string]int64{},
		tlsIn:    map[string]int{},
	}
	r.res.TLS.PerEntry = map[string][]time.Duration{}
	r.eng = path.New(sc.Config, clock{s}, rand.New(rand.NewPCG(seed, 0x5eed))) //nolint:gosec // seeded for reproducibility
	cands := make([]path.Candidate, 0, len(sc.Paths))
	for _, p := range sc.Paths {
		cands = append(cands, p.Cand)
		r.rtt[p.Cand.Spec.ID] = p.RTT
		r.entryRTT[p.Cand.Spec.ID] = p.EntryRTT
		if p.EntryRTT == 0 {
			r.entryRTT[p.Cand.Spec.ID] = p.RTT
		}
		r.model[p.Cand.Spec.ID] = p.Cand
	}
	r.eng.SetPaths(cands)
	r.res.Start = time.UnixMilli(r.start).UTC()
	s.After(0, r.tick)
	s.After(r.expMs(sc.ConnGap), r.arrive)
	s.After(sc.Sample.Milliseconds(), r.sample)
	s.RunFor(sc.Duration.Milliseconds())
	r.res.Switches = r.eng.Switches()
	r.res.History = r.eng.History()
	r.res.Stats = r.eng.Stats()
	sum := sha256.Sum256(r.h)
	r.res.Hash = hex.EncodeToString(sum[:])
	return r.res
}

func (r *runner) since() time.Duration { return time.Duration(r.s.Now()-r.start) * time.Millisecond }
func (r *runner) nowT() time.Time      { return time.UnixMilli(r.s.Now()).UTC() }

func (r *runner) cond(id path.PathID) Cond { return r.sc.Censor(id, r.since()) }

func (r *runner) expMs(mean time.Duration) int64 {
	return max(1, int64(r.rng.ExpFloat64()*float64(mean.Milliseconds())))
}

// tail is the extra delay of one new handshake (Scenario.DialTail).
func (r *runner) tail() int64 {
	if r.sc.DialTail == nil {
		return 0
	}
	return r.sc.DialTail(r.rng).Milliseconds()
}

// jit returns d ± 20 %.
func (r *runner) jit(d time.Duration) int64 {
	return max(1, int64(float64(d.Milliseconds())*(0.8+0.4*r.rng.Float64())))
}

func (r *runner) trace(format string, args ...any) {
	r.h = binary.BigEndian.AppendUint64(r.h, uint64(r.s.Now())) //nolint:gosec // time is positive
	r.h = fmt.Appendf(r.h, format, args...)
	if len(r.h) > 1<<16 {
		sum := sha256.Sum256(r.h)
		r.h = append(r.h[:0], sum[:]...)
	}
}

func (r *runner) fail(format string, args ...any) {
	if r.res.Err == nil {
		r.res.Err = fmt.Errorf("t=%v: %s", r.since(), fmt.Sprintf(format, args...))
	}
}

func (r *runner) exit(id path.PathID) string {
	h := r.model[id].Spec.Hops
	return h[len(h)-1].Node
}

// ---- connections and dials ----

func (r *runner) arrive() {
	r.s.After(r.expMs(r.sc.ConnGap), r.arrive)
	r.next++
	dst := r.sc.Dests[r.rng.IntN(len(r.sc.Dests))]
	meta := path.ConnMeta{Conn: r.next, Network: path.NetTCP, Destination: dst.Name, Class: dst.Class}
	if dst.Class == path.ClassRealtime {
		meta.Network = path.NetUDP
	}
	d := r.eng.Route(meta)
	r.trace("route %d %s %s %s", r.next, d.Path, d.Backup, d.Reason)
	r.checkDecision(meta, d)
	r.res.Conns = append(r.res.Conns, Conn{Arrived: r.since(), Establish: -1, Routed: d.Path, Decision: d, Class: dst.Class, StuckAt: -1, ClosedAt: -1, Ended: -1})
	if d.Reject {
		return
	}
	dl := &dial{conn: r.next, dest: dst, arrived: r.s.Now(), dec: d, idx: len(r.res.Conns) - 1, started: map[path.PathID]bool{}}
	r.attempt(dl, d.Path)
	if d.Backup != "" {
		r.s.After(d.HedgeDelay.Milliseconds(), func() {
			if !dl.done && !dl.started[d.Backup] {
				r.attempt(dl, d.Backup)
			}
		})
	}
}

func (r *runner) attempt(dl *dial, id path.PathID) {
	dl.started[id] = true
	dl.attempts++
	c := r.cond(id)
	rtt := r.rtt[id] + c.ExtraRTT
	t0 := r.s.Now()
	switch c.Mode {
	case Reset:
		r.s.After(r.jit(rtt), func() { r.dialFailed(dl, id, "rst", t0) })
	case Blackhole, DialBlock:
		r.s.After(r.sc.DialWait.Milliseconds(), func() { r.dialFailed(dl, id, "timeout", t0) })
	case Pause:
		wait := (c.Until - r.since()).Milliseconds() + r.jit(2*rtt)
		if wait < r.sc.DialWait.Milliseconds() {
			r.s.After(wait, func() { r.dialOK(dl, id, t0) })
		} else {
			r.s.After(r.sc.DialWait.Milliseconds(), func() { r.dialFailed(dl, id, "timeout", t0) })
		}
	default:
		hs := 2 * rtt
		if r.model[id].Spec.Warm {
			hs = rtt // warm standby: the entry connection is already up
		}
		r.s.After(r.jit(hs)+r.tail(), func() { r.dialOK(dl, id, t0) })
	}
}

func (r *runner) dialFailed(dl *dial, id path.PathID, cause string, t0 int64) {
	if dl.done {
		return // the other attempt already won: this one was cancelled
	}
	dl.failures++
	el := time.Duration(r.s.Now()-t0) * time.Millisecond
	r.eng.Observe(path.Event{At: r.nowT(), DialFailed: &path.DialFailed{Conn: dl.conn, Path: id, Elapsed: el, Cause: cause}})
	r.trace("dialfail %d %s", dl.conn, id)
	if b := dl.dec.Backup; b != "" && !dl.started[b] {
		r.attempt(dl, b)
		return
	}
	if dl.failures >= dl.attempts {
		dl.done = true // every attempt failed: the application sees an error
	}
}

func (r *runner) dialOK(dl *dial, id path.PathID, t0 int64) {
	if dl.done {
		return
	}
	dl.done = true
	el := time.Duration(r.s.Now()-t0) * time.Millisecond
	r.eng.Observe(path.Event{At: r.nowT(), ConnOpened: &path.ConnOpened{Conn: dl.conn, Path: id, DialTime: el, Hedged: id != dl.dec.Path}})
	r.trace("open %d %s", dl.conn, id)
	c := &r.res.Conns[dl.idx]
	c.Establish = time.Duration(r.s.Now()-dl.arrived) * time.Millisecond
	c.Path = id
	lc := &liveConn{id: dl.conn, idx: dl.idx, class: c.Class, dest: dl.dest, path: id, opened: r.nowT(), lastRx: r.nowT()}
	r.conns[dl.conn] = lc
	r.order = append(r.order, dl.conn)
	r.s.After(r.expMs(r.sc.ConnLife), func() { r.closeConn(lc, path.ReasonCode("eof")) })
}

func (r *runner) closeConn(lc *liveConn, why path.ReasonCode) {
	if lc.closed {
		return
	}
	if why == "eof" && !lc.stuckSince.IsZero() {
		return // a hung connection does not end by itself: it waits for the kernel
	}
	lc.closed = true
	delete(r.conns, lc.id)
	r.res.Conns[lc.idx].Ended = r.since()
	if why != "eof" && why != "rst" && r.res.Conns[lc.idx].StuckAt >= 0 {
		r.res.Conns[lc.idx].ClosedAt = r.since()
	}
	if r.sc.DropClosed > 0 && r.rng.Float64() < r.sc.DropClosed {
		return // the event is lost: the kernel keeps a phantom connection
	}
	r.eng.Observe(path.Event{At: r.nowT(), ConnClosed: &path.ConnClosed{Conn: lc.id, Path: lc.path, Reason: why}})
}

func (r *runner) sample() {
	r.s.After(r.sc.Sample.Milliseconds(), r.sample)
	live := r.order[:0]
	for _, id := range r.order {
		lc := r.conns[id]
		if lc == nil {
			continue
		}
		live = append(live, id)
		c := r.cond(lc.path)
		now := r.nowT()
		erttDur := time.Duration(r.jit(r.entryRTT[lc.path]+c.ExtraRTT)) * time.Millisecond
		switch c.Mode {
		case Reset:
			r.closeConn(lc, "rst")
			continue
		case Blackhole, Freeze, Pause:
			download := lc.class == path.ClassBulk
			if c.Mode == Freeze && lc.stuckSince.IsZero() && lc.rx < r.sc.FreezeLeak && !lc.dest.Dead {
				// A flow that is young when the freeze hits still gets a few
				// KiB through (the censor counts bytes per flow), then stops.
				lc.rx = r.sc.FreezeLeak
				lc.lastRx = now
				if download {
					lc.stuckSince = now
					r.markStuck(lc)
				}
			}
			// The connection hangs from its last progress on: a request
			// written right after the last reply, or a download that stopped.
			// An idle connection hangs from its next request (now).
			if lc.stuckSince.IsZero() {
				lc.stuckSince = lc.lastRx
				if r.idle(lc, now) {
					lc.stuckSince = now
				}
				r.markStuck(lc)
			}
			cs := &path.ConnSample{Conn: id, Path: lc.path, TxBytes: lc.tx, RxBytes: lc.rx, LastRx: lc.lastRx}
			ss := &path.SocketSample{Socket: path.SocketID(id), Path: lc.path, RTT: erttDur}
			if !download {
				lc.tx += 100
				cs.TxBytes, cs.PendingSince = lc.tx, lc.stuckSince
				if c.Mode == Blackhole || c.Mode == Pause {
					// Our request bytes are not acked. In a freeze TCP_INFO is
					// blind (S10): the censor drops data, not the ACKs we see.
					ss.Unacked, ss.LastAckAgo = 4, now.Sub(lc.stuckSince)
				}
			}
			// A pure download in either mode: nothing pending, nothing unacked.
			r.eng.Observe(path.Event{At: now, ConnSample: cs})
			r.eng.Observe(path.Event{At: now, SocketInfo: ss})
		default:
			lc.stuckSince = time.Time{}
			if lc.dest.Dead || (lc.dest.LongPoll && lc.rx > 0) {
				// The destination does not answer; the path is fine.
				if lc.tx == 0 {
					lc.tx = 100
				}
				pending := lc.opened
				if lc.dest.LongPoll {
					pending = lc.lastRx
				}
				cs := &path.ConnSample{Conn: id, Path: lc.path, TxBytes: lc.tx, RxBytes: lc.rx, LastRx: lc.lastRx, PendingSince: pending}
				if lc.rx == 0 {
					cs.LastRx = time.Time{} // nothing received yet (C10)
				}
				r.eng.Observe(path.Event{At: now, ConnSample: cs})
				r.eng.Observe(path.Event{At: now, SocketInfo: &path.SocketSample{Socket: path.SocketID(id), Path: lc.path, RTT: erttDur}})
				continue
			}
			if lc.dest.LongPoll {
				lc.tx += 100
				lc.rx += 4 << 10
				lc.lastRx = now
			} else if !r.idle(lc, now) {
				lc.tx += 100
				lc.rx += 32 << 10
				lc.lastRx = now
			}
			r.eng.Observe(path.Event{At: now, ConnSample: &path.ConnSample{Conn: id, Path: lc.path, TxBytes: lc.tx, RxBytes: lc.rx, LastRx: lc.lastRx}})
			r.eng.Observe(path.Event{At: now, SocketInfo: &path.SocketSample{Socket: path.SocketID(id), Path: lc.path, RTT: erttDur}})
		}
	}
	r.order = live
}

// idle reports whether a connection is in its keep-alive phase.
func (r *runner) idle(lc *liveConn, now time.Time) bool {
	return r.sc.IdleAfter > 0 && lc.class != path.ClassBulk && lc.class != path.ClassRealtime &&
		now.Sub(lc.opened) >= r.sc.IdleAfter
}

func (r *runner) markStuck(lc *liveConn) {
	if r.res.Conns[lc.idx].StuckAt < 0 {
		r.res.Conns[lc.idx].StuckAt = time.Duration(lc.stuckSince.UnixMilli()-r.start) * time.Millisecond
	}
}

// ---- kernel tick and actions ----

func (r *runner) tick() {
	r.s.After(r.sc.Tick.Milliseconds(), r.tick)
	for _, a := range r.eng.Tick() {
		r.trace("act %d %s %d %s", a.Kind, a.Path, a.Conn, a.Reason)
		switch a.Kind {
		case path.ActProbe:
			r.probe(a.Path, a.Probe, a.Reason)
		case path.ActClosePath:
			for _, id := range r.order {
				if lc := r.conns[id]; lc != nil && lc.path == a.Path {
					r.closeConn(lc, a.Reason)
				}
			}
		case path.ActCloseConn:
			if lc := r.conns[a.Conn]; lc != nil {
				r.closeConn(lc, a.Reason)
			}
		}
	}
}

func (r *runner) entry(id path.PathID) string { return r.model[id].Spec.Hops[0].Node }

// entryOpen reports whether a live connection to the entry of id exists.
func (r *runner) entryOpen(id path.PathID) bool {
	if r.model[id].Spec.Warm {
		return true
	}
	for _, lc := range r.conns {
		if r.entry(lc.path) == r.entry(id) {
			return true
		}
	}
	return false
}

func (r *runner) probe(id path.PathID, spec path.ProbeSpec, why path.ReasonCode) {
	if r.sc.OnProbe != nil {
		r.sc.OnProbe(id, r.since(), spec, why)
	}
	c := r.cond(id)
	rtt := r.rtt[id] + c.ExtraRTT
	res := &path.ProbeResult{Probe: spec.ID, Path: id, Kind: spec.Kind}
	var after int64
	ent := r.entry(id)
	if spec.NewHandshake {
		r.tlsIn[ent]++
		r.res.TLS.MaxInflight = max(r.res.TLS.MaxInflight, r.tlsIn[ent])
		r.res.TLS.PerEntry[ent] = append(r.res.TLS.PerEntry[ent], r.since())
		rtt += r.rtt[id] // the handshake
	}
	switch {
	case !spec.NewHandshake && !r.entryOpen(id):
		after, res.Cause = 0, path.CauseNoConn
		r.res.NoConn++
	case c.Mode == Reset:
		after, res.Cause = r.jit(rtt), "rst"
	case c.Mode == Blackhole || (c.Mode == DialBlock && spec.NewHandshake) || (c.Mode == Freeze && spec.Kind == path.ProbeDeep):
		// DialBlock drops new handshakes only. A probe without one rides
		// the open connection to the entry (the client engine's kept probe
		// connection, which keepalive probes of an active path keep open)
		// and passes like the live flows do.
		after, res.Cause = spec.Timeout.Milliseconds(), "timeout"
	default:
		after = r.jit(rtt)
		if c.Mode == Pause {
			after += (c.Until - r.since()).Milliseconds()
		}
		if spec.NewHandshake {
			after += r.tail()
		}
		res.OK, res.RTT = true, time.Duration(after)*time.Millisecond
		if spec.Kind == path.ProbeDeep {
			after += r.jit(3 * rtt)
			res.Bytes = spec.DeepBytes
		}
		if spec.Timeout > 0 && after > spec.Timeout.Milliseconds() {
			// The dataplane honours the timeout: too slow is a failure.
			after, res.OK, res.RTT, res.Bytes, res.Cause = spec.Timeout.Milliseconds(), false, 0, 0, "timeout"
		}
	}
	r.s.After(after, func() {
		if spec.NewHandshake {
			r.tlsIn[ent]--
		}
		r.eng.Observe(path.Event{At: r.nowT(), ProbeResult: res})
		r.trace("probe %s %v", id, res.OK)
	})
}

// ---- decision-time invariants ----

func (r *runner) checkDecision(m path.ConnMeta, d path.Decision) {
	if d.Reject {
		r.fail("conn %d rejected with %d candidates", m.Conn, len(r.sc.Paths))
		return
	}
	// No dead ends: never a failed path while a non-failed one exists.
	if st, _ := r.eng.State(d.Path); st == path.Failed {
		for _, p := range r.sc.Paths {
			if s, _ := r.eng.State(p.Cand.Spec.ID); s != path.Failed {
				r.fail("conn %d routed to failed %s while %s is %v", m.Conn, d.Path, p.Cand.Spec.ID, s)
				return
			}
		}
	}
	if d.Backup != "" {
		// A failed backup is allowed only when every other path is failed too.
		if st, _ := r.eng.State(d.Backup); st == path.Failed {
			for _, p := range r.sc.Paths {
				id := p.Cand.Spec.ID
				if s, _ := r.eng.State(id); id != d.Path && s != path.Failed {
					r.fail("conn %d backup %s is failed while %s is %v", m.Conn, d.Backup, id, s)
					return
				}
			}
		}
	}
	// Exit pinning: within the pin TTL the exit changes only if the pinned
	// exit has no healthy path.
	ttl := r.sc.Config.PinTTL
	if m.Class == path.ClassSticky {
		ttl = r.sc.Config.PinTTLSticky
	}
	ex := r.exit(d.Path)
	old, ok := r.pinExit[m.Destination]
	now := r.s.Now()
	if !ok || now-r.pinStart[m.Destination] >= ttl.Milliseconds() {
		r.pinExit[m.Destination], r.pinStart[m.Destination] = ex, now
		return
	}
	if ex == old {
		return
	}
	for _, in := range r.eng.Status() {
		if r.exit(in.Path) != old {
			continue
		}
		// A path correlated with a down sibling does not hold a pin.
		if in.State == path.Healthy && in.Correlated == 0 {
			r.fail("conn %d to %s moved exit %s → %s while %s is healthy", m.Conn, m.Destination, old, ex, in.Path)
			return
		}
	}
	r.pinExit[m.Destination], r.pinStart[m.Destination] = ex, now
}
