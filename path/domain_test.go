package path

import (
	"strings"
	"testing"
	"time"
)

// Tests for failure domains and freeze confirmation.

func dspec(id PathID, node, family string, l4 Network, sni string) PathSpec {
	s := spec(id, node, family, false)
	s.Domain = Domain{Endpoint: "198.51.100.7", L4: l4, Family: family, SNI: sni}
	if node != "n1" {
		s.Domain.Endpoint = "192.0.2.9"
	}
	return s
}

func TestSharedDomains(t *testing.T) {
	sni0 := dspec("sni0", "n1", "reality", NetTCP, "a.example")
	for _, tc := range []struct {
		name string
		b    PathSpec
		want int
	}{
		{"same edge", sni0, 4},
		{"sibling SNI", dspec("sni1", "n1", "reality", NetTCP, "b.example"), 3},
		{"other L4 on the endpoint", dspec("hy2", "n1", "hysteria2", NetUDP, "c.example"), 1},
		{"same SNI elsewhere", dspec("x", "n2", "xhttp", NetTCP, "a.example"), 1},
		{"same family elsewhere", dspec("y", "n2", "reality", NetTCP, "d.example"), 1},
		{"L4 alone is no domain", dspec("z", "n2", "xhttp", NetTCP, "d.example"), 0},
	} {
		if got := SharedDomains(sni0, tc.b); got != tc.want {
			t.Errorf("%s: %d; want %d", tc.name, got, tc.want)
		}
	}
	// Callers written before failure domains: no Domain, the entry node is the endpoint.
	if got := SharedDomains(spec("A", "n1", "reality", false), spec("B", "n1", "xhttp", false)); got != 1 {
		t.Errorf("legacy same node: %d; want 1", got)
	}
	if got := SharedDomains(spec("A", "n1", "reality", false), spec("B", "n2", "reality", false)); got != 0 {
		t.Errorf("legacy other node: %d; want 0 (Transport is not a family)", got)
	}
}

// newFieldEng is the lab e2e "freeze-tcp" shape: three paths on one
// server; the cheapest backup of sni0 is its frozen sibling sni1.
func newFieldEng(t *testing.T, extra ...Candidate) (*Engine, *fakeClock) {
	t.Helper()
	clk := &fakeClock{ms: 1_800_000_000_000}
	e := New(DefaultConfig(), clk, nil)
	e.SetPaths(append([]Candidate{
		{Spec: dspec("sni0", "n1", "reality", NetTCP, "a.example"), Prior: 100 * time.Millisecond},
		{Spec: dspec("sni1", "n1", "reality", NetTCP, "b.example"), Prior: 105 * time.Millisecond},
		{Spec: dspec("hy2", "n1", "hysteria2", NetUDP, "a.example"), Prior: 140 * time.Millisecond},
	}, extra...))
	for _, id := range e.order {
		p := e.paths[id]
		p.verified, p.lastProbe = true, clk.T()
	}
	return e, clk
}

func info(e *Engine, id PathID) Info {
	for _, s := range e.Status() {
		if s.Path == id {
			return s
		}
	}
	return Info{}
}

func stall(e *Engine, c ConnID, id PathID, sent time.Time) {
	e.Observe(Event{ConnSample: &ConnSample{Conn: c, Path: id, TxBytes: 100, RxBytes: 4 << 10, PendingSince: sent}})
}

func TestFreezeEscapesToTheOtherDomainNotTheSibling(t *testing.T) {
	e, clk := newFieldEng(t)
	mustRoute(t, e, "sni0")
	opened(e, 1, "sni0")
	sent := clk.T()
	clk.Advance(1500 * time.Millisecond)
	stall(e, 1, "sni0", sent)
	// A stalled request alone is no verdict: the deep confirm
	// probe decides.
	mustState(t, e, "sni0", Healthy)
	if p := actions(e.Tick(), ActProbe); len(p) != 1 || p[0].Path != "sni0" || p[0].Probe.Kind != ProbeDeep {
		t.Fatalf("want a deep confirm probe of sni0: %+v", p)
	}
	probeFail(e, "sni0")
	mustState(t, e, "sni0", Failed)
	d := mustRoute(t, e, "hy2") // not sni1: it shares endpoint, L4 and family with sni0
	if d.Reason != ReasonBackup {
		t.Fatalf("decision %+v", d)
	}
	if i := info(e, "sni1"); i.Correlated != 3 || i.CorrelatedWith != "sni0" || i.State != Healthy {
		t.Fatalf("sni1 %+v", i)
	}
	if i := info(e, "hy2"); i.Correlated != 2 { // endpoint and SNI
		t.Fatalf("hy2 %+v", i)
	}
}

func TestCleanPathBeatsCheaperSiblings(t *testing.T) {
	e, _ := newFieldEng(t, Candidate{Spec: dspec("far", "n2", "xhttp", NetTCP, "z.example"), Prior: 300 * time.Millisecond})
	e.paths["far"].verified = true
	mustRoute(t, e, "sni0")
	e.Observe(Event{DialFailed: &DialFailed{Path: "sni0", Cause: "rst"}})
	mustState(t, e, "sni0", Suspect)
	mustRoute(t, e, "far")
	// Hedged backup: a working path (not the suspect sni0), the least
	// correlated with the failure (hy2 shares 2 domains with sni0, sni1 3).
	if d := route(e, 2, ""); d.Backup != "hy2" {
		t.Fatalf("decision %+v; want backup hy2", d)
	}
}

// Among backups sharing as many failure domains with the chosen
// path, the one on another endpoint wins (an address block takes every
// path to the endpoint), even when a same-endpoint one is cheaper; the
// domain count still comes first.
func (e *Engine) candidates() []Candidate {
	out := make([]Candidate, 0, len(e.order))
	for _, id := range e.order {
		out = append(out, Candidate{Spec: e.paths[id].spec, Prior: e.paths[id].prior})
	}
	return out
}

func TestBackupPrefersOtherEndpointOnTie(t *testing.T) {
	e, _ := newFieldEng(t,
		Candidate{Spec: dspec("hy2b", "n1", "hysteria2", NetUDP, "c.example"), Prior: 110 * time.Millisecond},
		Candidate{Spec: dspec("far", "n2", "reality", NetTCP, "d.example"), Prior: 300 * time.Millisecond},
	)
	if d := route(e, 1, ""); d.Path != "sni0" || d.Backup != "far" {
		t.Fatalf("decision %+v; want sni0 with backup far (1 shared domain, other endpoint)", d)
	}
	e.SetPaths(append(e.candidates(), Candidate{Spec: dspec("clean", "n2", "xhttp", NetTCP, "z.example"), Prior: 400 * time.Millisecond}))
	e.paths["clean"].verified = true
	if d := route(e, 2, ""); d.Backup != "clean" {
		t.Fatalf("decision %+v; want backup clean (no shared domain)", d)
	}
}

// siblingProbe fails sni0 and returns the probe of sni1 that follows: a
// new handshake to n1, so it waits for the probe budget (NewTLSInterval)
// after the confirm probe of sni0.
func siblingProbe(t *testing.T, e *Engine, clk *fakeClock) []Action {
	t.Helper()
	mustRoute(t, e, "sni0")
	e.Observe(Event{DialFailed: &DialFailed{Path: "sni0", Cause: "rst"}})
	e.Tick()
	clk.Advance(e.cfg.NewTLSInterval)
	return actions(e.Tick(), ActProbe)
}

func TestCorrelatedSiblingNeedsDeepProbe(t *testing.T) {
	e, clk := newFieldEng(t)
	acts := siblingProbe(t, e, clk)
	var sib *Action
	for i, a := range acts {
		if a.Path == "sni1" {
			sib = &acts[i]
		}
	}
	if sib == nil || sib.Probe.Kind != ProbeDeep || sib.Reason != ReasonCorrelated {
		t.Fatalf("want a deep correlated probe of sni1: %+v", acts)
	}
	if sib.Probe.Timeout >= e.cfg.ProbeTimeout {
		t.Fatalf("confirm probe timeout %v; want the short one", sib.Probe.Timeout)
	}
	clk.Advance(500 * time.Millisecond)
	probeOK(e, "sni1", ProbeDeep, 105*time.Millisecond)
	if i := info(e, "sni1"); i.Correlated != 0 {
		t.Fatalf("sni1 still correlated after a deep probe: %+v", i)
	}
	// Outside the failure now: sni1 ranks above the still correlated hy2
	// (the primary stays hy2 until the upgrade rules allow a change).
	if rs, rh := rank(e.paths["sni1"]), rank(e.paths["hy2"]); rs != 0 || rh <= rs {
		t.Fatalf("rank sni1 %d, hy2 %d", rs, rh)
	}
}

func TestCorrelatedSiblingFailsOnFailedDeepProbe(t *testing.T) {
	e, clk := newFieldEng(t)
	siblingProbe(t, e, clk)
	probeFail(e, "sni1")
	mustState(t, e, "sni1", Failed) // no second confirm round: the sibling was the first symptom
}

func TestLatencyDropDoesNotIndictSiblings(t *testing.T) {
	e, _ := newFieldEng(t)
	e.move(e.paths["sni0"], Suspect, ReasonLatency, "test", e.now())
	if i := info(e, "sni1"); i.Correlated != 0 {
		t.Fatalf("latency suspect made a sibling correlated: %+v", i)
	}
}

func TestDropRecoveredClearsCorrelation(t *testing.T) {
	e, _ := newFieldEng(t)
	e.Observe(Event{DialFailed: &DialFailed{Path: "sni0", Cause: "rst"}})
	e.Tick()
	probeOK(e, "sni0", ProbeLight, 100*time.Millisecond) // false alarm
	mustState(t, e, "sni0", Healthy)
	if i := info(e, "sni1"); i.Correlated != 0 {
		t.Fatalf("correlation outlived a false alarm: %+v", i)
	}
}

func TestFreezeConfirmedByEarlyDeepProbe(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	sent := clk.T()
	clk.Advance(750 * time.Millisecond)
	stall(e, 1, "A", sent)
	mustState(t, e, "A", Healthy) // not yet a symptom
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "A" || p[0].Probe.Kind != ProbeDeep || p[0].Reason != ReasonStall {
		t.Fatalf("want an early deep confirm probe: %+v", p)
	}
	if p[0].Probe.Timeout != e.cfg.ConfirmMin {
		t.Fatalf("confirm timeout %v; want clamp(8×100ms) = %v", p[0].Probe.Timeout, e.cfg.ConfirmMin)
	}
	clk.Advance(time.Second)
	probeFail(e, "A")
	mustState(t, e, "A", Suspect) // a failed probe alone: suspect, not failed
	stall(e, 1, "A", sent)        // pending 1.75 s: symptom + failed deep probe after its onset
	mustState(t, e, "A", Failed)
	if c := actions(e.Tick(), ActClosePath); len(c) != 1 {
		t.Fatal("want ClosePath")
	}
}

func TestFreezeConfirmedSymptomFirst(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	sent := clk.T()
	clk.Advance(1500 * time.Millisecond)
	stall(e, 1, "A", sent)
	mustState(t, e, "A", Healthy) // the symptom alone: no verdict
	e.Tick()
	probeFail(e, "A")
	mustState(t, e, "A", Failed)
	if h := e.History(); h[len(h)-1].Reason != ReasonStall {
		t.Fatalf("reason %s", h[len(h)-1].Reason)
	}
}

func idleSample(e *Engine, c ConnID, id PathID, last time.Time) {
	e.Observe(Event{ConnSample: &ConnSample{Conn: c, Path: id, TxBytes: 300, RxBytes: 4 << 10, LastRx: last}})
}

func TestIdleConnectionIsNoFreeze(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	mustRoute(t, e, "A")
	opened(e, 1, "A")
	last := clk.T()
	clk.Advance(time.Second)
	idleSample(e, 1, "A", last) // 4 KiB then silence: above the 1 KiB floor
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Probe.Kind != ProbeDeep || p[0].Reason != ReasonRxGap {
		t.Fatalf("want an rx-gap deep probe: %+v", p)
	}
	clk.Advance(400 * time.Millisecond)
	probeOK(e, "A", ProbeDeep, 100*time.Millisecond)
	for range 4 { // the connection stays idle
		clk.Advance(250 * time.Millisecond)
		idleSample(e, 1, "A", last)
		if p := actions(e.Tick(), ActProbe); len(p) != 0 {
			t.Fatalf("idle conn probed again after the path passed: %+v", p)
		}
	}
	mustState(t, e, "A", Healthy)
	mustRoute(t, e, "A")
	if s := e.Switches(); len(s) != 1 {
		t.Fatalf("switches %+v", s)
	}
	// The next idle conn waits for the soft-check backoff (2 × ProbeInterval
	// after one passed check).
	opened(e, 2, "A")
	last2 := clk.T()
	clk.Advance(750 * time.Millisecond)
	idleSample(e, 2, "A", last2)
	if p := actions(e.Tick(), ActProbe); len(p) != 0 {
		t.Fatalf("idle conns probed without backoff: %+v", p)
	}
	clk.Advance(500 * time.Millisecond)
	idleSample(e, 2, "A", last2)
	if p := actions(e.Tick(), ActProbe); len(p) != 1 || p[0].Reason != ReasonRxGap {
		t.Fatalf("want the rx-gap check after the backoff: %+v", p)
	}
}

func TestRxGapFreezeConfirmed(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	last := clk.T()
	clk.Advance(time.Second)
	idleSample(e, 1, "A", last)
	e.Tick()
	clk.Advance(time.Second)
	probeFail(e, "A")
	idleSample(e, 1, "A", last)
	mustState(t, e, "A", Failed)
	if h := e.History(); h[len(h)-1].Reason != ReasonRxGap {
		t.Fatalf("reason %s", h[len(h)-1].Reason)
	}
}

func TestRxGapBelowFloorIgnored(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	last := clk.T()
	clk.Advance(3 * time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", RxBytes: 512, LastRx: last}})
	if p := actions(e.Tick(), ActProbe); len(p) != 0 {
		t.Fatalf("probe below RxGapMinBytes: %+v", p)
	}
}

func TestConfirmTimeoutClamp(t *testing.T) {
	e, _ := newEng(t)
	p := e.paths["A"]
	for _, tc := range []struct{ rtt, want time.Duration }{
		{50 * time.Millisecond, e.cfg.ConfirmMin},
		{200 * time.Millisecond, 1600 * time.Millisecond},
		{time.Second, e.cfg.ProbeTimeout},
	} {
		p.rttFast = float64(tc.rtt) / float64(time.Millisecond)
		if got := e.confirmTimeout(p); got != tc.want {
			t.Errorf("rtt %v: %v; want %v", tc.rtt, got, tc.want)
		}
	}
}

func TestDialDoesNotReviveFrozenPath(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	opened(e, 1, "A")
	sent := clk.T()
	clk.Advance(1500 * time.Millisecond)
	stall(e, 1, "A", sent)
	e.Tick()
	probeFail(e, "A")
	mustState(t, e, "A", Failed)
	opened(e, 2, "A") // a dial that was in flight: the handshake passes a freeze
	mustState(t, e, "A", Failed)
	// That conn hangs like the others and is closed too.
	e.Tick()
	clk.Advance(2 * time.Second)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 2, Path: "A", RxBytes: 4 << 10, LastRx: sent.Add(1600 * time.Millisecond)}})
	if c := actions(e.Tick(), ActClosePath); len(c) != 1 {
		t.Fatal("want ClosePath for the late conn")
	}
}

// TestBackupPrefersVerifiedPath: the hedged backup is a path known to work
// even if an unverified one shares fewer failure domains with the primary
// (the unverified path was on a server the client's ISP blocks, so
// the hedge never won on an SNI block and every dial waited 3 s).
func TestBackupPrefersVerifiedPath(t *testing.T) {
	e, _ := newFieldEng(t, Candidate{Spec: dspec("dead", "n2", "trojan", NetTCP, "z.example"), Prior: 120 * time.Millisecond})
	e.paths["dead"].verified = false
	if d := mustRoute(t, e, "sni0"); d.Backup != "hy2" {
		t.Fatalf("decision %+v; want the verified hy2 as backup, not the unverified dead path", d)
	}
	// Once it is verified, the path sharing no domain is the better backup.
	e.paths["dead"].verified = true
	if d := mustRoute(t, e, "sni0"); d.Backup != "dead" {
		t.Fatalf("decision %+v; want the verified clean path as backup", d)
	}
}

// TestDeadDestinationIsNoVerdict: a request that never got a byte back,
// while another connection of the path streams, is the destination's
// business (torrent peers through the TUN). The path stays healthy
// and primary; the confirm probe is a soft check, backed off once it passes.
func TestDeadDestinationIsNoVerdict(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	mustRoute(t, e, "A")
	opened(e, 1, "A")
	opened(e, 2, "A")
	sent := clk.T()
	clk.Advance(1600 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 2, Path: "A", TxBytes: 300, RxBytes: 1 << 20, LastRx: clk.T()}})
	e.Observe(Event{ConnSample: &ConnSample{Conn: 1, Path: "A", TxBytes: 100, PendingSince: sent}})
	mustState(t, e, "A", Healthy)
	p := actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Probe.Kind != ProbeDeep || p[0].Reason != ReasonStall {
		t.Fatalf("want one soft deep check: %+v", p)
	}
	clk.Advance(300 * time.Millisecond)
	probeOK(e, "A", ProbeDeep, 100*time.Millisecond)
	// The next dead destination right after: no new deep probe yet.
	opened(e, 3, "A")
	sent = clk.T()
	clk.Advance(1600 * time.Millisecond)
	e.Observe(Event{ConnSample: &ConnSample{Conn: 2, Path: "A", TxBytes: 300, RxBytes: 2 << 20, LastRx: clk.T()}})
	e.Observe(Event{ConnSample: &ConnSample{Conn: 3, Path: "A", TxBytes: 100, PendingSince: sent}})
	mustState(t, e, "A", Healthy)
	if p := actions(e.Tick(), ActProbe); len(p) != 0 {
		t.Fatalf("soft check not backed off: %+v", p)
	}
	if d := mustRoute(t, e, "A"); d.Reason != ReasonPrimary {
		t.Fatalf("decision %+v", d)
	}
}

// Soft checks (idle connections or dead destinations) shortly before a
// volume freeze must not suppress the rx-gap confirm probe for >5 s.
func TestFreezeAfterSoftChecksConfirmsPromptly(t *testing.T) {
	e, clk := newEng(t)
	verifyAll(t, e)
	mustRoute(t, e, "A")
	opened(e, 1, "A")
	// Drive softPasses up to 4 (nextSoftCheck = now + 16 s) via passing soft checks.
	for i := range 4 {
		c := ConnID(10 + i)
		opened(e, c, "A")
		sent := clk.T()
		clk.Advance(e.cfg.StallTimeout)
		e.Observe(Event{ConnSample: &ConnSample{Conn: c, Path: "A", TxBytes: 100, PendingSince: sent}})
		p := actions(e.Tick(), ActProbe)
		if len(p) != 1 || p[0].Probe.Kind != ProbeDeep {
			t.Fatalf("soft check %d: want deep probe, got %+v", i, p)
		}
		clk.Advance(200 * time.Millisecond)
		probeOK(e, "A", ProbeDeep, 100*time.Millisecond)
		e.Observe(Event{ConnClosed: &ConnClosed{Conn: c, Path: "A", Reason: ReasonClosed}})
		if i < 3 {
			clk.Advance(e.paths["A"].nextSoftCheck.Sub(clk.T()))
		}
	}
	// Right after soft check #4 passed (nextSoftCheck is 16 s away), a TCP freeze hits.
	clk.Advance(200 * time.Millisecond)
	opened(e, 100, "A")
	freezeAt := clk.T()
	var probedAt time.Duration = -1
	for step := 1; step <= 20; step++ { // 5 s total in 250 ms steps
		clk.Advance(250 * time.Millisecond)
		idleSample(e, 100, "A", freezeAt)
		for _, a := range actions(e.Tick(), ActProbe) {
			if a.Path == "A" && a.Probe.Kind == ProbeDeep && a.Reason == ReasonRxGap {
				probedAt = clk.T().Sub(freezeAt)
				clk.Advance(a.Probe.Timeout)
				probeFail(e, "A")
				break
			}
		}
		if probedAt >= 0 {
			break
		}
	}
	if probedAt < 0 {
		t.Fatalf("no rx-gap confirm probe requested within 5 s after freeze (nextSoftCheck in %v)",
			e.paths["A"].nextSoftCheck.Sub(clk.T()))
	}
	idleSample(e, 100, "A", freezeAt)
	mustState(t, e, "A", Failed)
	closedAt := clk.T().Sub(freezeAt)
	if closedAt > 5*time.Second {
		t.Fatalf("freeze confirmed in %v > 5s (probed at %v)", closedAt, probedAt)
	}
	if c := actions(e.Tick(), ActClosePath); len(c) != 1 {
		t.Fatalf("want ClosePath A, got %+v", c)
	}
}

// A light probe in flight (e.g. dial-slow) must not suppress freeze
// confirmation, and a failed new-connection probe while a stall/rx-gap symptom
// is live on the same path moves the path to suspect immediately (no second
// dial-slow probe).
func TestDialSlowFailureConfirmsImmediatelyWithLiveStall(t *testing.T) {
	t.Run("stall live when dial-slow fails", func(t *testing.T) {
		e, clk := newEng(t)
		verifyAll(t, e)
		mustRoute(t, e, "A")
		opened(e, 1, "A")
		// Open a slow-dial episode and put its light new-handshake probe in flight.
		slowWin(e, clk, 2, time.Second)
		slowProbe(t, e, "A")
		_, _ = e.DrainTrace()

		// A live connection stalls while dial-slow is in flight: freezeCheck
		// must queue a deep confirm instead of suppressing it.
		sent := clk.T()
		clk.Advance(e.cfg.StallTimeout)
		stall(e, 1, "A", sent)
		recs, _ := e.DrainTrace()
		if _, ok := findTrace(recs, TraceFreezeCheck, func(r TraceRecord) bool {
			return r.Path == "A" && strings.Contains(r.Detail, "queued: light in flight (dial-slow)")
		}); !ok {
			t.Fatalf("expected freeze.check queued behind light dial-slow probe, got: %+v", recs)
		}

		// First dial-slow probe fails: sufficient confirmation with live stall
		// symptom -> suspect immediately (no second dial-slow probe).
		probeFail(e, "A")
		mustState(t, e, "A", Suspect)
		recs, _ = e.DrainTrace()
		if _, ok := findTrace(recs, TraceTransition, func(r TraceRecord) bool {
			return r.Path == "A" && strings.HasPrefix(r.Detail, "healthy->suspect")
		}); !ok {
			t.Fatalf("missing healthy->suspect transition in trace: %+v", recs)
		}
		// Next tick must issue a deep confirm probe (not a second dial-slow)
		// and switch the primary to B.
		p := actions(e.Tick(), ActProbe)
		if len(p) != 1 || p[0].Path != "A" || p[0].Probe.Kind != ProbeDeep || p[0].Reason != ReasonStall {
			t.Fatalf("want deep stall confirm probe of A, got: %+v", p)
		}
		if got := e.Primary("tcp"); got != "B" {
			t.Fatalf("primary %s; want B after suspect", got)
		}
	})

	t.Run("dial-slow fails during rx-gap before RxGapTimeout then timeout hits", func(t *testing.T) {
		e, clk := newEng(t)
		verifyAll(t, e)
		mustRoute(t, e, "A")
		opened(e, 1, "A")
		slowWin(e, clk, 2, time.Second)
		slowProbe(t, e, "A")
		last := clk.T()
		_, _ = e.DrainTrace()

		// At FreezeProbeAfter (750 ms) rx-gap queues a deep confirm probe while
		// dial-slow is still in flight.
		clk.Advance(e.cfg.FreezeProbeAfter)
		idleSample(e, 1, "A", last)
		// dial-slow fails at 1.2 s (< RxGapTimeout 1.5 s): must NOT schedule a
		// second dial-slow; the queued deep confirm launches on the next tick.
		clk.Advance(450 * time.Millisecond)
		probeFail(e, "A")
		mustState(t, e, "A", Healthy)
		p := actions(e.Tick(), ActProbe)
		if len(p) != 1 || p[0].Path != "A" || p[0].Probe.Kind != ProbeDeep || p[0].Reason != ReasonRxGap {
			t.Fatalf("want queued deep rx-gap probe (not second dial-slow), got: %+v", p)
		}
		// At 1.5 s RxGapTimeout hits and meets the failed new-connection probe
		// -> suspect immediately while the deep probe keeps flying.
		clk.Advance(350 * time.Millisecond)
		idleSample(e, 1, "A", last)
		mustState(t, e, "A", Suspect)
		// Deep probe fails -> failed immediately.
		probeFail(e, "A")
		mustState(t, e, "A", Failed)
	})
}

// When a stall or dial symptom is live on the primary, hedge/backup
// selection must prefer a verified path from a different Endpoint (IP) domain,
// falling back to same-endpoint only if nothing elsewhere is verified.
func TestBackupPrefersDifferentEndpointOnLiveSymptom(t *testing.T) {
	e, clk := newFieldEng(t,
		Candidate{Spec: dspec("s1-hy2", "n1", "hysteria2", NetUDP, "c.example"), Prior: 110 * time.Millisecond},
		Candidate{Spec: dspec("s2-rel", "n2", "reality", NetTCP, "a.example"), Prior: 130 * time.Millisecond},
	)
	// s1-hy2 shares 1 domain (Endpoint) with sni0; s2-rel shares 2 (Family+SNI)
	// but is on another Endpoint. Without a symptom, fewer shared domains wins.
	if d := route(e, 1, ""); d.Path != "sni0" || d.Backup != "s1-hy2" {
		t.Fatalf("healthy steady state: %+v; want primary sni0, backup s1-hy2", d)
	}
	opened(e, 1, "sni0")

	// Open a slow-dial episode on sni0: backup must move to different Endpoint.
	slowWin(e, clk, 2, time.Second)
	if d := route(e, 3, ""); d.Path != "sni0" || d.Backup != "s2-rel" {
		t.Fatalf("during dial-slow: %+v; want backup s2-rel (different endpoint)", d)
	}
	// If nothing on another endpoint is verified, fall back to same-endpoint.
	e.paths["s2-rel"].verified = false
	if d := route(e, 4, ""); d.Path != "sni0" || d.Backup != "s1-hy2" {
		t.Fatalf("with no verified path elsewhere: %+v; want fallback to verified s1-hy2", d)
	}

	// Re-verify s2-rel, end slow-dial, and test live stall symptom.
	e.paths["s2-rel"].verified = true
	e.endSlow(e.paths["sni0"])
	sent := clk.T()
	clk.Advance(e.cfg.FreezeProbeAfter)
	stall(e, 1, "sni0", sent)
	if d := route(e, 5, ""); d.Path != "sni0" || d.Backup != "s2-rel" {
		t.Fatalf("with live freeze check: %+v; want backup s2-rel (different endpoint)", d)
	}
}

// A path on the second server failing its initial verify probe must not
// taint verified paths elsewhere or starve other never-verified paths on the
// same server under the NewTLSInterval budget.
func TestFailedInitialVerifyDoesNotStarveOtherPathsOnEntry(t *testing.T) {
	clk := &fakeClock{ms: 1_800_000_000_000}
	e := New(DefaultConfig(), clk, nil)
	e.SetPaths([]Candidate{
		{Spec: dspec("s1.rel", "n1", "reality", NetTCP, "a.example"), Prior: 100 * time.Millisecond},
		{Spec: dspec("s2.rel0", "n2", "reality", NetTCP, "a.example"), Prior: 120 * time.Millisecond},
		{Spec: dspec("s2.rel1", "n2", "reality", NetTCP, "b.example"), Prior: 130 * time.Millisecond},
		{Spec: dspec("s2.hy2", "n2", "hysteria2", NetUDP, "c.example"), Prior: 140 * time.Millisecond},
	})
	// T=0: s1.rel and s2.rel0 get verify probes.
	p := actions(e.Tick(), ActProbe)
	if len(p) != 2 {
		t.Fatalf("T=0 probes: %+v; want 2 (one per entry)", p)
	}
	probeOK(e, "s1.rel", ProbeLight, 100*time.Millisecond)
	clk.Advance(3 * time.Second)
	probeFail(e, "s2.rel0")
	mustState(t, e, "s2.rel0", Suspect)

	// Never-verified s2.rel0 failing must not indict verified s1.rel.
	if i := info(e, "s1.rel"); i.Correlated != 0 {
		t.Fatalf("never-verified s2.rel0 indicted verified s1.rel: %+v", i)
	}

	// T=10s (NewTLSInterval): n2's slot must go to never-verified healthy s2.hy2
	// (different transport family, lowest overlap with s2.rel0), not retry s2.rel0.
	clk.Advance(e.cfg.NewTLSInterval - 3*time.Second)
	p = actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "s2.hy2" {
		t.Fatalf("T=10s probe: %+v; want s2.hy2 (not starving behind suspect s2.rel0)", p)
	}
	probeOK(e, "s2.hy2", p[0].Probe.Kind, 140*time.Millisecond)
	if i := info(e, "s2.hy2"); !i.Verified || i.Correlated != 0 {
		t.Fatalf("verified s2.hy2 must be clean backup: %+v", i)
	}

	// T=20s: s2.rel1 gets verified.
	clk.Advance(e.cfg.NewTLSInterval)
	p = actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "s2.rel1" {
		t.Fatalf("T=20s probe: %+v; want s2.rel1", p)
	}
	probeOK(e, "s2.rel1", p[0].Probe.Kind, 130*time.Millisecond)

	// T=30s: all healthy paths on n2 verified; suspect s2.rel0 is now retried and recovers.
	clk.Advance(e.cfg.NewTLSInterval)
	p = actions(e.Tick(), ActProbe)
	if len(p) != 1 || p[0].Path != "s2.rel0" {
		t.Fatalf("T=30s probe: %+v; want retry of suspect s2.rel0", p)
	}
	probeOK(e, "s2.rel0", p[0].Probe.Kind, 120*time.Millisecond)
	mustState(t, e, "s2.rel0", Healthy)
}
