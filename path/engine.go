package path

import (
	"fmt"
	"math"
	"slices"
	"time"
)

// State is the readiness state of a path (CLIENT.md §5.1).
type State int

// Path states.
const (
	Healthy State = iota
	Suspect
	Failed
	Recovering
)

func (s State) String() string {
	switch s {
	case Healthy:
		return "healthy"
	case Suspect:
		return "suspect"
	case Failed:
		return "failed"
	case Recovering:
		return "recovering"
	}
	return fmt.Sprintf("state(%d)", int(s))
}

// Additional reason codes of the kernel (additive to contract C10).
const (
	ReasonAllFailed   ReasonCode = "all-failed"   // every candidate is failed; trying the least bad one
	ReasonDialSlow    ReasonCode = "dial-slow"    // the hedged backup won the dial
	ReasonPinExpired  ReasonCode = "pin-expired"  // exit pin reached its TTL
	ReasonExitDown    ReasonCode = "exit-down"    // pinned exit has no healthy path: exit changes now
	ReasonKeepalive   ReasonCode = "keepalive"    // periodic probe of an active path
	ReasonWarmCheck   ReasonCode = "warm-check"   // periodic deep probe of a warm standby
	ReasonVerify      ReasonCode = "verify"       // first end-to-end check of a new path
	ReasonRxGap       ReasonCode = "rx-gap"       // streaming connection went silent
	ReasonUDPSilent   ReasonCode = "udp-silent"   // application UDP gets no reply
	ReasonProbeLost   ReasonCode = "probe-lost"   // no probe result within the timeout guard
	ReasonRecovering  ReasonCode = "recovering"   // probe of a failed path succeeded
	ReasonStableWait  ReasonCode = "stable-check" // deep probe at the end of the recovery window
	ReasonCorrelated  ReasonCode = "correlated"   // a path sharing failure domains with this one went down
	ReasonMassReprobe ReasonCode = "mass-reprobe" // concurrent explore probe after the active path of a class failed
)

// Candidate is a path offered to the kernel with its prior cost: the
// estimate used until the path is measured end to end (CLIENT.md §4.3).
type Candidate struct {
	Spec  PathSpec
	Prior time.Duration
}

// ActionKind says what the dataplane must do.
type ActionKind int

// Action kinds.
const (
	ActProbe     ActionKind = iota // Dataplane.Probe(Path, Probe)
	ActClosePath                   // Dataplane.ClosePath(Path, Reason)
	ActCloseConn                   // Dataplane.CloseConn(Conn, Reason)
)

// Action is an instruction to the dataplane returned by Tick.
type Action struct {
	Kind   ActionKind
	Path   PathID
	Conn   ConnID
	Probe  ProbeSpec
	Reason ReasonCode
}

// Transition is one state change of a path, kept for `explain`.
type Transition struct {
	At       time.Time
	Path     PathID
	From, To State
	Reason   ReasonCode
	Detail   string
}

// Switch is one change of the primary path of a class key.
type Switch struct {
	At       time.Time
	Key      string // "tcp" or "udp": the hard-constraint bucket
	From, To PathID // From is empty for the first choice
	Reason   ReasonCode
}

// Info is the externally visible state of a path.
type Info struct {
	Path          PathID
	State         State
	Since         time.Time
	Reason        ReasonCode
	Detail        string
	Verified      bool
	Conns         int
	RTT           time.Duration // fast EWMA of the end-to-end RTT; zero if unmeasured
	Baseline      time.Duration // slow EWMA of the end-to-end RTT
	OuterRTT      time.Duration // fast EWMA of the client→entry socket RTT
	Cost          time.Duration
	DialTime      time.Duration // EWMA of successful dials
	Flaps         int
	ProbeInFlight bool
	// Correlated is the number of failure domains (SharedDomains) the path
	// shares with CorrelatedWith, a path that went down after this one last
	// passed a deep probe. Such a path ranks below every uncorrelated one
	// and is deep-probed; 0 when not correlated.
	Correlated     int
	CorrelatedWith PathID
}

// Stats counts probe traffic for the probe budget acceptance figure
// ("bytes and handshakes per hour per client").
type Stats struct {
	Probes, DeepProbes, NewHandshakes uint64
	DeepBytes                         uint64
}

// repeatKey is one outcome of a freeze check that asked for no probe.
type repeatKey struct {
	why    ReasonCode
	detail string
}

type repeatState struct {
	at      time.Time // when it was last traced
	skipped int
}

// traceRepeat is how often the same suppressed freeze check of a path is
// traced. The dataplane samples every silent connection several times a
// second, and a journal entry for each drains a phone's battery and buries
// everything else.
const traceRepeat = 30 * time.Second

type pathState struct {
	spec  PathSpec
	prior time.Duration
	idx   int

	state    State
	since    time.Time
	reason   ReasonCode
	detail   string
	verified bool

	rttFast, rttBase       float64 // ms, end to end over a kept connection (NewHandshake=false)
	rttTLSFast, rttTLSBase float64 // ms, end to end over a new handshake (NewHandshake=true)
	rttTimes               []time.Time
	rttTLSTimes            []time.Time
	outerFast, outerBase   float64 // ms, client→entry (outer socket): latency regression only
	latSince               time.Time
	dialEWMA               time.Duration
	dialFails              int

	flaps        int
	recoverUntil time.Time
	backoffStep  int
	nextProbe    time.Time

	// needDeep: the last failure was a data-plane one (stall, slow dial,
	// failed deep probe). A light probe passes a volume freeze, so only a
	// deep probe may confirm, revive or heal the path until one succeeds.
	needDeep bool
	// egressDead: nothing answered beyond the exit (CauseNoEgress) and no
	// egress probe has passed since; flightEgress: the probe in flight is one.
	egressDead, flightEgress bool
	egressFails              uint8

	probeWant     bool
	probeKind     ProbeKind
	flightKind    ProbeKind
	probeReason   ReasonCode
	probeInFlight bool
	probeID       ProbeID
	probeStarted  time.Time
	probeTLS      bool
	lastProbe     time.Time
	lastDeep      time.Time

	// Slow-dial episode: slowSince is the first unconfirmed slow
	// dial (zero: none), slowLast the latest one. slowProbed: the
	// episode's next handshake probe was issued; slowProbeAt: start of its
	// first one; slowAfter: slow dials seen since then; slowFails:
	// handshake probes of the episode that failed.
	slowSince, slowLast time.Time
	slowProbeAt         time.Time
	slowProbed          bool
	slowAfter           int
	slowFails           int
	slowDetail          string

	pendingClose bool
	lastActive   time.Time // last time the path was primary or carried a new conn

	// Failure domains. droppedAt is when the path last left
	// healthy/recovering; zero while it is healthy or recovering. corr is
	// the largest number of domains shared with a down path (corrWith)
	// that this path has not out-lived by a deep probe; see correlate.
	droppedAt time.Time
	corr      int
	corrWith  PathID

	// Freeze confirmation: a symptom (a stalled request, a silent
	// connection) with its onset, and the last deep probes. A freeze is
	// declared when a live symptom meets a failed deep probe started at or
	// after its onset (freezeConfirmed).
	symptomOnset  time.Time
	symptomSeen   time.Time
	symptomWhy    ReasonCode
	symptomDetail string
	deepFailStart time.Time // start of the last failed deep probe
	lastDeepStart time.Time // start of the last passed deep probe
	tlsFailAt     time.Time // time of the last failed new-connection probe
	// repeats limits the trace of checks that did nothing (freezeCheck).
	repeats       map[repeatKey]repeatState
	flightReason  ReasonCode
	probeSoft     bool      // the wanted probe is a soft check (see freezeCheck)
	flightSoft    bool      // the probe in flight is a soft check
	lastProgress  time.Time // latest LastRx of any connection of the path
	softPasses    int       // soft confirm probes in a row that passed (idle conns, dead destinations)
	nextSoftCheck time.Time // no rx-gap confirm probe before this
}

type connState struct {
	path    PathID
	class   TrafficClass
	stalled bool
}

type routed struct {
	path  PathID
	class TrafficClass
	at    time.Time
}

type pin struct {
	exit  string
	until time.Time
}

type tlsBudget struct {
	last     time.Time
	inflight int
}

// Engine is the path-selection kernel. It is pure and deterministic: no
// goroutines, no I/O, time only from Clock. It is not safe for concurrent
// use; the agent loop serialises calls.
type Engine struct {
	cfg       Config
	base      Config // cfg without the mobile profile (SetMobile)
	mobileSet bool
	mobile    bool
	clock     Clock
	rnd       Rand

	hasNow        bool
	lastRaw       int64
	mono          int64
	strandedSince time.Time

	order []PathID
	paths map[PathID]*pathState
	conns map[ConnID]*connState
	route map[ConnID]routed // routed, not yet opened

	primary    map[string]PathID
	primarySet map[string]time.Time
	primaryWhy map[string]ReasonCode
	upCand     map[string]PathID
	upSince    map[string]time.Time
	upMode     map[string]string
	upTraceAt  map[string]time.Time
	pins       map[string]pin
	tls        map[string]*tlsBudget
	history    []Transition
	switches   []Switch
	stats      Stats
	probeSeq   ProbeID
	countBuf   map[PathID]int // scratch of Tick (connCounts)

	// lastExploreProbe rate-limits triggerExploreProbes (meshvpn#33): at most
	// one concurrent explore pass per ProbeInterval, so a run of failures
	// does not re-trigger it on every single one. wantExplore defers the
	// pass to the start of the next Tick, after timers() has assigned every
	// path's own, more specific probe want (e.g. a correlated sibling check):
	// explore only fills in the idle paths nothing else already asked to
	// probe, instead of racing it and overwriting a specific reason.
	lastExploreProbe time.Time
	wantExplore      bool

	traceBuf     []TraceRecord // undrained decision trace ring buffer (trace.go)
	traceHead    int
	traceDropped uint64
}

var _ Decider = (*Engine)(nil)

// New creates a kernel. rnd may be nil (no probe jitter).
func New(cfg Config, clock Clock, rnd Rand) *Engine {
	return &Engine{
		cfg:        cfg,
		base:       cfg,
		clock:      clock,
		rnd:        rnd,
		paths:      map[PathID]*pathState{},
		conns:      map[ConnID]*connState{},
		route:      map[ConnID]routed{},
		primary:    map[string]PathID{},
		primarySet: map[string]time.Time{},
		primaryWhy: map[string]ReasonCode{},
		upCand:     map[string]PathID{},
		upSince:    map[string]time.Time{},
		upMode:     map[string]string{},
		upTraceAt:  map[string]time.Time{},
		pins:       map[string]pin{},
		tls:        map[string]*tlsBudget{},
	}
}

func (e *Engine) now() time.Time {
	raw := e.clock.Now()
	if !e.hasNow {
		e.hasNow = true
		e.lastRaw = raw
		e.mono = raw
		return time.UnixMilli(raw).UTC()
	}
	if raw > e.lastRaw {
		if e.lastRaw < 0 && raw > math.MaxInt64+e.lastRaw {
			e.mono = math.MaxInt64
		} else {
			delta := raw - e.lastRaw
			if e.mono >= 0 && delta >= math.MaxInt64-e.mono {
				e.mono = math.MaxInt64
			} else {
				e.mono += delta
			}
		}
	}
	e.lastRaw = raw
	return time.UnixMilli(e.mono).UTC()
}

// adjustTime maps a wall-clock timestamp from a dataplane event (LastRx,
// PendingSince) onto the kernel's monotonic timeline after a backward clock
// step. Pre-jump timestamps (> lastRaw) are kept unshifted so stalled flows
// are not masked; all results are clamped to <= now.
func (e *Engine) adjustTime(t, now time.Time) time.Time {
	if t.IsZero() || !e.hasNow {
		return t
	}
	offset := e.mono - e.lastRaw
	if offset <= 0 {
		return t
	}
	if t.UnixMilli() > e.lastRaw {
		if t.After(now) {
			return now
		}
		return t
	}
	const maxDurMs = math.MaxInt64 / int64(time.Millisecond)
	if offset > maxDurMs {
		offset = maxDurMs
	}
	adj := t.Add(time.Duration(offset) * time.Millisecond)
	if adj.After(now) {
		return now
	}
	return adj
}

// pruneTLS drops rate-limit state for entry nodes that are no longer in any
// candidate path, have no probe in flight, and have passed NewTLSInterval.
func (e *Engine) pruneTLS(now time.Time) {
	if len(e.tls) == 0 {
		return
	}
	activeEntries := make(map[string]struct{}, len(e.order))
	for _, id := range e.order {
		activeEntries[entryOf(e.paths[id])] = struct{}{}
	}
	for entry, b := range e.tls {
		if b.inflight > 0 {
			continue
		}
		if _, ok := activeEntries[entry]; ok {
			continue
		}
		if b.last.IsZero() || now.Sub(b.last) >= e.cfg.NewTLSInterval {
			delete(e.tls, entry)
		}
	}
}

// SetPaths replaces the candidate set (in preference order for equal cost),
// keeping the state of paths that stay. New paths start healthy but
// unverified.
func (e *Engine) SetPaths(cands []Candidate) {
	now := e.now()
	keep := make(map[PathID]*pathState, len(cands))
	e.order = e.order[:0]
	for i, c := range cands {
		if _, dup := keep[c.Spec.ID]; dup {
			continue
		}
		p := e.paths[c.Spec.ID]
		if p == nil {
			p = &pathState{state: Healthy, since: now, reason: ReasonPathsChanged}
		}
		p.spec, p.prior, p.idx = c.Spec, c.Prior, i
		keep[c.Spec.ID] = p
		e.order = append(e.order, c.Spec.ID)
	}
	for id, p := range e.paths {
		if keep[id] == nil {
			e.probeDone(p) // frees the TLS slot of a probe in flight
		}
	}
	e.paths = keep
	e.strandedSince = time.Time{}
	e.pruneTLS(now)
	for _, key := range []string{keyTCP, keyUDP} {
		if cur, ok := e.primary[key]; ok && e.paths[cur] == nil {
			delete(e.primary, key)
			e.primaryWhy[key] = ReasonPathsChanged
		}
	}
}

const (
	keyTCP = "tcp"
	keyUDP = "udp"
)

func needsUDP(m ConnMeta) bool { return m.Network == NetUDP || m.Class == ClassRealtime }

func exitOf(p *pathState) string {
	if len(p.spec.Hops) == 0 {
		return ""
	}
	return p.spec.Hops[len(p.spec.Hops)-1].Node
}

func entryOf(p *pathState) string {
	if len(p.spec.Hops) == 0 {
		return ""
	}
	return p.spec.Hops[0].Node
}

// rank orders states for selection: lower is better. A path correlated
// with a down sibling (it shares a failure domain with it and has not
// passed a deep probe since) ranks below every uncorrelated healthy or
// recovering path, but above suspect and failed ones: it is the backup
// only when nothing outside the failed domains is left.
func rank(p *pathState) int {
	switch p.state {
	case Healthy:
		switch {
		case p.corr > 0:
			return 3
		case p.verified:
			return 0
		}
		return 1
	case Recovering:
		if p.corr > 0 {
			return 3
		}
		return 2
	case Suspect:
		return 4
	}
	return 5
}

// strandedCorrelated reports whether no path is proven, assuming correlate()
// has already run for the current path states.
func (e *Engine) strandedCorrelated() bool {
	for _, id := range e.order {
		if rank(e.paths[id]) == 0 {
			return false
		}
	}
	return true
}

// stranded reports whether no path is proven: none is healthy, verified and
// outside the failure domains of a down one. Holding a path back then
// protects nothing and only prolongs an outage.
func (e *Engine) stranded() bool {
	e.correlate()
	return e.strandedCorrelated()
}

// updateStranded updates strandedSince for the already-correlated path states
// and reports whether the engine is currently stranded with candidate paths.
func (e *Engine) updateStranded(now time.Time) bool {
	if len(e.order) == 0 || !e.strandedCorrelated() {
		e.strandedSince = time.Time{}
		return false
	}
	if e.strandedSince.IsZero() {
		e.strandedSince = now
	}
	return true
}

// strandedAt recomputes correlation and updates strandedSince.
func (e *Engine) strandedAt(now time.Time) bool {
	if len(e.order) == 0 {
		e.strandedSince = time.Time{}
		return false
	}
	e.correlate()
	return e.updateStranded(now)
}

// strandedInterval returns the current cap on the gap between probes of a
// failed path while stranded: StrandedProbeInterval for the first
// StrandedFastWindow, then doubling gradually up to StrandedProbeMax.
func (e *Engine) strandedInterval(now time.Time) time.Duration {
	base := e.cfg.StrandedProbeInterval
	if base <= 0 {
		return 0
	}
	limit := max(e.cfg.StrandedProbeMax, base)
	if e.strandedSince.IsZero() || limit <= base {
		return base
	}
	elapsed := now.Sub(e.strandedSince)
	fast := max(e.cfg.StrandedFastWindow, 0)
	if elapsed < fast {
		return base
	}
	d := base
	rem := elapsed - fast
	for d < limit && rem >= 0 {
		if d > limit/2 {
			return limit
		}
		d *= 2
		rem -= d
	}
	return d
}

func (e *Engine) strandedDue(p *pathState, now time.Time) bool {
	gap := e.strandedInterval(now)
	return gap > 0 && now.Sub(p.lastProbe) >= gap
}

// Wake tells the kernel that the device woke (screen on, host resume) or the
// user requested a reconnect. While no path is proven, it resets the stranded
// probe backoff so failed paths are retried at the fast pace immediately.
// When a proven path exists it is a no-op.
func (e *Engine) Wake() {
	now := e.now()
	e.strandedSince = time.Time{}
	if len(e.order) > 0 && e.stranded() {
		e.retryFailed(now)
	}
}

// retryFailed makes every failed path due for a probe: a probe just
// answered after an outage, so their backoffs date from a dead network.
func (e *Engine) retryFailed(now time.Time) {
	for _, id := range e.order {
		if p := e.paths[id]; p.state == Failed {
			p.backoffStep, p.nextProbe = 0, now
		}
	}
}

// indicts reports whether a down path makes its siblings suspect: it left
// healthy for a data-plane or dial reason (not a latency regression).
func indicts(p *pathState) bool {
	return (p.state == Suspect || p.state == Failed) && p.reason != ReasonLatency && !p.droppedAt.IsZero()
}

// correlate recomputes the correlation of every path with the down ones:
// a path sharing failure domains with a path that went down is suspect
// until it passes a deep probe started after the drop. It is O(n²) in the
// number of candidates, which stays small (tens).
func (e *Engine) correlate() {
	for _, qid := range e.order {
		q := e.paths[qid]
		q.corr, q.corrWith = 0, ""
		for _, pid := range e.order {
			p := e.paths[pid]
			if p == q || !indicts(p) || !q.lastDeepStart.Before(p.droppedAt) {
				continue
			}
			// A path that was never verified (e.g. on an unreachable server)
			// only indicts unverified siblings on its own endpoint; it must not
			// taint verified paths or other endpoints.
			if !p.verified && (q.verified || p.spec.endpoint() != q.spec.endpoint()) {
				continue
			}
			if n := SharedDomains(p.spec, q.spec); n > q.corr {
				q.corr, q.corrWith = n, pid
			}
		}
	}
}

func (e *Engine) flapCost(ms float64, flaps int) time.Duration {
	c := time.Duration(ms * float64(time.Millisecond))
	return time.Duration(float64(c) * (1 + e.cfg.FlapPenalty*float64(flaps)))
}

// cost is the path's cost for selection: measured end-to-end RTT (or the
// prior, plus an uncertainty penalty while unverified), inflated by
// FlapPenalty per recent drop so that failover prefers stable paths over
// recently flapping ones. The outer socket RTT is not a cost: on a
// multi-hop path it covers the first hop only.
func (e *Engine) cost(p *pathState) time.Duration {
	c := p.prior + e.cfg.UnverifiedPenalty
	switch {
	case p.verified && p.rttFast > 0:
		c = time.Duration(p.rttFast * float64(time.Millisecond))
	case p.verified && p.rttTLSFast > 0:
		c = time.Duration(p.rttTLSFast * float64(time.Millisecond))
	case p.verified:
		c = p.prior // proven by a dial, not measured yet
	}
	return time.Duration(float64(c) * (1 + e.cfg.FlapPenalty*float64(p.flaps)))
}

// upgradeCosts returns like-for-like costs of cur and cand for the upgrade
// rule: kept-connection probes (NewHandshake=false) omit
// handshake setup and are compared only against kept-connection probes;
// new-handshake probes (NewHandshake=true) are compared only against
// new-handshake probes. When cur carries live connections (curActive), only
// kept-connection quality is compared so transport setup cost cannot displace
// an active primary.
func (e *Engine) upgradeCosts(cur, cand *pathState, curActive bool) (curCost, candCost time.Duration, mode string, ok bool) {
	if cur.rttFast > 0 && cand.rttFast > 0 {
		return e.flapCost(cur.rttFast, cur.flaps), e.flapCost(cand.rttFast, cand.flaps), "kept", true
	}
	if curActive {
		return 0, 0, "", false
	}
	if cur.rttTLSFast > 0 && cand.rttTLSFast > 0 {
		return e.flapCost(cur.rttTLSFast, cur.flaps), e.flapCost(cand.rttTLSFast, cand.flaps), "handshake", true
	}
	return 0, 0, "", false
}

func (e *Engine) upgradeMinSamples() int {
	if e.cfg.UpgradeMinSamples <= 0 {
		return 3
	}
	return e.cfg.UpgradeMinSamples
}

func freshSamples(p *pathState, mode string, since time.Time) int {
	times := p.rttTimes
	if mode == "handshake" {
		times = p.rttTLSTimes
	}
	n := 0
	for _, t := range times {
		if t.After(since) {
			n++
		}
	}
	return n
}

func (e *Engine) hasLiveConns(id PathID) bool {
	for _, c := range e.conns {
		if c.path == id {
			return true
		}
	}
	return false
}

func (e *Engine) isUpgradeCand(id PathID, mode string) bool {
	for key, cand := range e.upCand {
		if cand == id && e.upMode[key] == mode {
			return true
		}
	}
	return false
}

// better reports whether a is preferred over b.
func (e *Engine) better(a, b *pathState) bool {
	if ra, rb := rank(a), rank(b); ra != rb {
		return ra < rb
	}
	if a.corr != b.corr {
		return a.corr < b.corr // the fewer domains shared with a down path, the better
	}
	if ca, cb := e.cost(a), e.cost(b); ca != cb {
		return ca < cb
	}
	return a.idx < b.idx
}

func (e *Engine) eligible(udp bool) []*pathState {
	out := make([]*pathState, 0, len(e.order))
	for _, id := range e.order {
		p := e.paths[id]
		if udp && !p.spec.CarryUDP {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (e *Engine) best(cands []*pathState, skip PathID, filter func(*pathState) bool) *pathState {
	var b *pathState
	for _, p := range cands {
		if p.spec.ID == skip || (filter != nil && !filter(p)) {
			continue
		}
		if b == nil || e.better(p, b) {
			b = p
		}
	}
	return b
}

func (e *Engine) setPrimary(key string, to PathID, why ReasonCode, now time.Time) {
	from := e.primary[key]
	if from == to {
		return
	}
	if p := e.paths[from]; p != nil {
		p.lastActive = now
	}
	e.primary[key] = to
	e.primarySet[key] = now
	e.primaryWhy[key] = why
	delete(e.upCand, key)
	delete(e.upMode, key)
	delete(e.upTraceAt, key)
	e.switches = appendBounded(e.switches, Switch{At: now, Key: key, From: from, To: to, Reason: why}, e.cfg.HistoryLen)
	e.trace(TraceRecord{At: now, Path: to, Kind: TraceSwitch, Reason: why, Detail: key + " from " + string(from)})
}

// selectPrimary re-evaluates the primary of a key: immediate failover when
// the primary is not healthy, upgrade only by the gain/hold/min-life rule.
func (e *Engine) selectPrimary(key string, cands []*pathState, now time.Time) *pathState {
	if len(cands) == 0 {
		return nil
	}
	best := e.best(cands, "", nil)
	cur := e.paths[e.primary[key]]
	if cur == nil || (key == keyUDP && !cur.spec.CarryUDP) {
		why := e.primaryWhy[key]
		if why == "" {
			why = ReasonPrimary
		}
		e.setPrimary(key, best.spec.ID, why, now)
		return best
	}
	if cur.state != Healthy {
		if rank(best) < rank(cur) {
			e.setPrimary(key, best.spec.ID, ReasonBackup, now)
			return best
		}
		return cur
	}
	if !cur.verified && rank(best) == 0 {
		// Nothing has proven the current primary yet: take the proven one.
		e.setPrimary(key, best.spec.ID, ReasonUpgrade, now)
		return best
	}
	curActive := e.hasLiveConns(cur.spec.ID)
	var (
		up         *pathState
		upCurCost  time.Duration
		upCandCost time.Duration
		upGain     float64
		upMode     string
	)
	for _, p := range cands {
		if p == cur || rank(p) != 0 {
			continue
		}
		cc, pc, mode, ok := e.upgradeCosts(cur, p, curActive)
		if !ok || cc <= 0 {
			continue
		}
		gain := 1 - float64(pc)/float64(cc)
		if gain < e.cfg.UpgradeGain {
			continue
		}
		if up == nil || gain > upGain || (gain == upGain && p.idx < up.idx) {
			up, upCurCost, upCandCost, upGain, upMode = p, cc, pc, gain, mode
		}
	}
	if up == nil {
		if prev := e.upCand[key]; prev != "" {
			var cc, pc time.Duration
			var gain float64
			if pp := e.paths[prev]; pp != nil {
				if c0, c1, _, ok := e.upgradeCosts(cur, pp, curActive); ok && c0 > 0 {
					cc, pc, gain = c0, c1, 1-float64(c1)/float64(c0)
				} else {
					cc, pc = e.cost(cur), e.cost(pp)
				}
			}
			e.trace(TraceRecord{
				At:     now,
				Path:   prev,
				Kind:   TraceCost,
				Reason: ReasonUpgrade,
				Detail: "hold-cleared primary=" + string(cur.spec.ID),
				Num: map[string]float64{
					"primary_cost_ms": durMs(cc),
					"cand_cost_ms":    durMs(pc),
					"gain_pct":        gain * 100,
					"held_s":          now.Sub(e.upSince[key]).Seconds(),
				},
			})
			delete(e.upCand, key)
			delete(e.upMode, key)
			delete(e.upTraceAt, key)
		}
		return cur
	}
	minSamples := e.upgradeMinSamples()
	emitCost := func(stage string, held time.Duration, curFresh, candFresh int) {
		e.trace(TraceRecord{
			At:     now,
			Path:   up.spec.ID,
			Kind:   TraceCost,
			Reason: ReasonUpgrade,
			Detail: fmt.Sprintf("%s primary=%s mode=%s", stage, cur.spec.ID, upMode),
			Num: map[string]float64{
				"primary_cost_ms":    durMs(upCurCost),
				"cand_cost_ms":       durMs(upCandCost),
				"gain_pct":           upGain * 100,
				"held_s":             held.Seconds(),
				"cur_fresh_samples":  float64(curFresh),
				"cand_fresh_samples": float64(candFresh),
				"min_samples":        float64(minSamples),
			},
		})
	}
	if e.upCand[key] != up.spec.ID || e.upMode[key] != upMode {
		e.upCand[key] = up.spec.ID
		e.upSince[key] = now
		e.upMode[key] = upMode
		e.upTraceAt[key] = now
		emitCost("hold-start", 0, 0, 0)
		return cur
	}
	held := now.Sub(e.upSince[key])
	curFresh := freshSamples(cur, upMode, e.upSince[key])
	candFresh := freshSamples(up, upMode, e.upSince[key])
	// Flap damping: a candidate that failed recently must hold its gain longer.
	hold := e.cfg.UpgradeHold << min(up.flaps, 4)
	if held >= hold && now.Sub(e.primarySet[key]) >= e.cfg.MinPrimaryLife {
		if curFresh < minSamples || candFresh < minSamples {
			if now.Sub(e.upTraceAt[key]) >= 30*time.Second {
				e.upTraceAt[key] = now
				emitCost("stale-gate", held, curFresh, candFresh)
			}
			return cur
		}
		// A light probe cannot see a volume freeze on an idle path: require a
		// deep probe passed during the hold before moving new conns there.
		if !up.lastDeep.After(e.upSince[key]) {
			if !up.probeWant && !up.probeInFlight {
				emitCost("deep-gate", held, curFresh, candFresh)
			}
			e.wantProbe(up, ProbeDeep, ReasonUpgrade)
			return cur
		}
		emitCost("upgrade", held, curFresh, candFresh)
		e.setPrimary(key, up.spec.ID, ReasonUpgrade, now)
		return up
	}
	if now.Sub(e.upTraceAt[key]) >= 30*time.Second {
		e.upTraceAt[key] = now
		emitCost("hold", held, curFresh, candFresh)
	}
	return cur
}

// Route implements Decider: the path for a new connection.
func (e *Engine) Route(m ConnMeta) Decision {
	now := e.now()
	udp := needsUDP(m)
	key := keyTCP
	if udp {
		key = keyUDP
	}
	cands := e.eligible(udp)
	if len(cands) == 0 {
		return Decision{Reject: true, Reason: ReasonNoPath}
	}
	e.correlate()
	chosen := e.selectPrimary(key, cands, now)
	reason := ReasonPrimary
	if e.primaryWhy[key] == ReasonBackup {
		reason = ReasonBackup
	}
	if chosen.state == Failed {
		reason = ReasonAllFailed
	}
	if m.Destination != "" {
		chosen, reason = e.applyPin(m, cands, chosen, reason, now)
	}
	d := Decision{Path: chosen.spec.ID, Reason: reason, HedgeDelay: e.hedgeDelay(chosen)}
	if b := e.backupFor(chosen, cands, now); b != nil {
		d.Backup = b.spec.ID
	} else {
		d.HedgeDelay = 0
	}
	e.route[m.Conn] = routed{path: chosen.spec.ID, class: m.Class, at: now}
	return d
}

func (e *Engine) pinTTL(c TrafficClass) time.Duration {
	if c == ClassSticky {
		return e.cfg.PinTTLSticky
	}
	return e.cfg.PinTTL
}

// pinUsable reports whether a path keeps an exit pin: healthy and not
// correlated with a down path.
func pinUsable(p *pathState) bool { return p.state == Healthy && p.corr == 0 }

// applyPin implements soft exit pinning (CLIENT.md §4.7): the pinned exit is
// kept while a healthy, uncorrelated path to it exists; otherwise the exit
// changes now.
func (e *Engine) applyPin(m ConnMeta, cands []*pathState, chosen *pathState, reason ReasonCode, now time.Time) (*pathState, ReasonCode) {
	pn, ok := e.pins[m.Destination]
	if ok && now.Before(pn.until) {
		if exitOf(chosen) == pn.exit && pinUsable(chosen) {
			return chosen, reason
		}
		alt := e.best(cands, "", func(p *pathState) bool { return exitOf(p) == pn.exit && pinUsable(p) })
		if alt != nil {
			return alt, ReasonExitPinned
		}
		if exitOf(chosen) == pn.exit {
			return chosen, reason // no healthy path anywhere to that exit, and chosen is the best overall
		}
		reason = ReasonExitDown
	} else if ok {
		reason = ReasonPinExpired
		if exitOf(chosen) == pn.exit {
			reason = ReasonPrimary
		}
	}
	if len(e.pins) >= e.cfg.MaxPins && !ok {
		e.expirePins(now)
		if len(e.pins) >= e.cfg.MaxPins {
			return chosen, reason // table full of live pins: route unpinned
		}
	}
	e.pins[m.Destination] = pin{exit: exitOf(chosen), until: now.Add(e.pinTTL(m.Class))}
	return chosen, reason
}

func (e *Engine) expirePins(now time.Time) {
	for d, p := range e.pins {
		if !now.Before(p.until) {
			delete(e.pins, d)
		}
	}
}

// PinnedExit returns the pinned exit node for a destination, if any.
func (e *Engine) PinnedExit(dest string) (string, bool) {
	p, ok := e.pins[dest]
	if !ok || !e.now().Before(p.until) {
		return "", false
	}
	return p.exit, true
}

// backupFor picks the hedged backup. Working paths (healthy, recovering)
// come first, and among them the ones a dial or a probe has proven: a
// never-verified path may be dead from the start (an address blocked by the
// client's ISP), and a hedge to it never wins, so every connection waits for
// the dial timeout (sni-block went from 0.4 s to 3 s when the backup
// became an unverified path on an unreachable server). Among unverified
// paths, one on an endpoint where another path is verified comes before
// one on a dark endpoint. Then paths not correlated with a down
// one, then the one sharing the fewest failure domains with the chosen path
// (so that one block does not hit both), on a tie one on another endpoint,
// then one to the same exit (exit pinning), then the best. When every
// other path is failed too (all-failed) it is the least bad of them, so
// that a path that came back before its probe backoff ended is found by
// the next connection.
//
// Another endpoint does not dominate the domain count (measured in
// pathsim): it saves the few connections an address block fails in its
// first dial timeout when the only verified path elsewhere shares the
// transport family and SNI, but fails more under an SNI block, where that
// same path is blocked too.
func (e *Engine) backupFor(chosen *pathState, cands []*pathState, now time.Time) *pathState {
	lit := e.litEndpoints()
	diffEP := e.preferDiffEndpoint(chosen, now)
	var b *pathState
	for _, p := range cands {
		if p != chosen && (b == nil || e.betterBackup(p, b, chosen, lit, diffEP)) {
			b = p
		}
	}
	return b
}

// preferDiffEndpoint reports whether chosen has a live stall or dial symptom,
// so the hedged backup should prefer another entry endpoint (IP) domain over
// a same-endpoint sibling when a verified working path exists elsewhere.
func (e *Engine) preferDiffEndpoint(chosen *pathState, now time.Time) bool {
	return !chosen.slowSince.IsZero() ||
		chosen.dialFails > 0 ||
		e.symptomLive(chosen, now) ||
		(chosen.probeWant && chosen.probeKind == ProbeDeep && confirming(chosen.probeReason)) ||
		(chosen.probeInFlight && chosen.flightKind == ProbeDeep && confirming(chosen.flightReason))
}

// litEndpoints returns the entry endpoints some path to which has been
// verified: the client's network reaches them.
func (e *Engine) litEndpoints() map[string]bool {
	lit := make(map[string]bool, len(e.order))
	for _, id := range e.order {
		if p := e.paths[id]; p.verified {
			lit[p.spec.endpoint()] = true
		}
	}
	return lit
}

// backupTier orders backup candidates: verified working, verified working
// but correlated with a down path, unverified on an endpoint where another
// path is verified (the endpoint is reachable), the same correlated,
// unverified on a dark endpoint (nothing there ever verified: maybe
// unreachable from this network), the same correlated, suspect, failed.
func backupTier(p *pathState, lit map[string]bool) int {
	switch p.state {
	case Healthy, Recovering:
		t := 0
		switch {
		case p.verified:
		case lit[p.spec.endpoint()]:
			t = 2
		default:
			t = 4
		}
		if p.corr > 0 {
			t++
		}
		return t
	case Suspect:
		return 6
	}
	return 7
}

func (e *Engine) betterBackup(a, b, chosen *pathState, lit map[string]bool, diffEP bool) bool {
	ta, tb := backupTier(a, lit), backupTier(b, lit)
	if diffEP && ta <= 1 && tb <= 1 {
		// While a stall or dial symptom is live on the primary, prefer any
		// verified working path on another endpoint over a same-endpoint path,
		// falling back to same-endpoint only if nothing elsewhere is verified
		//.
		if ce := chosen.spec.endpoint(); ce != "" {
			if da, db := a.spec.endpoint() != ce, b.spec.endpoint() != ce; da != db {
				return da
			}
		}
	}
	if ta != tb {
		return ta < tb
	}
	if sa, sb := SharedDomains(a.spec, chosen.spec), SharedDomains(b.spec, chosen.spec); sa != sb {
		return sa < sb
	}
	// Equal distance: a path on another endpoint survives an address
	// block, which the bare domain count weighs like any other.
	if ce := chosen.spec.endpoint(); ce != "" {
		if da, db := a.spec.endpoint() != ce, b.spec.endpoint() != ce; da != db {
			return da
		}
	}
	if xa, xb := exitOf(a) == exitOf(chosen), exitOf(b) == exitOf(chosen); xa != xb {
		return xa
	}
	return e.better(a, b)
}

func (e *Engine) hedgeDelay(p *pathState) time.Duration {
	if !p.slowSince.IsZero() {
		// An unconfirmed slow dial: do not demote the path, but do not let
		// every connection wait for the full hedge delay either, should the
		// handshakes be blocked (a silent ClientHello drop).
		return e.cfg.HedgeMin
	}
	if p.dialEWMA == 0 {
		return e.cfg.HedgeMax
	}
	d := time.Duration(e.cfg.HedgeMul) * p.dialEWMA
	return min(max(d, e.cfg.HedgeMin), e.cfg.HedgeMax)
}

// State returns the state of a path; ok is false for unknown paths.
func (e *Engine) State(id PathID) (State, bool) {
	p := e.paths[id]
	if p == nil {
		return 0, false
	}
	return p.state, true
}

// isActive reports whether a path is the active entry for the probe budget:
// a primary now or recently, or a path that recently carried a new conn.
func (e *Engine) isActive(p *pathState, now time.Time) bool {
	for _, key := range []string{keyTCP, keyUDP} {
		if e.primary[key] == p.spec.ID {
			return true
		}
	}
	return !p.lastActive.IsZero() && now.Sub(p.lastActive) < e.cfg.NewTLSInterval
}

// Primary returns the current primary for TCP ("tcp") or UDP ("udp") conns.
func (e *Engine) Primary(key string) PathID { return e.primary[key] }

// Status returns every path in candidate order.
func (e *Engine) Status() []Info {
	e.correlate()
	counts := map[PathID]int{}
	for _, c := range e.conns {
		counts[c.path]++
	}
	out := make([]Info, 0, len(e.order))
	for _, id := range e.order {
		p := e.paths[id]
		rtt, base := p.rttFast, p.rttBase
		if rtt == 0 {
			rtt, base = p.rttTLSFast, p.rttTLSBase
		}
		out = append(out, Info{
			Path: id, State: p.state, Since: p.since, Reason: p.reason, Detail: p.detail,
			Verified: p.verified, Conns: counts[id],
			RTT:      time.Duration(rtt * float64(time.Millisecond)),
			Baseline: time.Duration(base * float64(time.Millisecond)),
			OuterRTT: time.Duration(p.outerFast * float64(time.Millisecond)),
			Cost:     e.cost(p), DialTime: p.dialEWMA, Flaps: p.flaps, ProbeInFlight: p.probeInFlight,
			Correlated: p.corr, CorrelatedWith: p.corrWith,
		})
	}
	return out
}

// History returns the last state transitions, oldest first.
func (e *Engine) History() []Transition { return slices.Clone(e.history) }

// Switches returns the last primary changes, oldest first.
func (e *Engine) Switches() []Switch { return slices.Clone(e.switches) }

// Stats returns probe traffic counters.
func (e *Engine) Stats() Stats { return e.stats }

func appendBounded[T any](s []T, v T, n int) []T {
	s = append(s, v)
	if n > 0 && len(s) > n {
		s = slices.Delete(s, 0, len(s)-n)
	}
	return s
}
