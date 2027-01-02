package path

import (
	"slices"
	"time"
)

// routeTTL bounds how long a routed-but-never-opened connection is remembered.
const routeTTL = time.Minute

// Tick advances the kernel's timers and returns what the dataplane must do
// now, in a deterministic order. Call it periodically (e.g. every 250 ms)
// and after Observe.
func (e *Engine) Tick() []Action {
	now := e.now()
	var out []Action
	e.correlate()
	stranded := e.updateStranded(now)
	counts := e.connCounts()
	for _, id := range e.order {
		p := e.paths[id]
		if p.pendingClose {
			p.pendingClose = false
			out = e.closeActions(out, p, e.connsOf(id))
		}
		active := counts[id] > 0
		if e.timers(p, active, stranded, now) {
			stranded = e.strandedAt(now)
		}
	}
	if e.wantExplore {
		// Deferred from move() (meshvpn#33): now that timers() has assigned
		// every path's own, more specific probe want for this tick (e.g. a
		// correlated sibling check), fill in the idle ones nothing else
		// asked to probe yet, so their reason is still the specific one.
		e.triggerExploreProbes(now)
		e.wantExplore = false
	}
	// Issue probes in priority order so a never-verified path that failed its
	// initial verify probe (Suspect/Failed) cannot starve other never-verified
	// Healthy paths on the same entry under the NewTLSInterval budget.
	e.correlate()
	var want []*pathState
	for _, id := range e.order {
		if p := e.paths[id]; p.probeWant && !p.probeInFlight {
			want = append(want, p)
		}
	}
	slices.SortFunc(want, compareProbeOrder)
	for _, p := range want {
		if a, ok := e.issueProbe(p, counts[p.spec.ID] > 0, now); ok {
			out = append(out, a)
		}
	}
	for _, key := range []string{keyTCP, keyUDP} {
		if _, ok := e.primary[key]; ok {
			e.selectPrimary(key, e.eligible(key == keyUDP), now)
		}
	}
	for c, r := range e.route {
		if now.Sub(r.at) > routeTTL {
			delete(e.route, c)
		}
	}
	e.expirePins(now)
	e.pruneTLS(now)
	return out
}

// connCounts returns the number of live conns per path. The map is reused
// between ticks: Tick runs every 150 ms and must not allocate per conn.
func (e *Engine) connCounts() map[PathID]int {
	if e.countBuf == nil {
		e.countBuf = map[PathID]int{}
	}
	clear(e.countBuf)
	for _, c := range e.conns {
		e.countBuf[c.path]++
	}
	return e.countBuf
}

// connsOf returns the live conns of a path in id order.
func (e *Engine) connsOf(id PathID) []ConnID {
	var ids []ConnID
	for cid, c := range e.conns {
		if c.path == id {
			ids = append(ids, cid)
		}
	}
	slices.Sort(ids)
	return ids
}

// closeActions closes the connections of a failed path. Sticky-class
// connections survive unless they stalled themselves (CLIENT.md §5.1).
func (e *Engine) closeActions(out []Action, p *pathState, ids []ConnID) []Action {
	sticky := false
	for _, id := range ids {
		if e.conns[id].class == ClassSticky {
			sticky = true
			break
		}
	}
	if !sticky {
		return append(out, Action{Kind: ActClosePath, Path: p.spec.ID, Reason: p.reason})
	}
	for _, id := range ids {
		c := e.conns[id]
		if c.class != ClassSticky || c.stalled {
			out = append(out, Action{Kind: ActCloseConn, Path: p.spec.ID, Conn: id, Reason: p.reason})
		}
	}
	return out
}

// timers decides which periodic probe a path wants now. It reports whether a
// lost probe transitioned state and may have changed strandedness.
func (e *Engine) timers(p *pathState, active, stranded bool, now time.Time) bool {
	changed := false
	if p.probeInFlight && now.Sub(p.probeStarted) > 2*e.cfg.ProbeTimeout {
		tls := p.probeTLS
		e.probeDone(p)
		e.trace(TraceRecord{
			At:     now,
			Path:   p.spec.ID,
			Kind:   TraceProbeResult,
			Reason: ReasonProbeLost,
			Detail: "lost: no result",
			Num: map[string]float64{
				"rtt_ms":        0,
				"ok":            0,
				"new_handshake": boolNum(tls),
			},
		})
		e.probeFailed(p, ReasonProbeLost, "no result", now)
		changed = true
		stranded = e.strandedAt(now)
	}
	if p.probeInFlight || p.probeWant {
		return changed
	}
	switch p.state {
	case Healthy:
		if p.flaps > 0 && now.Sub(p.since) >= e.cfg.FlapForget {
			p.flaps = 0
		}
		if !p.slowSince.IsZero() && now.Sub(p.slowLast) >= e.cfg.SlowDialWindow {
			e.endSlow(p) // no slow dial for the window: the episode is over
		}
		switch {
		case p.egressFails > 0 && now.Sub(p.lastProbe) >= e.cfg.ProbeInterval:
			// Confirm an egress miss, spaced in time from the first one.
			e.wantProbe(p, ProbeDeep, ReasonProbeFailed)
		case !p.slowSince.IsZero() && !p.slowProbed:
			// The episode's handshake probe could not start yet (another
			// probe was in flight).
			e.wantSlowProbe(p)
		case p.corr > 0 && now.Sub(p.lastProbe) >= e.cfg.ProbeInterval:
			// A sibling sharing a failure domain went down: only a deep probe
			// tells whether this path is outside the failure.
			e.wantProbe(p, ProbeDeep, ReasonCorrelated)
		case !p.verified && p.lastProbe.IsZero():
			e.wantProbe(p, ProbeLight, ReasonVerify)
		case p.spec.Warm && !active && (p.lastDeep.IsZero() || now.Sub(p.lastDeep) >= e.cfg.WarmDeepInterval):
			e.wantProbe(p, ProbeDeep, ReasonWarmCheck)
		case p.spec.Warm && !active && e.isUpgradeCand(p.spec.ID, "kept") && now.Sub(p.lastProbe) >= e.cfg.ActiveProbeInterval:
			// Refresh kept-connection samples of a warm upgrade candidate over
			// its already-open connection (zero new TLS handshakes).
			e.wantProbe(p, ProbeLight, ReasonKeepalive)
		case active && now.Sub(p.lastProbe) >= e.cfg.ActiveProbeInterval:
			e.wantProbe(p, ProbeLight, ReasonKeepalive)
		}
	case Suspect:
		gap := e.cfg.ProbeInterval
		if p.reason == ReasonLatency {
			gap = e.cfg.LatencyReprobe
		}
		if now.Sub(p.lastProbe) >= gap {
			e.wantProbe(p, e.confirmKind(p), p.reason)
		}
	case Failed:
		if !now.Before(p.nextProbe) || (stranded && e.strandedDue(p, now)) {
			why := ReasonProbeFailed
			if p.reason == ReasonDialFailed {
				why = ReasonDialFailed // keeps the probe on a new handshake
			}
			e.wantProbe(p, e.confirmKind(p), why)
		}
	case Recovering:
		if !now.Before(p.recoverUntil) || (stranded && now.Sub(p.lastProbe) >= e.cfg.ProbeInterval) {
			e.wantProbe(p, ProbeDeep, ReasonStableWait)
		}
	}
	return changed
}

// confirmKind is the probe kind that may confirm or revive a path.
func (e *Engine) confirmKind(p *pathState) ProbeKind {
	if p.needDeep {
		return ProbeDeep
	}
	return ProbeLight
}

func probePriority(p *pathState) int {
	switch {
	case p.verified && p.state != Failed:
		return 0
	case !p.verified && p.state == Healthy:
		return 1
	case !p.verified && p.state == Suspect:
		return 2
	case p.verified && p.state == Failed:
		return 3
	default:
		return 4
	}
}

func compareProbeOrder(a, b *pathState) int {
	if pa, pb := probePriority(a), probePriority(b); pa != pb {
		return pa - pb
	}
	switch probePriority(a) {
	case 1:
		// Never-verified healthy paths: try the least correlated with any
		// already-down sibling on the same endpoint first (e.g. another
		// transport family/L4).
		if a.corr != b.corr {
			return a.corr - b.corr
		}
	case 2, 3, 4:
		// Retries of suspect/failed paths: round-robin by oldest lastProbe so
		// one broken path at the front of the list never starves others.
		if !a.lastProbe.Equal(b.lastProbe) {
			if a.lastProbe.Before(b.lastProbe) {
				return -1
			}
			return 1
		}
	}
	return a.idx - b.idx
}

// issueProbe turns a wanted probe into an action if the probe budget allows.
func (e *Engine) issueProbe(p *pathState, active bool, now time.Time) (Action, bool) {
	if !p.probeWant || p.probeInFlight {
		return Action{}, false
	}
	spec := ProbeSpec{Kind: p.probeKind, Timeout: e.cfg.ProbeTimeout}
	if spec.Kind == ProbeDeep {
		spec.DeepBytes = e.cfg.DeepBytes
		if confirming(p.probeReason) {
			spec.Timeout = e.confirmTimeout(p)
		}
	}
	if p.probeReason == ReasonDialSlow && p.state == Healthy {
		spec.Timeout = e.confirmTimeout(p)
	}
	newTLS := !active && !p.spec.Warm
	if handshakeReason(p.probeReason) && active {
		newTLS = true // the handshake is what failed: test it if the budget allows
	}
	if newTLS {
		b := e.tls[entryOf(p)]
		if b == nil {
			b = &tlsBudget{}
			e.tls[entryOf(p)] = b
		}
		// The active entry is exempt from the interval, not from the parallel
		// cap. A failed path is not active: its conns are closed and new ones
		// go elsewhere, so its backoff probes pay the budget.
		exempt := p.state != Failed && e.isActive(p, now)
		allowed := b.inflight < e.cfg.MaxParallelTLS &&
			(exempt || b.last.IsZero() || now.Sub(b.last) >= e.cfg.NewTLSInterval)
		switch {
		case allowed:
			b.last = now
			b.inflight++
			spec.NewHandshake = true
			e.stats.NewHandshakes++
			if spec.Kind == ProbeDeep && (p.probeReason == ReasonStall || p.probeReason == ReasonRxGap) {
				// The short freeze-confirm timeout is for the data phase: a
				// handshake that is merely slow must not turn into a freeze
				// verdict. Such a path carries no conns, so nothing
				// waits on the verdict.
				spec.Timeout = max(spec.Timeout, e.cfg.ProbeTimeout)
			}
		case !active || handshakeReason(p.probeReason):
			// No open connection to ride, or the handshake is what failed and
			// an old connection proves nothing: wait for budget.
			return Action{}, false
		}
	}
	if p.probeReason == ReasonDialSlow && !p.slowSince.IsZero() {
		p.slowProbed = true
		if p.slowProbeAt.IsZero() {
			p.slowProbeAt = now
		}
	}
	spec.Egress = spec.Kind == ProbeDeep && (p.egressFails > 0 || unanswered(p.probeReason))
	p.flightEgress = spec.Egress
	e.probeSeq++
	spec.ID = e.probeSeq
	p.probeWant = false
	p.probeInFlight, p.probeTLS, p.probeID, p.flightKind = true, spec.NewHandshake, spec.ID, spec.Kind
	p.flightReason = p.probeReason
	p.flightSoft, p.probeSoft = p.probeSoft, false
	p.probeStarted, p.lastProbe = now, now
	if p.state == Failed {
		p.nextProbe = now.Add(e.backoff(p)) // also covers a lost result
	}
	e.stats.Probes++
	if spec.Kind == ProbeDeep {
		e.stats.DeepProbes++
		e.stats.DeepBytes += uint64(spec.DeepBytes)
	}
	e.trace(TraceRecord{
		At:     now,
		Path:   p.spec.ID,
		Kind:   TraceProbeRequested,
		Reason: p.flightReason,
		Detail: probeKindName(spec.Kind) + " " + string(p.flightReason),
		Num: map[string]float64{
			"new_handshake": boolNum(spec.NewHandshake),
			"deep":          boolNum(spec.Kind == ProbeDeep),
			"timeout_ms":    durMs(spec.Timeout),
		},
	})
	return Action{Kind: ActProbe, Path: p.spec.ID, Probe: spec, Reason: p.probeReason}, true
}

// unanswered reports a suspicion raised by application traffic that got no
// answer.
func unanswered(why ReasonCode) bool {
	return why == ReasonStall || why == ReasonRxGap || why == ReasonUDPSilent
}

// handshakeReason reports whether a probe with this reason tests the
// handshake itself (a failed or slow dial): an open connection proves
// nothing, so it needs a new handshake.
func handshakeReason(why ReasonCode) bool {
	return why == ReasonDialFailed || why == ReasonDialSlow
}

// confirming reports whether a deep probe with this reason confirms a
// suspected freeze: it gets the short confirm timeout. ReasonMassReprobe is
// included: an idle candidate explored concurrently after the active path
// failed (meshvpn#33) must fail fast on a frozen one too, not wait out the
// full ProbeTimeout, or exploring it is no faster than discovering it the
// old way (by trying it as primary).
func confirming(why ReasonCode) bool {
	return why == ReasonStall || why == ReasonRxGap || why == ReasonCorrelated || why == ReasonMassReprobe
}

// confirmTimeout is the timeout of a deep confirm probe:
// clamp(ConfirmRTTMul × RTT, ConfirmMin, ProbeTimeout), where RTT is the
// measured end-to-end RTT (probe time to first byte) or the prior.
func (e *Engine) confirmTimeout(p *pathState) time.Duration {
	rtt := p.prior
	switch {
	case p.rttFast > 0:
		rtt = time.Duration(p.rttFast * float64(time.Millisecond))
	case p.rttTLSFast > 0:
		rtt = time.Duration(p.rttTLSFast * float64(time.Millisecond))
	}
	d := time.Duration(e.cfg.ConfirmRTTMul) * rtt
	return min(max(d, e.cfg.ConfirmMin), e.cfg.ProbeTimeout)
}
