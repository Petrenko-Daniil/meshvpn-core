package path

import (
	"fmt"
	"strings"
	"time"
)

// Observe feeds one dataplane observation. The kernel uses its own Clock
// for "now"; Event.At is informational.
func (e *Engine) Observe(ev Event) {
	now := e.now()
	switch {
	case ev.ConnOpened != nil:
		e.connOpened(ev.ConnOpened, now)
	case ev.ConnSample != nil:
		e.connSample(ev.ConnSample, now)
	case ev.SocketInfo != nil:
		e.socketSample(ev.SocketInfo, now)
	case ev.ConnClosed != nil:
		delete(e.conns, ev.ConnClosed.Conn)
		delete(e.route, ev.ConnClosed.Conn)
	case ev.DialFailed != nil:
		e.dialFailed(ev.DialFailed, now)
	case ev.ProbeResult != nil:
		e.probeResult(ev.ProbeResult, now)
	case ev.UDPSilent != nil:
		// A soft check with the full probe timeout: the dataplane needs the
		// time to test UDP through the path after its TCP leg answered.
		if p := e.paths[ev.UDPSilent.Path]; p != nil {
			e.freezeCheck(p, now.Add(-ev.UDPSilent.Wait), ReasonUDPSilent, true, now)
		}
	}
}

func (e *Engine) connOpened(c *ConnOpened, now time.Time) {
	r, known := e.route[c.Conn]
	delete(e.route, c.Conn)
	e.conns[c.Conn] = &connState{path: c.Path, class: r.class}
	p := e.paths[c.Path]
	if p == nil {
		return
	}
	if p.dialEWMA == 0 {
		p.dialEWMA = c.DialTime
	} else {
		p.dialEWMA = (7*p.dialEWMA + c.DialTime) / 8
	}
	p.dialFails = 0
	p.verified = true
	if !c.Hedged || !known || r.path == c.Path {
		e.endSlow(p) // the path completed a dial of its own: handshakes work
	}
	p.lastActive = now
	e.strandedSince = time.Time{}
	if p.state == Failed && !p.needDeep {
		// A handshake passes a volume freeze: after a data-plane failure
		// only a deep probe may revive the path.
		stranded := e.stranded()
		e.move(p, Recovering, ReasonRecovered, "dial succeeded", now)
		if stranded {
			e.retryFailed(now)
		}
	}
	if c.Hedged && known && r.path != c.Path {
		if q := e.paths[r.path]; q != nil && (q.state == Healthy || q.state == Recovering) {
			e.slowDial(q, now.Sub(r.at), fmt.Sprintf("conn %d: backup %s won the hedged dial", c.Conn, c.Path), now)
		}
	}
}

// slowDial handles a dial of p that lost the hedge to the backup. On a
// healthy path one slow handshake is noise: it opens a slow-dial
// episode and asks for a handshake probe; the path goes suspect only when
// that is confirmed (checkSlow). A recovering path is still on probation:
// any slow dial fails it. waited is how long the path's own dial had been running
// when the backup won.
func (e *Engine) slowDial(p *pathState, waited time.Duration, detail string, now time.Time) {
	if p.state != Healthy {
		e.hardSignal(p, ReasonDialSlow, detail, now)
		return
	}
	if p.slowSince.IsZero() {
		p.slowSince, p.slowLast, p.slowDetail = now, now, detail
		e.wantSlowProbe(p)
		return
	}
	// During the episode the hedge starts after HedgeMin, which a normal
	// dial of a far path exceeds: only a dial well past the path's usual
	// dial time is slow.
	if waited < max(e.cfg.HedgeMin, p.dialEWMA*3/2) {
		return
	}
	p.slowLast = now
	if !p.slowProbeAt.IsZero() {
		p.slowAfter++
	}
	e.checkSlow(p, now)
}

// checkSlow demotes a path whose slow dial is confirmed: a handshake probe
// of the episode failed and either another one failed too or two more
// dials were slow since the first probe started. Each alone is what a
// heavy-tailed handshake time also gives now and then (one
// failed probe plus one slow dial still moved the primary once in 500 h);
// a silent ClientHello drop or a blackhole gives both within seconds.
func (e *Engine) checkSlow(p *pathState, now time.Time) {
	if p.slowFails == 0 || (p.slowFails < 2 && p.slowAfter < 2) {
		return
	}
	detail := fmt.Sprintf("%s; %d handshake probes failed, %d more slow dials", p.slowDetail, p.slowFails, p.slowAfter)
	e.endSlow(p)
	e.hardSignal(p, ReasonDialSlow, detail, now)
}

// wantSlowProbe asks for the handshake probe of a slow-dial episode: light,
// over a new handshake. A deep probe already wanted (a freeze check) goes
// first and keeps its reason: merged, it would carry the handshake's own
// delay into the freeze verdict. The episode's probe is asked for again
// by the next Tick.
func (e *Engine) wantSlowProbe(p *pathState) {
	if p.probeWant && p.probeKind == ProbeDeep {
		return
	}
	e.wantProbe(p, ProbeLight, ReasonDialSlow)
}

func (e *Engine) endSlow(p *pathState) {
	p.slowSince, p.slowLast, p.slowProbeAt, p.slowDetail = time.Time{}, time.Time{}, time.Time{}, ""
	p.slowProbed, p.slowAfter, p.slowFails = false, 0, 0
	p.tlsFailAt = time.Time{}
}

func (e *Engine) dialFailed(d *DialFailed, now time.Time) {
	p := e.paths[d.Path]
	if p == nil {
		return
	}
	p.dialFails++
	e.hardSignal(p, ReasonDialFailed, fmt.Sprintf("conn %d: %s after %v", d.Conn, d.Cause, d.Elapsed), now)
}

// hardSignal applies a failure signal: healthy → suspect (confirming probe),
// recovering → failed, repeated dial failures → failed.
func (e *Engine) hardSignal(p *pathState, why ReasonCode, detail string, now time.Time) {
	if why == ReasonDialFailed && p.dialFails >= e.cfg.FailAfterDialFailures && p.state != Failed {
		e.move(p, Failed, why, detail, now)
		return
	}
	dataPlane := why == ReasonStall || why == ReasonDialSlow
	if dataPlane {
		p.needDeep = true
	}
	switch p.state {
	case Healthy:
		e.move(p, Suspect, why, detail, now)
	case Recovering:
		e.move(p, Failed, why, detail, now)
	case Suspect:
		if dataPlane && p.reason != why {
			// E.g. latency-suspect, now stalled: confirm with a deep probe soon.
			p.reason, p.detail = why, detail
			e.wantProbe(p, ProbeDeep, why)
		}
	}
}

// connSample runs the freeze detector of one connection.
// Two symptoms: a request without reply (PendingSince) and a connection
// that received data and then went silent (rx gap; TCP_INFO is blind on
// pure downloads). After FreezeProbeAfter a deep confirm probe of the path
// starts; at the symptom threshold (StallTimeout, RxGapTimeout) the symptom
// is recorded. The path is failed when a live symptom meets a deep probe
// that started at or after its onset and failed. A symptom alone never
// fails the path or makes it suspect.
//
// A stalled request is also what a destination that never answers (a
// torrent peer that is gone) or holds a request (long polling) looks like
// on a working path (host traffic through the TUN switched the
// primary with no censor). Its confirm probe is a soft check (rate-limited
// with backoff, like the rx-gap one) when the destination is the likely
// culprit: the connection has never received anything, or another
// connection of the path received data after the request was sent while
// being past the volume a freeze lets through (DeepBytes). Otherwise (a
// connection that worked, nothing else on the path moving) it starts at
// once.
func (e *Engine) connSample(c *ConnSample, now time.Time) {
	cs := e.conns[c.Conn]
	p := e.paths[c.Path]
	if cs == nil || p == nil {
		return
	}
	lastRx := e.adjustTime(c.LastRx, now)
	pendingSince := e.adjustTime(c.PendingSince, now)
	if c.RxBytes >= uint64(e.cfg.DeepBytes) && lastRx.After(p.lastProgress) {
		p.lastProgress = lastRx
		if p.egressFails > 0 {
			// Application traffic answering outweighs the resolver check.
			// A needDeep of a real freeze (no egress miss) stays.
			p.egressFails, p.egressDead, p.needDeep = 0, false, false
		}
	}
	if !pendingSince.IsZero() {
		wait := now.Sub(pendingSince)
		soft := c.RxBytes == 0 || p.lastProgress.After(pendingSince)
		switch {
		case wait >= e.cfg.StallTimeout:
			detail := fmt.Sprintf("conn %d: request without reply for %v", c.Conn, wait)
			confirmed := e.noteSymptom(p, pendingSince, ReasonStall, detail, now)
			first := !cs.stalled
			cs.stalled = true
			switch {
			case confirmed:
				e.declareFreeze(p, now)
			case e.tlsFailConfirmsSymptom(p, now):
				e.endSlow(p)
				p.needDeep = true
				e.move(p, Suspect, ReasonStall, detail+"; new-connection probe failed", now)
			case first && p.state == Failed:
				p.pendingClose = true // a sticky survivor stalled: close it now
			default:
				e.freezeCheck(p, pendingSince, ReasonStall, soft, now)
			}
			return
		case wait >= e.cfg.FreezeProbeAfter:
			e.freezeCheck(p, pendingSince, ReasonStall, soft, now)
		}
		cs.stalled = false
		return
	}
	cs.stalled = false
	if c.RxBytes < e.cfg.RxGapMinBytes || lastRx.IsZero() {
		return
	}
	gap := now.Sub(lastRx)
	if p.state == Failed {
		if gap >= e.cfg.RxGapTimeout && cs.class != ClassSticky {
			// E.g. a dial that was in flight when the path failed: the conn
			// opened after the close and is as dead as the others.
			p.pendingClose = true
		}
		return
	}
	if gap >= e.cfg.RxGapTimeout {
		detail := fmt.Sprintf("conn %d: nothing received for %v after %d bytes", c.Conn, gap, c.RxBytes)
		if e.noteSymptom(p, lastRx, ReasonRxGap, detail, now) {
			e.declareFreeze(p, now)
			return
		}
		if e.tlsFailConfirmsSymptom(p, now) {
			e.endSlow(p)
			p.needDeep = true
			e.move(p, Suspect, ReasonRxGap, detail+"; new-connection probe failed", now)
			return
		}
	}
	if gap >= e.cfg.FreezeProbeAfter {
		e.freezeCheck(p, lastRx, ReasonRxGap, true, now)
	}
}

// freezeCheck asks for a deep confirm probe of a path whose connection
// stopped progressing at onset, unless a deep probe started after the onset
// already answered: passed (the path carries data, the connection is just
// idle or slow) or failed (the verdict waits for the symptom threshold).
// A soft check (an rx gap, or a stalled request the path may not be guilty
// of) is skipped until nextSoftCheck: each soft check that passes doubles
// the gap before the next one, so that idle connections and dead
// destinations do not cost a deep probe each.
func (e *Engine) freezeCheck(p *pathState, onset time.Time, why ReasonCode, soft bool, now time.Time) {
	num := map[string]float64{
		"gap_ms":      durMs(now.Sub(onset)),
		"soft":        boolNum(soft),
		"soft_passes": float64(p.softPasses),
	}
	emit := func(detail string) {
		if strings.HasPrefix(detail, "suppressed:") {
			key := repeatKey{why, detail}
			last, seen := p.repeats[key]
			if seen && now.Sub(last.at) < traceRepeat {
				last.skipped++
				p.repeats[key] = last
				return
			}
			if p.repeats == nil {
				p.repeats = map[repeatKey]repeatState{}
			}
			p.repeats[key] = repeatState{at: now}
			num["repeats"] = float64(last.skipped)
		}
		e.trace(TraceRecord{At: now, Path: p.spec.ID, Kind: TraceFreezeCheck, Reason: why, Detail: detail, Num: num})
	}
	switch {
	case p.state == Failed:
		emit("suppressed: failed")
		return
	case p.egressFails > 0 && p.state == Healthy:
		emit("suppressed: egress retry pending")
		return
	case !p.lastDeepStart.Before(onset):
		emit("suppressed: deep passed after onset")
		return
	case !p.deepFailStart.Before(onset):
		emit("suppressed: deep failed after onset")
		return
	}
	if soft {
		until := p.nextSoftCheck
		if why == ReasonRxGap && !p.lastProgress.After(onset) && !p.lastDeep.IsZero() {
			// Nothing on the path has moved past DeepBytes since this flow
			// went silent: a volume freeze looks identical, so cap the soft
			// backoff so freeze confirmation stays within the 3 s / 5 s target
			// even after earlier soft checks backed off toward SoftCheckMax.
			if capAt := p.lastDeep.Add(2 * e.cfg.ProbeInterval); capAt.Before(until) {
				until = capAt
			}
		}
		if now.Before(until) {
			num["backoff_rem_ms"] = durMs(until.Sub(now))
			emit("suppressed: soft backoff")
			return
		}
	}
	if p.probeInFlight && p.flightKind == ProbeDeep {
		emit("suppressed: in flight (" + string(p.flightReason) + ")")
		return
	}
	wanted := p.probeWant
	e.wantProbe(p, ProbeDeep, why)
	switch {
	case !soft:
		p.probeSoft = false
	case !wanted && p.probeWant:
		p.probeSoft = true
	}
	if wanted {
		emit("suppressed: already wanted")
		return
	}
	if p.probeInFlight {
		emit("queued: light in flight (" + string(p.flightReason) + ")")
		return
	}
	emit("requested")
}

// symptomWindow bounds how long a symptom stays live without being seen
// again: long enough for a confirm probe to start and time out.
func (e *Engine) symptomWindow() time.Duration { return e.cfg.StallTimeout + 2*e.cfg.ProbeTimeout }

func (e *Engine) symptomLive(p *pathState, now time.Time) bool {
	return !p.symptomOnset.IsZero() && !p.symptomOnset.Before(p.lastDeepStart) &&
		now.Sub(p.symptomSeen) <= e.symptomWindow()
}

// noteSymptom records a freeze symptom that began at onset and reports
// whether it confirms a freeze together with a failed deep probe. A symptom
// older than the last passed deep probe is the connection's own business.
func (e *Engine) noteSymptom(p *pathState, onset time.Time, why ReasonCode, detail string, now time.Time) bool {
	if p.state == Failed || onset.Before(p.lastDeepStart) {
		return false
	}
	if !e.symptomLive(p, now) || onset.Before(p.symptomOnset) {
		p.symptomOnset, p.symptomWhy, p.symptomDetail = onset, why, detail
	}
	p.symptomSeen = now
	return e.freezeConfirmed(p, now)
}

func (e *Engine) freezeConfirmed(p *pathState, now time.Time) bool {
	return p.state != Failed && e.symptomLive(p, now) &&
		!p.deepFailStart.IsZero() && !p.deepFailStart.Before(p.symptomOnset)
}

// stallConfirmLive reports whether p has a live stall or rx-gap symptom with
// no other connection advancing past DeepBytes since its onset, or a hard
// freeze check already queued. Together with a failed new-connection probe
// this confirms suspicion immediately.
func (e *Engine) stallConfirmLive(p *pathState, now time.Time) (ReasonCode, bool) {
	if e.symptomLive(p, now) && !p.lastProgress.After(p.symptomOnset) {
		return p.symptomWhy, true
	}
	if p.probeWant && p.probeKind == ProbeDeep && confirming(p.probeReason) && !p.probeSoft {
		return p.probeReason, true
	}
	return "", false
}

// tlsFailConfirmsSymptom reports whether a recently failed new-connection
// probe (such as a dial-slow probe that timed out before StallTimeout elapsed)
// coincides with a now-live stall or rx-gap symptom on p.
func (e *Engine) tlsFailConfirmsSymptom(p *pathState, now time.Time) bool {
	return p.state == Healthy &&
		e.symptomLive(p, now) &&
		!p.lastProgress.After(p.symptomOnset) &&
		!p.tlsFailAt.IsZero() &&
		!p.tlsFailAt.Before(p.symptomOnset) &&
		p.tlsFailAt.After(p.lastDeepStart) &&
		now.Sub(p.tlsFailAt) <= e.symptomWindow()
}

// declareFreeze fails a path on a confirmed freeze: its connections are
// closed so that applications retry over another path.
func (e *Engine) declareFreeze(p *pathState, now time.Time) {
	e.move(p, Failed, p.symptomWhy, p.symptomDetail+"; deep confirm probe failed", now)
}

func (e *Engine) socketSample(x *SocketSample, now time.Time) {
	p := e.paths[x.Path]
	if p == nil {
		return
	}
	if x.Unacked > 0 {
		limit := max(time.Duration(e.cfg.TCPStallRTTMul)*x.RTT, e.cfg.TCPStallFloor)
		if x.LastAckAgo >= limit {
			detail := fmt.Sprintf("socket %d: %d unacked, no ACK for %v (rtt %v, retrans %d)",
				x.Socket, x.Unacked, x.LastAckAgo, x.RTT, x.Retrans)
			if e.noteSymptom(p, now.Add(-x.LastAckAgo), ReasonStall, detail, now) {
				e.declareFreeze(p, now)
				return
			}
			e.hardSignal(p, ReasonStall, detail, now)
			return
		}
	}
	if x.RTT > 0 {
		e.ewma(&p.outerFast, &p.outerBase, x.RTT)
		e.latencyCheck(p, now)
	}
}

// rttSample updates the end-to-end EWMAs for the probe mode (kept connection
// vs new handshake), records the sample timestamp for fresh-sample upgrade
// gating, and runs the latency-regression detector.
func (e *Engine) rttSample(p *pathState, rtt time.Duration, tls bool, now time.Time) {
	limit := e.upgradeMinSamples()
	if tls {
		e.ewma(&p.rttTLSFast, &p.rttTLSBase, rtt)
		p.rttTLSTimes = appendBounded(p.rttTLSTimes, now, limit)
	} else {
		e.ewma(&p.rttFast, &p.rttBase, rtt)
		p.rttTimes = appendBounded(p.rttTimes, now, limit)
	}
	e.latencyCheck(p, now)
}

func (e *Engine) ewma(fast, base *float64, rtt time.Duration) {
	ms := float64(rtt) / float64(time.Millisecond)
	if *fast == 0 {
		*fast, *base = ms, ms
		return
	}
	*fast += e.cfg.RTTAlpha * (ms - *fast)
	*base += e.cfg.BaselineAlpha * (ms - *base)
}

// latencyCheck runs the latency-regression detector over both RTT series:
// the outer one is sampled often, the end-to-end one also sees inner hops.
func (e *Engine) latencyCheck(p *pathState, now time.Time) {
	if !e.regressed(p) {
		p.latSince = time.Time{}
		return
	}
	if p.latSince.IsZero() {
		p.latSince = now
	}
	if p.state == Healthy && now.Sub(p.latSince) >= e.cfg.LatencyHold {
		fast, base := p.rttFast, p.rttBase
		if fast == 0 {
			fast, base = p.rttTLSFast, p.rttTLSBase
		}
		e.move(p, Suspect, ReasonLatency, fmt.Sprintf("rtt %.0f/%.0fms vs baseline %.0f/%.0fms (end to end/outer)",
			fast, p.outerFast, base, p.outerBase), now)
	}
}

func (e *Engine) regressed(p *pathState) bool {
	minDelta := float64(e.cfg.LatencyMinDelta) / float64(time.Millisecond)
	reg := func(fast, base float64) bool {
		return base > 0 && fast > e.cfg.LatencyRatio*base && fast-base > minDelta
	}
	return reg(p.rttFast, p.rttBase) || reg(p.rttTLSFast, p.rttTLSBase) || reg(p.outerFast, p.outerBase)
}

func (e *Engine) probeResult(r *ProbeResult, now time.Time) {
	p := e.paths[r.Path]
	if p == nil || !p.probeInFlight || r.Probe != p.probeID {
		return // not the probe we wait for: lost, superseded or foreign
	}
	started, kind, soft, why, tls := p.probeStarted, p.flightKind, p.flightSoft, p.flightReason, p.probeTLS
	e.probeDone(p)
	detail := probeKindName(kind)
	if tls {
		detail += " handshake"
	} else {
		detail += " kept"
	}
	if r.Cause != "" {
		detail += " " + r.Cause
	}
	e.trace(TraceRecord{
		At:     now,
		Path:   r.Path,
		Kind:   TraceProbeResult,
		Reason: why,
		Detail: detail,
		Num: map[string]float64{
			"rtt_ms":        durMs(r.RTT),
			"ok":            boolNum(r.OK),
			"new_handshake": boolNum(tls),
			"bytes":         float64(r.Bytes),
		},
	})
	if !r.OK && r.Cause == CauseNoConn {
		return // budget refusal by the dataplane, not a path failure
	}
	if why == ReasonDialSlow && kind == ProbeLight && p.state == Healthy {
		// The handshake probe of a slow-dial episode (a deep probe merged
		// into it also checks the data plane and takes the usual way).
		switch {
		case r.OK:
			e.endSlow(p) // a new handshake went through: the slow dial was noise
		case p.slowSince.IsZero():
			return // the path completed a dial since: the episode is over
		default:
			if tls {
				p.tlsFailAt = now
				if symWhy, ok := e.stallConfirmLive(p, now); ok {
					detail := fmt.Sprintf("%s; handshake probe failed (%s) with live %s symptom",
						p.slowDetail, r.Cause, symWhy)
					e.endSlow(p)
					p.needDeep = true
					e.move(p, Suspect, symWhy, detail, now)
					return
				}
			}
			p.slowFails++
			p.slowProbed = false // not confirmed yet: probe again
			e.checkSlow(p, now)
			return
		}
	}
	if !r.OK && (p.state == Recovering || p.state == Healthy) && p.since.After(started) {
		return // fresher evidence (a dial) revived the path after the probe started
	}
	switch {
	case r.Cause == CauseNoEgress:
		p.egressFails = min(p.egressFails+1, 2)
		p.egressDead = p.egressFails >= 2
		if !p.egressDead && p.state != Failed {
			// A resolver may just not answer: one miss changes nothing,
			// the timers look again.
			return
		}
	case r.OK && p.flightEgress:
		p.egressFails, p.egressDead = 0, false
	}
	if !r.OK {
		if kind == ProbeDeep {
			p.needDeep = true
			p.deepFailStart = started
			p.softPasses = 0
			if e.freezeConfirmed(p, now) {
				e.declareFreeze(p, now)
				return
			}
			if p.corr > 0 && p.state != Failed {
				// The failed sibling was the first symptom, this probe the
				// confirmation: the shared domain is down.
				e.move(p, Failed, ReasonCorrelated, fmt.Sprintf("deep probe failed (%s); shares %d failure domains with down %s",
					r.Cause, p.corr, p.corrWith), now)
				return
			}
		}
		e.probeFailed(p, ReasonProbeFailed, r.Cause, now)
		return
	}
	if r.RTT > 0 && why != ReasonDialSlow {
		e.rttSample(p, r.RTT, tls, now)
	}
	if tls {
		p.tlsFailAt = time.Time{}
	}
	p.verified = true
	if kind == ProbeDeep {
		p.lastDeep, p.lastDeepStart = now, started
		p.needDeep = false
		if soft {
			// An idle connection or a dead destination, not a freeze: back
			// off the next soft check so that such traffic does not cost a
			// deep probe each.
			if now.Sub(p.nextSoftCheck) > e.cfg.SoftCheckMax {
				p.softPasses = 0
			}
			p.softPasses++
			p.nextSoftCheck = now.Add(min(e.cfg.ProbeInterval<<min(p.softPasses, 16), e.cfg.SoftCheckMax))
		}
	} else if p.needDeep {
		return // a light probe says nothing about a data-plane failure
	}
	p.backoffStep = 0
	e.strandedSince = time.Time{}
	switch p.state {
	case Suspect:
		if p.reason == ReasonLatency && e.regressed(p) {
			return // still slow: stay suspect, re-probe later
		}
		e.move(p, Healthy, ReasonRecovered, "confirming probe succeeded", now)
	case Failed:
		stranded := e.stranded()
		e.move(p, Recovering, ReasonRecovering, "probe succeeded", now)
		if stranded {
			e.retryFailed(now)
		}
	case Recovering:
		switch {
		case kind != ProbeDeep:
		case !now.Before(p.recoverUntil):
			e.move(p, Healthy, ReasonRecovered, "stable for the recovery window", now)
		case e.stranded():
			e.move(p, Healthy, ReasonRecovered, "no proven path to wait for", now)
		}
	}
}

func (e *Engine) probeDone(p *pathState) {
	if p.probeInFlight && p.probeTLS {
		if b := e.tls[entryOf(p)]; b != nil && b.inflight > 0 {
			b.inflight--
		}
	}
	p.probeInFlight, p.probeTLS = false, false
}

func (e *Engine) probeFailed(p *pathState, why ReasonCode, cause string, now time.Time) {
	switch p.state {
	case Healthy:
		if e.symptomLive(p, now) {
			p.needDeep = true
			if p.symptomWhy != "" {
				why = p.symptomWhy
			}
		}
		e.move(p, Suspect, why, cause, now)
	case Suspect, Recovering:
		e.move(p, Failed, why, cause, now)
	case Failed:
		p.backoffStep++
		p.nextProbe = now.Add(e.backoff(p))
	}
}

func (e *Engine) recoverWindow(p *pathState) time.Duration {
	w := e.cfg.RecoverWindow
	for i := 1; i < p.flaps && w < e.cfg.RecoverWindowMax; i++ {
		w *= 2
	}
	return min(w, e.cfg.RecoverWindowMax)
}

func (e *Engine) backoff(p *pathState) time.Duration {
	d := e.cfg.FailedBackoffMin
	for i := 0; i < p.backoffStep && d < e.cfg.FailedBackoffMax; i++ {
		d *= 2
	}
	d = min(d, e.cfg.FailedBackoffMax)
	return e.jitter(d)
}

func (e *Engine) jitter(d time.Duration) time.Duration {
	if e.rnd == nil || e.cfg.ProbeJitter <= 0 {
		return d
	}
	u := float64(e.rnd.Uint64()>>11) / (1 << 53) // [0,1)
	return time.Duration(float64(d) * (1 + e.cfg.ProbeJitter*(2*u-1)))
}

func (e *Engine) move(p *pathState, to State, why ReasonCode, detail string, now time.Time) {
	e.history = appendBounded(e.history, Transition{At: now, Path: p.spec.ID, From: p.state, To: to, Reason: why, Detail: detail}, e.cfg.HistoryLen)
	e.trace(TraceRecord{At: now, Path: p.spec.ID, Kind: TraceTransition, Reason: why, Detail: p.state.String() + "->" + to.String() + " " + detail})
	if (p.state == Healthy || p.state == Recovering) && (to == Suspect || to == Failed) {
		p.flaps++ // a drop: drives the recovery hold-down and upgrade damping
		p.droppedAt = now
		if p.spec.ID == e.primary[keyTCP] || p.spec.ID == e.primary[keyUDP] {
			// The path actually carrying traffic for a class just dropped out
			// of healthy (suspect is enough: selectPrimary moves off it on the
			// very next Route call, before it is ever confirmed failed). A
			// frozen candidate's handshake still passes (CLIENT.md §3.5), so
			// the rest of the idle candidate set can look just as healthy as a
			// true survivor until each is individually probed. Diagnosing
			// them one at a time, only as each in turn becomes the new
			// primary, chains a freeze-diagnosis cycle per undiagnosed
			// candidate in front of the real survivor (meshvpn#33). Probing
			// the idle ones now, concurrently, demotes any zombie among them
			// below healthy well before it would otherwise be tried as
			// primary or hedge backup. Deferred to the next Tick (see
			// wantExplore) so it never races a more specific want, such as a
			// correlated sibling check, and overwrites its reason.
			e.wantExplore = true
		}
	}
	if to == Healthy || to == Recovering {
		p.droppedAt = time.Time{}
	}
	prevReason := p.reason
	p.state, p.since, p.reason, p.detail = to, now, why, detail
	p.probeWant, p.probeSoft = false, false
	switch to {
	case Suspect:
		e.wantProbe(p, e.confirmKind(p), why) // deep after a stall: freezes hit after ~16 KiB (S10)
	case Failed:
		p.pendingClose = true
		p.backoffStep = 0
		p.symptomOnset = time.Time{}
		e.endSlow(p)
		p.nextProbe = now.Add(e.backoff(p))
	case Recovering:
		p.recoverUntil = now.Add(e.recoverWindow(p))
	case Healthy:
		p.latSince = time.Time{}
		p.dialFails = 0 // failures before a proven recovery do not count
		if prevReason != ReasonLatency {
			e.endSlow(p)
		} else {
			p.tlsFailAt = time.Time{}
		}
	}
	e.strandedAt(now)
}

// triggerExploreProbes requests a deep probe of every other idle healthy
// candidate right after the active path of a class failed (meshvpn#33), so
// they are diagnosed concurrently instead of one at a time as each is tried
// in turn as the new primary or hedge backup. A candidate with a live
// connection or warm standby already gets its own probing (active keepalive,
// WarmDeepInterval) and is left to it; one sharing a failure domain with the
// path that just dropped is left to the correlated check (timers(), via
// correlate()), which already covers exactly that case and decides its own
// pace; an idle, uncorrelated one has no probing at all until now, and each
// is on its own entry node, so the per-node new-handshake budget
// (Config.MaxParallelTLS, Config.NewTLSInterval) lets them all start this
// tick without contending with each other. Rate-limited to at most once per
// ProbeInterval so a burst of failures does not re-trigger it repeatedly.
func (e *Engine) triggerExploreProbes(now time.Time) {
	if now.Sub(e.lastExploreProbe) < e.cfg.ProbeInterval {
		return
	}
	fired := false
	for _, id := range e.order {
		q := e.paths[id]
		if q.state != Healthy || q.corr > 0 || q.probeWant || q.probeInFlight || e.hasLiveConns(id) {
			continue
		}
		if !q.lastDeep.IsZero() && now.Sub(q.lastDeep) < e.cfg.ProbeInterval {
			continue
		}
		e.wantProbe(q, ProbeDeep, ReasonMassReprobe)
		fired = true
	}
	if fired {
		e.lastExploreProbe = now
	}
}

func (e *Engine) wantProbe(p *pathState, kind ProbeKind, why ReasonCode) {
	if p.probeInFlight && (kind == ProbeLight || p.flightKind == ProbeDeep) {
		return
	}
	if p.probeWant && p.probeKind == ProbeDeep {
		kind = ProbeDeep
	}
	p.probeWant, p.probeKind, p.probeReason = true, kind, why
}
