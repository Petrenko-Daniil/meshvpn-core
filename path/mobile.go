package path

import "time"

// A mobile network stops for a second or three on a cell change or a weak
// signal, which the default timing reads as a blocked path. The mobile
// profile waits longer for its failure signals and holds a dropped path
// back longer before returning to it.
const (
	mobileStallTimeout     = 4 * time.Second
	mobileTCPStallFloor    = 4 * time.Second
	mobileFreezeProbeAfter = 1500 * time.Millisecond
	mobileConfirmMin       = 3 * time.Second
	// A fresh TCP + TLS/Reality handshake + HTTP request on a high-latency
	// lossy mobile link (~524 ms RTT) needs 3-4 RTT with zero loss and
	// 2.6-5.2 s with a single lost packet; the default 3 s ProbeTimeout
	// both capped ConfirmMin and cut off fresh handshakes. Kept-connection
	// confirm probes stay clamped at confirmTimeout (3 s on ~60 ms links).
	mobileProbeTimeout  = 6 * time.Second
	mobileRecoverWindow = 30 * time.Second
	// A TCP + TLS/Reality dial needs 3 RTT and more: at the 1-3 s RTT of a
	// weak signal the default 3 s failed nearly every dial and with it the
	// path (field data: almost every mobile dial failure was this timeout).
	mobileDialTimeout = 8 * time.Second
	// Probes that sat through a pause must not read as a slower path.
	mobileLatencyHold     = 20 * time.Second
	mobileLatencyMinDelta = 600 * time.Millisecond
)

// Mobile is c with the thresholds of the mobile profile; a value already
// above them stays.
func (c Config) Mobile() Config {
	c.DialTimeout = max(c.DialTimeout, mobileDialTimeout)
	c.StallTimeout = max(c.StallTimeout, mobileStallTimeout)
	c.RxGapTimeout = max(c.RxGapTimeout, mobileStallTimeout)
	c.TCPStallFloor = max(c.TCPStallFloor, mobileTCPStallFloor)
	c.FreezeProbeAfter = max(c.FreezeProbeAfter, mobileFreezeProbeAfter)
	c.ProbeTimeout = max(c.ProbeTimeout, mobileProbeTimeout)
	c.ConfirmMin = min(max(c.ConfirmMin, mobileConfirmMin), c.ProbeTimeout)
	c.RecoverWindow = max(c.RecoverWindow, mobileRecoverWindow)
	c.LatencyHold = max(c.LatencyHold, mobileLatencyHold)
	c.LatencyMinDelta = max(c.LatencyMinDelta, mobileLatencyMinDelta)
	return c
}

// SetMobile switches the engine between the timing of a mobile network and
// the configured one. Path states are kept. Switching between profiles while
// stranded resets the stranded probe backoff so the new network is probed at
// the fast pace immediately.
func (e *Engine) SetMobile(on bool) {
	changed := !e.mobileSet || e.mobile != on
	e.mobileSet, e.mobile = true, on
	if on {
		e.cfg = e.base.Mobile()
	} else {
		e.cfg = e.base
	}
	if changed {
		e.strandedSince = time.Time{}
		if len(e.order) > 0 && e.stranded() {
			e.retryFailed(e.now())
		}
	}
}
