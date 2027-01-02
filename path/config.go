package path

import "time"

// Clock is the kernel's only source of time: Unix milliseconds.
// meshvpn.local/core/env.Clock and the simulator satisfy it.
type Clock interface {
	Now() int64
}

// Rand is the kernel's only source of randomness (probe jitter).
// *math/rand/v2.Rand satisfies it. It may be nil: then there is no jitter.
type Rand interface {
	Uint64() uint64
}

// Config holds the kernel's tunables. In production they come from tactics
// (plan v3 §2.3); DefaultConfig returns the starting values. DefaultConfig
// is the single source of defaults: the client and the simulator (pathsim)
// both start from it, so a number checked in simulation is the number the
// field runs with.
type Config struct {
	// TickInterval and SampleInterval are the cadence the thresholds below
	// assume: how often the agent calls Tick, and how often the dataplane
	// reports ConnSample/SocketSample. They are not used by the kernel
	// itself; the agent, the dataplane and pathsim take them from here.
	TickInterval, SampleInterval time.Duration
	// DialTimeout bounds one dial over one path in the dataplane: a dial
	// that has not completed by then is a DialFailed with cause timeout.
	// Not used by the kernel itself either; the engine and pathsim take it
	// from here (they used to differ, 3 s vs 5 s).
	DialTimeout time.Duration

	// Hedged dial: the backup is dialed after
	// clamp(HedgeMul × typical dial time of the path, HedgeMin, HedgeMax);
	// HedgeMax when the dial time is unknown (S10).
	HedgeMul           int
	HedgeMin, HedgeMax time.Duration

	// StallTimeout: a connection with a write not followed by any read for
	// this long is stalled (freeze detector, inner level).
	StallTimeout time.Duration
	// An outer socket with unacked data and no ACK for
	// max(TCPStallRTTMul·srtt, TCPStallFloor) is stalled (CLIENT.md §5.2).
	TCPStallFloor  time.Duration
	TCPStallRTTMul int
	// RxGapTimeout/RxGapMinBytes: a connection that has received at least
	// RxGapMinBytes and then receives nothing for RxGapTimeout shows a
	// freeze symptom (soft: TCP_INFO is blind on downloads, S10). Behind
	// Reality a frozen flow delivers only a few KiB to the application, so
	// the floor is small (64 KiB and 8 KiB never fired, 1 KiB
	// did); idle connections are told apart by the confirm probe.
	RxGapTimeout  time.Duration
	RxGapMinBytes uint64
	// FreezeProbeAfter: a request pending, or a connection silent, for this
	// long starts a deep confirm probe of its path before the symptom
	// threshold (StallTimeout / RxGapTimeout) is reached. A freeze is
	// declared (path failed) only when the symptom and a failed deep probe
	// started after the symptom's onset coincide: neither alone is enough.
	FreezeProbeAfter time.Duration
	// ConfirmRTTMul/ConfirmMin: timeout of a deep confirm probe,
	// clamp(ConfirmRTTMul × path RTT, ConfirmMin, ProbeTimeout). A frozen
	// path never completes it, so a short timeout is what makes the
	// freeze detection-to-switch time small.
	ConfirmRTTMul int
	ConfirmMin    time.Duration
	// SoftCheckMax caps the backoff of rx-gap confirm probes on a path:
	// each one that passes (an idle connection, not a freeze) doubles the
	// gap before the next, from ProbeInterval up to SoftCheckMax.
	SoftCheckMax time.Duration
	// SlowDialWindow: a dial slower than the hedge delay (the hedged backup
	// won) does not demote a healthy path by itself (one slow
	// handshake on a busy Wi-Fi moved the primary for 5 minutes). It opens
	// a slow-dial episode: the path is checked by light probes over a new
	// handshake with the confirm timeout, and its new connections are
	// hedged after HedgeMin. The path goes suspect when a probe failed and
	// either a second probe failed or two more dials were slow; a dial the
	// path completes itself, a passing probe or SlowDialWindow without a
	// slow dial ends the episode.
	SlowDialWindow time.Duration
	// FailAfterDialFailures: consecutive dial failures (not separated by a
	// successful dial) that move the path to failed without a probe.
	FailAfterDialFailures int

	// ProbeTimeout bounds one probe; it is independent from the hedge delay.
	ProbeTimeout time.Duration
	// DeepBytes is the volume of a deep probe (≥ 64 KiB, S10).
	DeepBytes uint32
	// ProbeInterval is the minimum gap between soft-signal probes of a path.
	ProbeInterval time.Duration
	// LatencyReprobe is the gap between probes of a path that is suspect
	// because of a latency regression.
	LatencyReprobe time.Duration
	// ActiveProbeInterval: light keepalive probe of a path carrying conns.
	ActiveProbeInterval time.Duration
	// WarmDeepInterval: deep probe of a warm standby path (CLIENT.md §5.4).
	WarmDeepInterval time.Duration
	// FailedBackoffMin/Max: exponential backoff of probes of a failed path,
	// with ±ProbeJitter.
	FailedBackoffMin, FailedBackoffMax time.Duration
	ProbeJitter                        float64
	// StrandedProbeInterval caps the gap between probes of a failed path
	// while no path is proven (healthy, verified, uncorrelated): there is
	// nothing to fall back on, and the network coming back must be noticed
	// within seconds rather than after FailedBackoffMax. During a long
	// total outage (past StrandedFastWindow without a proven path), the
	// cap doubles gradually up to StrandedProbeMax to spare battery, and
	// resets to StrandedProbeInterval on a successful probe or dial, a
	// network/path change, or Wake. The handshake budget (NewTLSInterval)
	// and FailedBackoffMax still apply.
	StrandedProbeInterval time.Duration
	StrandedFastWindow    time.Duration
	StrandedProbeMax      time.Duration

	// RecoverWindow: a recovering path becomes healthy after this long and
	// one more successful deep probe; with no proven path to hold it back
	// for, the deep probe alone is enough. Doubles with each failure of the path
	// (hold-down, route-flap damping) up to RecoverWindowMax; the failure
	// count is forgotten after FlapForget of continuous health.
	RecoverWindow, RecoverWindowMax time.Duration
	FlapForget                      time.Duration

	// Latency regression: the fast RTT EWMA (alpha RTTAlpha) exceeds
	// LatencyRatio × baseline (slow EWMA, alpha BaselineAlpha) and the
	// baseline by at least LatencyMinDelta, continuously for LatencyHold.
	RTTAlpha, BaselineAlpha float64
	LatencyRatio            float64
	LatencyMinDelta         time.Duration
	LatencyHold             time.Duration

	// Upgrade: a healthy verified path whose cost is lower by at least
	// UpgradeGain, continuously for UpgradeHold, replaces a healthy primary
	// that has been primary for at least MinPrimaryLife, provided both paths
	// collected at least UpgradeMinSamples fresh RTT samples newer than the
	// hold start in the compared mode.
	UpgradeGain       float64
	UpgradeHold       time.Duration
	MinPrimaryLife    time.Duration
	UpgradeMinSamples int
	// UnverifiedPenalty is added to the prior cost of a path that has not
	// passed an end-to-end check yet.
	UnverifiedPenalty time.Duration
	// FlapPenalty multiplies the cost by (1 + FlapPenalty × recent drops).
	FlapPenalty float64

	// Soft exit pinning per destination (eTLD+1): PinTTL, PinTTLSticky for
	// ClassSticky. At most MaxPins pins are kept.
	PinTTL, PinTTLSticky time.Duration
	MaxPins              int

	// Probe budget: a probe that cannot ride an open connection to the entry
	// (the path carries no conns and is not warm) needs a new TLS handshake:
	// at most one per entry node per NewTLSInterval, and at most
	// MaxParallelTLS such probes in flight per entry node (≈ per SNI).
	// NewTLSInterval is the value the field runs needed (5 min left
	// the backups on a shared entry unverified); S12 is to measure the cost.
	NewTLSInterval time.Duration
	MaxParallelTLS int
	// ProbeConnIdle: the dataplane keeps the connection of a probe open
	// (HTTP keep-alive) for the next probe with NewHandshake=false and
	// closes it after this long without a probe. Not used by the
	// kernel; the engine and pathsim take it from here. Keepalive probes of
	// an active path (ActiveProbeInterval) keep it open.
	ProbeConnIdle time.Duration

	// HistoryLen bounds History and Switches.
	HistoryLen int
}

// DefaultConfig returns the starting tactics values (plan v3 §2.3, S10).
func DefaultConfig() Config {
	return Config{
		TickInterval:          150 * time.Millisecond,
		SampleInterval:        250 * time.Millisecond,
		DialTimeout:           3 * time.Second,
		HedgeMul:              3,
		HedgeMin:              300 * time.Millisecond,
		HedgeMax:              time.Second,
		StallTimeout:          1500 * time.Millisecond,
		TCPStallFloor:         500 * time.Millisecond,
		TCPStallRTTMul:        3,
		RxGapTimeout:          1500 * time.Millisecond,
		RxGapMinBytes:         1 << 10,
		FreezeProbeAfter:      750 * time.Millisecond,
		ConfirmRTTMul:         8,
		ConfirmMin:            time.Second,
		SoftCheckMax:          30 * time.Second,
		SlowDialWindow:        30 * time.Second,
		FailAfterDialFailures: 2,
		ProbeTimeout:          3 * time.Second,
		DeepBytes:             64 << 10,
		ProbeInterval:         time.Second,
		LatencyReprobe:        5 * time.Second,
		ActiveProbeInterval:   30 * time.Second,
		WarmDeepInterval:      10 * time.Minute,
		FailedBackoffMin:      time.Second,
		FailedBackoffMax:      2 * time.Minute,
		StrandedProbeInterval: 5 * time.Second,
		StrandedFastWindow:    2 * time.Minute,
		StrandedProbeMax:      time.Minute,
		ProbeJitter:           0.3,
		RecoverWindow:         10 * time.Second,
		RecoverWindowMax:      10 * time.Minute,
		FlapForget:            30 * time.Minute,
		RTTAlpha:              1.0 / 8,
		BaselineAlpha:         1.0 / 64,
		LatencyRatio:          2,
		LatencyMinDelta:       100 * time.Millisecond,
		LatencyHold:           5 * time.Second,
		UpgradeGain:           0.15,
		UpgradeHold:           5 * time.Minute,
		MinPrimaryLife:        10 * time.Minute,
		UpgradeMinSamples:     3,
		UnverifiedPenalty:     200 * time.Millisecond,
		FlapPenalty:           0.5,
		PinTTL:                30 * time.Minute,
		PinTTLSticky:          2 * time.Hour,
		MaxPins:               4096,
		NewTLSInterval:        10 * time.Second,
		MaxParallelTLS:        2,
		ProbeConnIdle:         90 * time.Second,
		HistoryLen:            512,
	}
}
