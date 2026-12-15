package path

import "time"

// TraceKind names one kind of kernel decision recorded in the trace.
type TraceKind string

// Trace kinds. Packages may add kinds; consumers must accept unknown ones.
const (
	TraceProbeRequested TraceKind = "probe.requested" // a probe was scheduled (Detail: why)
	TraceProbeResult    TraceKind = "probe.result"    // a probe result was applied
	TraceFreezeCheck    TraceKind = "freeze.check"    // a freeze suspicion was evaluated
	TraceTransition     TraceKind = "transition"      // a path changed state
	TraceSwitch         TraceKind = "switch"          // the primary of a class key changed
	TraceCost           TraceKind = "cost"            // cost inputs of a path at a decision
)

// TraceRecord is one kernel decision with the numbers that drove it.
// Num keys are short snake_case names with a unit suffix (rtt_ms, cost_ms,
// gap_ms, bytes); the set per kind is not a stable API yet.
type TraceRecord struct {
	At     time.Time
	Path   PathID
	Kind   TraceKind
	Reason ReasonCode
	Detail string
	Num    map[string]float64
}

// traceCap bounds the undrained trace; the oldest records are dropped first.
const traceCap = 4096

// trace appends a record in O(1), overwriting the oldest when the buffer is full.
func (e *Engine) trace(r TraceRecord) {
	if r.At.IsZero() {
		r.At = e.now()
	}
	if len(e.traceBuf) < traceCap {
		e.traceBuf = append(e.traceBuf, r)
		return
	}
	e.traceBuf[e.traceHead] = r
	e.traceHead = (e.traceHead + 1) % traceCap
	e.traceDropped++
}

// DrainTrace returns the decisions recorded since the previous call, oldest
// first, and the number of records dropped because the buffer overflowed.
func (e *Engine) DrainTrace() (recs []TraceRecord, dropped uint64) {
	if len(e.traceBuf) == 0 {
		dropped = e.traceDropped
		e.traceDropped = 0
		return nil, dropped
	}
	if e.traceHead == 0 {
		recs = e.traceBuf
	} else {
		recs = make([]TraceRecord, len(e.traceBuf))
		n := copy(recs, e.traceBuf[e.traceHead:])
		copy(recs[n:], e.traceBuf[:e.traceHead])
	}
	dropped = e.traceDropped
	e.traceBuf, e.traceHead, e.traceDropped = nil, 0, 0
	return recs, dropped
}

func boolNum(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func probeKindName(k ProbeKind) string {
	if k == ProbeDeep {
		return "deep"
	}
	return "light"
}

func durMs(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}
